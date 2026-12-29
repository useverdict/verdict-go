package engine

import (
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// BoundAction selects the bound action of an allow, deny, or synthetic authorize query.
func (p *Plan) BoundAction(query values.Atom) (values.GroundTerm, bool) {
	synthetic := p.authorization && query.Name == "authorize"
	if len(query.Terms) != 3 || !synthetic && query.Name != "allow" && query.Name != "deny" {
		return values.GroundTerm{}, false
	}
	action, ok := query.Terms[1].(values.GroundTerm)
	return action, ok && action.Kind() == "string"
}

// ActionClass partitions cache entries by the finite program action inventory.
// All other action values select the same routes and remain SQL parameters.
func (p *Plan) ActionClass(action values.GroundTerm) string {
	if action.Kind() == "string" && p.HasLiteral(action) {
		return "/action:" + action.Text()
	}
	return ""
}

// HasLiteral identifies values that can select distinct producers in a cached query.
func (p *Plan) HasLiteral(value values.GroundTerm) bool { return p.programLiterals[value] }

func programLiterals(program language.Program) map[values.GroundTerm]bool {
	result := make(map[values.GroundTerm]bool)
	add := func(terms ...values.Term) {
		for _, term := range terms {
			if v, ok := term.(values.GroundTerm); ok {
				result[v] = true
			}
		}
	}
	for _, v := range program.Constants {
		add(v)
	}
	for _, fact := range program.Facts {
		for _, v := range fact.Terms {
			add(v)
		}
	}
	for _, rule := range program.Rules {
		add(rule.Head.Terms...)
		for _, goal := range rule.Body {
			add(goal.Atom.Terms...)
			add(goal.Left, goal.Right)
			for _, literal := range goal.Literals {
				result[literal] = true
			}
		}
	}
	for _, signature := range append(slices.Clone(program.Context), program.Declarations...) {
		for _, term := range signature.Terms {
			if term.Literal != nil {
				add(*term.Literal)
			}
		}
	}
	var visit func(*language.WhereExpr)
	visit = func(expr *language.WhereExpr) {
		if expr == nil {
			return
		}
		if expr.Literal != nil {
			add(*expr.Literal)
		}
		visit(expr.Left)
		visit(expr.Right)
	}
	for _, source := range program.Sources {
		visit(source.Where)
		for _, col := range source.Columns {
			if col.Literal != nil {
				add(*col.Literal)
			}
		}
	}
	return result
}

// DemandSafe keeps request-wide ordering diagnostics when an operand may be an identity.
// The generated authorize rule only consumes deny through a fully bound antijoin.
func (p *Plan) DemandSafe(definitions []*Definition, root Relation) bool {
	for _, definition := range definitions {
		negativeDeny := p.authorization && root == (Relation{Name: "authorize", Arity: 3}) && definition.Relation == (Relation{Name: "deny", Arity: 3})
		for _, clause := range definition.Clauses {
			if len(clause.Unbound) != 0 && !negativeDeny {
				return false
			}
			for _, test := range clause.Tests {
				goal := test.Goal
				switch goal.Comparison {
				case "<", "<=", ">", ">=":
					if p.MayCompareIdentity(clause, goal.Left, goal.Right) {
						return false
					}
				}
			}
		}
	}
	return true
}

// SelectAction removes incompatible action heads and their unused dependencies.
// A shared or recursive authorization relation retains its full definition.
func (p *Plan) SelectAction(definitions []*Definition, root Relation, action values.GroundTerm) []*Definition {
	byRelation := make(map[Relation]*Definition, len(definitions))
	uses := RelationUses(definitions)
	changed := false
	for _, definition := range definitions {
		id := definition.Relation
		eligible := id == root && uses[id] == 0 ||
			p.authorization && root.Name == "authorize" && id.Arity == 3 &&
				(id.Name == "allow" || id.Name == "deny") && uses[id] == 1
		if eligible && !definition.Recursive {
			selected := *definition
			selected.Clauses = slices.DeleteFunc(slices.Clone(definition.Clauses), func(clause Clause) bool {
				head, literal := clause.Head.Terms[1].(values.GroundTerm)
				return literal && head != action
			})
			selected.Facts = slices.DeleteFunc(slices.Clone(definition.Facts), func(fact values.Fact) bool {
				return fact.Terms[1] != action
			})
			if len(selected.Clauses) != len(definition.Clauses) || len(selected.Facts) != len(definition.Facts) {
				definition = &selected
				changed = true
			}
		}
		byRelation[id] = definition
	}
	if !changed {
		return definitions
	}
	reached := make(map[Relation]bool)
	var visit func(Relation)
	visit = func(id Relation) {
		if reached[id] {
			return
		}
		reached[id] = true
		for _, clause := range byRelation[id].Clauses {
			for _, join := range clause.Joins {
				visit(join.Relation)
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					visit(test.Relation)
				}
			}
		}
	}
	visit(root)
	selected := make([]*Definition, 0, len(reached))
	for _, definition := range definitions {
		if reached[definition.Relation] {
			selected = append(selected, byRelation[definition.Relation])
		}
	}
	return selected
}

// RelationUses counts positive and negative consumers, including recursive steps.
func RelationUses(definitions []*Definition) map[Relation]int {
	uses := make(map[Relation]int)
	for _, definition := range definitions {
		for _, clause := range definition.Clauses {
			for _, join := range clause.Joins {
				uses[join.Relation]++
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					uses[test.Relation]++
				}
			}
		}
	}
	return uses
}

// Demand constrains one relation position. Query is the one-based position of
// a ground, correlated, or candidate input. Literals lists the possible values
// when known. Only demands without a query position use static SQL parameters.
type Demand struct {
	Tag      string
	Query    int
	Runtime  string
	Literals []values.GroundTerm
}

// Each predicate contributes at most this many definitions, even when
// successive rules introduce independent literal choices.
const maxDemandVariants = 8

type demandCall struct {
	target *Relation
	input  []Demand
}

type demandGroup struct {
	input   []Demand
	targets []*Relation
}

// SpecializeDemands selects producers for each distinct call demand. Recursive
// definitions and predicates with too many demand signatures use a merged scan.
func (p *Plan) SpecializeDemands(definitions []*Definition, root Relation, input []Demand) ([]*Definition, map[Relation][]Demand, map[Relation]Walk) {
	walks := make(map[Relation]Walk)
	demands := make(map[Relation][]Demand)
	calls := map[Relation][]demandCall{root: {{input: input}}}
	selected := make([]*Definition, 0, len(definitions))
	for _, definition := range slices.Backward(definitions) {
		id := definition.Relation
		for i, group := range groupDemands(calls[id], definition.Recursive) {
			view := p.selectDemand(definition, group.input)
			if i != 0 {
				view.Relation.variant = i
				for _, target := range group.targets {
					*target = view.Relation
				}
			}
			demand := group.input
			if view.Recursive {
				if step, ok := view.LinearStep(); ok {
					walks[id] = Walk{LinearStep: step, Start: demand[step.Moving]}
					demand = slices.Clone(demand)
					demand[step.Moving] = Demand{}
				} else {
					demand = nil
				}
			}
			demands[view.Relation] = demand
			p.collectCallDemands(view, demand, calls)
			selected = append(selected, view)
		}
	}
	// Resolve walk edges after their call sites have been assigned variants.
	for _, view := range selected {
		if walk, ok := walks[view.Relation]; ok {
			walk.LinearStep, _ = view.LinearStep()
			walks[view.Relation] = walk
		}
	}
	slices.Reverse(selected)
	return selected, demands, walks
}

func groupDemands(calls []demandCall, recursive bool) []demandGroup {
	if len(calls) == 0 {
		return nil
	}
	var groups []demandGroup
	if !recursive {
		for _, call := range calls {
			i := slices.IndexFunc(groups, func(group demandGroup) bool {
				return slices.EqualFunc(group.input, call.input, sameDemand)
			})
			if i >= 0 {
				groups[i].targets = append(groups[i].targets, call.target)
			} else {
				groups = append(groups, demandGroup{input: call.input, targets: []*Relation{call.target}})
				if len(groups) > maxDemandVariants {
					break
				}
			}
		}
		if len(groups) <= maxDemandVariants {
			return groups
		}
	}

	merged := slices.Clone(calls[0].input)
	for _, call := range calls[1:] {
		for i, next := range call.input {
			if merged[i].Tag != next.Tag {
				merged[i].Tag = ""
			}
			if merged[i].Runtime != next.Runtime {
				merged[i].Runtime = ""
			}
			if merged[i].Query != next.Query {
				// A query parameter cannot become a static bind in a shared scan.
				merged[i].Query = 0
				merged[i].Literals = nil
			} else {
				merged[i].Literals = mergeLiterals(merged[i].Literals, next.Literals)
			}
		}
	}
	return []demandGroup{{input: merged}}
}

func sameDemand(a, b Demand) bool {
	return a.Tag == b.Tag && a.Query == b.Query && a.Runtime == b.Runtime && len(a.Literals) == len(b.Literals) &&
		!slices.ContainsFunc(a.Literals, func(v values.GroundTerm) bool { return !slices.Contains(b.Literals, v) })
}

func (p *Plan) collectCallDemands(view *Definition, demand []Demand, calls map[Relation][]demandCall) {
	for i := range view.Clauses {
		clause := &view.Clauses[i]
		clause.Joins = slices.Clone(clause.Joins)
		clause.Tests = slices.Clone(clause.Tests)
		bound := clauseDemands(*clause, demand)
		for j := range clause.Joins {
			join := &clause.Joins[j]
			if !join.Self {
				id := join.Relation
				calls[id] = append(calls[id], demandCall{&join.Relation, p.callDemand(join.Terms, bound)})
			}
		}
		for j := range clause.Tests {
			test := &clause.Tests[j]
			if test.Goal.Comparison == "" {
				id := test.Relation
				calls[id] = append(calls[id], demandCall{&test.Relation, p.callDemand(test.Goal.Atom.Terms, bound)})
			}
		}
	}
}

func (p *Plan) selectDemand(definition *Definition, demand []Demand) *Definition {
	view := *definition
	view.Clauses = nil
	for _, clause := range definition.Clauses {
		bound := p.typeBindings(clause)
		compatible := true
		for i, arg := range demand {
			head := clause.Head.Terms[i]
			if literal, ok := head.(values.GroundTerm); ok && !arg.accepts(literal) {
				compatible = false
				break
			}
			tags := p.termTypes(head, bound)
			if arg.Tag != "" && len(tags) != 0 && !tags[arg.Tag] && !tags["any"] &&
				!(tags["primitive"] && !strings.HasPrefix(arg.Tag, "identity:")) {
				compatible = false
				break
			}
		}
		if compatible {
			if clause.Recursive {
				view := *definition
				view.Clauses = slices.Clone(definition.Clauses)
				return &view
			}
			view.Clauses = append(view.Clauses, p.foldFacts(clause, demand)...)
		}
	}
	view.Recursive = false
	view.Sources = slices.DeleteFunc(slices.Clone(definition.Sources), func(source language.Source) bool {
		for i, arg := range demand {
			if col := source.Columns[i]; arg.Tag != "" && arg.Tag != col.Tag || col.Literal != nil && !arg.accepts(*col.Literal) {
				return true
			}
		}
		return false
	})
	view.Facts = slices.DeleteFunc(slices.Clone(definition.Facts), func(fact values.Fact) bool {
		for i, arg := range demand {
			if !arg.accepts(fact.Terms[i]) {
				return true
			}
		}
		return false
	})
	return &view
}

// clauseDemands follows projections and binding assignments back to the
// variables used by calls. Any demanded occurrence constrains a repeated variable.
func clauseDemands(clause Clause, demand []Demand) map[string]Demand {
	bound := make(map[string]Demand)
	for i, arg := range demand {
		if variable, ok := clause.Head.Terms[i].(values.Variable); ok && arg.constrained() {
			bound[variable.Name] = arg
		}
	}
	for i := len(clause.Equalities) - 1; i >= 0; i-- {
		assignment := clause.Equalities[i]
		if variable, ok := assignment.Term.(values.Variable); ok && bound[assignment.Name].constrained() {
			bound[variable.Name] = bound[assignment.Name]
		}
	}
	for _, filter := range clause.LiteralFilters {
		if variable, ok := filter.Term.(values.Variable); ok {
			next := bound[variable.Name]
			// Every matching row must pass the residual filter even when a
			// call site shares a widened producer with another call.
			next.Literals = filter.Values
			bound[variable.Name] = next
		}
	}
	return bound
}

func (p *Plan) callDemand(terms []values.Term, bound map[string]Demand) []Demand {
	input := make([]Demand, len(terms))
	for i, term := range terms {
		var next Demand
		switch term := term.(type) {
		case values.Variable:
			next = bound[term.Name]
			if term.Type != "" {
				next.Tag = language.Tag(term.Type)
			}
		case values.GroundTerm:
			next.Tag = term.Tag()
			next.Literals = []values.GroundTerm{term}
		case values.Runtime:
			next.Tag = p.runtimeTypes[string(term)]
			next.Runtime = string(term)
		}
		if next.Tag == "any" || next.Tag == "primitive" {
			next.Tag = ""
		}
		input[i] = next
	}
	return input
}

func (d Demand) constrained() bool {
	return d.Tag != "" || d.Query != 0 || d.Runtime != "" || len(d.Literals) != 0
}
func (d Demand) accepts(v values.GroundTerm) bool {
	return (d.Tag == "" || d.Tag == v.Tag()) && (len(d.Literals) == 0 || slices.Contains(d.Literals, v))
}

func mergeLiterals(a, b []values.GroundTerm) []values.GroundTerm {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	result := slices.Clone(a)
	for _, v := range b {
		if !slices.Contains(result, v) {
			if len(result) >= maxFoldRows {
				return nil
			}
			result = append(result, v)
		}
	}
	return result
}
