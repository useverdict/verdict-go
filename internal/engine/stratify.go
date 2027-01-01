package engine

import (
	"iter"
	"slices"
	"strconv"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// A pure forwarding predicate adds no tuples to its input. Redirect calls
// inside the component while retaining the forwarding rule for external proofs.
func (p *Plan) removeForwardingCycles(declared []*Definition) {
	for _, component := range cyclicComponents(declared, p.definitions, false) {
		for _, alias := range component {
			if len(alias.Clauses) != 1 || len(alias.Sources)+len(alias.Context)+len(alias.Facts) != 0 {
				continue
			}
			c := alias.Clauses[0]
			if len(c.Joins) != 1 || len(c.Tests)+len(c.Equalities)+len(c.Unbound)+len(c.LiteralFilters) != 0 ||
				!plainVariables(c.Head.Terms) || !slices.Equal(c.Head.Terms, c.Joins[0].Terms) {
				continue
			}
			target := c.Joins[0].Relation
			if target == alias.Relation || !slices.Contains(component, p.definitions[target]) {
				continue
			}
			for _, def := range component {
				def.Clauses = slices.DeleteFunc(def.Clauses, func(rule Clause) bool {
					return def.Relation == target && len(rule.Joins) == 1 && rule.Joins[0].Relation == alias.Relation &&
						len(rule.Tests)+len(rule.Equalities)+len(rule.LiteralFilters) == 0 && slices.Equal(rule.Head.Terms, rule.Joins[0].Terms)
				})
				for i := range def.Clauses {
					for j := range def.Clauses[i].Joins {
						join := &def.Clauses[i].Joins[j]
						if join.Relation == alias.Relation {
							join.Relation = target
						}
					}
				}
			}
		}
	}
}

// stratify resolves calls inside predicate cycles to the rules that can
// produce matching tuples. Commit a component only when its resolved graph
// has no cycles between definitions. Self calls that survive type and action
// checking go through the ordinary recursive planner.
func (p *Plan) stratify(declared []*Definition) []*Definition {
	components := cyclicComponents(declared, p.definitions, true)
	if len(components) == 0 {
		return declared
	}
	signatures := p.inferSignatures(declared)
	for _, component := range components {
		views := p.stratifyComponent(component, signatures)
		for _, view := range views {
			if original := p.definitions[view.Relation]; original != nil {
				original.Clauses = view.Clauses
			} else {
				p.definitions[view.Relation] = view
				declared = append(declared, view)
			}
		}
	}
	return declared
}

// stratifyComponent stages changes separately so unresolved mutual cycles
// retain their original recursion and validation.
func (p *Plan) stratifyComponent(component []*Definition, signatures map[Relation][]termConstraint) []*Definition {
	type subset struct {
		view   *Definition
		parent *Definition
		rules  []int
	}
	byRelation := make(map[Relation]*Definition, len(component))
	var views []*Definition
	for _, original := range component {
		view := *original
		view.Clauses = slices.Clone(original.Clauses)
		byRelation[view.Relation] = &view
		views = append(views, &view)
	}
	var subsets []subset
	rulesBySubset := make(map[Relation][]int)
	subsetIDs := make(map[Relation]map[string]Relation)
	heads := make(map[Relation][][]termConstraint, len(component))
	for _, view := range views {
		for _, clause := range view.Clauses {
			bound := p.signatureBindings(clause, signatures)
			heads[view.Relation] = append(heads[view.Relation], p.termSignature(clause.Head.Terms, bound))
		}
	}
	resolve := func(call Relation, input []termConstraint) Relation {
		target := byRelation[call]
		if target == nil {
			return call
		}
		var rules []int
		var key []byte
		for i, head := range heads[call] {
			if signaturesOverlap(input, head) {
				rules = append(rules, i)
				key = strconv.AppendInt(key, int64(i), 10)
				key = append(key, ',')
			}
		}
		if len(rules) == len(target.Rules) {
			return call
		}
		ids := subsetIDs[call]
		if ids == nil {
			ids = make(map[string]Relation)
			subsetIDs[call] = ids
		}
		if id, ok := ids[string(key)]; ok {
			return id
		}
		view := *target
		view.stratum = len(ids) + 1
		view.Clauses, view.Rules = nil, nil
		ids[string(key)] = view.Relation
		subsets = append(subsets, subset{&view, target, rules})
		rulesBySubset[view.Relation] = rules
		return view.Relation
	}
	for _, view := range views {
		for i := range view.Clauses {
			clause := &view.Clauses[i]
			bound := p.signatureBindings(*clause, signatures)
			clause.cloneCalls()
			for target, call := range clause.calls {
				*target = resolve(*target, p.termSignature(call.terms, bound))
			}
		}
	}
	if len(subsets) == 0 {
		return nil
	}
	// A call may use the current definition's recursive working table
	// when it includes its own rule and every matching producer is present.
	// The call's regular term filters still reject any wider rows.
	rebaseSelf := func(clause *Clause, rule int, id Relation, available []int) {
		for input := range clause.calls {
			matching, specialized := rulesBySubset[*input]
			if input.Name == id.Name && input.Arity == id.Arity && specialized && slices.Contains(matching, rule) &&
				(available == nil || !slices.ContainsFunc(matching, func(i int) bool { return !slices.Contains(available, i) })) {
				*input = id
			}
		}
	}
	for _, entry := range subsets {
		for _, i := range entry.rules {
			clause := entry.parent.Clauses[i]
			clause.cloneCalls()
			rebaseSelf(&clause, i, entry.view.Relation, entry.rules)
			entry.view.Rules = append(entry.view.Rules, entry.parent.Rules[i])
			entry.view.Clauses = append(entry.view.Clauses, clause)
		}
		byRelation[entry.view.Relation] = entry.view
		views = append(views, entry.view)
	}
	for _, view := range views[:len(component)] {
		for i := range view.Clauses {
			rebaseSelf(&view.Clauses[i], i, view.Relation, nil)
		}
	}
	if len(cyclicComponents(views, byRelation, false)) != 0 {
		return nil
	}
	return views
}

func cyclicComponents(definitions []*Definition, graph map[Relation]*Definition, includeSelf bool) [][]*Definition {
	return orderedComponents(definitions, graph, includeSelf, false)
}

// orderedComponents uses Tarjan's algorithm to place dependencies before
// consumers. Stratification only needs cyclic groups.
func orderedComponents(definitions []*Definition, graph map[Relation]*Definition, includeSelf, all bool) [][]*Definition {
	index := make(map[Relation]int, len(definitions))
	onStack := make(map[Relation]bool, len(definitions))
	var stack []*Definition
	var components [][]*Definition
	var visit func(*Definition) int
	visit = func(def *Definition) int {
		id := def.Relation
		before := len(index) + 1
		index[id], onStack[id] = before, true
		stack = append(stack, def)
		low, self := before, false
		for input := range def.inputs() {
			next := graph[*input]
			switch {
			case *input == id:
				self = includeSelf
			case next == nil:
				continue
			case index[*input] == 0:
				low = min(low, visit(next))
			case onStack[*input]:
				low = min(low, index[*input])
			}
		}
		if low == before {
			start := len(stack) - 1
			for stack[start] != def {
				start--
			}
			for _, member := range stack[start:] {
				onStack[member.Relation] = false
			}
			if all || len(stack)-start > 1 || self {
				components = append(components, slices.Clone(stack[start:]))
			}
			stack = stack[:start]
		}
		return low
	}
	for _, def := range definitions {
		if index[def.Relation] == 0 {
			visit(def)
		}
	}
	return components
}

// A constraint records a concrete type and, when known, an exact string.
// Other literals can have different physical SQL representations.
type termConstraint struct {
	tag    string
	action values.GroundTerm
}

// inferSignatures propagates guarantees common to all producers. An unknown
// position overlaps every call, including when a recursive input has no seed.
func (p *Plan) inferSignatures(defs []*Definition) map[Relation][]termConstraint {
	result := make(map[Relation][]termConstraint, len(defs))
	for changed := true; changed; {
		changed = false
		for _, def := range defs {
			var common []termConstraint
			for producer := range p.producerSignatures(def, result) {
				if common == nil {
					common = producer
					continue
				}
				for i, term := range producer {
					if common[i].tag != term.tag {
						common[i].tag = ""
					}
					if common[i].action != term.action {
						common[i].action = values.GroundTerm{}
					}
				}
			}
			if current := result[def.Relation]; current == nil {
				result[def.Relation] = common
				changed = changed || len(common) != 0
			} else {
				for i, term := range common {
					refined := current[i].with(term)
					if refined != current[i] {
						current[i] = refined
						changed = true
					}
				}
			}
		}
	}
	return result
}

func (p *Plan) producerSignatures(def *Definition, relations map[Relation][]termConstraint) iter.Seq[[]termConstraint] {
	return func(yield func([]termConstraint) bool) {
		for _, source := range def.Sources {
			row := make([]termConstraint, def.Arity)
			for i, col := range source.Columns {
				row[i].tag = concreteTag(col.Tag)
			}
			if !yield(row) {
				return
			}
		}
		for _, declaration := range def.Context {
			row := make([]termConstraint, def.Arity)
			for i, term := range declaration.Terms {
				row[i].tag = concreteTag(term.Tag)
				if term.Literal != nil && term.Literal.Tag() == "string" {
					row[i].action = *term.Literal
				}
			}
			if !yield(row) {
				return
			}
		}
		for _, fact := range def.Facts {
			row := make([]termConstraint, def.Arity)
			for i, term := range fact.Terms {
				row[i] = p.constraint(term)
			}
			if !yield(row) {
				return
			}
		}
		for _, clause := range def.Clauses {
			if !yield(p.termSignature(clause.Head.Terms, p.signatureBindings(clause, relations))) {
				return
			}
		}
	}
}

func (p *Plan) signatureBindings(clause Clause, relations map[Relation][]termConstraint) map[string]termConstraint {
	bound := make(map[string]termConstraint)
	add := func(name string, term termConstraint) {
		bound[name] = bound[name].with(term)
	}
	for _, term := range clause.Head.Terms {
		if variable, ok := term.(values.Variable); ok {
			add(variable.Name, p.constraint(variable))
		}
	}
	for _, join := range clause.Joins {
		input := relations[join.Relation]
		for i, term := range join.Terms {
			if variable, ok := term.(values.Variable); ok {
				add(variable.Name, p.constraint(variable))
				if len(input) != 0 {
					add(variable.Name, input[i])
				}
			}
		}
	}
	for _, assignment := range clause.Equalities {
		add(assignment.Name, p.termSignature([]values.Term{assignment.Term}, bound)[0])
	}
	return bound
}

func (p *Plan) termSignature(terms []values.Term, bound map[string]termConstraint) []termConstraint {
	row := make([]termConstraint, len(terms))
	for i, term := range terms {
		row[i] = p.constraint(term)
		if variable, ok := term.(values.Variable); ok {
			prior := bound[variable.Name]
			if row[i].tag == "" {
				row[i].tag = prior.tag
			}
			row[i].action = prior.action
		}
	}
	return row
}

func (p *Plan) constraint(term values.Term) termConstraint {
	switch term := term.(type) {
	case values.GroundTerm:
		if term.Tag() == "string" {
			return termConstraint{tag: term.Tag(), action: term}
		}
		return termConstraint{tag: term.Tag()}
	case values.Runtime:
		return termConstraint{tag: concreteTag(p.runtimeTypes[string(term)])}
	case values.Variable:
		if term.Type != "" {
			return termConstraint{tag: concreteTag(language.Tag(term.Type))}
		}
	}
	return termConstraint{}
}

// with retains established constraints so recursive inference only adds information.
func (c termConstraint) with(next termConstraint) termConstraint {
	if c.tag == "" {
		c.tag = next.tag
	}
	if c.action.Tag() == "" {
		c.action = next.action
	}
	return c
}

func concreteTag(tag string) string {
	if tag == "any" || tag == "primitive" {
		return ""
	}
	return tag
}

func signaturesOverlap(call, head []termConstraint) bool {
	for i, arg := range call {
		producer := head[i]
		if arg.tag != "" && producer.tag != "" && arg.tag != producer.tag ||
			arg.action.Tag() != "" && producer.action.Tag() != "" && arg.action != producer.action {
			return false
		}
	}
	return true
}
