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
	for _, name := range []string{"allow", "deny"} {
		if definition := p.definitions[Relation{name, 3}]; definition != nil {
			for _, clause := range definition.Clauses {
				if clause.Head.Terms[1] == action {
					return "/action:" + action.Text()
				}
			}
			for _, fact := range definition.Facts {
				if fact.Terms[1] == action {
					return "/action:" + action.Text()
				}
			}
		}
	}
	return ""
}

// DemandSafe reports whether restricting inputs can preserve request-wide
// diagnostics. Ordering and runtime operands retain their unrestricted scan.
func DemandSafe(definitions []*Definition) bool {
	for _, definition := range definitions {
		for _, clause := range definition.Clauses {
			if len(clause.Unbound) != 0 || hasRuntime(clause.Head.Terms) {
				return false
			}
			for _, join := range clause.Joins {
				if hasRuntime(join.Terms) {
					return false
				}
			}
			for _, test := range clause.Tests {
				goal := test.Goal
				switch goal.Comparison {
				case "":
					if hasRuntime(goal.Atom.Terms) {
						return false
					}
				case "=", "==", "!=":
					if hasRuntime([]values.Term{goal.Left, goal.Right}) {
						return false
					}
				default:
					return false
				}
			}
		}
	}
	return true
}

func hasRuntime(terms []values.Term) bool {
	return slices.ContainsFunc(terms, func(term values.Term) bool {
		_, runtime := term.(values.Runtime)
		return runtime
	})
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
					visit(Of(test.Goal.Atom))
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
					uses[Of(test.Goal.Atom)]++
				}
			}
		}
	}
	return uses
}

// Demand constrains one relation position. Query is the one-based position of
// a ground, correlated, or candidate input, or zero when only the logical type is known.
type Demand struct {
	Tag   string
	Query int
}

// SpecializeDemands selects producers compatible with every use of a relation.
// Shared definitions receive only the demands common to all their call sites.
// A surviving recursive step keeps its entire definition unrestricted.
func (p *Plan) SpecializeDemands(definitions []*Definition, root Relation, input []Demand) ([]*Definition, map[Relation][]Demand) {
	demands := map[Relation][]Demand{root: input}
	selected := slices.Clone(definitions)
	for i := len(definitions) - 1; i >= 0; i-- {
		definition := definitions[i]
		id := definition.Relation
		demand, reached := demands[id]
		if !reached {
			selected[i] = nil
			continue
		}
		view := p.selectDemand(definition, demand)
		selected[i] = view
		for _, clause := range view.Clauses {
			var bound map[string]Demand
			if !view.Recursive {
				bound = clauseDemands(clause, demand)
			}
			for _, join := range clause.Joins {
				if !join.Self {
					mergeCallDemand(demands, join.Relation, join.Terms, bound)
				}
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					atom := test.Goal.Atom
					mergeCallDemand(demands, Of(atom), atom.Terms, bound)
				}
			}
		}
		if view.Recursive {
			demands[id] = nil
		}
	}
	return slices.DeleteFunc(selected, func(definition *Definition) bool { return definition == nil }), demands
}

func (p *Plan) selectDemand(definition *Definition, demand []Demand) *Definition {
	view := *definition
	view.Clauses = nil
	for _, clause := range definition.Clauses {
		bound := p.typeBindings(clause)
		compatible := true
		for i, arg := range demand {
			tags := termTypes(clause.Head.Terms[i], bound)
			if arg.Tag != "" && len(tags) != 0 && !tags[arg.Tag] && !tags["any"] &&
				!(tags["primitive"] && !strings.HasPrefix(arg.Tag, "identity:")) {
				compatible = false
				break
			}
		}
		if compatible {
			if clause.Recursive {
				return definition
			}
			view.Clauses = append(view.Clauses, clause)
		}
	}
	view.Recursive = false
	view.Sources = slices.DeleteFunc(slices.Clone(definition.Sources), func(source language.Source) bool {
		for i, arg := range demand {
			if arg.Tag != "" && arg.Tag != source.Columns[i].Tag {
				return true
			}
		}
		return false
	})
	view.Facts = slices.DeleteFunc(slices.Clone(definition.Facts), func(fact values.Fact) bool {
		for i, arg := range demand {
			if arg.Tag != "" && arg.Tag != fact.Terms[i].Tag() {
				return true
			}
		}
		return false
	})
	if len(view.Clauses) != len(definition.Rules) {
		rules := make(map[int]bool, len(view.Clauses))
		for _, clause := range view.Clauses {
			rules[clause.Index] = true
		}
		view.Rules = slices.DeleteFunc(slices.Clone(definition.Rules), func(rule language.Rule) bool {
			return !rules[rule.Index]
		})
	}
	return &view
}

// clauseDemands follows projections and binding assignments back to the
// variables used by calls. Any demanded occurrence constrains a repeated variable.
func clauseDemands(clause Clause, demand []Demand) map[string]Demand {
	bound := make(map[string]Demand)
	for i, arg := range demand {
		if variable, ok := clause.Head.Terms[i].(values.Variable); ok && arg != (Demand{}) {
			bound[variable.Name] = arg
		}
	}
	for i := len(clause.Equalities) - 1; i >= 0; i-- {
		assignment := clause.Equalities[i]
		if variable, ok := assignment.Term.(values.Variable); ok && bound[assignment.Name] != (Demand{}) {
			bound[variable.Name] = bound[assignment.Name]
		}
	}
	return bound
}

func mergeCallDemand(demands map[Relation][]Demand, id Relation, terms []values.Term, bound map[string]Demand) {
	previous, seen := demands[id]
	if !seen {
		previous = make([]Demand, id.Arity)
	}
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
		}
		if next.Tag == "any" || next.Tag == "primitive" {
			next.Tag = ""
		}
		if !seen {
			previous[i] = next
			continue
		}
		if previous[i].Tag != next.Tag {
			previous[i].Tag = ""
		}
		if previous[i].Query != next.Query {
			previous[i].Query = 0
		}
	}
	demands[id] = previous
}
