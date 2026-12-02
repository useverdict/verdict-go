package engine

import (
	"slices"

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
	uses := relationUses(definitions)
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

func relationUses(definitions []*Definition) map[Relation]int {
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
