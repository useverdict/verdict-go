package sqlplan

import (
	"slices"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Count repeated references in dependency order before copying any SQL.
// An empty negative input is omitted. Every other rule costs at least one leaf.
func inlineForMembership(definitions []*engine.Definition, root engine.Relation, distribute bool) bool {
	const maxLeaves = 128
	cost := make(map[engine.Relation]int, len(definitions))
	arms := make(map[engine.Relation]int, len(definitions))
	for _, def := range definitions {
		if def.Recursive {
			return false
		}
		n := len(def.Sources) + len(def.Facts)
		if len(def.Context) > 0 {
			n++
		}
		count := n
		for _, clause := range def.Clauses {
			leaves, branches := 0, 1
			for _, join := range clause.Joins {
				if distribute {
					// Every alternative of this input repeats the preceding
					// inputs, and every preceding branch repeats this input.
					alternatives := max(1, arms[join.Relation])
					leaves = min(maxLeaves+1, leaves*alternatives+branches*max(1, cost[join.Relation]))
					branches = min(maxLeaves+1, branches*alternatives)
				} else {
					leaves += max(1, cost[join.Relation])
				}
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					leaves += branches * cost[test.Relation]
				}
			}
			n += max(1, leaves)
			count += branches
		}
		arms[def.Relation] = min(maxLeaves+1, count)
		cost[def.Relation] = min(maxLeaves+1, n)
	}
	return cost[root] <= maxLeaves
}

// A wildcard deny can run once for the whole query unless another argument
// or a negative test refers to the same variable.
func (r *planner) extractGates(def *engine.Definition, cteFree map[engine.Relation]bool) *engine.Definition {
	rest := *def
	rest.Clauses = nil
	for _, clause := range def.Clauses {
		if independentDeny(clause, r.gateInput) && inlineInputs(clause, cteFree) {
			arm := r.ruleArm(def.Relation, clause, true, nil)
			r.gates = append(r.gates, op(Not, op(Exists, arm.render("Actor gate: "))))
		} else {
			rest.Clauses = append(rest.Clauses, clause)
		}
	}
	return &rest
}

func independentDeny(clause engine.Clause, input *TypedColumn) bool {
	if !slices.Contains(clause.Unbound, input.Position) {
		return false
	}
	v := clause.Head.Terms[input.Position].(values.Variable)
	if v.Type != "" && language.Tag(v.Type) != input.Tag {
		return false
	}
	uses := func(term values.Term) bool {
		other, ok := term.(values.Variable)
		return ok && other.Name == v.Name
	}
	for i, term := range clause.Head.Terms {
		if i != input.Position && uses(term) {
			return false
		}
	}
	for _, test := range clause.Tests {
		if slices.ContainsFunc(test.Goal.Atom.Terms, uses) {
			return false
		}
	}
	return true
}

func (r *planner) membershipPredicate(value termSQL, from Expr, tests []Expr) Expr {
	outer := r.request.Outer
	left, right := external(outer.Reference), value.native
	if outer.Physical == "uuid" && value.physical != "uuid" {
		right = r.profile.NativeBound(value.value, "uuid")
		tests = append(tests, op(NotNull, group(right)))
	} else if timestampStorage(outer.Physical) && outer.Physical != value.physical {
		right = r.profile.TimestampBound(value.value, outer.Physical, false)
	} else if outer.Physical != value.physical && timestampStorage(value.physical) {
		right = r.profile.Epoch(value.native, value.physical)
	} else if outer.Physical == "text" || outer.Physical != value.physical {
		left = r.profile.collate(r.profile.Cast(left, "text"))
		right = value.value
	}
	if r.profile.PreserveTextCollation && value.physical == "text" {
		right = r.profile.collate(right)
	}
	r.membershipInput = left
	query := scan([]Expr{right}, from, tests...)
	query.Data.Block.Distinct = true
	return query
}

// Hoisted gates cannot reference names scoped to the membership subquery.
func inlineInputs(c engine.Clause, cteFree map[engine.Relation]bool) bool {
	for _, j := range c.Joins {
		if !cteFree[j.Relation] {
			return false
		}
	}
	for _, test := range c.Tests {
		if test.Goal.Comparison == "" && !cteFree[test.Relation] {
			return false
		}
	}
	return true
}
