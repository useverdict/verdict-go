package engine

import (
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Clause is a verified relational rule with ordered input joins, binding
// assignments, and residual tests. The renderer maps these inputs to columns.
type Clause struct {
	Head           values.Atom
	Index          int
	Provenance     *language.RuleProvenance
	Recursive      bool
	Joins          []Join
	Equalities     []Assignment
	Tests          []Test
	Unbound        []int
	LiteralFilters []LiteralFilter
}

// LiteralFilter restricts a term to one of the values from a folded fact join.
type LiteralFilter struct {
	Term   values.Term
	Values []values.GroundTerm
}

// Join reads one positive predicate and binds its variables in source order.
type Join struct {
	Relation Relation
	Terms    []values.Term
	Index    int
	Self     bool
}

// Assignment binds a variable with an equality whose other operand is available.
type Assignment struct {
	Name string
	Term values.Term
}

// Test applies a comparison or antijoin after other clause bindings exist.
type Test struct {
	Goal     language.Goal
	Index    int
	Relation Relation
}

// LowerClause prepares bindings and checks comparison and recursion constraints
// before any backend renders this clause.
func LowerClause(rule language.Rule) (Clause, error) {
	clause := Clause{Head: rule.Head, Index: rule.Index, Provenance: rule.Provenance}
	bound := make(map[string]bool)
	recursive := 0
	id := Of(rule.Head)
	for i, goal := range rule.Body {
		if goal.Negated || goal.Comparison != "" {
			clause.Tests = append(clause.Tests, Test{Goal: goal, Index: i, Relation: Of(goal.Atom)})
			continue
		}
		relation := Of(goal.Atom)
		if relation == id {
			recursive++
		}
		clause.Joins = append(clause.Joins, Join{relation, goal.Atom.Terms, i, relation == id})
		for _, term := range goal.Atom.Terms {
			if variable, ok := term.(values.Variable); ok {
				bound[variable.Name] = true
			}
		}
	}
	if recursive > 1 {
		return Clause{}, Invalid("unsupported", "nonlinear recursion of %s", id.Name)
	}
	clause.Recursive = recursive > 0
	for changed := true; changed; {
		changed = false
		for _, test := range clause.Tests {
			goal := test.Goal
			if goal.Negated || (goal.Comparison != "=" && goal.Comparison != "==") {
				continue
			}
			for _, pair := range [][2]values.Term{{goal.Left, goal.Right}, {goal.Right, goal.Left}} {
				if variable, ok := pair[0].(values.Variable); ok && !bound[variable.Name] && isBound(pair[1], bound) {
					clause.Equalities = append(clause.Equalities, Assignment{variable.Name, pair[1]})
					bound[variable.Name], changed = true, true
				}
			}
		}
	}
	for i, term := range clause.Head.Terms {
		if !isBound(term, bound) {
			clause.Unbound = append(clause.Unbound, i)
		}
	}
	for _, test := range clause.Tests {
		goal := test.Goal
		if goal.Comparison != "" && (!isBound(goal.Left, bound) || !isBound(goal.Right, bound)) {
			return Clause{}, Invalid("unbound-output", "%s has an unbound comparison", rule.Head.Name)
		}
		if goal.Negated && goal.Comparison == "" && Of(goal.Atom) == id {
			return Clause{}, Invalid("recursive-negation", "recursive negation of %s", id.Name)
		}
	}
	return clause, nil
}

// DemandPositions returns head bindings that can be supplied directly by a query.
// Authorization's generated root passes the same demanded arguments to allow and deny.
func (c Clause) DemandPositions(root Relation) []int {
	if c.Recursive {
		return nil
	}
	id := Of(c.Head)
	if id == root || root.Name == "authorize" && id.Arity == root.Arity && (id.Name == "allow" || id.Name == "deny") {
		return c.Unbound
	}
	return nil
}
