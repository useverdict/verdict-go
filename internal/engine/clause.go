package engine

import (
	"slices"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Clause is a verified relational rule with ordered input joins, binding
// assignments, and residual tests. The renderer maps these inputs to columns.
type Clause struct {
	Evidence       []language.Evidence
	DenyEvidence   []language.Assumption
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

// LiteralFilter restricts a term to one of the values from a fact join or disjunction.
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

// lowerClause prepares bindings and checks comparisons before dependency planning.
func lowerClause(rule language.Rule) (Clause, error) {
	clause := Clause{Evidence: rule.Evidence, DenyEvidence: rule.DenyEvidence, Head: rule.Head, Index: rule.Index, Provenance: rule.Provenance}
	bound := make(map[string]bool)
	for i, goal := range rule.Body {
		if len(goal.Literals) != 0 {
			clause.LiteralFilters = append(clause.LiteralFilters, LiteralFilter{Term: goal.Left, Values: goal.Literals})
			continue
		}
		i -= len(clause.LiteralFilters)
		if goal.Negated || goal.Comparison != "" {
			clause.Tests = append(clause.Tests, Test{Goal: goal, Index: i, Relation: Of(goal.Atom)})
			continue
		}
		clause.Joins = append(clause.Joins, Join{Relation: Of(goal.Atom), Terms: goal.Atom.Terms, Index: i})
		for _, term := range goal.Atom.Terms {
			if variable, ok := term.(values.Variable); ok {
				bound[variable.Name] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, test := range clause.Tests {
			goal := test.Goal
			if goal.Negated || goal.Comparison != "=" {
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

type call struct {
	terms   []values.Term
	negated bool
}

// calls visits positive and negative dependencies in source order.
func (c *Clause) calls(yield func(*Relation, call) bool) {
	j := 0
	for i := range c.Tests {
		test := &c.Tests[i]
		for j < len(c.Joins) && c.Joins[j].Index < test.Index {
			join := &c.Joins[j]
			if !yield(&join.Relation, call{terms: join.Terms}) {
				return
			}
			j++
		}
		if test.Goal.Comparison == "" && !yield(&test.Relation, call{terms: test.Goal.Atom.Terms, negated: true}) {
			return
		}
	}
	for ; j < len(c.Joins); j++ {
		join := &c.Joins[j]
		if !yield(&join.Relation, call{terms: join.Terms}) {
			return
		}
	}
}

// cloneCalls detaches the mutable relation references from the cached plan.
func (c *Clause) cloneCalls() {
	c.Joins = slices.Clone(c.Joins)
	c.Tests = slices.Clone(c.Tests)
}
