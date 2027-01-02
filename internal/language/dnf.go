package language

import (
	"fmt"
	"slices"

	"useverdict.dev/go/verdict/internal/values"
)

const maxProductArms = 8

// normalize expands small conjunctions in source order. A larger product
// shares the overflowing factor through a predicate local to the source rule.
func normalize(program Program) Program {
	rules := program.Rules
	program.Rules = nil
	for _, rule := range rules {
		n := normalizer{rule: rule}
		arms := n.expand(rule.Body[0].alternatives, rule.Head.Terms)
		program.Rules = append(program.Rules, n.helpers...)
		for _, arm := range arms {
			program.Rules = append(program.Rules, n.arm(rule.Head, arm, false))
		}
	}
	return program
}

type normalizer struct {
	rule    Rule
	helpers []Rule
	next    int
}

func (n *normalizer) arm(head values.Atom, body []Goal, synthetic bool) Rule {
	rule := Rule{Head: head, Body: body, Index: n.rule.Index, Synthetic: synthetic}
	if !synthetic {
		rule.Tags = n.rule.Tags
	}
	if n.rule.Provenance != nil {
		rule.Provenance = ruleProvenance(n.rule.Provenance.Doc, head.Name, body)
	}
	return rule
}

// expand carries the enclosing variables into nested groups so an extracted
// predicate preserves correlations even across several levels of parentheses.
func (n *normalizer) expand(branches [][]Goal, outer []values.Term) [][]Goal {
	var result [][]Goal
	for _, branch := range branches {
		branch = flatten(branch)
		groups := 0
		recursive := false
		counts := make(map[string]int)
		for _, goal := range branch {
			for _, name := range variableOrder(goal) {
				counts[name]++
			}
			if goal.alternatives != nil {
				groups++
			}
			recursive = recursive || goal.Atom.Name == n.rule.Head.Name
		}
		shared := variables(outer)
		arms := [][]Goal{nil}
		for i, goal := range branch {
			if goal.alternatives == nil {
				for j := range arms {
					arms[j] = append(arms[j], goal)
				}
				continue
			}
			if groups > 1 && !recursive {
				if filter, ok := literalGroup(goal.alternatives, branch); ok {
					for j := range arms {
						arms[j] = append(arms[j], filter)
					}
					continue
				}
			}
			var terms []values.Term
			for _, name := range variableOrder(goal) {
				if shared[name] || counts[name] > 1 {
					terms = append(terms, values.Variable{Name: name})
				}
			}
			next := n.expand(goal.alternatives, terms)
			if len(arms) > maxProductArms/len(next) && (len(arms) > 1 || groups > 1) {
				if !selfContained(next, terms) && len(arms) > 1 {
					// Move the binding alternatives as a unit. Rejoining their
					// inputs would multiply equal projections in a bag query.
					arms = n.helper(arms, liveTerms(arms, outer, branch[i:]))
				} else {
					next = n.helper(next, terms)
				}
			}
			if len(next) == 1 {
				for j := range arms {
					arms[j] = append(arms[j], next[0]...)
				}
				continue
			}
			var product [][]Goal
			for _, left := range arms {
				for _, right := range next {
					product = append(product, append(slices.Clone(left), right...))
				}
			}
			arms = product
		}
		result = append(result, arms...)
	}
	return result
}

// helper emits one rule per alternative and replaces their product factor
// with a single call. Each original derivation contributes exactly one row.
func (n *normalizer) helper(arms [][]Goal, terms []values.Term) [][]Goal {
	n.next++
	head := values.Atom{Name: fmt.Sprintf("_vd_or_%d_%d", n.rule.Index, n.next), Terms: terms}
	for _, body := range arms {
		n.helpers = append(n.helpers, n.arm(head, body, true))
	}
	return [][]Goal{{{Atom: head, Synthetic: true}}}
}

// selfContained checks whether each arm can supply its own projection and
// evaluate its residual tests using only bindings from inside the factor.
func selfContained(arms [][]Goal, terms []values.Term) bool {
	for _, body := range arms {
		needed := variables(terms)
		bound := make(map[string]bool)
		for _, goal := range body {
			if goal.Atom.Name != "" && !goal.Negated {
				collectVariables(goal, bound)
			} else {
				collectVariables(goal, needed)
			}
		}
		for name := range needed {
			if !bound[name] {
				return false
			}
		}
	}
	return true
}

// liveTerms projects only prefix variables used by the head or remaining
// goals. Preserve first occurrence order across alternatives.
func liveTerms(arms [][]Goal, outer []values.Term, tail []Goal) []values.Term {
	live := variables(outer)
	for _, goal := range tail {
		collectVariables(goal, live)
	}
	var terms []values.Term
	for _, arm := range arms {
		for _, goal := range arm {
			for _, name := range variableOrder(goal) {
				if live[name] {
					terms = append(terms, values.Variable{Name: name})
					delete(live, name)
				}
			}
		}
	}
	return terms
}

// flatten removes parentheses that do not introduce a choice.
func flatten(branch []Goal) []Goal {
	var result []Goal
	for _, goal := range branch {
		if len(goal.alternatives) == 1 {
			result = append(result, flatten(goal.alternatives[0])...)
		} else {
			result = append(result, goal)
		}
	}
	return result
}

// literalGroup folds only tests on a variable supplied by a positive join.
// An equality that binds a new variable must remain a separate assignment.
func literalGroup(branches [][]Goal, siblings []Goal) (Goal, bool) {
	var filter Goal
	for _, branch := range branches {
		if len(branch) != 1 || branch[0].Negated || branch[0].Comparison != "=" {
			return Goal{}, false
		}
		v, lit, ok := branch[0].LiteralEquality()
		if !ok || filter.Left != nil && (filter.Left != v || filter.Literals[0].Tag() != lit.Tag()) {
			return Goal{}, false
		}
		filter.Left = v
		if !slices.Contains(filter.Literals, lit) {
			filter.Literals = append(filter.Literals, lit)
		}
	}
	for _, sibling := range siblings {
		if sibling.Negated {
			continue
		}
		for _, term := range sibling.Atom.Terms {
			if v, ok := term.(values.Variable); ok && v.Name == filter.Left.(values.Variable).Name {
				return filter, true
			}
		}
	}
	return Goal{}, false
}

// variables indexes enclosing names for membership checks only.
func variables(terms []values.Term) map[string]bool {
	names := make(map[string]bool)
	for _, term := range terms {
		if v, ok := term.(values.Variable); ok {
			names[v.Name] = true
		}
	}
	return names
}

// collectVariables includes names used by comparisons and negated calls.
func collectVariables(goal Goal, names map[string]bool) {
	for _, name := range variableOrder(goal) {
		names[name] = true
	}
}

// variableOrder preserves first occurrence order in helper projections.
func variableOrder(goal Goal) []string {
	var order []string
	seen := make(map[string]bool)
	var visit func(Goal)
	visit = func(g Goal) {
		terms := g.Atom.Terms
		if g.Comparison != "" || len(g.Literals) != 0 {
			terms = []values.Term{g.Left, g.Right}
		}
		for _, term := range terms {
			if v, ok := term.(values.Variable); ok && !seen[v.Name] {
				seen[v.Name] = true
				order = append(order, v.Name)
			}
		}
		for _, branch := range g.alternatives {
			for _, child := range branch {
				visit(child)
			}
		}
	}
	visit(goal)
	return order
}

// LiteralEquality extracts a variable and a ground value in either operand order.
func (g Goal) LiteralEquality() (values.Variable, values.GroundTerm, bool) {
	if _, ok := g.Left.(values.GroundTerm); ok {
		g.Left, g.Right = g.Right, g.Left
	}
	v, variable := g.Left.(values.Variable)
	l, ground := g.Right.(values.GroundTerm)
	return v, l, variable && ground
}
