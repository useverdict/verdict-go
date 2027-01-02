package engine

import (
	"maps"
	"slices"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type optimizer struct {
	plan    *Plan
	deps    []dependency
	fuel    int
	events  []Optimization
	denials []language.Assumption
}

type inference struct {
	dep      dependency
	fact     language.Goal
	premises []language.Goal
}

type closure struct {
	rule     language.Rule
	trace    []inference
	conflict bool
}

func (d dependency) event(kind string, head values.Atom) Optimization {
	return Optimization{kind, head.Name, d.source.Rationale, d.index, d.source}
}

// chase restarts after each substitution so every match sees current
// representatives. Only the full closure may introduce inferred scans.
func (o *optimizer) chase(rule language.Rule, full bool) closure {
	result := closure{rule: rule}
	for o.fuel > 0 {
		o.fuel--
		changed := false
		for _, g := range result.rule.Body {
			if inconsistent(g) {
				result.conflict = true
				return result
			}
			if g.Comparison == "=" && len(g.Literals) == 0 && unify(&result.rule, g.Left, g.Right) {
				changed = true
				break
			}
		}
		if changed {
			continue
		}
		for _, dep := range o.deps {
			if !full && !dep.denial && dep.head.Comparison == "" {
				continue
			}
			for _, m := range o.matches(dep.body, result.rule.Body, nil) {
				head := instantiate(dep.head, m.bindings)
				step := inference{dep, head, m.premises}
				if dep.denial || inconsistent(head) {
					result.trace = append(result.trace, step)
					result.conflict = true
					return result
				}
				if head.Comparison == "=" {
					before := result.rule.Body
					if !unify(&result.rule, head.Left, head.Right) {
						continue
					}
					for i, g := range result.rule.Body {
						if !sameGoal(g, before[i]) {
							result.trace = append(result.trace, inference{dep, g, m.premises})
						}
					}
				} else {
					if containsGoal(result.rule.Body, head) {
						continue
					}
					result.rule.Body = append(slices.Clone(result.rule.Body), head)
				}
				result.trace = append(result.trace, step)
				changed = true
				break
			}
			if changed {
				break
			}
		}
		if !changed {
			break
		}
	}
	return result
}

type bodyMatch struct {
	bindings map[string]values.Term
	premises []language.Goal
}

// matches enumerates homomorphisms in source order. Exhaustion discards
// partial matches and therefore cannot justify a rewrite.
func (o *optimizer) matches(pattern, body []language.Goal, seed map[string]values.Term) []bodyMatch {
	states := []bodyMatch{{seed, nil}}
	for _, g := range pattern {
		if len(g.Literals) > 0 {
			return nil
		}
		if g.Comparison != "" {
			continue
		}
		var next []bodyMatch
		for _, state := range states {
			for _, target := range body {
				if o.fuel <= 0 {
					return nil
				}
				o.fuel--
				if target.Comparison != "" || target.Negated != g.Negated || target.Atom.Name != g.Atom.Name {
					continue
				}
				bindings := maps.Clone(state.bindings)
				if bindings == nil {
					bindings = map[string]values.Term{}
				}
				if matchAtom(g.Atom, target.Atom, bindings) {
					next = append(next, bodyMatch{bindings, append(slices.Clone(state.premises), target)})
				}
			}
		}
		states = next
	}
	return slices.DeleteFunc(states, func(m bodyMatch) bool {
		for _, g := range pattern {
			if g.Comparison == "" {
				continue
			}
			a := instantiate(g, m.bindings)
			if a.Comparison == "=" && sameTerm(a.Left, a.Right) {
				continue
			}
			if a.Comparison == "!=" {
				_, l := a.Left.(values.GroundTerm)
				_, r := a.Right.(values.GroundTerm)
				if l && r && !sameTerm(a.Left, a.Right) {
					continue
				}
				if containsGoal(body, language.Goal{Comparison: "!=", Left: a.Right, Right: a.Left}) {
					continue
				}
			}
			if !containsGoal(body, a) {
				return true
			}
		}
		return false
	})
}

func matchAtom(pattern, target values.Atom, bindings map[string]values.Term) bool {
	if pattern.Name != target.Name || len(pattern.Terms) != len(target.Terms) {
		return false
	}
	for i, t := range pattern.Terms {
		other := target.Terms[i]
		v, variable := t.(values.Variable)
		if !variable {
			if !sameTerm(t, other) {
				return false
			}
			continue
		}
		if tag := logicalTag(t, nil, nil); tag != "" && tag != logicalTag(other, nil, nil) {
			return false
		}
		if prior, ok := bindings[v.Name]; ok && !sameTerm(prior, other) {
			return false
		}
		bindings[v.Name] = other
	}
	return true
}

func atomTags(a values.Atom) Signature {
	tags := make(Signature, len(a.Terms))
	for i, t := range a.Terms {
		tags[i] = logicalTag(t, nil, nil)
	}
	return tags
}

func sameTerm(a, b values.Term) bool {
	x, ok := a.(values.Variable)
	y, other := b.(values.Variable)
	if ok && other {
		return x.Name == y.Name
	}
	return a == b
}

func sameGoal(a, b language.Goal) bool {
	return a.Negated == b.Negated && a.Comparison == b.Comparison && a.Atom.Name == b.Atom.Name && sameTerm(a.Left, b.Left) && sameTerm(a.Right, b.Right) && slices.EqualFunc(a.Atom.Terms, b.Atom.Terms, sameTerm) && slices.Equal(a.Literals, b.Literals)
}

func containsGoal(body []language.Goal, goal language.Goal) bool {
	return slices.ContainsFunc(body, func(g language.Goal) bool { return sameGoal(g, goal) })
}

func inconsistent(g language.Goal) bool {
	if g.Comparison == "" || len(g.Literals) > 0 {
		return false
	}
	if sameTerm(g.Left, g.Right) {
		return g.Comparison == "!=" || g.Comparison == "<" || g.Comparison == ">"
	}
	_, left := g.Left.(values.GroundTerm)
	_, right := g.Right.(values.GroundTerm)
	return left && right && g.Comparison == "="
}

func unify(rule *language.Rule, x, y values.Term) bool {
	if sameTerm(x, y) {
		return false
	}
	a, variable := x.(values.Variable)
	b, other := y.(values.Variable)
	if !variable || other && b.Name == "#context" {
		x, y = y, x
		a, variable = x.(values.Variable)
	}
	if !variable {
		return false
	}
	if _, ok := y.(values.GroundTerm); !ok {
		if _, ok := y.(values.Variable); !ok {
			return false
		}
	}
	*rule = replaceTerms(*rule, func(t values.Term) values.Term {
		if sameTerm(t, a) {
			return y
		}
		return t
	})
	return true
}

func instantiate(g language.Goal, bindings map[string]values.Term) language.Goal {
	return mapGoal(g, func(t values.Term) values.Term {
		if v, ok := t.(values.Variable); ok && bindings[v.Name] != nil {
			return bindings[v.Name]
		}
		return t
	})
}

func mapGoal(g language.Goal, replace func(values.Term) values.Term) language.Goal {
	g.Atom.Terms = slices.Clone(g.Atom.Terms)
	for i, t := range g.Atom.Terms {
		g.Atom.Terms[i] = replace(t)
	}
	g.Left, g.Right = replace(g.Left), replace(g.Right)
	return g
}

func replaceTerms(rule language.Rule, replace func(values.Term) values.Term) language.Rule {
	rule.Head = mapGoal(language.Goal{Atom: rule.Head}, replace).Atom
	rule.Body = slices.Clone(rule.Body)
	for i, g := range rule.Body {
		rule.Body[i] = mapGoal(g, replace)
	}
	rule.Evidence = slices.Clone(rule.Evidence)
	for i, e := range rule.Evidence {
		rule.Evidence[i].Atom = mapGoal(language.Goal{Atom: e.Atom}, replace).Atom
		rule.Evidence[i].Premises = slices.Clone(e.Premises)
		for j, g := range e.Premises {
			rule.Evidence[i].Premises[j] = mapGoal(g, replace)
		}
	}
	return rule
}

func fresh(rule language.Rule, prefix string) language.Rule {
	return replaceTerms(rule, func(t values.Term) values.Term {
		if v, ok := t.(values.Variable); ok {
			v.Name = prefix + v.Name
			return v
		}
		return t
	})
}

func joinHeads(body []language.Goal, a, b values.Atom) []language.Goal {
	for i, t := range a.Terms {
		body = append(body, language.Goal{Comparison: "=", Left: t, Right: b.Terms[i]})
	}
	return body
}

func safeBody(rule language.Rule) bool {
	bound := map[string]bool{}
	for _, g := range rule.Body {
		if !g.Negated && g.Comparison == "" {
			for _, t := range g.Atom.Terms {
				if v, ok := t.(values.Variable); ok {
					bound[v.Name] = true
				}
			}
		}
	}
	safe := func(t values.Term) bool {
		v, ok := t.(values.Variable)
		return !ok || bound[v.Name]
	}
	for _, g := range rule.Body {
		if !safe(g.Left) || !safe(g.Right) || !allTerms(g.Atom, safe) {
			return false
		}
	}
	for _, e := range rule.Evidence {
		if !allTerms(e.Atom, safe) {
			return false
		}
	}
	return allTerms(rule.Head, safe)
}

func allTerms(a values.Atom, valid func(values.Term) bool) bool {
	for _, t := range a.Terms {
		if !valid(t) {
			return false
		}
	}
	return true
}
