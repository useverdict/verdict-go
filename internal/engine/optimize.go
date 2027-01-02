package engine

import (
	"fmt"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// optimize simplifies each typed arm before testing containment and deny overlap.
func (o *optimizer) optimize(rules []language.Rule, decision bool) []language.Rule {
	var kept []language.Rule
	signatures := Signatures(o.plan.order, nil)
	for _, rule := range rules {
		if len(rule.Body) == 0 {
			kept = append(kept, rule)
			continue
		}
		clause, err := lowerClause(rule)
		if err != nil {
			kept = append(kept, rule)
			continue
		}
		alternatives := typedAlternatives(clause, signatures, nil)
		if len(alternatives) == 0 {
			kept = append(kept, rule)
			continue
		}
		for _, alt := range alternatives {
			typed := replaceTerms(rule, func(t values.Term) values.Term {
				if v, ok := t.(values.Variable); ok && v.Type == "" && alt.vars[v.Name] != "" {
					v.Type = strings.TrimPrefix(alt.vars[v.Name], "identity:")
					return v
				}
				return t
			})
			if result, ok := o.simplify(typed); ok {
				kept = append(kept, result)
			}
		}
	}
	kept = o.subsume(kept)
	if decision {
		kept = o.pruneDenies(kept)
	}
	return kept
}

func (o *optimizer) simplify(original language.Rule) (language.Rule, bool) {
	proof := o.chase(original, false)
	if !proof.conflict {
		full := o.chase(proof.rule, true)
		if full.conflict && len(full.trace) > 0 {
			full.trace = append(proof.trace, full.trace...)
			proof = full
		}
	}
	if proof.conflict {
		if len(proof.trace) == 0 {
			return original, true
		}
		o.events = append(o.events, proof.trace[len(proof.trace)-1].dep.event("branch_cull", original.Head))
		if original.Head.Name == "deny" {
			for _, step := range proof.trace {
				o.denials = append(o.denials, step.dep.source)
			}
		}
		return language.Rule{}, false
	}
	rule := proof.rule
	if !safeBody(rule) {
		return original, true
	}
	for _, step := range proof.trace {
		if step.fact.Comparison != "=" {
			continue
		}
		rule.Evidence = append(rule.Evidence, language.Evidence{Assumption: step.dep.source})
		o.events = append(o.events, step.dep.event("egd_unify", rule.Head))
	}
	var body []language.Goal
	for _, g := range rule.Body {
		if g.Comparison == "=" && sameTerm(g.Left, g.Right) {
			continue
		}
		if len(proof.trace) > 0 && !g.Negated && g.Comparison == "" && containsGoal(body, g) {
			o.events = append(o.events, proof.trace[len(proof.trace)-1].dep.event("self_join_elide", rule.Head))
			continue
		}
		body = append(body, g)
	}
	rule.Body = body
	for i := 0; i < len(rule.Body) && o.fuel > 0; {
		candidate, ok := o.elide(rule, i)
		if !ok {
			i++
			continue
		}
		rule = candidate
	}
	if len(rule.Evidence) == 0 {
		return original, true
	}
	return rule, true
}

// elide uses a fresh member for a nonempty unary context. A scan is
// removable only when the remaining bindings can ground its certificate.
func (o *optimizer) elide(rule language.Rule, i int) (language.Rule, bool) {
	atom := rule.Body[i]
	def := o.plan.definitions[Of(atom.Atom)]
	if atom.Negated || atom.Comparison != "" || def == nil || len(def.Sources)+len(def.Context) == 0 {
		return rule, false
	}
	rest := rule
	rest.Body = slices.Delete(slices.Clone(rule.Body), i, i+1)
	if !safeBody(rest) {
		return rule, false
	}
	trial := rest
	context := slices.ContainsFunc(def.Context, func(c language.Context) bool {
		return slicesEqualTags(atomTags(atom.Atom), func(i int) string { return c.Terms[i].Tag })
	})
	if context {
		if len(atom.Atom.Terms) != 1 || !slices.ContainsFunc(o.deps, func(dep dependency) bool {
			return slices.ContainsFunc(dep.contexts, func(c language.Context) bool {
				return c.Predicate == atom.Atom.Name && len(c.Terms) == 1 && c.Terms[0].Tag == logicalTag(atom.Atom.Terms[0], nil, nil)
			})
		}) {
			return rule, false
		}
		witness := atom
		witness.Atom.Terms = []values.Term{values.Variable{Name: "#context", Type: strings.TrimPrefix(logicalTag(atom.Atom.Terms[0], nil, nil), "identity:")}}
		trial.Body = append(slices.Clone(rest.Body), witness)
	}
	proof := o.chase(trial, true)
	if proof.conflict || !containsGoal(proof.rule.Body, atom) {
		return rule, false
	}
	needed := []language.Goal{atom}
	var selected []inference
	for j := len(proof.trace) - 1; j >= 0; j-- {
		step := proof.trace[j]
		if !containsGoal(needed, step.fact) {
			continue
		}
		selected = append(selected, step)
		needed = append(needed, step.premises...)
	}
	if len(selected) == 0 {
		return rule, false
	}
	slices.Reverse(selected)
	kind := "tgd_elide"
	if context {
		kind = "context_elide"
	}
	rest.Evidence = slices.Clone(rest.Evidence)
	for _, step := range selected {
		e := language.Evidence{Assumption: step.dep.source, Atom: step.fact.Atom, Premises: step.premises}
		if step.dep.head.Comparison == "=" && (!context || !sameGoal(step.fact, atom)) {
			e.Atom = values.Atom{}
		}
		rest.Evidence = append(rest.Evidence, e)
	}
	if !safeBody(rest) || !orderEvidence(&rest) {
		return rule, false
	}
	for _, step := range selected {
		o.events = append(o.events, step.dep.event(kind, rule.Head))
	}
	return rest, true
}

// orderEvidence keeps inferred producers ahead of their consumers.
func orderEvidence(rule *language.Rule) bool {
	pending := slices.Clone(rule.Evidence)
	var ordered []language.Evidence
	for len(pending) > 0 {
		progress := false
		for i, e := range pending {
			if e.Atom.Name != "" && slices.ContainsFunc(pending, func(other language.Evidence) bool {
				return other.Atom.Name != "" && !sameGoal(language.Goal{Atom: other.Atom}, language.Goal{Atom: e.Atom}) && containsGoal(e.Premises, language.Goal{Atom: other.Atom})
			}) {
				continue
			}
			ordered = append(ordered, e)
			pending = slices.Delete(pending, i, i+1)
			progress = true
			break
		}
		if !progress {
			return false
		}
	}
	rule.Evidence = ordered
	return true
}

func (o *optimizer) subsume(rules []language.Rule) []language.Rule {
	removed := make([]bool, len(rules))
	for i, r := range rules {
		def := o.plan.definitions[Of(r.Head)]
		if def == nil || def.Recursive || len(r.Body) == 0 {
			continue
		}
		proof := o.chase(r, true)
		if proof.conflict || len(proof.trace) == 0 && len(r.Evidence) == 0 {
			continue
		}
		for j, other := range rules {
			if i == j || removed[j] || Of(other.Head) != Of(r.Head) {
				continue
			}
			if r.Head.Name == "allow" || r.Head.Name == "deny" {
				compatible := true
				for k, t := range r.Head.Terms {
					_, x := t.(values.Variable)
					_, y := other.Head.Terms[k].(values.Variable)
					if x != y || !x && !sameTerm(t, other.Head.Terms[k]) {
						compatible = false
					}
				}
				if !compatible {
					continue
				}
			}
			bindings := map[string]values.Term{}
			if !matchAtom(other.Head, proof.rule.Head, bindings) || len(o.matches(other.Body, proof.rule.Body, bindings)) == 0 {
				continue
			}
			removed[i] = true
			if len(proof.trace) > 0 {
				o.events = append(o.events, proof.trace[len(proof.trace)-1].dep.event("union_subsume", r.Head))
			} else {
				for _, dep := range o.deps {
					if dep.source.ID == r.Evidence[len(r.Evidence)-1].Assumption.ID {
						o.events = append(o.events, dep.event("union_subsume", r.Head))
						break
					}
				}
			}
			break
		}
	}
	var kept []language.Rule
	for i, r := range rules {
		if !removed[i] {
			kept = append(kept, r)
		}
	}
	return kept
}

// unfold expands acyclic positive helpers in a private copy for overlap tests.
func (o *optimizer) unfold(rules []language.Rule, rule language.Rule) ([]language.Rule, bool) {
	pending := []language.Rule{rule}
	var arms []language.Rule
	steps := 0
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		expanded := false
		for i, g := range current.Body {
			if g.Negated || g.Comparison != "" {
				continue
			}
			def := o.plan.definitions[Of(g.Atom)]
			if def == nil || len(def.Sources)+len(def.Context)+len(def.Facts) > 0 {
				continue
			}
			steps++
			if def.Recursive || steps > 64 {
				return nil, false
			}
			for _, helper := range rules {
				if Of(helper.Head) != Of(g.Atom) {
					continue
				}
				child := fresh(helper, fmt.Sprintf("#h%d:", steps))
				next := current
				next.Body = slices.Delete(slices.Clone(current.Body), i, i+1)
				next.Body = joinHeads(next.Body, g.Atom, child.Head)
				next.Body = append(next.Body, child.Body...)
				pending = append(pending, next)
				if len(pending)+len(arms) > 64 {
					return nil, false
				}
			}
			expanded = true
			break
		}
		if !expanded {
			arms = append(arms, current)
		}
	}
	return arms, true
}

func (o *optimizer) pruneDenies(rules []language.Rule) []language.Rule {
	allow := o.plan.definitions[Relation{Name: "allow", Arity: 3}]
	if allow == nil || len(allow.Sources)+len(allow.Context)+len(allow.Facts) > 0 {
		return rules
	}
	grants := map[int][]language.Rule{}
	var indices []int
	for i, r := range rules {
		if r.Head.Name != "allow" {
			continue
		}
		arms, ok := o.unfold(rules, r)
		if !ok {
			return rules
		}
		grants[i] = arms
		indices = append(indices, i)
	}
	removed := make([]bool, len(rules))
	for i, r := range rules {
		if r.Head.Name != "deny" {
			continue
		}
		denies, ok := o.unfold(rules, r)
		if !ok {
			continue
		}
		citations := map[int][]language.Assumption{}
		var reason dependency
		for _, d := range denies {
			for _, j := range indices {
				for _, a := range grants[j] {
					combined := fresh(a, "#a:")
					combined.Body = joinHeads(combined.Body, combined.Head, d.Head)
					combined.Body = append(combined.Body, d.Body...)
					proof := o.chase(combined, true)
					if !proof.conflict {
						ok = false
						break
					}
					for _, step := range proof.trace {
						citations[j] = append(citations[j], step.dep.source)
						reason = step.dep
					}
				}
			}
		}
		if !ok || reason.source.ID == "" {
			continue
		}
		removed[i] = true
		o.events = append(o.events, reason.event("deny_prune", r.Head))
		for _, j := range indices {
			rules[j].DenyEvidence = append(rules[j].DenyEvidence, citations[j]...)
		}
	}
	var kept []language.Rule
	for i, r := range rules {
		if !removed[i] {
			kept = append(kept, r)
		}
	}
	return kept
}
