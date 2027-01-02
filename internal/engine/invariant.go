package engine

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Optimization records the source of a change to a specialized rule.
type Optimization struct {
	Kind           string              `json:"kind"`
	Predicate      string              `json:"predicate"`
	Rationale      string              `json:"rationale"`
	InvariantIndex int                 `json:"invariantIndex"`
	Assumption     language.Assumption `json:"assumption"`
}

type dependency struct {
	index    int
	source   language.Assumption
	body     []language.Goal
	head     language.Goal
	denial   bool
	contexts []language.Context
}

// ContextModes applies to all logical variants of a public predicate or arity.
type ContextModes map[string]string

type invariantInputs struct {
	modes   ContextModes
	buckets []string
}

// InvariantShape validates context promises before a template lookup. Only
// invariant-dependent signatures need a cardinality bucket.
func (p *Plan) InvariantShape(facts []values.Fact, modes ContextModes, template bool, audit string) (string, error) {
	inputs, err := p.invariantInputs(facts, modes, template, audit)
	if err != nil {
		return "", err
	}
	var key strings.Builder
	for _, name := range slices.Sorted(maps.Keys(inputs.modes)) {
		if inputs.modes[name] == "dynamic" {
			continue
		}
		fmt.Fprintf(&key, "/mode:%q:%s", name, inputs.modes[name])
	}
	for _, bucket := range inputs.buckets {
		key.WriteString("/" + bucket)
	}
	return key.String(), nil
}

func contextKey(c language.Context) string {
	return fmt.Sprintf("%s/%d", c.Predicate, len(c.Terms))
}

func (p *Plan) invariantInputs(facts []values.Fact, modes ContextModes, template bool, audit string) (invariantInputs, error) {
	result := invariantInputs{modes: ContextModes{}}
	if len(modes) == 0 && len(p.program.InvariantBranches) == 0 && audit == "" {
		return result, nil
	}
	if err := p.ValidateContext(facts, p.authorization); err != nil {
		return result, err
	}
	for _, name := range slices.Sorted(maps.Keys(modes)) {
		mode := modes[name]
		if mode != "dynamic" && mode != "present" && mode != "absent" {
			return result, Invalid("invalid-context-mode", "invalid context mode for %s", name)
		}
		found := false
		for _, c := range p.program.Context {
			key := contextKey(c)
			if name != key && name != c.Predicate {
				continue
			}
			found = true
			if prior, ok := result.modes[key]; ok && prior != mode {
				return result, Invalid("invalid-context-mode", "conflicting modes for %s", key)
			}
			result.modes[key] = mode
		}
		if !found {
			return result, Invalid("invalid-context-mode", "unknown context predicate %s", name)
		}
	}
	counts := make([]int, len(p.program.Context))
	for i, c := range p.program.Context {
		for _, f := range facts {
			if f.Name == c.Predicate && len(f.Terms) == len(c.Terms) && matchesContext([]language.Context{c}, f) {
				counts[i]++
			}
		}
		key := contextKey(c)
		mode := result.modes[key]
		if mode == "absent" && counts[i] > 0 || mode == "present" && !template && counts[i] == 0 {
			return result, Invalid("invalid-context-mode", "context facts violate %s mode for %s", mode, key)
		}
	}
	found, contextual := false, false
	for _, item := range p.program.InvariantBranches {
		if audit != "" && item.Source.ID != audit {
			continue
		}
		found = true
		active := true
		for i, c := range p.program.Context {
			if !usesContext(item, c) {
				continue
			}
			contextual = true
			bucket := result.modes[contextKey(c)]
			if bucket == "" || bucket == "dynamic" {
				switch {
				case template || counts[i] == 0:
					bucket = "0"
				case counts[i] == 1:
					bucket = "1"
				default:
					bucket = "many"
				}
			}
			if bucket == "0" || bucket == "absent" {
				active = false
			}
			result.buckets = append(result.buckets, bucket)
		}
		if audit != "" && !active {
			return result, Invalid("invalid-audit", "context-dependent audit requires matching context facts or a present template")
		}
	}
	if audit != "" && (!found || !contextual && (len(facts) > 0 || len(modes) > 0)) {
		return result, Invalid("invalid-audit", "unknown invariant or unexpected context for %s", audit)
	}
	return result, nil
}

func usesContext(item language.InvariantBranch, c language.Context) bool {
	for _, goals := range [][]language.Goal{item.Premise, item.Conclusion} {
		for _, g := range goals {
			if g.Atom.Name != c.Predicate || len(g.Atom.Terms) != len(c.Terms) {
				continue
			}
			match := true
			for i, t := range g.Atom.Terms {
				if logicalTag(t, nil, nil) != c.Terms[i].Tag {
					match = false
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

// SpecializeInvariants runs before demand selection. Rebuild the dependency
// graph only on a template miss, keeping the shared source plan immutable.
func (p *Plan) SpecializeInvariants(facts []values.Fact, modes ContextModes, template bool, audit string, decision bool) (*Plan, error) {
	if len(modes) == 0 && len(p.program.InvariantBranches) == 0 && audit == "" {
		return p, nil
	}
	inputs, err := p.invariantInputs(facts, modes, template, audit)
	if err != nil {
		return nil, err
	}
	program := p.program

	if audit != "" {
		program.Rules = auditRules(program.InvariantBranches, audit)
		return build(program, false, 0, inputs.modes)
	}
	var deps []dependency
	bucket := 0
	for i, item := range program.InvariantBranches {
		active := true
		var contexts []language.Context
		for _, c := range p.program.Context {
			if !usesContext(item, c) {
				continue
			}
			contexts = append(contexts, c)
			active = active && inputs.buckets[bucket] != "0" && inputs.buckets[bucket] != "absent"
			bucket++
		}
		if !active {
			continue
		}
		dep := dependency{index: i, source: language.Assumption{ID: item.Source.ID, Label: item.Source.Label, Rule: item.Source.Rule, Rationale: item.Source.Rationale}, body: slices.Clone(item.Premise), head: item.Conclusion[0], denial: item.Negated, contexts: contexts}
		if dep.denial {
			dep.body = append(dep.body, item.Conclusion...)
		} else if dep.head.Comparison != "" && dep.head.Comparison != "=" {
			continue
		}
		if slices.ContainsFunc(dep.body, func(g language.Goal) bool {
			return g.Negated || g.Comparison != "" && g.Comparison != "=" && g.Comparison != "!="
		}) {
			continue
		}
		if !dep.normalize() {
			continue
		}
		deps = append(deps, dep)
	}
	opt := optimizer{plan: p, deps: deps, fuel: 100000}
	if len(deps) > 0 {
		program.Rules = opt.optimize(program.Rules, decision)
	}
	next, err := build(program, p.authorization, 0, inputs.modes)
	if err != nil {
		return nil, err
	}
	next.Optimizations = opt.events
	next.DenyEvidence = opt.denials
	next.dependencies = deps
	return next, nil
}

// AuditPredicate is reserved for the synthetic zero-column violation query.
const AuditPredicate = "#audit"

func auditRules(items []language.InvariantBranch, id string) []language.Rule {
	var rules []language.Rule
	for _, item := range items {
		if item.Source.ID != id {
			continue
		}
		body := slices.Clone(item.Premise)
		for _, g := range item.Conclusion {
			if !item.Negated {
				if g.Comparison == "" {
					g.Negated = true
				} else {
					g.Comparison = map[string]string{"=": "!=", "!=": "=", "<": ">=", "<=": ">", ">": "<=", ">=": "<"}[g.Comparison]
				}
			}
			body = append(body, g)
		}
		if slices.ContainsFunc(body, inconsistent) {
			continue
		}
		rules = append(rules, language.Rule{Synthetic: true, Index: len(rules), Head: values.Atom{Name: AuditPredicate}, Body: body})
	}
	return rules
}

// normalize resolves equality aliases before matching. The conclusion must
// be grounded by the premise, including for a comparison-only EGD.
func (dep *dependency) normalize() bool {
	rule := language.Rule{Body: append(slices.Clone(dep.body), dep.head)}
	bound := map[string]bool{}
	for _, g := range dep.body {
		for _, term := range g.Atom.Terms {
			if v, ok := term.(values.Variable); ok {
				bound[v.Name] = true
			}
		}
	}
	available := func(t values.Term) bool { v, ok := t.(values.Variable); return !ok || bound[v.Name] }
	for changed := true; changed; {
		changed = false
		for _, g := range rule.Body[:len(dep.body)] {
			if g.Comparison != "=" || available(g.Left) == available(g.Right) {
				continue
			}
			if available(g.Left) {
				g.Left, g.Right = g.Right, g.Left
			}
			if unify(&rule, g.Left, g.Right) {
				changed = true
				break
			}
		}
	}
	for _, g := range rule.Body {
		if !available(g.Left) || !available(g.Right) || !allTerms(g.Atom, available) {
			return false
		}
	}
	dep.body = rule.Body[:len(dep.body)]
	dep.head = rule.Body[len(dep.body)]
	return true
}
