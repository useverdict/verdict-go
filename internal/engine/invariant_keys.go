package engine

import (
	"fmt"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// UniqueProjection tests two copies of the same arm with equal output and
// bound inputs. Every mapped key must be fixed before DISTINCT can disappear.
func (p *Plan) UniqueProjection(root Relation) (bool, []Optimization) {
	def := p.definitions[root]
	if def == nil || len(def.Rules) != 1 || def.Recursive || len(def.Sources)+len(def.Context)+len(def.Facts) > 0 {
		return false, nil
	}
	rule := def.Rules[0]
	var slots []int
	var keys []dependency
	seen := map[Relation]bool{}
	for _, g := range rule.Body {
		if g.Negated || g.Comparison != "" {
			slots = append(slots, -1)
			continue
		}
		id := Of(g.Atom)
		scan := p.definitions[id]
		if scan == nil || len(scan.Sources) != 1 || len(scan.Rules)+len(scan.Context)+len(scan.Facts) > 0 {
			return false, nil
		}
		source := scan.Sources[0]
		slot := slices.IndexFunc(source.Columns, func(c language.Column) bool { return c.Name == source.PrimaryKey })
		if slot < 0 || source.PrimaryKey == "" {
			return false, nil
		}
		slots = append(slots, slot)
		if seen[id] {
			continue
		}
		seen[id] = true
		left := values.Atom{Name: id.Name}
		right := values.Atom{Name: id.Name}
		for i, col := range source.Columns {
			a := values.Variable{Name: fmt.Sprintf("#pkL:%d", i), Type: strings.TrimPrefix(col.Tag, "identity:")}
			b := values.Variable{Name: fmt.Sprintf("#pkR:%d", i), Type: strings.TrimPrefix(col.Tag, "identity:")}
			if i == slot {
				b = a
			}
			left.Terms = append(left.Terms, a)
			right.Terms = append(right.Terms, b)
		}
		for i, t := range left.Terms {
			if i == slot {
				continue
			}
			keys = append(keys, dependency{body: []language.Goal{{Atom: left}, {Atom: right}}, head: language.Goal{Comparison: "=", Left: t, Right: right.Terms[i]}})
		}
	}
	if len(seen) == 0 {
		return false, nil
	}
	pair := fresh(rule, "#L:")
	right := fresh(rule, "#R:")
	pair.Body = append(pair.Body, right.Body...)
	pair.Body = joinHeads(pair.Body, pair.Head, right.Head)
	opt := optimizer{deps: keys, fuel: 100000}
	if equalKeys(opt.chase(pair, false), slots) {
		return true, nil
	}
	for _, dep := range p.dependencies {
		if !dep.denial && dep.head.Comparison == "=" {
			opt.deps = append(opt.deps, dep)
		}
	}
	if len(opt.deps) == len(keys) {
		return false, nil
	}
	proof := opt.chase(pair, false)
	if !equalKeys(proof, slots) {
		return false, nil
	}
	var events []Optimization
	for _, step := range proof.trace {
		if step.dep.source.ID == "" {
			continue
		}
		event := step.dep.event("distinct_elide", rule.Head)
		if !slices.Contains(events, event) {
			events = append(events, event)
		}
	}
	return len(events) > 0, events
}

func equalKeys(proof closure, slots []int) bool {
	if proof.conflict {
		return true
	}
	for i, slot := range slots {
		if slot >= 0 && !sameTerm(proof.rule.Body[i].Atom.Terms[slot], proof.rule.Body[i+len(slots)].Atom.Terms[slot]) {
			return false
		}
	}
	return true
}
