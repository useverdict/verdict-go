package proof

import (
	"encoding/json"
	"slices"
	"unicode/utf16"
)

type derivation struct {
	steps   []Step
	head    string
	order   []uint16
	missing int
}

// Key references by predicate and logical terms, independent of how the
// driver serialized a native integer or a text value.
func key(step Step) string {
	terms := make([][2]string, len(step.Fact.Terms))
	for i, t := range step.Fact.Terms {
		terms[i] = [2]string{t.Tag(), t.Text()}
	}
	data, _ := json.Marshal(terms)
	return step.Fact.Name + ":" + string(data)
}

// Resolve all parents before admitting a derivation. Pick ties across the
// entire breadth layer before advancing, regardless of database row order.
func decodeGraph(raw []json.RawMessage) ([]Step, error) {
	var goals []string
	if err := json.Unmarshal(raw[0], &goals); err != nil {
		return nil, err
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(raw[1], &rows); err != nil {
		return nil, err
	}
	children := map[string][]*derivation{}
	var frontier []*derivation
	for _, row := range rows {
		steps, err := Decode(string(row))
		if err != nil {
			return nil, err
		}
		if len(steps) == 0 {
			continue
		}
		d := &derivation{steps: steps, head: key(steps[len(steps)-1])}
		var parts []string
		for _, step := range steps {
			name := key(step)
			parts = append(parts, name)
			if step.RuleIndex == -2 {
				children[name] = append(children[name], d)
				d.missing++
			}
		}
		order, _ := json.Marshal(parts)
		d.order = utf16.Encode([]rune(string(order)))
		if d.missing == 0 {
			frontier = append(frontier, d)
		}
	}
	chosen := map[string]*derivation{}
	for len(frontier) > 0 {
		layer := map[string]*derivation{}
		var names []string
		for _, d := range frontier {
			if chosen[d.head] != nil {
				continue
			}
			old := layer[d.head]
			if old == nil {
				names = append(names, d.head)
			}
			if old == nil || slices.Compare(d.order, old.order) < 0 {
				layer[d.head] = d
			}
		}
		frontier = nil
		for _, name := range names {
			chosen[name] = layer[name]
			for _, child := range children[name] {
				child.missing--
				if child.missing == 0 {
					frontier = append(frontier, child)
				}
			}
		}
	}
	var best []Step
	var bestOrder []uint16
	for _, goal := range goals {
		roots, err := Decode(goal)
		if err != nil {
			return nil, err
		}
		steps := expand(roots, chosen)
		if len(steps) == 0 || len(best) > 0 && len(steps) > len(best) {
			continue
		}
		keys := make([]string, len(steps))
		for i, step := range steps {
			keys[i] = key(step)
		}
		data, _ := json.Marshal(keys)
		order := utf16.Encode([]rune(string(data)))
		if len(best) == 0 || len(steps) < len(best) || slices.Compare(order, bestOrder) < 0 {
			best, bestOrder = steps, order
		}
	}
	return best, nil
}

func expand(roots []Step, chosen map[string]*derivation) []Step {
	var result []Step
	seen := map[string]bool{}
	expanded := map[string]bool{}
	stack := slices.Clone(roots)
	slices.Reverse(stack)
	for len(stack) > 0 {
		step := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		name := key(step)
		if seen[name] {
			continue
		}
		if step.RuleIndex == -2 {
			if expanded[name] {
				continue
			}
			expanded[name] = true
			d := chosen[name]
			if d == nil {
				// The decision reached this tuple through a guarded rule.
				// Its comparison or negation has no positive fact witness.
				return nil
			}
			for i := len(d.steps) - 1; i >= 0; i-- {
				stack = append(stack, d.steps[i])
			}
		} else {
			seen[name] = true
			result = append(result, step)
		}
	}
	return result
}
