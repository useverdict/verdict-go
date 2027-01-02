// Package proof decodes the witness rows returned by the SQL planner.
package proof

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type Step struct {
	AssumedBy  string
	Assumption language.Assumption
	Fact       values.Fact
	RuleIndex  int
	Supports   int
	Bindings   map[string]values.GroundTerm
}

// proofValue reads native JSON integers without rounding through float64.
type proofValue string

func (v *proofValue) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		return json.Unmarshal(raw, (*string)(v))
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return err
	}
	*v = proofValue(strconv.FormatInt(n, 10))
	return nil
}

// Decode assembles the postorder witness, including any linked derivations.
func Decode(witness string) ([]Step, error) {
	var encoded [][]json.RawMessage
	if err := json.Unmarshal([]byte(witness), &encoded); err != nil {
		return nil, err
	}
	steps := make([]Step, 0, len(encoded))
	for _, raw := range encoded {
		if len(raw) > 0 && string(raw[0]) == `""` {
			step, err := decodeAssumption(raw)
			if err != nil {
				return nil, err
			}
			steps = append(steps, step)
			continue
		}
		if len(raw) == 2 {
			graph, err := decodeGraph(raw)
			if err != nil {
				return nil, err
			}
			steps = append(steps, graph...)
			continue
		}
		if len(raw) != 5 {
			return nil, fmt.Errorf("invalid proof step")
		}
		var step Step
		var terms [][2]proofValue
		if err := json.Unmarshal(raw[0], &step.Fact.Name); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw[1], &terms); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw[2], &step.RuleIndex); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw[3], &step.Supports); err != nil {
			return nil, err
		}
		var bindings map[string][1][2]proofValue
		if err := json.Unmarshal(raw[4], &bindings); err != nil {
			return nil, err
		}
		step.Bindings = make(map[string]values.GroundTerm, len(bindings))
		for _, name := range slices.Sorted(maps.Keys(bindings)) {
			pair := bindings[name]
			term, err := values.Decode(string(pair[0][0]), string(pair[0][1]))
			if err != nil {
				return nil, err
			}
			step.Bindings[name] = term
		}
		for _, pair := range terms {
			term, err := values.Decode(string(pair[0]), string(pair[1]))
			if err != nil {
				return nil, err
			}
			step.Fact.Terms = append(step.Fact.Terms, term)
		}
		steps = append(steps, step)
	}
	return steps, nil
}

// decodeAssumption distinguishes a citation from an inferred fact by arity.
func decodeAssumption(raw []json.RawMessage) (Step, error) {
	var step Step
	var metadata string
	if len(raw) < 2 || len(raw) > 3 || json.Unmarshal(raw[1], &metadata) != nil || json.Unmarshal([]byte(metadata), &step.Assumption) != nil || step.Assumption.ID == "" || step.Assumption.Rule == "" {
		return step, fmt.Errorf("invalid proof assumption")
	}
	if len(raw) == 2 {
		return step, nil
	}
	var tuple []proofValue
	if err := json.Unmarshal(raw[2], &tuple); err != nil {
		return step, err
	}
	if len(tuple) < 3 || len(tuple)%2 == 0 || tuple[0] == "" {
		return step, fmt.Errorf("invalid assumed fact")
	}
	step.Fact.Name = string(tuple[0])
	step.AssumedBy = step.Assumption.ID
	for i := 1; i < len(tuple); i += 2 {
		term, err := values.Decode(string(tuple[i]), string(tuple[i+1]))
		if err != nil {
			return step, err
		}
		step.Fact.Terms = append(step.Fact.Terms, term)
	}
	return step, nil
}

// Retain selects first-use citations and the first occurrence of each fact.
func Retain(steps []Step) ([]Step, []language.Assumption) {
	if !slices.ContainsFunc(steps, func(step Step) bool { return step.Assumption.ID != "" }) {
		return steps, nil
	}
	var facts []Step
	var assumptions []language.Assumption
	seen := map[string]bool{}
	cited := map[string]bool{}
	for _, step := range steps {
		if step.Fact.Name != "" {
			name := key(step)
			if seen[name] {
				continue
			}
			seen[name] = true
			facts = append(facts, step)
		}
		if id := step.Assumption.ID; id != "" && !cited[id] {
			assumptions = append(assumptions, step.Assumption)
			cited[id] = true
		}
	}
	return facts, assumptions
}
