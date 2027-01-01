// Package proof decodes the witness rows returned by the SQL planner.
package proof

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"useverdict.dev/go/verdict/internal/values"
)

type Step struct {
	Fact      values.Fact
	RuleIndex int
	Supports  int
	Bindings  map[string]values.GroundTerm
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
