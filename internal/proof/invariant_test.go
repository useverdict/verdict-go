package proof

import (
	"encoding/json"
	"testing"
)

func TestAssumptionPremises(t *testing.T) {
	const source = `{"id":"one","rule":"assume q(x) if p(x)"}`
	const citation = `{"id":"two","rule":"assume not p(x)"}`
	input := [][]any{{"", source, []any{"q", "integer", "9223372036854775807"}}, {"", citation}, {"", source, []any{"q", "integer", "9223372036854775807"}}}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := Decode(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	facts, assumptions := Retain(steps)
	if len(facts) != 1 || facts[0].AssumedBy != "one" || facts[0].Fact.Terms[0].IntValue() != 9223372036854775807 || len(assumptions) != 2 || assumptions[1].ID != "two" {
		t.Fatal(facts, assumptions)
	}
	for _, invalid := range []string{`[[""]]`, `[["","{}"]]`, `[["","bad"]]`, `[["","{\"id\":\"a\",\"rule\":\"b\"}",["p","integer"]]]`} {
		if _, err := Decode(invalid); err == nil {
			t.Fatal(invalid)
		}
	}
}
