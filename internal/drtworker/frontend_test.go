package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestDescribeDataInvariants(t *testing.T) {
	source := `@context declare p(User); @context declare has_attribute(User,string,int);
 declare q(User); const $max = 3;
 before: assume p(x); assume(1);
 @data_invariant("bound") check: assume age <= $max if p(x:User) and age = x.age or q(x) and age = x.age;
 @data_invariant("") assume not not not (p(x) and q(x));`
	for _, tc := range []struct{ source, want string }{
		{`p(1);`, `[]`},
		{source, `[{"id":"check","label":"check","rule":"assume age <= $max if p(x:User) and age = x.age or q(x) and age = x.age","rationale":"bound","predicates":["has_attribute","p","q"],"contextPredicates":["has_attribute","p"]},{"id":"#assume_3","rule":"assume not (p(x) and q(x))","predicates":["p","q"],"contextPredicates":["p"]}]`},
	} {
		request, _ := json.Marshal(map[string]string{"op": "frontend", "policyVd": tc.source})
		var output bytes.Buffer
		if err := serveFrontend(bytes.NewReader(request), &output); err != nil {
			t.Fatal(err)
		}
		var response struct {
			Accepted bool
			Describe struct{ DataInvariants json.RawMessage }
		}
		if err := json.Unmarshal(output.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.Unmarshal(response.Describe.DataInvariants, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
			t.Fatal(err)
		}
		if !response.Accepted || !reflect.DeepEqual(got, want) {
			t.Errorf("unexpected response %s", output.String())
		}
	}
}
