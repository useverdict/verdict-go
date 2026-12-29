package sqlplan

import (
	"reflect"
	"testing"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func TestStructuredRecursivePlan(t *testing.T) {
	program, err := language.Parse(`@database("sqlite")
 @table("edges", child:"text", parent:"text") declare edge(Node,Node);
 path(x,y) if edge(x,y);
 path(x,y) if path(x,z) and edge(z,y);`)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Build(program, false, 16)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{Mode: Bindings, Query: values.Atom{Name: "path", Terms: []values.Term{values.Identity("Node", "start"), values.Variable{Name: "end"}}}}
	profile := DialectProfile{NativeTypes: map[string]bool{"text": true}, StorageEncoding: "native", MaxCompoundTerms: 500}
	first, err := Build(plan, request, profile)
	if err != nil {
		t.Fatal(err)
	}
	request.Query.Terms[0] = values.Identity("Node", "next")
	second, err := Build(plan, request, profile)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Recursive || first.Body.Op != Select || len(first.Result.Parameters) != 1 {
		t.Fatalf("unexpected plan: %+v", first)
	}
	var step *SelectBlock
	for _, cte := range first.CTEs {
		if cte.Body.Op == Recursive {
			step = cte.Body.Data.Arms[0].Data.Block
		}
	}
	if step == nil || len(step.From) != 2 {
		t.Fatalf("missing recursive join: %+v", step)
	}
	first.Result.Parameters = nil
	second.Result.Parameters = nil
	if !reflect.DeepEqual(first, second) {
		t.Fatal("changing the bound node changed the plan")
	}
}
