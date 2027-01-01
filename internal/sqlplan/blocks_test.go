package sqlplan

import (
	"reflect"
	"slices"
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
	profile := DialectProfile{NativeTypes: map[string]bool{"text": true}, MaxCompoundTerms: 500}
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

func TestMutualWorkingLayout(t *testing.T) {
	program, err := language.Parse(`@database("postgres")
 left_side(1,"first");
 right_side(s,n,true) if left_side(n,s);
 left_side(n,s) if right_side(s,n,true);`)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Build(program, false, 16)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{Mode: Check, Query: values.Atom{Name: "left_side", Terms: []values.Term{values.Int(1), values.String("first")}}}
	result, err := Build(plan, request, DialectProfile{LateralInRecursiveStep: true})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Recursive || len(result.CTEs) != 3 {
		t.Fatalf("expected one working table and two projections: %+v", result.CTEs)
	}
	walk := result.CTEs[0]
	if walk.Body.Op != Recursive || len(walk.Body.Data.Arms) != 2 || !slices.Equal(walk.Columns, []string{"member", "t0_tag", "t0_value", "t1_tag", "t1_value", "t2_value"}) {
		t.Fatalf("working table: %+v", walk)
	}
	seed := walk.Body.Data.Args[0].Data.Block.Projection
	if padding := seed[len(seed)-1]; padding.Op != Cast || padding.Name != "boolean" || padding.Data.Args[0] != null {
		t.Fatalf("padding: %+v", padding)
	}
	for _, cte := range result.CTEs[1:] {
		if cte.Name == "left_side" && len(cte.Columns) != 2 || cte.Name == "right_side" && len(cte.Columns) != 3 {
			t.Fatalf("projection: %+v", cte)
		}
	}
}

func TestSharedClosedGuard(t *testing.T) {
	program, err := language.Parse(`@database("postgres")
 @table("switches", name:"text") declare enabled(string);
 @table("grants", id:"text") declare grant(Node);
 @table("owners", id:"text") declare owner(Node);
 allowed(x) if enabled("active") and grant(x);
 allowed(x) if enabled("active") and owner(x);`)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Build(program, false, 16)
	if err != nil {
		t.Fatal(err)
	}
	profile := DialectProfile{NativeTypes: map[string]bool{"text": true}, MaterializationHints: true}
	query, err := Build(plan, Request{Mode: Check, Query: values.Atom{Name: "allowed", Terms: []values.Term{values.Identity("Node", "a")}}}, profile)
	if err != nil {
		t.Fatal(err)
	}
	// The closed test is shared by the two alternatives in the outer probe.
	if len(query.CTEs) != 0 {
		t.Fatal("unexpected shared guard CTE")
	}
	count := 0
	var visit func(Expr)
	visit = func(e Expr) {
		if e.Op == Table && e.Name == "switches" {
			count++
		}
		if e.Data == nil {
			return
		}
		for _, arg := range e.Data.Args {
			visit(arg)
		}
		if block := e.Data.Block; block != nil {
			for _, e := range block.Projection {
				visit(e)
			}
			for _, e := range block.Tests {
				visit(e)
			}
			for _, j := range block.From {
				visit(j.Source)
			}
		}
	}
	visit(query.Body)
	if count != 1 {
		t.Fatalf("expected one closed guard, got %d", count)
	}
}
