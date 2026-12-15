package pg

import (
	"reflect"
	"slices"
	"testing"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func TestFilterCandidateArrayRebindsTailChunk(t *testing.T) {
	program, err := language.Parse(`@database("postgres")
allow(actor: User, "read", doc: Document) if grant(actor, doc);
 @context
 declare grant(actor: User, doc: Document);`)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Build(program, true, 16)
	if err != nil {
		t.Fatal(err)
	}
	compiler := NewCompiler(plan, 16, 1<<20, 65535, 1<<20)
	doc := func(id string) values.GroundTerm { return values.Identity("Document", id) }
	request := Request{
		Query: values.Atom{Name: "authorize", Terms: []values.Term{values.Identity("User", "alice"), values.String("read"), values.Variable{Name: "candidate"}}},
		Mode:  Bindings, Distinct: true,
		Context:    []values.Fact{{Name: "grant", Terms: []values.GroundTerm{values.Identity("User", "alice"), doc("tail")}}},
		Candidates: []values.GroundTerm{doc("first"), doc("second")},
	}
	full, err := compiler.Prepare(request)
	if err != nil {
		t.Fatal(err)
	}
	request.Candidates = []values.GroundTerm{doc("tail")}
	tail, err := compiler.Prepare(request)
	if err != nil {
		t.Fatal(err)
	}
	if full.SQL != tail.SQL {
		t.Fatalf("filter SQL changed with chunk size")
	}
	i := slices.Index(tail.Origins, "candidate-array:value")
	if i < 0 || !reflect.DeepEqual(tail.Parameters[i], []string{"tail"}) {
		t.Fatalf("tail parameters = %v (%v)", tail.Parameters, tail.Origins)
	}
}

func TestContextArraysKeepEmptyShape(t *testing.T) {
	program, err := language.Parse(`@database("postgres")
 @context
 declare membership(user: User, level: int);`)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Build(program, false, 16)
	if err != nil {
		t.Fatal(err)
	}
	compiler := NewCompiler(plan, 16, 1<<20, 65535, 1<<20)
	request := Request{Query: values.Atom{
		Name: "membership", Terms: []values.Term{values.Variable{Name: "user"}, values.Variable{Name: "level"}},
	}, Mode: Bindings}
	empty, err := compiler.Prepare(request)
	if err != nil {
		t.Fatal(err)
	}
	request.Context = []values.Fact{{Name: "membership", Terms: []values.GroundTerm{values.Identity("User", "alice"), values.Int(9223372036854775807)}}}
	full, err := compiler.Prepare(request)
	if err != nil {
		t.Fatal(err)
	}
	if empty.SQL != full.SQL {
		t.Fatalf("context SQL changed with supplied rows:\n%s\n%s", empty.SQL, full.SQL)
	}
	if !reflect.DeepEqual(empty.Parameters, []any{[]string{}, []int64{}}) || !reflect.DeepEqual(full.Parameters, []any{[]string{"alice"}, []int64{9223372036854775807}}) {
		t.Fatalf("context parameters: empty=%v, full=%v", empty.Parameters, full.Parameters)
	}
}
