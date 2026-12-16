package pg

import (
	"reflect"
	"slices"
	"strings"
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

func TestUUIDCandidateArrayKeepsOnlyCanonicalIdentities(t *testing.T) {
	const id = "a1234567-1234-1234-1234-123456789abc"
	for _, policy := range []struct {
		name, rules string
	}{
		{"direct", `allow(actor, "read", doc) if grant(actor, doc);`},
		{"recursive", `
			@table("edges", child: "uuid", parent: "uuid") declare edge(Document, Document);
			access(actor, doc) if grant(actor, doc);
			access(actor, doc) if edge(doc, parent) and access(actor, parent);
			allow(actor, "read", doc) if access(actor, doc);`},
	} {
		t.Run(policy.name, func(t *testing.T) {
			compiler := specializationCompiler(t, `
				@table("grants", actor: "text", doc: "uuid") declare grant(User, Document);
			`+policy.rules)
			doc := func(id string) values.GroundTerm { return values.Identity("Document", id) }
			request := Request{
				Query: values.Atom{Name: "authorize", Terms: []values.Term{
					values.Identity("User", "alice"), values.String("read"), values.Variable{Name: "candidate", Type: "Document"},
				}},
				Mode: Bindings, Distinct: true,
				Candidates: []values.GroundTerm{doc(id), doc("external-id"), doc(strings.ToUpper(id))},
			}
			mixed, err := compiler.Prepare(request)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(mixed.SQL, "::uuid[]") || strings.Contains(mixed.SQL, "0-9a-f") {
				t.Fatalf("expected native UUID candidates without a regex:\n%s", mixed.SQL)
			}
			i := slices.Index(mixed.Origins, "candidate-array:value")
			if i < 0 || !reflect.DeepEqual(mixed.Parameters[i], []string{id}) {
				t.Fatalf("mixed parameters = %v", mixed.Parameters)
			}
			request.Candidates = request.Candidates[1:]
			empty, err := compiler.Prepare(request)
			if err != nil {
				t.Fatal(err)
			}
			if empty.SQL != mixed.SQL || !reflect.DeepEqual(empty.Parameters[i], []string{}) {
				t.Fatalf("all-invalid candidate parameters = %v", empty.Parameters)
			}
		})
	}
}
