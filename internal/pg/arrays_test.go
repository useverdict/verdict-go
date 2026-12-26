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

func TestInlineLiteralProvenance(t *testing.T) {
	program, err := language.ParseWithRuleDocs(`@database("postgres")
 @table("items", id:"text", role:"text") declare item(Item,string);
 // Editing roles.
 allow(actor,"edit",doc) if item(actor,role) and (role = "editor" or role = "admin" or role = "editor") and doc = Document:one;`)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Build(program, true, 16)
	if err != nil {
		t.Fatal(err)
	}
	compiler := NewCompiler(plan, 16, 1<<20, 65535, 1<<20)
	req := authorizationRequest("edit", "Document", "one")
	req.Query.Terms[0] = values.Identity("Item", "one")
	stmt, err := compiler.Prepare(req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(stmt.SQL, `[role: "admin" | "editor"]`) != 1 || strings.Count(stmt.SQL, "Editing roles.") != 1 || strings.Contains(stmt.SQL, "role = ") {
		t.Fatalf("unexpected provenance:\n%s", stmt.SQL)
	}
}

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
	program, err := language.ParseWithRuleDocs(`@database("postgres")
 // Memberships provided by the caller.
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
	if !strings.Contains(empty.SQL, "-- @context declare membership(user: User, level: int)\n-- Memberships provided by the caller.\nSELECT") {
		t.Fatalf("missing context provenance:\n%s", empty.SQL)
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

func TestContextUUIDArraysFollowRequestShape(t *testing.T) {
	compiler := specializationCompiler(t, `
		declare $org_id: Organization;
		@context declare session_role(User, string, Organization);
		@table("users", id: "uuid") declare suspended(User);
		@table("reports", id: "uuid", organization_id: "uuid") declare report(Report, Organization);
		session_action("org:admin");
		session_action("org:member");
		allow(u, "access", org) if session_role(u, role, $org_id) and session_action(role) and org = $org_id;
		allow(u, "view", r) if report(r, org) and session_role(u, role, org) and session_action(role);
		deny(u: User, _, _) if suspended(u);
	`)
	const id = "a1234567-1234-1234-1234-123456789abc"
	for _, canonical := range []bool{true, false, true} {
		user, org := id, id
		if !canonical {
			user, org = "admin", "acme"
		}
		request := authorizationRequest("access", "Organization", org)
		request.Query.Terms[0] = values.Identity("User", user)
		request.Runtime = map[string]values.GroundTerm{"org_id": values.Identity("Organization", org)}
		request.Context = []values.Fact{{Name: "session_role", Terms: []values.GroundTerm{
			values.Identity("User", user), values.String("org:admin"), values.Identity("Organization", org),
		}}}
		stmt, err := compiler.Prepare(request)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stmt.SQL, "::uuid[]") != canonical ||
			!strings.Contains(stmt.SQL, ".v1 IN") ||
			strings.Contains(stmt.SQL, "t0_value") || strings.Contains(stmt.SQL, "t2_value") ||
			canonical && strings.Contains(stmt.SQL, "0-9a-f") {
			t.Errorf("canonical=%t, unexpected SQL:\n%s", canonical, stmt.SQL)
		}
	}

	request := authorizationRequest("view", "Report", id)
	request.Context = []values.Fact{
		{Name: "session_role", Terms: []values.GroundTerm{values.Identity("User", "alice"), values.String("org:owner"), values.Identity("Organization", "acme")}},
		{Name: "session_role", Terms: []values.GroundTerm{values.Identity("User", "alice"), values.String("org:member"), values.Identity("Organization", id)}},
	}
	for range 2 {
		stmt, err := compiler.Prepare(request)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(stmt.SQL, "::uuid[]") != 1 {
			t.Fatalf("expected UUID storage only for the organization constrained by a table: %s", stmt.SQL)
		}
		for i, origin := range stmt.Origins {
			if strings.HasPrefix(origin, "context-array:session_role:3:1:") &&
				!reflect.DeepEqual(stmt.Parameters[i], []string{"org:member"}) {
				t.Fatalf("context arrays lost row alignment: %v", stmt.Parameters)
			}
		}
	}
}
