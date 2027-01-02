package pg

import (
	"strings"
	"testing"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func TestFiniteLiteralProjection(t *testing.T) {
	c := specializationCompiler(t, `
		@table("direct_grants", role: "text") declare direct_grant(string);
		@table("delegations", id: "uuid") declare delegation(Document);
		@table("preferred_roles", role: "text") declare preferred_role(string);

		role("editor") if delegation(_);
		role(r) if direct_grant(r);
		accepted("viewer");
		accepted("editor");

		permitted("view") if role(r) and accepted(r);
		preferred("view") if role(r) and accepted(r) and preferred_role(r);
	`)
	for _, tc := range []struct {
		name string
		dead bool
	}{
		{"permitted", true},
		{"preferred", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stmt, err := c.Prepare(Request{
				Query: values.Atom{Name: tc.name, Terms: []values.Term{values.String("view")}},
				Mode:  Check,
			})
			if err != nil {
				t.Fatal(err)
			}
			if onlyFilter := strings.Count(stmt.SQL, `"role"`) == 1; onlyFilter != tc.dead {
				t.Fatalf("role used only by its scan filter = %t, want %t:\n%s", onlyFilter, tc.dead, stmt.SQL)
			}
			if !strings.Contains(stmt.SQL, `"role" IN (`) || strings.Contains(stmt.SQL, ".t0_value IN (") {
				t.Fatalf("expected finite filter at the role scan:\n%s", stmt.SQL)
			}
		})
	}
}

func TestCorrelatedProjectionNeedsEveryArm(t *testing.T) {
	for _, tc := range []struct{ name, extra string }{
		{"mapped", ""},
		{"literal", `allow(User:alice, "read", Document:"00000000-0000-0000-0000-000000000001");`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := specializationCompiler(t, `
				@table("documents", id: "uuid") declare document(Document);
				allow(User:alice, "read", doc) if document(doc);
			`+tc.extra)
			req := authorizationRequest("read", "Document", "unused")
			req.Mode, req.Fragment, req.Correlated = Bindings, true, true
			req.Query.Terms[2] = values.Variable{Name: "value"}
			req.Outer = &OuterColumn{Reference: `d."id"`, TypedColumn: TypedColumn{Position: 2, Tag: "identity:Document", Physical: "uuid"}}
			stmt, err := c.Prepare(req)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stmt.SQL, "verdict_outer.value IS NOT NULL") ||
				strings.Contains(stmt.SQL, "verdict_outer.value = verdict_outer.value") {
				t.Fatalf("expected a single outer non-null guard and no self-equality:\n%s", stmt.SQL)
			}
			if kept := strings.Contains(stmt.SQL, "00000000-0000-0000-0000-000000000001"); kept != (tc.extra != "") {
				t.Fatalf("literal resource constraint = %t:\n%s", kept, stmt.SQL)
			}
		})
	}
}

func TestFilterKeepsResourceDependentActorJoin(t *testing.T) {
	c := specializationCompiler(t, `
		@table("active_users", id: "text") declare active(User);
		@table("account_members", id: "text") declare member(User);
		allow(actor, "view", resource) if active(actor) and member(actor) and resource = actor;
	`)
	req := authorizationRequest("view", "User", "alice")
	req.Mode, req.Distinct = Bindings, true
	req.Query.Terms[2] = values.Variable{Name: "candidate", Type: "User"}
	req.Candidates = []values.GroundTerm{values.Identity("User", "alice")}
	stmt, err := c.Prepare(req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stmt.SQL, "FROM filter_candidates") || strings.Contains(stmt.SQL, "actor_gate") {
		t.Fatalf("expected the actor join to remain in the candidate scope:\n%s", stmt.SQL)
	}
}

func TestTimestampColumnComparisonAndProjection(t *testing.T) {
	c := specializationCompiler(t, `
  @table("events", start: "timestamptz:ms", finish: "timestamptz:ms") declare event(int, int);
  ordered(start) if event(start, finish) and start < finish;
 `)
	stmt, err := c.Prepare(Request{Query: values.Atom{Name: "ordered", Terms: []values.Term{values.Variable{Name: "start"}}}, Mode: Bindings})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stmt.SQL, "event_row.c0 < event_row.c1") || !strings.Contains(stmt.SQL, "FLOOR(EXTRACT(EPOCH FROM") || !strings.Contains(stmt.SQL, " * 1000)::bigint") {
		t.Fatalf("expected native comparison and millisecond projection: %s", stmt.SQL)
	}
}

func TestMappedCTENamespace(t *testing.T) {
	for _, dialect := range []string{"postgres", "sqlite"} {
		t.Run(dialect, func(t *testing.T) {
			program, err := language.Parse(`@database("` + dialect + `")
				@table("doc", child:"text", parent:"text") declare doc(Node, Node);
				@table("doc_walk", child:"text", parent:"text") declare doc(Node, Node);
				@table("main.PAIR", id:"text") declare spare(Node);
				doc_walk(x,y) if doc(x,y);
				doc_walk(x,y) if doc(x,z) and doc_walk(z,y);
				pair(x,y) if doc(x,y) and doc(y,x);
				pair(x,y) if doc(x,z) and pair(z,y);
				mutual(x,y) if doc(x,y) and doc(y,x);
			`)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := engine.Build(program, false, 16)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"mutual", "doc_walk", "pair"} {
				query := values.Atom{Name: name, Terms: []values.Term{values.Variable{Name: "a"}, values.Variable{Name: "b"}}}
				stmt, err := renderDialect(plan, Request{Mode: Bindings, Query: query}, 65535, 1<<20, dialect == "sqlite")
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(stmt.SQL, `"doc_2"(`) || strings.Count(stmt.SQL, " AS NOT MATERIALIZED ") != 1 {
					t.Errorf("shared source: %s", stmt.SQL)
				}
				if name == "mutual" {
					if !strings.HasPrefix(stmt.SQL, "WITH ") || strings.Contains(stmt.SQL, "WITH RECURSIVE") {
						t.Errorf("acyclic source: %s", stmt.SQL)
					}
					continue
				}
				if !strings.HasPrefix(stmt.SQL, "WITH RECURSIVE ") || !strings.Contains(stmt.SQL, `"`+name+`_2"(`) {
					t.Errorf("%s: %s", name, stmt.SQL)
				}
			}
		})
	}
}

func TestIndexedInequality(t *testing.T) {
	for _, tc := range []struct {
		physical, logical, comparison string
		split                         bool
	}{
		{"bigint", "int", "n != 42", true},
		{"timestamptz:ms", "int", "42 != n", true},
		{"text", "string", `n != "active"`, true},
		{"boolean", "boolean", "n != true", false},
		{"text", "User", "n != User:alice", false},
	} {
		t.Run(tc.logical+"_"+tc.physical, func(t *testing.T) {
			c := specializationCompiler(t, `
				@table("events", id:"text", stamp:"`+tc.physical+`") declare event(Document,`+tc.logical+`);
				eligible(d) if event(d,n) and `+tc.comparison+`;`)
			query := values.Atom{Name: "eligible", Terms: []values.Term{values.Identity("Document", "a")}}
			stmt, err := c.Prepare(Request{Mode: Check, Query: query})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(stmt.SQL, " < ") != tc.split || strings.Contains(stmt.SQL, " > ") != tc.split {
				t.Errorf("range split = %t: %s", tc.split, stmt.SQL)
			}
		})
	}
}

func TestOrderedWhereSQL(t *testing.T) {
	for _, dialect := range []string{"postgres", "sqlite"} {
		t.Run(dialect, func(t *testing.T) {
			program, err := language.Parse(`@database("` + dialect + `")
 @table("items", id: "integer") @where(id > 0 and id <= 9 and name < "z" and name >= $min) declare item(int);
 const $min = "a";`)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := engine.Build(program, false, 16)
			if err != nil {
				t.Fatal(err)
			}
			compiler := NewCompiler(plan, 16, 1<<20, 65535, 1<<20)
			if dialect == "sqlite" {
				compiler = NewSQLiteCompiler(plan, 16, 1<<20, 65535, 1<<20)
			}
			stmt, err := compiler.Prepare(Request{Mode: Check, Query: values.Atom{Name: "item", Terms: []values.Term{values.Int(2)}}})
			if err != nil {
				t.Fatal(err)
			}
			name := `"name"`
			if dialect == "sqlite" {
				name += " COLLATE BINARY"
			}
			for _, want := range []string{`"id" > 0`, `"id" <= 9`, name + " < 'z'", name + " >= 'a'"} {
				if !strings.Contains(stmt.SQL, want) {
					t.Errorf("missing %s in %s", want, stmt.SQL)
				}
			}
		})
	}
}
