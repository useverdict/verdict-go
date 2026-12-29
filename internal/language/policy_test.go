package language

import (
	"strings"
	"testing"

	"useverdict.dev/go/verdict/internal/values"
)

func TestComparisonRejectsQualifiedVariables(t *testing.T) {
	for _, comparison := range []string{"x:int = x", "x = x:int"} {
		t.Run(comparison, func(t *testing.T) {
			_, err := Parse(`@database("postgres")
				@context declare datum(value: string);
				matches(x) if datum(x) and ` + comparison + `; `)
			if err == nil {
				t.Fatal("expected comparison with a qualified variable to fail parsing")
			}
		})
	}
}

func TestRuleIndexIncludesGroundFacts(t *testing.T) {
	program, err := Parse(`@database("postgres")
		edge("a", "b");
		route(x, y) if edge(x, y);`)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Rules) != 1 || program.Rules[0].Index != 1 {
		t.Fatalf("expected route at source clause index 1, got %+v", program.Rules)
	}
}

func TestParseClauseSyntax(t *testing.T) {
	cases := map[string]string{
		"labels": `edge_fact: edge("a", "b"); route_rule: route(x, y) if edge(x, y);`,
		"optional semicolons": `edge("a", "b")
			route(x, y) if edge(x, y)`,
	}
	for name, source := range cases {
		t.Run(name, func(t *testing.T) {
			program, err := Parse(`@database("postgres")` + source)
			if err != nil {
				t.Fatal(err)
			}
			if len(program.Facts) != 1 || program.Facts[0].Name != "edge" ||
				len(program.Rules) != 1 || program.Rules[0].Head.Name != "route" {
				t.Fatalf("expected edge fact and route rule, got %+v", program)
			}
		})
	}
}

func TestInvariantBlockSkipping(t *testing.T) {
	program, err := Parse(`@database("postgres")
		@context declare doc(id: string);
		@context declare member(user: string);
		allow(u: User, "read", d: Document) if doc(d) and member(u);
		invariant "readers are members" {
			assume member(u: User);
			assert not authorize(u: User, "read", d: Document) if doc(d) and member(u);
		}
	`)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Context) != 2 || program.Context[0].Predicate != "doc" || program.Context[1].Predicate != "member" {
		t.Fatalf("expected doc and member declarations, got %+v", program.Context)
	}
	if len(program.Rules) != 1 {
		t.Fatalf("expected a single rule, got %+v", program.Rules)
	}
	rule := program.Rules[0]
	if rule.Head.Name != "allow" || rule.Head.Terms[0] != (values.Variable{Name: "u", Type: "User"}) ||
		rule.Head.Terms[1] != values.String("read") || rule.Head.Terms[2] != (values.Variable{Name: "d", Type: "Document"}) || len(rule.Body) != 2 {
		t.Fatalf("expected allow(u: User, \"read\", d: Document) with two body goals, got %+v", rule)
	}
	if len(program.Facts) != 0 {
		t.Fatalf("expected no facts, got %+v", program.Facts)
	}
}

func TestAssumeStatementSkipping(t *testing.T) {
	program, err := Parse(`@database("postgres")
		@context declare doc_org(document: string, org: string);
		assume org1 = org2 if doc_org(d, org1) and doc_org(d, org2);
		assume p(a) and q(a);
		assume (a = b) if pair(a, b);
		assume (a) = b if pair(a, b);
		allow(o: Org) if doc_org(d, o);
	`)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Context) != 1 || program.Context[0].Predicate != "doc_org" {
		t.Fatalf("expected a doc_org declaration, got %+v", program.Context)
	}
	if len(program.Rules) != 1 || program.Rules[0].Head.Name != "allow" {
		t.Fatalf("expected a single allow rule, got %+v", program.Rules)
	}
	if len(program.Facts) != 0 {
		t.Fatalf("expected no facts, got %+v", program.Facts)
	}
}

func TestAssumeAndInvariantClauses(t *testing.T) {
	program, err := Parse(`@database("postgres")
		@context declare doc(id: string);
		invariant(User:alice);
		invariant: allow(u, "read", d) if doc(d);
		assume(User:alice);
		assume(u) if doc(u);
		assume: allow(u, "write", d) if doc(d);
	`)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Facts) != 2 || program.Facts[0].Name != "invariant" || program.Facts[1].Name != "assume" {
		t.Fatalf("expected invariant and assume facts, got %+v", program.Facts)
	}
	if len(program.Rules) != 3 {
		t.Fatalf("expected three rules, got %+v", program.Rules)
	}
	for i, want := range []string{"allow", "assume", "allow"} {
		if program.Rules[i].Head.Name != want {
			t.Fatalf("rule %d head = %q, want %q", i, program.Rules[i].Head.Name, want)
		}
	}
}

func TestAssumeClauseWithoutSemicolon(t *testing.T) {
	t.Run("fact before following rule", func(t *testing.T) {
		program, err := Parse(`@database("postgres")
			@context declare doc(id: string);
			assume(User:alice)
			allow(u, "read", d) if assume(u) and doc(u);`)
		if err != nil {
			t.Fatal(err)
		}
		if len(program.Facts) != 1 || program.Facts[0].Name != "assume" {
			t.Fatalf("expected a single assume fact, got %+v", program.Facts)
		}
		if len(program.Rules) != 1 || program.Rules[0].Head.Name != "allow" {
			t.Fatalf("expected a single allow rule, got %+v", program.Rules)
		}
	})
	t.Run("fact at end of program", func(t *testing.T) {
		program, err := Parse(`@database("postgres")
			@context declare doc(id: string);
			allow(u, "read", d) if doc(u);
			assume(User:alice)`)
		if err != nil {
			t.Fatal(err)
		}
		if len(program.Facts) != 1 || program.Facts[0].Name != "assume" {
			t.Fatalf("expected a single assume fact, got %+v", program.Facts)
		}
		if len(program.Rules) != 1 || program.Rules[0].Head.Name != "allow" {
			t.Fatalf("expected a single allow rule, got %+v", program.Rules)
		}
	})
}

func TestInvariantAndAssumeErrors(t *testing.T) {
	for _, tc := range []struct{ name, source, message string }{
		{"unterminated invariant", `@database("postgres") invariant "audit" { assume x = y;`, "unterminated invariant block"},
		{"database in invariant", `@database("postgres") invariant "audit" { @database("postgres") }`, "@database is only allowed at root scope"},
		{"unterminated assume", `@database("postgres") assume org = other`, "unterminated assume statement"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.source)
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected %q, got %v", tc.message, err)
			}
		})
	}
}

func TestPredicateArity(t *testing.T) {
	for _, source := range []string{
		"@context declare empty();",
		"wide(1,2,3,4);",
		"empty() if seed(x);",
		"result(x) if seed(x) and not empty();",
	} {
		if _, err := Parse(`@database("postgres") ` + source); err == nil || !strings.Contains(err.Error(), "arity") {
			t.Errorf("expected arity error for %q, got %v", source, err)
		}
	}
}
