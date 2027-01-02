package language

import (
	"strings"
	"testing"

	"useverdict.dev/go/verdict/internal/values"
)

func TestProgramLiteralEscapes(t *testing.T) {
	program, err := Parse(`
@database("postgres")
allow(User:"alice\u0061", "read\n\"\\", Document:guide);
`)
	if err != nil {
		t.Fatal(err)
	}
	terms := program.Facts[0].Terms
	if want := values.Identity("User", "alicea"); terms[0] != want {
		t.Errorf("quoted identity ID = %q, want %q", terms[0].Text(), want.Text())
	}
	if want := values.String("read\n\"\\"); terms[1] != want {
		t.Errorf("string literal = %q, want %q", terms[1].Text(), want.Text())
	}
}

func TestProgramLiteralRejectsBareNewline(t *testing.T) {
	_, err := ParseAtom("action(\"read\nwrite\")")
	if err == nil {
		t.Fatal("expected an error for a bare newline in a string literal")
	}
}

func TestRootDirectivePlacement(t *testing.T) {
	const table = `@table("rows", id: "id") declare row(id: int); `
	const statements = table + `
		p(1);
		q(x) if p(x);
		declare $minimum: int;
		const $maximum = 10;
		test "local" { query { p(1); } }
	`
	for _, tc := range []struct{ name, source, profile string }{
		{"profile first", `@profile("general") @database("postgres")`, "general"},
		{"database first", `@database("postgres") @profile("general")`, "general"},
		{"database between declarations", table + `@database("postgres"); @context declare p(value: int); p(1); @profile("authorization");`, "authorization"},
		{"database last", statements + `@profile("general") @database("postgres")`, "general"},
		{"profile last", statements + `@database("postgres") @profile("authorization")`, "authorization"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			program, err := Parse(tc.source)
			if err != nil || program.Profile != tc.profile {
				t.Errorf("profile = %q, err = %v; want %q", program.Profile, err, tc.profile)
			}
		})
	}
}

func TestRootDirectiveErrors(t *testing.T) {
	const database = `@database("postgres") `
	const profile = `@profile("general") `
	const table = `@table("rows", id: "id") `
	const declaration = `declare row(id: int); `
	for _, tc := range []struct{ name, source, message string }{
		{"missing database", profile + table + declaration, "expected @database"},
		{"duplicate database", database + table + declaration + database, "@database must appear only once"},
		{"duplicate profile", database + profile + table + declaration + `@profile("authorization")`, "@profile must appear only once"},
		{"unknown profile", database + `@profile("other")`, "unknown validation profile"},
		{"database in test", `test "local" { @database("postgres") }`, "@database is only allowed at root scope"},
		{"profile in test", database + `test "local" { query { @profile("general") } }`, "@profile is only allowed at root scope"},
		{"database after table", table + database + declaration, `expected "declare", got "@database"`},
		{"profile after where", database + table + `@where(id != null) ` + profile + declaration, `expected "declare", got "@profile"`},
		{"profile after context", database + `@context ` + profile + declaration, `expected "declare", got "@profile"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.source)
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected %q, got %v", tc.message, err)
			}
		})
	}
}

func TestProgramWildcardPositions(t *testing.T) {
	for _, rule := range []string{
		"allowed(x) if blocked(_.field);",
		"_allowed(x) if blocked(x);",
		"allowed(x) if _blocked(x);",
		"allowed(x) if blocked(x) and x = _;",
	} {
		t.Run(rule, func(t *testing.T) {
			if _, err := Parse("@database(\"postgres\")\n" + rule); err == nil {
				t.Fatal("expected a policy wildcard position error")
			}
		})
	}
}

func TestProgramWildcardBindings(t *testing.T) {
	program, err := Parse(`@database("postgres")
 p(_: Document, _env: string) if q(_env, _: int);
 `)
	if err != nil {
		t.Fatal(err)
	}
	rule := program.Rules[0]
	head := rule.Head.Terms[0].(values.Variable)
	body := rule.Body[0].Atom.Terms[1].(values.Variable)
	if !strings.HasPrefix(head.Name, "#") || !strings.HasPrefix(body.Name, "#") || head.Name == body.Name || head.Type != "Document" || body.Type != "int" {
		t.Fatalf("wildcard terms = %#v, %#v", head, body)
	}
	if rule.Head.Terms[1] != (values.Variable{Name: "_env", Type: "string"}) || rule.Body[0].Atom.Terms[0] != (values.Variable{Name: "_env"}) {
		t.Fatalf("named terms = %#v, %#v", rule.Head.Terms[1], rule.Body[0].Atom.Terms[0])
	}
}

func TestRuntimeDeclarations(t *testing.T) {
	program, err := Parse(`
@database("postgres")
seed($count, $role, $enabled);
eligible($org) if seed($count, $role, $enabled) and $now > $count;
declare $now: int;
declare $name: string;
declare $flag: boolean;
declare $tenant: Org;
const $count = -42;
const $role = "admin";
const $enabled = true;
const $org = Org:acme;
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []values.GroundTerm{values.Int(-42), values.String("admin"), values.Bool(true), values.Identity("Org", "acme")}
	for i, term := range want[:3] {
		if program.Facts[0].Terms[i] != term || program.Rules[0].Body[0].Atom.Terms[i] != term {
			t.Errorf("expected literal %#v at position %d", term, i)
		}
	}
	rule := program.Rules[0]
	if rule.Head.Terms[0] != want[3] || rule.Body[1].Right != want[0] || rule.Body[1].Left != values.Runtime("now") {
		t.Fatalf("unexpected rule terms: %+v", rule)
	}
}

func TestRuntimeDeclarationErrors(t *testing.T) {
	for _, tc := range []struct{ policy, message string }{
		{`p($missing) if q(1);`, "undeclared-runtime-variable"},
		{`p(1) if q($missing);`, "undeclared-runtime-variable"},
		{`p(1) if $missing = 1;`, "undeclared-runtime-variable"},
		{`p($missing);`, "undeclared-runtime-variable"},
		{`declare $a: int; declare $a: int;`, "duplicate-runtime-variable"},
		{`declare $a: int; declare $a: string;`, "duplicate-runtime-variable"},
		{`const $a = 1; declare $a: int;`, "duplicate-runtime-variable"},
		{`declare $a: int; const $a = 1;`, "duplicate-runtime-variable"},
		{`const $a = 1; const $a = 2;`, "duplicate-runtime-variable"},
		{`declare $a: Number;`, "reserved-type-name"},
		{`declare $a: primitive;`, "expected a runtime variable type"},
		{`const $a = Bool:id;`, "reserved-type-name"},
		{`const $a = User:$other;`, "expected identity id"},
		{`const $a = $other;`, "expected a ground literal"},
		{`const $a = x;`, "expected a ground literal"},
		{`declare $a: int; let $a = 1;`, "let is only supported"},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			_, err := Parse(`@database("postgres")` + tc.policy)
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected %q, got %v", tc.message, err)
			}
		})
	}
}

func TestWhereParsing(t *testing.T) {
	const header = `@database("postgres") `
	const table = `@table("rows", id: "text") `
	const declaration = `declare row(id: string); `
	if _, err := Parse(header + table + `@where(deleted_at == null or ("role" != $blocked and active == true) and rank != -1) ` + declaration + `const $blocked = "org:client";`); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		`@where(a == null) ` + table + declaration,
		`@context @where(a == null) ` + declaration,
		declaration + `@where(a == null)`,
		table + `@where(a == null) @where(b == null) ` + declaration,
		table + `@where(a < null) ` + declaration,
		table + `@where(a in [2]) ` + declaration,
		table + `@where(a == other) ` + declaration,
		table + `@where("" == null) ` + declaration,
		table + `@where(a == $id) ` + declaration + `const $id = User:alice;`,
	} {
		if _, err := Parse(header + input); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
}

func TestRuleDocumentation(t *testing.T) {
	program, err := ParseWithRuleDocs(`@database("postgres")
// Intervening declaration.
@context declare source(string); // Trailing text.
//
// First line.
  // Second line.
label: one(x) if source(x) or not source(x);

// Detached by a blank line.

two(x) if source(x); // Detached trailing comment.
// Detached comment.

three(x) if source(x);
// Attached to a fact.
source("fact");
four(x) if source(x);
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"First line. Second line.", "First line. Second line.", "", "", ""}
	for i, rule := range program.Rules {
		doc := rule.Provenance.Doc
		if doc != want[i] {
			t.Errorf("rule %d documentation = %q, want %q", i, doc, want[i])
		}
	}
}

func TestRuleComparisonGrammar(t *testing.T) {
	for _, rule := range []string{
		`allow(user: User, "read", doc: Document) if doc == $target;`,
		`p(x) if q(x) and not x == 1;`,
	} {
		t.Run(rule, func(t *testing.T) {
			_, err := Parse(`@database("postgres") ` + rule)
			if err == nil || !strings.Contains(err.Error(), `expected comparison, got "=="`) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
	source := `@database("postgres")
 @table("documents", id: "id") @where(active == true and deleted != null) declare document(Document);
 declare $target: Document;
 allow(user: User, "read", doc: Document) if doc = $target;`
	if _, err := Parse(source); err != nil {
		t.Fatal(err)
	}
}

func TestPrimaryKeyAnnotation(t *testing.T) {
	for _, annotation := range []string{`@primary_key("id")`, `@primary_key("id") @where(active == true)`, `@where(active == true) @primary_key("id")`} {
		program, err := Parse(`@database("postgres") @table("tasks", id: "text") ` + annotation + ` declare task(Task);`)
		if err != nil {
			t.Fatal(err)
		}
		if program.Sources[0].PrimaryKey != "id" {
			t.Fatalf("primary key=%q", program.Sources[0].PrimaryKey)
		}
	}
	for _, declaration := range []string{
		`@primary_key("id") declare task(Task);`,
		`@context @primary_key("id") declare task(Task);`,
		`@table("tasks", id: "text") @primary_key("id") @primary_key("id") declare task(Task);`,
		`@table("tasks", id: "text") @primary_key("missing") declare task(Task);`,
		`@table("tasks", id: "text") @primary_key("") declare task(Task);`,
		`@table("tasks", id: "text") @primary_key(id) declare task(Task);`,
		`@table("tasks", id: "text") @primary_key("id", "id") declare task(Task);`,
	} {
		if _, err := Parse(`@database("postgres") ` + declaration); err == nil {
			t.Fatalf("accepted %s", declaration)
		}
	}
}
