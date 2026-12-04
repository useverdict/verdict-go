package language

import (
	"strings"
	"testing"

	"useverdict.dev/go/verdict/internal/values"
)

func TestPolicyLiteralEscapes(t *testing.T) {
	program, err := Parse(`
@database("postgres")
allow(User:"alice\u0061", "read\n\"\\", Document:guide);
`)
	if err != nil {
		t.Fatal(err)
	}
	terms := program.Facts[0].Terms
	if want := values.Identity("User", `alice\u0061`); terms[0] != want {
		t.Errorf("quoted identity ID = %q, want %q", terms[0].Text(), want.Text())
	}
	if want := values.String(`read\n"\`); terms[1] != want {
		t.Errorf("string literal = %q, want %q", terms[1].Text(), want.Text())
	}
}

func TestPolicyLiteralRejectsBareNewline(t *testing.T) {
	_, err := ParseAtom("action(\"read\nwrite\")")
	if err == nil {
		t.Fatal("expected an error for a bare newline in a string literal")
	}
}

func TestProfileHeader(t *testing.T) {
	for _, source := range []string{
		`@profile("general") @database("postgres")`,
		`@database("postgres") @profile("general")`,
	} {
		program, err := Parse(source)
		if err != nil || program.Profile != "general" {
			t.Errorf("Parse(%q) profile = %q, err = %v", source, program.Profile, err)
		}
	}
	for _, source := range []string{
		`@database("postgres") @profile("other")`,
		`@database("postgres") @profile("general") @profile("authorization")`,
		`@database("postgres") p(1); @profile("authorization")`,
		`@database("postgres") test "local" { query { @profile("general") } }`,
	} {
		if _, err := Parse(source); err == nil {
			t.Errorf("Parse(%q) accepted an invalid profile directive", source)
		}
	}
}

func TestPolicyWildcardPositions(t *testing.T) {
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

func TestPolicyWildcardBindings(t *testing.T) {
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
