package language

import "testing"

func TestDataInvariant(t *testing.T) {
	source := `@database("sqlite"); @profile("general");
 @context declare p(int); @context declare p(User); @context declare q(int);
 const $limit = 3;
 before: assume p(x) if q(x);
 @data_invariant("limit") check: assume not not x <= $limit if p(x) or q(x);
 @data_invariant("") assume not (p(x) and q(x));`
	for _, mode := range []string{"", "mapped", "managed", "test"} {
		if _, err := ParseWithOptions(source, ParseOptions{HostMode: mode, IgnoreDatabaseDirectives: true}); err != nil {
			t.Errorf("%q: %v", mode, err)
		}
	}
	if _, err := Parse(source); err != nil {
		t.Fatal(err)
	}
}

func TestInvariantRendering(t *testing.T) {
	const source = `declare edge(User, string, int);
 @data_invariant assume not edge(User:"alice", "line\n\"x\"", -1);
 @data_invariant assume not edge(User:"a b", "a\\b", 2);`
	program, err := ParseWithOptions(source, ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{`assume not edge(User:alice, "line\n\"x\"", -1)`, `assume not edge(User:"a b", "a\\b", 2)`} {
		if got := program.DataInvariants[i].Rule; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestInvalidDataInvariant(t *testing.T) {
	const prefix = `@context declare p(int); @context declare q(int); @context declare u(User); declare $n: int; `
	for _, source := range []string{
		`invariant "old" {}`, `@tag(#a) { @data_invariant assume not p(x); }`,
		`@data_invariant() assume not p(x);`, `@data_invariant(1) assume not p(x);`,
		`@data_invariant("a","b") assume not p(x);`, `@data_invariant assume not p(x) #a;`,
		`@data_invariant assume not p(x)`, `@data_invariant assume p(x);`,
		`@data_invariant assume not not p(x);`, `@data_invariant assume p(x) and q(x) if p(x);`,
		`@data_invariant assume not (p(x) or q(x));`, `@data_invariant assume not (p(x) and not q(x));`,
		`@data_invariant assume p(x) if q(x) or q(y);`, `@data_invariant assume p(x) if missing(x);`,
		`r(1); @data_invariant assume not r(x);`, `q(x) if p(x); @data_invariant assume not q(x);`,
		`@data_invariant assume x = $n if p(x);`, `@data_invariant assume x = $missing if p(x);`,
		`@data_invariant assume p(x:string) if q(x:int);`, `@data_invariant assume p(x) if u(x);`,
		`@data_invariant assume x = "bad" if p(x);`, `@data_invariant assume x < x if u(x);`,
		`@context declare deny(int); @data_invariant assume not deny(x);`,
	} {
		if _, err := ParseWithOptions(prefix+source, ParseOptions{}); err == nil {
			t.Errorf("accepted %s", source)
		}
	}
}

func TestStatementLabels(t *testing.T) {
	source := `@database("sqlite"); @profile("general");
 @table("t", id:"integer") @primary_key("id") @where(id > 0) d1: declare p(int);
 @context d2: declare edge(from: Node, to: Node);
 d3: declare $g: int; d4: const $k = 1;
 verify: assume p(x) if p(x);
 test: test "local" { assert p(1); } query: verify "check" { assert p(1); }
 @tag(#a) { a: verify(1); b: query(1); c: commit(1); }
 d: answer(x) if p(x);`
	if _, err := ParseWithOptions(source, ParseOptions{HostMode: "mapped"}); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		`a: p(1); @tag(#x) { a: p(2); }`, `a: test "t" {} a: verify "v" {}`,
		`a: declare p(int); @data_invariant a: assume not p(x);`,
		`a: @database("sqlite")`, `a: @profile("general")`, `a: @tag(#x) {}`,
		`@tag(#x) { a: test "t" {} }`, `@tag(#x) { a: assume p(1); }`,
		`a: commit {}`, `a: delete p(1);`, `a: let $x = 1;`, `a: query {}`, `a: assert p(1);`, `a: p(1)?;`,
	} {
		if _, err := ParseWithOptions(invalid, ParseOptions{Profile: "general"}); err == nil {
			t.Errorf("accepted %s", invalid)
		}
	}
}
