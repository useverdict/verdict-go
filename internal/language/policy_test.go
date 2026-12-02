package language

import "testing"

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
