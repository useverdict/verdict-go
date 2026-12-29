package engine

import (
	"slices"
	"strings"
	"testing"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func TestBoundedDisjunction(t *testing.T) {
	const schema = `@database("postgres")
		@context declare a(Item, User);
		@context declare b(Item, User);
		@context declare seed(Item, User);
	`
	root := Relation{Name: "result", Arity: 1}
	t.Run("project shared variables", func(t *testing.T) {
		program, err := language.Parse(schema + "result(x) if seed(x,y)" +
			strings.Repeat(" and (a(x,y) or b(x,y))", 6))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := Build(program, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		defs := plan.Reachable(root)
		uses := RelationUses(defs)
		clauses := defs[len(defs)-1].Clauses
		if len(clauses) != 8 {
			t.Fatalf("got %d root arms, want 8", len(clauses))
		}
		for _, join := range clauses[0].Joins[4:] {
			if uses[join.Relation] != 8 || !slices.Equal(join.Terms, clauses[0].Joins[0].Terms) {
				t.Fatalf("expected a shared helper on x and y, got %+v", join)
			}
			if len(plan.definitions[join.Relation].Clauses) != 2 {
				t.Fatal("helper lost alternatives")
			}
		}
	})
	t.Run("fold before expansion", func(t *testing.T) {
		defs, _ := specializePolicy(t, schema+"result(x) if seed(x,y)"+
			strings.Repeat(` and (y = User:a or User:b = y)`, 5), root)
		clauses := defs[len(defs)-1].Clauses
		if len(clauses) != 1 || len(clauses[0].LiteralFilters) != 5 {
			t.Fatalf("expected one arm with five filters, got %d arms", len(clauses))
		}
		for _, f := range clauses[0].LiteralFilters {
			if !slices.Equal(f.Values, []values.GroundTerm{values.Identity("User", "a"), values.Identity("User", "b")}) {
				t.Fatalf("unexpected filter %+v", f)
			}
		}
	})
}

func TestSourceArity(t *testing.T) {
	_, err := Build(language.Program{Sources: []language.Source{{
		Predicate: "wide", Table: "items", Columns: make([]language.Column, 4),
	}}}, false, 0)
	if e, ok := err.(*Error); !ok || e.Code != "invalid-arity" {
		t.Fatalf("expected invalid-arity, got %v", err)
	}
}

func TestDisjunctionBindingScope(t *testing.T) {
	const schema = `@database("postgres")
		@context declare a(int);
		@context declare b(int);
		@context declare c(int);
		@context declare d(int);
		@context declare e(int);
		@context declare f(int);
	`
	root := Relation{Name: "result", Arity: 1}
	defs, _ := specializePolicy(t, schema+`
		result(x) if (a(x) or b(x)) and (c(x) or d(x)) and (e(x) or f(x)) and (x > 0 or x < -10);
	`, root)
	result := defs[len(defs)-1]
	if len(result.Clauses) != 2 {
		t.Fatalf("expected two comparison arms, got %d", len(result.Clauses))
	}
	helper := defs[len(defs)-2]
	if len(helper.Clauses) != 8 {
		t.Fatalf("expected eight binding combinations, got %d", len(helper.Clauses))
	}
	for i, clause := range result.Clauses {
		if len(clause.Joins) != 1 || clause.Joins[0].Relation != helper.Relation ||
			len(clause.Tests) != 1 || clause.Tests[0].Goal.Comparison != []string{">", "<"}[i] {
			t.Fatalf("unexpected comparison arm: %+v", clause)
		}
	}
	for i, clause := range helper.Clauses {
		if len(clause.Joins) != 3 {
			t.Fatalf("unexpected binding joins: %+v", clause.Joins)
		}
		for j, join := range clause.Joins {
			if want := "abcdef"[2*j+(i>>(2-j))%2]; join.Relation.Name != string(want) {
				t.Fatalf("combination %d, position %d: got %s, want %c", i, j, join.Relation.Name, want)
			}
		}
	}
}

func TestDisjunctionProjectsLiveBindings(t *testing.T) {
	defs, _ := specializePolicy(t, `@database("postgres")
		@context declare a(int, int, int);
		@context declare b(int, int, int);
		@context declare c(int);
		@context declare d(int);
		@context declare tail(int);
		result(x) if (a(x,y,z) or b(x,y,z)) and (c(x) or d(x)) and (c(x) or d(x))
			and (x > 0 or x < -10) and tail(y);
	`, Relation{Name: "result", Arity: 1})
	result := defs[len(defs)-1]
	for _, clause := range result.Clauses {
		if len(clause.Joins) != 2 || clause.Joins[1].Relation.Name != "tail" {
			t.Fatalf("unexpected joins: %+v", clause.Joins)
		}
		helper := clause.Joins[0]
		if !slices.Equal(helper.Terms, []values.Term{clause.Head.Terms[0], clause.Joins[1].Terms[0]}) {
			t.Fatalf("expected only x and y in helper projection, got %+v", helper.Terms)
		}
	}
}

func TestFoldedComparisonsExcludePositiveProof(t *testing.T) {
	program, err := language.Parse(`@database("postgres")
		@context declare seed(int);
		result(x) if seed(x) and (x = 1 or x = 2) and (x = 2 or x = 3);
	`)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Build(program, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if plan.PositiveProof(Relation{Name: "result", Arity: 1}) {
		t.Fatal("folded comparisons must still disqualify positive proof")
	}
}
