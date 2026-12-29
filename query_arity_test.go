package verdict_test

import (
	"errors"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/postgres"
)

func TestQueryArity(t *testing.T) {
	compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Program: `@database("postgres") @context declare seed(int);`})
	if err != nil {
		t.Fatal(err)
	}
	for _, terms := range [][]verdict.Term{nil, {verdict.Int(1), verdict.Int(2), verdict.Int(3), verdict.Int(4)}} {
		_, err := compiler.Compile(verdict.Query{Name: "seed", Terms: terms}, verdict.CompileCheck)
		var classified *verdict.EngineError
		if !errors.As(err, &classified) || classified.Code != "invalid-arity" {
			t.Errorf("expected invalid-arity for %d arguments, got %v", len(terms), err)
		}
	}
}

func TestCompileBoundedDisjunction(t *testing.T) {
	compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Program: `@database("postgres")
		@table("items", id:"text", rank:"integer") declare item(Item, int);
		@table("a", id:"text") declare a(Item);
		@table("b", id:"text") declare b(Item);
		result(x) if item(x,rank) and (a(x) or b(x)) and (a(x) or b(x)) and (a(x) or b(x))
			and (rank > 1 or rank < 0);
	`})
	if err != nil {
		t.Fatal(err)
	}
	_, err = compiler.Compile(verdict.Query{Name: "result", Terms: []verdict.Term{verdict.Var("x")}}, verdict.CompileBindings)
	if err != nil {
		t.Fatal(err)
	}
}
