package sqlemit

import (
	"slices"
	"testing"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func TestOutputBindOrder(t *testing.T) {
	for _, prefix := range []string{"$", "?"} {
		plan := sqlplan.SqlPlan{Offset: 2, Result: sqlplan.Statement{
			Parameters: []any{"discarded", "second", "first"},
			Origins:    []string{"unused", "query:1", "query:0"},
		}, Body: sqlplan.Expr{Op: sqlplan.Select, Data: &sqlplan.Operands{Block: &sqlplan.SelectBlock{Projection: []sqlplan.Expr{{Op: sqlplan.BindSlot, Index: 4}, {Op: sqlplan.BindSlot, Index: 3}, {Op: sqlplan.BindSlot, Index: 4}}}}}}
		statement := Renderer{SQLite: prefix == "?"}.Emit(plan)
		if statement.SQL != "SELECT "+prefix+"2, "+prefix+"3, "+prefix+"2" ||
			!slices.Equal(statement.Origins, []string{"query:0", "query:1"}) ||
			!slices.Equal(statement.Parameters, []any{"first", "second"}) {
			t.Fatalf("unexpected bind order: %+v", statement)
		}
	}
}
