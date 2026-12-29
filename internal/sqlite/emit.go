// Package sqlite renders SQLite statements from SQL plans.
package sqlite

import (
	"encoding/json"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/sqlemit"
	"useverdict.dev/go/verdict/internal/sqlplan"
)

// Emit renders the query and binds JSON arrays for json_each.
func Emit(plan sqlplan.SqlPlan, maxParameters, maxSQLBytes int) (sqlemit.Statement, error) {
	result := sqlemit.Statement{Statement: plan.Result}
	result.SQL = sqlemit.Renderer{SQLite: true}.Render(plan)
	sqlemit.CompactBinds(&result, plan.Offset, true)
	if len(result.Parameters) > 0 && max(1, plan.Offset)+len(result.Parameters)-1 > maxParameters {
		return sqlemit.Statement{}, engine.Invalid("parameter-limit-exceeded", "SQL statement exceeds %d parameters", maxParameters)
	}
	if len(result.SQL) > maxSQLBytes {
		return sqlemit.Statement{}, engine.Invalid("sql-length-limit-exceeded", "SQL statement exceeds %d bytes", maxSQLBytes)
	}
	if err := EncodeParameters(&result); err != nil {
		return sqlemit.Statement{}, err
	}
	return result, nil
}

// EncodeParameters encodes parallel context and candidate arrays after
// fresh planning or cache rebinding. Scalar values retain their bind types.
func EncodeParameters(statement *sqlemit.Statement) error {
	for i, value := range statement.Parameters {
		switch value.(type) {
		case []string, []bool, []int64:
			encoded, err := json.Marshal(value)
			if err != nil {
				return err
			}
			statement.Parameters[i] = string(encoded)
		}
	}
	return nil
}

// RenderWhere renders a mapped table's row filter.
func RenderWhere(expr *language.WhereExpr, alias string, defensive bool) string {
	return sqlemit.Renderer{SQLite: true}.Expr(sqlplan.Where(expr, alias, defensive))
}

// Projection exposes the requested column in its mapped storage class.
func Projection(statement sqlemit.Statement, physical, alias string) string {
	if statement.NativeProjection {
		return "SELECT allowed.value AS " + alias + " FROM (" + statement.SQL + ") AS allowed"
	}
	value := sqlemit.SQLiteCast("allowed.t0_value", physical)
	return "SELECT DISTINCT " + value + " AS " + alias + " FROM (" + statement.SQL + ") AS allowed"
}
