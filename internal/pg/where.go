package pg

import (
	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/sqlemit"
	"useverdict.dev/go/verdict/internal/sqlite"
	"useverdict.dev/go/verdict/internal/sqlplan"
)

// RenderWhere renders a mapped table's PostgreSQL row filter.
func RenderWhere(expr *language.WhereExpr, alias string, defensive bool) string {
	return sqlemit.Renderer{}.Expr(sqlplan.Where(expr, alias, defensive))
}

func (c *Compiler) RenderWhere(expr *language.WhereExpr, alias string, defensive bool) string {
	if c.sqlite {
		return sqlite.RenderWhere(expr, alias, defensive)
	}
	return RenderWhere(expr, alias, defensive)
}

// WhereColumns returns the catalog requirements of each comparison.
func WhereColumns(expr *language.WhereExpr) []aot.WhereColumn {
	return appendWhereColumns(nil, expr)
}

func appendWhereColumns(columns []aot.WhereColumn, expr *language.WhereExpr) []aot.WhereColumn {
	if expr == nil {
		return columns
	}
	if expr.Kind != "cmp" {
		return appendWhereColumns(appendWhereColumns(columns, expr.Left), expr.Right)
	}
	column := aot.WhereColumn{Column: expr.Column}
	if !expr.Null {
		switch expr.Literal.Kind() {
		case "string":
			column.AllowedTypes = []string{"text", "varchar"}
			column.Deterministic = true
		case "boolean":
			column.AllowedTypes = []string{"bool"}
		case "integer":
			column.AllowedTypes = []string{"int4", "int8"}
		}
	}
	return append(columns, column)
}
