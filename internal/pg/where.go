package pg

import (
	"strings"

	"useverdict.dev/go/verdict/internal/language"
)

// RenderWhere lowers a validated row filter using the mapped table's alias.
func RenderWhere(expr *language.WhereExpr, alias string) string {
	if expr == nil {
		return ""
	}
	if expr.Kind != "cmp" {
		return "(" + RenderWhere(expr.Left, alias) + " " + strings.ToUpper(expr.Kind) + " " + RenderWhere(expr.Right, alias) + ")"
	}
	column := Quote(expr.Column)
	if alias != "" {
		column = alias + "." + column
	}
	if expr.Null {
		if expr.Op == "==" {
			return column + " IS NULL"
		}
		return column + " IS NOT NULL"
	}
	left, right := column, expr.Literal.Text()
	switch expr.Literal.Kind() {
	case "string":
		left += ` COLLATE "C"`
		right = literal(right) + ` COLLATE "C"`
	case "boolean":
		right = strings.ToUpper(right)
	}
	if expr.Op == "==" {
		return left + " = " + right
	}
	return "(" + column + " IS NOT NULL AND " + left + " != " + right + ")"
}
