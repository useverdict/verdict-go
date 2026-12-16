package pg

import (
	"strings"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/language"
)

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

// RenderWhere lowers a validated row filter using the mapped table's alias.
func RenderWhere(expr *language.WhereExpr, alias string, defensive bool) string {
	return renderWhere(expr, alias, defensive, false)
}

func renderWhere(expr *language.WhereExpr, alias string, defensive, inAnd bool) string {
	if expr == nil {
		return ""
	}
	if expr.Kind == "or" {
		var values []string
		if first, ok := equalityList(expr, &values); ok {
			left := whereColumn(alias, first.Column)
			if defensive && first.Literal.Kind() == "string" {
				left = collateC(left)
			}
			return left + " IN (" + strings.Join(values, ", ") + ")"
		}
	}
	if expr.Kind != "cmp" {
		and := expr.Kind == "and"
		sql := renderWhere(expr.Left, alias, defensive, and) + " " + strings.ToUpper(expr.Kind) + " " + renderWhere(expr.Right, alias, defensive, and)
		if inAnd && !and {
			return "(" + sql + ")"
		}
		return sql
	}
	column := whereColumn(alias, expr.Column)
	if expr.Null {
		if expr.Op == "==" {
			return column + " IS NULL"
		}
		return column + " IS NOT NULL"
	}
	left, right := column, expr.Literal.Text()
	switch expr.Literal.Kind() {
	case "string":
		if defensive {
			left = collateC(left)
		}
		right = stringLiteral(right)
	case "boolean":
		right = strings.ToUpper(right)
	}
	if expr.Op == "==" {
		return left + " = " + right
	}
	return left + " != " + right
}

func whereColumn(alias, name string) string {
	if alias == "" {
		return Quote(name)
	}
	return alias + "." + Quote(name)
}

// rejectsNull holds when no row with a NULL in column can satisfy expr.
func rejectsNull(expr *language.WhereExpr, column string) bool {
	if expr == nil {
		return false
	}
	switch expr.Kind {
	case "and":
		return rejectsNull(expr.Left, column) || rejectsNull(expr.Right, column)
	case "or":
		return rejectsNull(expr.Left, column) && rejectsNull(expr.Right, column)
	default:
		return expr.Column == column && (!expr.Null || expr.Op == "!=")
	}
}

func equalityList(expr *language.WhereExpr, list *[]string) (*language.WhereExpr, bool) {
	if expr.Kind == "or" {
		left, leftOK := equalityList(expr.Left, list)
		right, rightOK := equalityList(expr.Right, list)
		return left, leftOK && rightOK && left.Column == right.Column && left.Literal.Kind() == right.Literal.Kind()
	}
	if expr.Kind != "cmp" || expr.Null || expr.Op != "==" {
		return nil, false
	}
	value := expr.Literal.Text()
	switch expr.Literal.Kind() {
	case "string":
		value = stringLiteral(value)
	case "boolean":
		value = strings.ToUpper(value)
	}
	*list = append(*list, value)
	return expr, true
}
