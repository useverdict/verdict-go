package sqlplan

import (
	"useverdict.dev/go/verdict/internal/language"
)

func Where(expr *language.WhereExpr, alias string, defensive bool) Expr {
	return DialectProfile{}.filter(expr, func(name string) Expr { return mapped(alias, name) }, defensive, false)
}

func (s DialectProfile) filter(expr *language.WhereExpr, column func(string) Expr, defensive, inAnd bool) Expr {
	if expr == nil {
		return Expr{}
	}
	if expr.Kind == "or" {
		var values []Expr
		if first, ok := equalityList(expr, &values); ok {
			left := column(first.Column)
			if defensive && first.Literal.Kind() == "string" {
				left = s.collate(left)
			}
			return op(In, append([]Expr{left}, values...)...)
		}
	}
	if expr.Kind != "cmp" {
		and := expr.Kind == "and"
		kind := Or
		if and {
			kind = And
		}
		result := op(kind, s.filter(expr.Left, column, defensive, and), s.filter(expr.Right, column, defensive, and))
		if inAnd && !and {
			return group(result)
		}
		return result
	}
	left := column(expr.Column)
	if expr.Null {
		if expr.Op == "==" {
			return op(IsNull, left)
		}
		return op(NotNull, left)
	}
	if defensive && expr.Literal.Kind() == "string" {
		left = s.collate(left)
	}
	right := whereLiteral(expr)
	if expr.Op == "==" {
		return eq(left, right)
	}
	return typed(Compare, expr.Op, left, right)
}

func whereLiteral(expr *language.WhereExpr) Expr {
	value := expr.Literal.Text()
	switch expr.Literal.Kind() {
	case "string":
		return literal(value)
	case "boolean":
		if value == "true" {
			return yes
		}
		return no
	default:
		return Expr{Op: Number, Name: value}
	}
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

func equalityList(expr *language.WhereExpr, list *[]Expr) (*language.WhereExpr, bool) {
	if expr.Kind == "or" {
		left, leftOK := equalityList(expr.Left, list)
		right, rightOK := equalityList(expr.Right, list)
		return left, leftOK && rightOK && left.Column == right.Column && left.Literal.Kind() == right.Literal.Kind()
	}
	if expr.Kind != "cmp" || expr.Null || expr.Op != "==" {
		return nil, false
	}
	*list = append(*list, whereLiteral(expr))
	return expr, true
}
