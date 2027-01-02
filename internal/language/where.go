package language

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/values"
)

// WhereExpr describes a boolean expression over a mapped table's physical columns.
type WhereExpr struct {
	Kind        string
	Left, Right *WhereExpr
	Column, Op  string
	Null        bool
	Literal     *values.GroundTerm
	Runtime     string
}

func (p *parser) whereOr() *WhereExpr {
	expr := p.whereAnd()
	for p.err == nil && p.take("or") {
		expr = &WhereExpr{Kind: "or", Left: expr, Right: p.whereAnd()}
	}
	return expr
}

func (p *parser) whereAnd() *WhereExpr {
	expr := p.whereComparison()
	for p.err == nil && p.take("and") {
		expr = &WhereExpr{Kind: "and", Left: expr, Right: p.whereComparison()}
	}
	return expr
}

func (p *parser) whereComparison() *WhereExpr {
	if p.take("(") {
		expr := p.whereOr()
		p.require(")")
		return expr
	}
	expr := &WhereExpr{Kind: "cmp"}
	if strings.HasPrefix(p.peek(), `"`) {
		expr.Column = p.quoted()
	} else {
		expr.Column = p.name()
	}
	if err := values.Identifier(expr.Column); err != nil {
		p.fail("invalid @where column: %v", err)
	}
	expr.Op = p.next()
	if expr.Op != "==" && expr.Op != "!=" && expr.Op != "<" && expr.Op != ">" && expr.Op != "<=" && expr.Op != ">=" {
		p.fail("expected comparison in @where, got %q", expr.Op)
	}
	if p.take("null") {
		if expr.Op != "==" && expr.Op != "!=" {
			p.fail("invalid null comparison")
		}
		expr.Null = true
		return expr
	}
	switch term := p.term(false).(type) {
	case values.Runtime:
		expr.Runtime = string(term)
		if expr.Runtime == "" {
			p.fail("expected a constant name in @where")
		}
	case values.GroundTerm:
		if !WhereScalar(expr.Op, term) {
			p.fail("expected a scalar literal in @where")
		}
		expr.Literal = &term
	default:
		p.fail("expected null, a scalar literal, or a constant in @where")
	}
	return expr
}

// WhereScalar checks the operator and resolved scalar together.
func WhereScalar(op string, term values.GroundTerm) bool {
	switch op {
	case "==", "!=":
		if term.Kind() == "boolean" {
			return true
		}
	case "<", "<=", ">", ">=":
	default:
		return false
	}
	return term.Kind() == "string" || term.Kind() == "integer"
}

// resolveWhere substitutes policy constants before the mapping is validated.
func (program *Program) resolveWhere(expr *WhereExpr) error {
	if expr == nil {
		return nil
	}
	if err := program.resolveWhere(expr.Left); err != nil {
		return err
	}
	if err := program.resolveWhere(expr.Right); err != nil {
		return err
	}
	if expr.Runtime == "" {
		return nil
	}
	name := expr.Runtime
	if constant, ok := program.Constants[name]; ok {
		if !WhereScalar(expr.Op, constant) {
			return fmt.Errorf("@where requires a scalar constant, got $%s", name)
		}
		expr.Literal, expr.Runtime = &constant, ""
		return nil
	}
	if program.RuntimeTypes[name] != "" {
		return &UnsupportedWhereRuntime{Name: name}
	}
	return &UndeclaredRuntimeVariable{Name: name}
}
