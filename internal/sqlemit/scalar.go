package sqlemit

import (
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func (r Renderer) literal(value string) string {
	if r.SQLite {
		return "'" + strings.ReplaceAll(value, "'", "''") + "'"
	}
	return PostgresLiteral(value)
}

func (r Renderer) scalar(x sqlplan.Expr, value string) string {
	switch x.Op {
	case sqlplan.BooleanText:
		test := "WHEN " + value
		if x.Index == 1 {
			test = value + " WHEN TRUE"
		}
		suffix := "::text"
		if r.SQLite {
			suffix = ""
		}
		return "CASE " + test + " THEN 'true'" + suffix + " ELSE 'false'" + suffix + " END"
	case sqlplan.Collate:
		if r.SQLite {
			return value + " COLLATE BINARY"
		}
		return CollateC(value)
	case sqlplan.StorageGuard:
		return storageGuard(value, x.Name)
	}
	if r.SQLite {
		return SQLiteCast(value, x.Name)
	}
	switch x.Op {
	case sqlplan.Cast:
		if x.Name == "proof" {
			return value + "::jsonb"
		}
		return PostgresCast(value, x.Name)
	case sqlplan.NativeBound:
		return NativeBound(value, x.Name)
	case sqlplan.Epoch:
		return epochBigintExpr(value, x.Name)
	case sqlplan.OrderedTimestamp:
		return TimestampBound(value, x.Name, true)
	default:
		return PostgresCast(value, x.Name)
	}
}

// SQLiteCast converts logical text to native storage. SQLite's numeric cast
// turns both boolean spellings into zero, so decode them explicitly.
func SQLiteCast(value, physical string) string {
	switch physical {
	case "text", "proof":
		return "CAST(" + value + " AS TEXT)"
	case "boolean":
		return "CASE " + value + " WHEN 'true' THEN 1 WHEN 'false' THEN 0 ELSE CAST(" + value + " AS INTEGER) END"
	case "integer", "bigint":
		return "CAST(" + value + " AS INTEGER)"
	default:
		// Array binds already contain JSON text.
		return value
	}
}

// SQLite has no RAISE expression outside triggers. The invalid JSON branch
// raises a database error only for a non-NULL value of the wrong class.
func storageGuard(value, physical string) string {
	valid := "typeof(" + value + ") = 'integer'"
	switch physical {
	case "text":
		valid = "typeof(" + value + ") = 'text'"
	case "boolean":
		valid += " AND " + value + " IN (0, 1)"
	}
	return "CASE WHEN " + value + " IS NULL OR (" + valid + ") THEN TRUE ELSE json_type('invalid ' || typeof(" + value + "), '$') END"
}
