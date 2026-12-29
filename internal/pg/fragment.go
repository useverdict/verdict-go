package pg

import (
	"strings"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/sqlemit"
	"useverdict.dev/go/verdict/internal/sqlite"
	"useverdict.dev/go/verdict/internal/sqlplan"
)

// FragmentIdentifier validates and quotes a caller-supplied reference.
func FragmentIdentifier(value string, maxParts int) (string, error) {
	parts := strings.Split(value, ".")
	if len(parts) > maxParts {
		return "", engine.Invalid("invalid-column", "invalid SQL column %q", value)
	}
	for i, part := range parts {
		if len(part) > 63 || !sqlplan.ValidFragmentIdentifier(part) {
			return "", engine.Invalid("invalid-column", "invalid SQL column %q", value)
		}
		parts[i] = Quote(part)
	}
	return strings.Join(parts, "."), nil
}

// Projection renders a typed DISTINCT SQL projection and excludes values whose
// conversion would change their logical identity or overflow the target type.
func Projection(statement Statement, physical, alias string) string {
	if statement.NativeProjection {
		return "SELECT allowed.value AS " + alias + " FROM (" + statement.SQL + ") AS allowed"
	}
	input := "allowed.t0_value"
	conversion := input + ` COLLATE "C"`
	var where string
	switch physical {
	case "uuid":
		conversion = "CASE WHEN " + sqlemit.CollateC(input) + " ~ " + stringLiteral("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$") + " THEN " + input + "::uuid END"
		where = " WHERE converted.value IS NOT NULL"
	case "integer":
		conversion = "CASE WHEN " + input + "::bigint BETWEEN -2147483648 AND 2147483647 THEN " + input + "::integer END"
		where = " WHERE converted.value IS NOT NULL"
	case "timestamptz:s", "timestamptz:ms":
		conversion = sqlemit.TimestampBound(input, physical, false)
		where = " WHERE converted.value IS NOT NULL"
	case "bigint", "boolean":
		conversion = cast(input, physical)
	}
	return "SELECT DISTINCT converted.value AS " + alias + " FROM (SELECT " + conversion +
		" AS value FROM (" + statement.SQL + ") AS allowed(t0_tag, t0_value)) AS converted" + where
}

// Projection converts a binding result to the caller's requested physical type.
func (c *Compiler) Projection(statement Statement, physical, alias string) string {
	if c.sqlite {
		return sqlite.Projection(statement, physical, alias)
	}
	return Projection(statement, physical, alias)
}

func cast(value, physical string) string { return sqlemit.PostgresCast(value, physical) }
func stringLiteral(value string) string  { return sqlemit.PostgresLiteral(value) }
