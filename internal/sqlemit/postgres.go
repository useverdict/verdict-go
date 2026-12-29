package sqlemit

import (
	"fmt"
	"strings"
)

const cCollation = ` COLLATE "C"`

func CollateC(sql string) string { return strings.TrimSuffix(sql, cCollation) + cCollation }

func SQLType(physical string) string {
	switch physical {
	case "timestamptz:s", "timestamptz:ms":
		return "timestamptz"
	default:
		return physical
	}
}

func epochBigintExpr(value, physical string) string {
	epoch := "EXTRACT(EPOCH FROM " + value + ")"
	if physical == "timestamptz:ms" {
		epoch += " * 1000"
	}
	return "FLOOR(" + epoch + ")::bigint"
}

func TimestampBound(value, physical string, ordering bool) string {
	number := "(" + value + ")::bigint"
	seconds := "(" + number + ")::double precision"
	minimum, maximum := "-210866760000", "9224318015999"
	if physical == "timestamptz:ms" {
		minimum, maximum = "-210866760000000", "9224318015999999"
		seconds += " / 1000.0"
	}
	instant := "to_timestamp(" + seconds + ")"
	if ordering {
		return fmt.Sprintf("CASE WHEN %s < %s THEN '-infinity'::timestamptz WHEN %s > %s THEN 'infinity'::timestamptz ELSE %s END",
			number, minimum, number, maximum, instant)
	}
	return fmt.Sprintf("CASE WHEN %s BETWEEN %s AND %s THEN %s END", number, minimum, maximum, instant)
}

func NativeBound(value, physical string) string {
	switch physical {
	case "uuid":
		value = strings.TrimSuffix(value, cCollation)
		return "CASE WHEN (" + value + `) COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN (` + value + ")::uuid END"
	case "timestamptz:s", "timestamptz:ms":
		return TimestampBound(value, physical, false)
	case "integer":
		return "CASE WHEN " + value + "::bigint BETWEEN -2147483648 AND 2147483647 THEN " + value + "::integer END"
	default:
		return value + "::" + SQLType(physical)
	}
}

func PostgresLiteral(value string) string {
	quoted := strings.ReplaceAll(value, "'", "''")
	if strings.Contains(quoted, `\`) {
		return "E'" + strings.ReplaceAll(quoted, `\`, `\\`) + "'"
	}
	return "'" + quoted + "'"
}

func PostgresCast(value, physical string) string {
	return value + "::" + physical
}
