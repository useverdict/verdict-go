package pg

import (
	"fmt"
	"slices"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
)

// timestampStorage reports whether the mapping stores epoch integers as instants.
func timestampStorage(physical string) bool {
	return physical == "timestamptz:s" || physical == "timestamptz:ms"
}

// SQLType returns the PostgreSQL type name for a canonical mapping type.
func SQLType(physical string) string {
	if timestampStorage(physical) {
		return "timestamptz"
	}
	return physical
}

func hasTimestampSource(definitions []*engine.Definition) bool {
	for _, definition := range definitions {
		for _, source := range definition.Sources {
			if slices.ContainsFunc(source.Columns, func(column language.Column) bool {
				return timestampStorage(column.Physical)
			}) {
				return true
			}
		}
	}
	return false
}

// epochBigintExpr floors the exact numeric epoch at the mapping's resolution.
func epochBigintExpr(value, physical string) string {
	epoch := "EXTRACT(EPOCH FROM " + value + ")"
	if physical == "timestamptz:ms" {
		epoch += " * 1000"
	}
	return "FLOOR(" + epoch + ")::bigint"
}

// timestampBound converts the integer operand so the indexed column stays
// native. Out-of-range equality has no match, while ordering uses infinities.
func timestampBound(value, physical string, ordering bool) string {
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

// timestampOperands aligns numeric operands for comparisons involving native
// timestamps. Different timestamp resolutions compare their integer projections.
func timestampOperands(left, right termSQL, ordering bool) (string, string, bool) {
	leftTimestamp, rightTimestamp := timestampStorage(left.physical), timestampStorage(right.physical)
	switch {
	case leftTimestamp && rightTimestamp:
		if left.physical == right.physical {
			return left.native, right.native, true
		}
		return epochBigintExpr(left.native, left.physical), epochBigintExpr(right.native, right.physical), true
	case leftTimestamp && integerStorage(right.physical):
		return left.native, timestampBound(right.value, left.physical, ordering), true
	case rightTimestamp && integerStorage(left.physical):
		return timestampBound(left.value, right.physical, ordering), right.native, true
	default:
		return "", "", false
	}
}
