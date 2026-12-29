package sqlplan

import (
	"slices"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
)

// timestampStorage reports whether the mapping stores epoch integers as instants.
func timestampStorage(physical string) bool {
	return physical == "timestamptz:s" || physical == "timestamptz:ms"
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

// timestampOperands aligns numeric operands for comparisons involving native
// timestamps. Different timestamp resolutions compare their integer projections.
func (r *planner) timestampOperands(left, right termSQL, ordering bool) (Expr, Expr, bool) {
	leftTimestamp, rightTimestamp := timestampStorage(left.physical), timestampStorage(right.physical)
	switch {
	case leftTimestamp && rightTimestamp:
		if left.physical == right.physical {
			return left.native, right.native, true
		}
		return r.profile.Epoch(left.native, left.physical), r.profile.Epoch(right.native, right.physical), true
	case leftTimestamp && integerStorage(right.physical):
		return left.native, r.profile.TimestampBound(right.value, left.physical, ordering), true
	case rightTimestamp && integerStorage(left.physical):
		return r.profile.TimestampBound(left.value, right.physical, ordering), right.native, true
	default:
		return Expr{}, Expr{}, false
	}
}
