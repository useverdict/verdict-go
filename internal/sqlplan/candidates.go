package sqlplan

import (
	"math"
	"slices"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
)
import "useverdict.dev/go/verdict/internal/values"

func IntegerCandidateType(candidates []values.GroundTerm) string {
	for _, c := range candidates {
		if n := c.IntValue(); n < math.MinInt32 || n > math.MaxInt32 {
			return "bigint"
		}
	}
	return "integer"
}

// ReachablePhysicalTypes reports the mapped storage types for each logical tag
// after specializing the query's action and argument types.
func ReachablePhysicalTypes(plan *engine.Plan, request Request) map[string]map[string]bool {
	root := engine.Of(request.Query)
	definitions := plan.Reachable(root)
	if plan.DemandSafe(definitions, root) {
		if action, ok := plan.BoundAction(request.Query); ok && !slices.Contains(request.Parameterized, 1) {
			definitions = plan.SelectAction(definitions, root, action)
		}
		definitions, _, _ = plan.SpecializeDemands(definitions, root, QueryDemands(request))
	}
	types := make(map[string]map[string]bool)
	for _, definition := range definitions {
		for _, source := range definition.Sources {
			for _, column := range source.Columns {
				if types[column.Tag] == nil {
					types[column.Tag] = make(map[string]bool)
				}
				types[column.Tag][language.PhysicalType(column.Physical)] = true
			}
		}
	}
	return types
}
