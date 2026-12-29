package sqlplan

import "math"
import "useverdict.dev/go/verdict/internal/values"

func IntegerCandidateType(candidates []values.GroundTerm) string {
	for _, c := range candidates {
		if n := c.IntValue(); n < math.MinInt32 || n > math.MaxInt32 {
			return "bigint"
		}
	}
	return "integer"
}
