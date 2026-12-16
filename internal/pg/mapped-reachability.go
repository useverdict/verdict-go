package pg

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

func (r *renderer) forwardSeeds(id engine.Relation, step engine.LinearStep, base string) string {
	fixed := 1 - step.Moving
	key := r.relationTerm(id, "base", fixed)
	var filters []string
	if q := r.demands[id][fixed].Query; q != 0 {
		if value, ok := r.request.Query.Terms[q-1].(values.GroundTerm); ok {
			filters = append(filters, r.equal(key, r.queryGround(q-1, value)))
		}
	}
	for _, seed := range r.seedJoins[id] {
		bound := make(map[string]termSQL)
		var from, tests []string
		for _, j := range seed.Joins {
			alias := fmt.Sprintf("seed%d", j.Index)
			from = append(from, r.input(j.Relation, alias))
			tests = append(tests, r.conditions(j.Relation, j.Terms, alias, bound, "program")...)
		}
		tests = append(tests, r.equal(key, bound[seed.Name]))
		filters = append(filters, "EXISTS (SELECT 1 FROM "+strings.Join(from, " CROSS JOIN ")+where(tests)+")")
	}
	if len(filters) == 0 {
		return base
	}
	return "SELECT base.* FROM (" + base + ") AS base(" + strings.Join(r.relationColumns(id), ", ") + ") WHERE " + strings.Join(filters, " OR ")
}
