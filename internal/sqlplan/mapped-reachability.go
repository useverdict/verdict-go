package sqlplan

import (
	"fmt"
	"strings"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

func (r *planner) forwardSeeds(id engine.Relation, step engine.LinearStep, base string) string {
	var filters []string
	for pos, demand := range r.demands[id] {
		if pos == step.Moving || demand.Query == 0 {
			continue
		}
		if value, ok := r.request.Query.Terms[demand.Query-1].(values.GroundTerm); ok {
			filters = append(filters, r.equal(r.relationTerm(id, "base", pos), r.queryGround(demand.Query-1, value)))
		}
	}
	var probes []string
	for _, seed := range r.seedJoins[id] {
		bound := make(map[string]termSQL)
		var from, tests []string
		for _, j := range seed.Joins {
			alias := fmt.Sprintf("seed%d", j.Index)
			from = append(from, r.input(j.Relation, alias))
			tests = append(tests, r.conditions(j.Relation, j.Terms, alias, bound, "program")...)
		}
		for _, key := range seed.Keys {
			tests = append(tests, r.equal(r.relationTerm(id, "base", key.Position), bound[key.Name]))
		}
		probes = append(probes, "EXISTS (SELECT 1 FROM "+strings.Join(from, " CROSS JOIN ")+where(tests)+")")
	}
	if len(probes) != 0 {
		return "SELECT base.* FROM (" + base + ") AS base(" + strings.Join(r.relationColumns(id), ", ") + ") WHERE " + strings.Join(probes, " OR ")
	}
	if len(filters) == 0 {
		return base
	}
	return "SELECT base.* FROM (" + base + ") AS base(" + strings.Join(r.relationColumns(id), ", ") + ") WHERE " + strings.Join(filters, " AND ")
}
