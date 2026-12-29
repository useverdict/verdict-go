package sqlplan

import (
	"fmt"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

func (r *planner) forwardSeeds(id engine.Relation, step engine.LinearStep, base Expr) Expr {
	var filters []Expr
	for pos, demand := range r.demands[id] {
		if pos == step.Moving || demand.Query == 0 {
			continue
		}
		if value, ok := r.request.Query.Terms[demand.Query-1].(values.GroundTerm); ok {
			filters = append(filters, r.equal(r.relationTerm(id, "base", pos), r.queryGround(demand.Query-1, value)))
		}
	}
	var probes []Expr
	for _, seed := range r.seedJoins[id] {
		bound := make(map[string]termSQL)
		var from []Join
		var tests []Expr
		for _, j := range seed.Joins {
			alias := fmt.Sprintf("seed%d", j.Index)
			from = appendJoin(from, r.input(j.Relation, alias), nil)
			tests = append(tests, r.conditions(j.Relation, j.Terms, alias, bound, "program")...)
		}
		for _, key := range seed.Keys {
			tests = append(tests, r.equal(r.relationTerm(id, "base", key.Position), bound[key.Name]))
		}
		probes = append(probes, op(Exists, selectBlock([]Expr{one}, from, tests)))
	}
	if len(probes) > 0 {
		filters = []Expr{op(Or, probes...)}
	}
	if len(filters) == 0 {
		return base
	}
	return scan([]Expr{{Op: Star, Qualifier: "base"}}, derived(base, "base", r.relationColumns(id)...), filters...)
}
