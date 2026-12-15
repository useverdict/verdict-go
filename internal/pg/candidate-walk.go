package pg

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// candidateWalk computes the reverse closure from each candidate, then tests
// whether that closure reaches a mapped grant for the bound actor.
func (r *renderer) candidateWalk(definition *engine.Definition) string {
	actor := r.queryGround(0, r.request.Query.Terms[0].(values.GroundTerm))
	edge := r.walk.Edges
	tag := literal(edge.Columns[0].Tag)
	child := "e." + Quote(edge.Columns[0].Name)
	parent := "e." + Quote(edge.Columns[1].Name)
	name := allocateName(r.plan.MappedNames(), "candidate_walk")
	var grants []string
	for _, mapping := range r.walk.Grants {
		user := "g." + Quote(mapping.Columns[0].Name)
		resource := "g." + Quote(mapping.Columns[1].Name)
		physical := language.PhysicalType(mapping.Columns[0].Physical)
		if physical == "text" {
			user += " COLLATE \"C\""
		}
		grants = append(grants, fmt.Sprintf("EXISTS (SELECT 1 FROM %s AS g WHERE %s = %s AND %s COLLATE \"C\" = w.node)",
			RelationName(mapping.Schema, mapping.Table), user, nativeBound(actor.value, physical), resource))
	}
	return fmt.Sprintf(
		"%s(t0_tag, t0_value, t1_tag, t1_value) AS (\n"+
			"WITH RECURSIVE %s(candidate, node) AS (\n"+
			"SELECT value COLLATE \"C\", value COLLATE \"C\" FROM %s WHERE tag = %s\n"+
			"UNION\n"+
			"SELECT w.candidate, %s::text COLLATE \"C\" FROM %s AS w JOIN %s AS e ON %s COLLATE \"C\" = w.node WHERE %s IS NOT NULL\n"+
			") SELECT DISTINCT %s, %s, %s, w.candidate FROM %s AS w WHERE %s\n)",
		r.names[definition.Relation], name, r.candidateName, tag, parent, name,
		RelationName(edge.Schema, edge.Table), child, parent,
		actor.tag, actor.value, tag, name, strings.Join(grants, " OR "))
}
