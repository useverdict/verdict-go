package pg

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// mappedCollection walks forward from an actor's grants for enumeration and
// backward from each candidate for filtering. The final deny always observes
// the output resource. Unsupported rules or source types keep general lowering.
func (r *renderer) mappedCollection(definitions []*engine.Definition, root engine.Relation) (string, bool) {
	if !r.request.Distinct || root.Arity != 3 || (len(r.request.Candidates) != 0 && r.request.Limit > 0) {
		return "", false
	}
	actor, actorBound := r.request.Query.Terms[0].(values.GroundTerm)
	action, actionBound := r.request.Query.Terms[1].(values.GroundTerm)
	resource, resourceFree := r.request.Query.Terms[2].(values.Variable)
	if !actorBound || !actionBound || action.Kind() != "string" || !resourceFree {
		return "", false
	}
	nodeType := resource.Type
	candidates := r.request.Candidates
	if len(candidates) != 0 && nodeType == "" {
		nodeType = candidates[0].IdentityType()
	}
	if nodeType == "" {
		return "", false
	}
	node := values.Identity(nodeType, "")
	for _, candidate := range candidates {
		if candidate.Tag() != node.Tag() {
			return "", false
		}
	}
	target, denial := authorizationWalk(definitions, root)
	if denial == nil || denial.allowAction != action ||
		denial.source.Columns[0].Tag != actor.Tag() || denial.source.Columns[1].Tag != node.Tag() {
		return "", false
	}
	graph, ok := r.plan.MappedTextReachability(target, actor, node)
	if !ok {
		return "", false
	}

	actorValue := r.queryGround(0, actor).value
	actionValue := r.queryGround(1, action).value
	allowAction := r.groundValue(denial.allowAction, "program")
	denyAction := r.groundValue(denial.denyAction, "program")
	r.output.Bindings = []string{resource.Name}
	walk := allocateName(r.plan.MappedNames(), "verdict_walk")
	table := func(mapping language.Source) string { return RelationName(mapping.Schema, mapping.Table) }
	column := func(mapping language.Source, i int) string { return "s." + Quote(mapping.Columns[i].Name) }
	actorMatches := func(mapping language.Source) string {
		return column(mapping, 0) + ` COLLATE "C" = ` + actorValue
	}
	allow := actionValue + ` COLLATE "C" = ` + allowAction
	denied := func(resource string) string {
		return fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM %s AS s WHERE %s COLLATE "C" = %s AND %s AND %s COLLATE "C" = %s)`,
			table(denial.source), actionValue, denyAction, actorMatches(denial.source), column(denial.source, 1), resource)
	}
	projection := func(resource string) string {
		return fmt.Sprintf("%s AS t0_tag, %s AS t0_value", literal(node.Tag()), resource)
	}
	step := func(from, to int, candidate string) string {
		return fmt.Sprintf(`SELECT %s%s::text COLLATE "C" FROM %s AS path JOIN %s AS s ON %s COLLATE "C" = path.node WHERE %s IS NOT NULL`,
			candidate, column(graph.Edges, to), walk, table(graph.Edges), column(graph.Edges, from), column(graph.Edges, to))
	}
	if len(candidates) == 0 {
		var arms []string
		for _, grant := range graph.Grants {
			arms = append(arms, fmt.Sprintf(`SELECT %s::text COLLATE "C" FROM %s AS s WHERE %s AND %s AND %s IS NOT NULL`,
				column(grant, 1), table(grant), allow, actorMatches(grant), column(grant, 1)))
		}
		arms = append(arms, step(1, 0, ""))
		query := fmt.Sprintf("WITH RECURSIVE %s(node) AS (%s) SELECT %s FROM %s AS path WHERE %s",
			walk, strings.Join(arms, " UNION "), projection("path.node"), walk, denied("path.node"))
		query = "SELECT DISTINCT * FROM (" + query + `) AS "verdict_distinct_bindings"`
		if r.request.Limit > 0 {
			query += fmt.Sprintf(" LIMIT %d", r.request.Limit)
		}
		return query, true
	}
	var seeds []string
	for i, candidate := range candidates {
		value := r.ground(candidate, fmt.Sprintf("candidate:%d", i)).value
		seeds = append(seeds, "("+value+` COLLATE "C")`)
	}
	var grants []string
	for _, grant := range graph.Grants {
		grants = append(grants, fmt.Sprintf(`EXISTS (SELECT 1 FROM %s AS s WHERE %s AND %s COLLATE "C" = path.node)`,
			table(grant), actorMatches(grant), column(grant, 1)))
	}
	return fmt.Sprintf("WITH RECURSIVE %s(node) AS (VALUES %s), %s(candidate, node) AS (SELECT node, node FROM %s WHERE %s UNION %s) SELECT DISTINCT %s FROM %s AS path WHERE (%s) AND %s",
		r.candidateName, strings.Join(seeds, ", "), walk, r.candidateName, allow, step(0, 1, "path.candidate, "),
		projection("path.candidate"), walk, strings.Join(grants, " OR "), denied("path.candidate")), true
}
