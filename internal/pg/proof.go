package pg

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func proofTuple(terms []sqlplan.ProofTerm) string {
	pairs := make([]string, len(terms))
	for i, term := range terms {
		pairs[i] = "jsonb_build_array(" + term.Tag + ", " + term.Value + ")"
	}
	return "jsonb_build_array(" + strings.Join(pairs, ", ") + ")"
}

func proofEntry(terms []sqlplan.ProofTerm) string {
	return "jsonb_build_array((" + proofTuple(terms) + ")::text)"
}

func proofStep(step sqlplan.ProofStep) string {
	var bindings []string
	for _, binding := range step.Bindings {
		bindings = append(bindings, binding.Name, proofTuple([]sqlplan.ProofTerm{binding.Term}))
	}
	return fmt.Sprintf("jsonb_build_array(jsonb_build_array(%s, %s, %d, %d, jsonb_build_object(%s)))",
		step.Name, proofTuple(step.Terms), step.Rule, step.Children, strings.Join(bindings, ", "))
}

func pathQuery(path sqlplan.PathQuery) string {
	nodes, grants, admitted := path.Nodes, path.Grants, path.Admitted
	distances, ranks, recovery := path.Distances, path.Ranks, path.Recovery
	node, guard := path.Node, path.Guard
	child, parent, childText, parentText := path.Child, path.Parent, path.ChildText, path.ParentText
	ctes := []string{
		fmt.Sprintf(`%s(node) AS (SELECT %s COLLATE "C"%s UNION SELECT %s FROM %s AS w JOIN %s AS s ON %s = w.node WHERE %s IS NOT NULL)`, nodes, node, guard, parentText, nodes, path.Edge, child, parent),
		fmt.Sprintf("%s(node, route) AS (%s)", grants, strings.Join(path.GrantRows, " UNION ALL ")),
		fmt.Sprintf("%s AS (SELECT 1 FROM %s LIMIT 1)", admitted, grants),
		fmt.Sprintf("%s(node, depth) AS (SELECT node, 0 FROM %s UNION SELECT %s, d.depth + 1 FROM %s AS d JOIN %s AS s ON %s = d.node WHERE d.depth < (SELECT count(*) - 1 FROM %s) AND %s IN (SELECT node FROM %s))", distances, grants, childText, distances, path.Edge, parent, nodes, child, nodes),
		fmt.Sprintf("%s(node, depth) AS (SELECT node, min(depth) FROM %s GROUP BY node)", ranks, distances),
		fmt.Sprintf("%s(node, path, depth) AS (SELECT r.node, ARRAY[r.node], r.depth FROM %s AS r WHERE r.node = %s UNION ALL SELECT next.node, p.path || next.node, next.depth FROM %s AS p CROSS JOIN LATERAL (SELECT r.node, r.depth FROM %s AS s JOIN %s AS r ON %s = r.node WHERE %s = p.node AND r.depth = p.depth - 1 ORDER BY r.node LIMIT 1) AS next)", recovery, ranks, node, recovery, path.Edge, ranks, parent, child),
	}
	return "WITH RECURSIVE " + strings.Join(ctes, ", ") + fmt.Sprintf(` SELECT COALESCE((SELECT jsonb_build_array(g.route, p.path)::text FROM %s AS p JOIN %s AS g ON p.node = g.node WHERE p.depth = 0 ORDER BY g.route COLLATE "C" LIMIT 1), '') AS proof_steps FROM %s`, recovery, grants, admitted)
}
