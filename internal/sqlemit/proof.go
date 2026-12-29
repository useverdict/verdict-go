package sqlemit

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func (r Renderer) jsonFunction(name string) string {
	if r.SQLite {
		return "json_" + name
	}
	return "jsonb_build_" + name
}

func (r Renderer) tuple(terms []sqlplan.ProofTerm) string {
	array := r.jsonFunction("array")
	pairs := make([]string, len(terms))
	for i, term := range terms {
		pairs[i] = array + "(" + r.Expr(term.Tag) + ", " + r.Expr(term.Value) + ")"
	}
	return array + "(" + strings.Join(pairs, ", ") + ")"
}

func (r Renderer) proofEntry(args []sqlplan.Expr) string {
	terms := make([]sqlplan.ProofTerm, len(args)/2)
	for i := range terms {
		terms[i] = sqlplan.ProofTerm{Tag: args[2*i], Value: args[2*i+1]}
	}
	tuple := r.tuple(terms)
	if r.SQLite {
		return "json_array(" + tuple + " || '')"
	}
	return "jsonb_build_array((" + tuple + ")::text)"
}

func (r Renderer) proofStep(step *sqlplan.ProofStep) string {
	var bindings []string
	for _, binding := range step.Bindings {
		bindings = append(bindings, r.Expr(binding.Name), r.tuple([]sqlplan.ProofTerm{binding.Term}))
	}
	array := r.jsonFunction("array")
	return fmt.Sprintf("%s(%s(%s, %s, %d, %d, %s(%s)))", array, array,
		r.Expr(step.Name), r.tuple(step.Terms), step.Rule, step.Children, r.jsonFunction("object"), strings.Join(bindings, ", "))
}

func (r Renderer) appendProof(args []sqlplan.Expr) string {
	if !r.SQLite {
		return r.list(args, " || ")
	}
	// Each operand is an array. Keep child steps in postorder and preserve
	// JSON strings in the ancestry list as well as arrays in the witness.
	parts := make([]string, len(args))
	for i, arg := range args {
		parts[i] = "SELECT value, type FROM json_each(" + r.Expr(arg) + ")"
	}
	return "(SELECT json_group_array(CASE WHEN type = 'array' THEN json(value) ELSE value END) FROM (" + strings.Join(parts, " UNION ALL ") + "))"
}

func (r Renderer) containsProof(left, right string) string {
	if r.SQLite {
		return "EXISTS (SELECT 1 FROM json_each(" + left + ") AS entry WHERE entry.value = (" + right + " ->> 0))"
	}
	return left + " @> " + right
}

func (r Renderer) pathQuery(path *sqlplan.PathQuery) string {
	nodes, grants, admitted := path.Nodes, path.Grants, path.Admitted
	distances, ranks, recovery := path.Distances, path.Ranks, path.Recovery
	node, edge := r.Expr(path.Node), r.Expr(path.Edge)
	guard := ""
	if path.Guard.Op != sqlplan.Missing {
		guard = " WHERE " + r.Expr(path.Guard)
	}
	child, parent := r.Expr(path.Child), r.Expr(path.Parent)
	childText, parentText := r.Expr(path.ChildText), r.Expr(path.ParentText)
	collation := cCollation
	if r.SQLite {
		collation = " COLLATE BINARY"
	}
	ctes := []string{
		fmt.Sprintf("%s(node) AS (SELECT %s%s%s UNION SELECT %s FROM %s AS w JOIN %s AS s ON %s = w.node WHERE %s IS NOT NULL)", nodes, node, collation, guard, parentText, nodes, edge, child, parent),
		fmt.Sprintf("%s(node, route) AS (%s)", grants, r.list(path.GrantRows, " UNION ALL ")),
		fmt.Sprintf("%s AS (SELECT 1 FROM %s LIMIT 1)", admitted, grants),
		fmt.Sprintf("%s(node, depth) AS (SELECT node, 0 FROM %s UNION SELECT %s, d.depth + 1 FROM %s AS d JOIN %s AS s ON %s = d.node WHERE d.depth < (SELECT count(*) - 1 FROM %s) AND %s IN (SELECT node FROM %s))", distances, grants, childText, distances, edge, parent, nodes, child, nodes),
		fmt.Sprintf("%s(node, depth) AS (SELECT node, min(depth) FROM %s GROUP BY node)", ranks, distances),
	}
	if r.SQLite {
		// Each node has a finite minimum distance to a grant. Follow only
		// edges that reduce that distance, so cycles cannot enter the witness.
		ctes = append(ctes, fmt.Sprintf("%s(node, path, depth) AS (SELECT r.node, json_array(r.node), r.depth FROM %s AS r WHERE r.node = %s UNION ALL SELECT r.node, json_insert(p.path, '$[#]', r.node), r.depth FROM %s AS p JOIN %s AS s ON %s = p.node JOIN %s AS r ON %s = r.node AND r.depth = p.depth - 1)", recovery, ranks, node, recovery, edge, child, ranks, parent))
		return "WITH RECURSIVE " + strings.Join(ctes, ", ") + fmt.Sprintf(" SELECT COALESCE((SELECT json_array(g.route, json(p.path)) FROM %s AS p JOIN %s AS g ON p.node = g.node WHERE p.depth = 0 ORDER BY g.route COLLATE BINARY LIMIT 1), '') AS proof_steps FROM %s", recovery, grants, admitted)
	}
	ctes = append(ctes, fmt.Sprintf("%s(node, path, depth) AS (SELECT r.node, ARRAY[r.node], r.depth FROM %s AS r WHERE r.node = %s UNION ALL SELECT next.node, p.path || next.node, next.depth FROM %s AS p CROSS JOIN LATERAL (SELECT r.node, r.depth FROM %s AS s JOIN %s AS r ON %s = r.node WHERE %s = p.node AND r.depth = p.depth - 1 ORDER BY r.node LIMIT 1) AS next)", recovery, ranks, node, recovery, edge, ranks, parent, child))
	return "WITH RECURSIVE " + strings.Join(ctes, ", ") + fmt.Sprintf(` SELECT COALESCE((SELECT jsonb_build_array(g.route, p.path)::text FROM %s AS p JOIN %s AS g ON p.node = g.node WHERE p.depth = 0 ORDER BY g.route COLLATE "C" LIMIT 1), '') AS proof_steps FROM %s`, recovery, grants, admitted)
}
