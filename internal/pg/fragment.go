package pg

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

var fragmentIdentifier = regexp.MustCompile(`^[\p{L}_][\p{L}\p{M}\p{N}_$]*$`)

// FragmentIdentifier validates and quotes a caller-supplied reference.
func FragmentIdentifier(value string, maxParts int) (string, error) {
	parts := strings.Split(value, ".")
	if len(parts) > maxParts {
		return "", engine.Invalid("invalid-column", "invalid SQL column %q", value)
	}
	for i, part := range parts {
		if len(part) > 63 || !fragmentIdentifier.MatchString(part) {
			return "", engine.Invalid("invalid-column", "invalid SQL column %q", value)
		}
		parts[i] = Quote(part)
	}
	return strings.Join(parts, "."), nil
}

// Projection renders a typed DISTINCT SQL projection and excludes values whose
// conversion would change their logical identity or overflow the target type.
func Projection(statement Statement, physical, alias string) string {
	if statement.NativeProjection {
		return "SELECT allowed.value AS " + alias + " FROM (" + statement.SQL + ") AS allowed"
	}
	input := "allowed.t0_value"
	conversion := input + ` COLLATE "C"`
	var where string
	switch physical {
	case "uuid":
		conversion = "CASE WHEN " + input + " ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN " + input + "::uuid END"
		where = " WHERE converted.value IS NOT NULL"
	case "integer":
		conversion = "CASE WHEN " + input + "::bigint BETWEEN -2147483648 AND 2147483647 THEN " + input + "::integer END"
		where = " WHERE converted.value IS NOT NULL"
	case "bigint", "boolean":
		conversion = input + "::" + physical
	}
	return "SELECT DISTINCT converted.value AS " + alias + " FROM (SELECT " + conversion +
		" AS value FROM (" + statement.SQL + ") AS allowed(t0_tag, t0_value)) AS converted" + where
}

// ReachabilityExists emits correlated native parent and grant comparisons.
func ReachabilityExists(plan engine.Reachability, column, physical string, start int, reserved map[string]bool) string {
	path := allocateName(reserved, "path")
	edge := RelationName(plan.Edges.Schema, plan.Edges.Table)
	grants := RelationName(plan.Grants.Schema, plan.Grants.Table)
	child, parent := Quote(plan.Edges.Columns[0].Name), Quote(plan.Edges.Columns[1].Name)
	actor, resource := Quote(plan.Grants.Columns[0].Name), Quote(plan.Grants.Columns[1].Name)
	actorValue := "s." + actor + "::text"
	if plan.Grants.Columns[0].Physical == "boolean" || plan.Grants.Columns[0].Physical == "bool" {
		actorValue = "(CASE WHEN s." + actor + " THEN 'true'::text ELSE 'false'::text END)"
	}
	collation := ""
	if physical == "text" {
		collation = `::text COLLATE "C"`
	}
	var denied string
	if len(plan.Denied) > 0 {
		parameters := make([]string, len(plan.Denied))
		for i := range parameters {
			parameters[i] = fmt.Sprintf("$%d::text", start+i+1)
		}
		denied = " AND " + column + `::text COLLATE "C" NOT IN (` + strings.Join(parameters, ", ") + ")"
	}
	return fmt.Sprintf(`EXISTS (WITH RECURSIVE %[1]s(node) AS (
SELECT %[2]s%[11]s WHERE %[2]s IS NOT NULL%[12]s
UNION
SELECT s.%[3]s%[11]s FROM %[4]s AS s JOIN %[1]s ON s.%[5]s = %[1]s.node WHERE s.%[3]s IS NOT NULL
) SELECT 1 FROM %[1]s CROSS JOIN LATERAL (
SELECT 1 FROM %[6]s AS s WHERE s.%[7]s = %[1]s.node
AND s.%[8]s IS NOT NULL AND %[9]s COLLATE "C" = $%[10]d::text LIMIT 1
) AS grant_match)`,
		path, column, parent, edge, child, grants, resource, actor, actorValue, start, collation, denied)
}

// Count repeated references in dependency order before copying any SQL.
// An empty negative input is omitted. Every other rule costs at least one leaf.
func inlineForMembership(definitions []*engine.Definition, root engine.Relation) bool {
	const maxLeaves = 48
	cost := make(map[engine.Relation]int, len(definitions))
	for _, def := range definitions {
		if def.Recursive {
			return false
		}
		n := len(def.Sources) + len(def.Facts)
		if len(def.Context) > 0 {
			n++
		}
		for _, clause := range def.Clauses {
			leaves := 0
			for _, join := range clause.Joins {
				leaves += max(1, cost[join.Relation])
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					leaves += cost[engine.Of(test.Goal.Atom)]
				}
			}
			n += max(1, leaves)
		}
		cost[def.Relation] = min(maxLeaves+1, n)
	}
	return cost[root] <= maxLeaves
}

// A wildcard deny can run once for the whole query unless another argument
// or a negative test refers to the same variable.
func (r *renderer) extractGates(def *engine.Definition) *engine.Definition {
	rest := *def
	rest.Clauses = nil
	for _, clause := range def.Clauses {
		if independentDeny(clause, r.request.Outer) {
			r.gates = append(r.gates, "NOT EXISTS ("+r.rule(clause, true)+")")
		} else {
			rest.Clauses = append(rest.Clauses, clause)
		}
	}
	return &rest
}

func independentDeny(clause engine.Clause, outer *OuterColumn) bool {
	if !slices.Contains(clause.Unbound, outer.Position) {
		return false
	}
	v := clause.Head.Terms[outer.Position].(values.Variable)
	if v.Type != "" && language.Tag(v.Type) != outer.Tag {
		return false
	}
	uses := func(term values.Term) bool {
		other, ok := term.(values.Variable)
		return ok && other.Name == v.Name
	}
	for i, term := range clause.Head.Terms {
		if i != outer.Position && uses(term) {
			return false
		}
	}
	for _, test := range clause.Tests {
		if slices.ContainsFunc(test.Goal.Atom.Terms, uses) {
			return false
		}
	}
	return true
}

func (r *renderer) membershipPredicate(value termSQL, from string, tests []string) string {
	outer := r.request.Outer
	left, right := outer.Reference, value.native
	if outer.Physical == "text" || outer.Physical != value.physical {
		// Compare canonical spellings when storage differs. Casting arbitrary
		// text to UUID could accept a different spelling or raise an error.
		left += `::text COLLATE "C"`
		right = value.value
	}
	predicate := left + " IN (SELECT " + right + " FROM " + from + where(tests) + ")"
	if len(r.gates) == 0 {
		return predicate
	}
	return "(" + strings.Join(r.gates, " AND ") + " AND " + predicate + ")"
}
