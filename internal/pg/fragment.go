package pg

import (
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
		conversion = "CASE WHEN " + collateC(input) + " ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN " + input + "::uuid END"
		where = " WHERE converted.value IS NOT NULL"
	case "integer":
		conversion = "CASE WHEN " + input + "::bigint BETWEEN -2147483648 AND 2147483647 THEN " + input + "::integer END"
		where = " WHERE converted.value IS NOT NULL"
	case "timestamptz:s", "timestamptz:ms":
		conversion = timestampBound(input, physical, false)
		where = " WHERE converted.value IS NOT NULL"
	case "bigint", "boolean":
		conversion = input + "::" + physical
	}
	return "SELECT DISTINCT converted.value AS " + alias + " FROM (SELECT " + conversion +
		" AS value FROM (" + statement.SQL + ") AS allowed(t0_tag, t0_value)) AS converted" + where
}

// Count repeated references in dependency order before copying any SQL.
// An empty negative input is omitted. Every other rule costs at least one leaf.
func inlineForMembership(definitions []*engine.Definition, root engine.Relation, distribute bool) bool {
	const maxLeaves = 128
	cost := make(map[engine.Relation]int, len(definitions))
	arms := make(map[engine.Relation]int, len(definitions))
	for _, def := range definitions {
		if def.Recursive {
			return false
		}
		n := len(def.Sources) + len(def.Facts)
		if len(def.Context) > 0 {
			n++
		}
		count := n
		for _, clause := range def.Clauses {
			leaves, branches := 0, 1
			for _, join := range clause.Joins {
				if distribute {
					// Every alternative of this input repeats the preceding
					// inputs, and every preceding branch repeats this input.
					alternatives := max(1, arms[join.Relation])
					leaves = min(maxLeaves+1, leaves*alternatives+branches*max(1, cost[join.Relation]))
					branches = min(maxLeaves+1, branches*alternatives)
				} else {
					leaves += max(1, cost[join.Relation])
				}
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					leaves += branches * cost[test.Relation]
				}
			}
			n += max(1, leaves)
			count += branches
		}
		arms[def.Relation] = min(maxLeaves+1, count)
		cost[def.Relation] = min(maxLeaves+1, n)
	}
	return cost[root] <= maxLeaves
}

// A wildcard deny can run once for the whole query unless another argument
// or a negative test refers to the same variable.
func (r *renderer) extractGates(def *engine.Definition, cteFree map[engine.Relation]bool) *engine.Definition {
	rest := *def
	rest.Clauses = nil
	for _, clause := range def.Clauses {
		if independentDeny(clause, r.gateInput) && inlineInputs(clause, cteFree) {
			arm := r.ruleArm(def.Relation, clause, true, nil)
			r.gates = append(r.gates, "NOT EXISTS ("+arm.render("Actor gate: ")+")")
		} else {
			rest.Clauses = append(rest.Clauses, clause)
		}
	}
	return &rest
}

func independentDeny(clause engine.Clause, input *TypedColumn) bool {
	if !slices.Contains(clause.Unbound, input.Position) {
		return false
	}
	v := clause.Head.Terms[input.Position].(values.Variable)
	if v.Type != "" && language.Tag(v.Type) != input.Tag {
		return false
	}
	uses := func(term values.Term) bool {
		other, ok := term.(values.Variable)
		return ok && other.Name == v.Name
	}
	for i, term := range clause.Head.Terms {
		if i != input.Position && uses(term) {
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

func (r *renderer) membershipPredicate(value termSQL, from string, tests []string, prefix string) string {
	outer := r.request.Outer
	left, right := outer.Reference, value.native
	if outer.Physical == "uuid" && value.physical != "uuid" {
		right = nativeBound(value.value, "uuid")
		tests = append(tests, "("+right+") IS NOT NULL")
	} else if timestampStorage(outer.Physical) && outer.Physical != value.physical {
		right = timestampBound(value.value, outer.Physical, false)
	} else if outer.Physical != value.physical && timestampStorage(value.physical) {
		right = epochBigintExpr(value.native, value.physical)
	} else if outer.Physical == "text" || outer.Physical != value.physical {
		left += `::text COLLATE "C"`
		right = value.value
	}
	return left + " IN (" + prefix + "SELECT DISTINCT " + right + " FROM " + from + where(tests) + ")"
}

// Hoisted gates cannot reference names scoped to the membership subquery.
func inlineInputs(c engine.Clause, cteFree map[engine.Relation]bool) bool {
	for _, j := range c.Joins {
		if !cteFree[j.Relation] {
			return false
		}
	}
	for _, test := range c.Tests {
		if test.Goal.Comparison == "" && !cteFree[test.Relation] {
			return false
		}
	}
	return true
}
