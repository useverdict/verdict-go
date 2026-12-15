package pg

import (
	"fmt"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type mappedJoinValue struct {
	tag      string
	sql      string
	physical string
}

type mappedJoinInput struct {
	sql    string
	values []mappedJoinValue
	tests  []string
}

// mappedJoins lowers a conjunction over mapped or
// context relations. Fact scans retain set semantics before bag projection.
func (r *renderer) mappedJoins(definitions []*engine.Definition, root engine.Relation) (string, bool) {
	request := r.request
	if r.proof || request.Fragment || len(request.Candidates) != 0 ||
		request.Distinct || request.Limit > 0 || request.Outer != nil || request.Projection != nil {
		return "", false
	}
	action, boundAction := r.plan.BoundAction(request.Query)
	byRelation := make(map[engine.Relation]*engine.Definition, len(definitions))
	for _, definition := range definitions {
		byRelation[definition.Relation] = definition
	}
	definition := byRelation[root]
	if definition == nil || definition.Recursive || len(definition.Clauses) != 1 ||
		len(definition.Sources)+len(definition.Facts)+len(definition.Context) != 0 {
		return "", false
	}
	var rules []language.Rule
	for _, rule := range definition.Rules {
		if rule.Index == definition.Clauses[0].Index {
			rules = append(rules, rule)
		}
	}
	if len(rules) != 1 || len(rules[0].Body) < 2 {
		return "", false
	}

	rule := rules[0]

	// The fallback renderer cannot inherit parameters from a rejected join.
	draft := *r
	bindings := make(map[string]mappedJoinValue)
	var outputs []string
	seenHead := make(map[string]bool)
	seenQuery := make(map[string]bool)
	for i, arg := range request.Query.Terms {
		if head, literal := rule.Head.Terms[i].(values.GroundTerm); literal {
			if !boundAction || i != 1 || head != action {
				return "", false
			}
			continue
		}
		head, ok := rule.Head.Terms[i].(values.Variable)
		if !ok || head.Type != "" || seenHead[head.Name] {
			return "", false
		}
		seenHead[head.Name] = true
		switch arg := arg.(type) {
		case values.GroundTerm:
			bindings[head.Name] = draft.joinParameter(arg, fmt.Sprintf("query:%d", i))
		case values.Variable:
			if request.Mode != Bindings || arg.Type != "" || seenQuery[arg.Name] {
				return "", false
			}
			draft.output.Bindings = append(draft.output.Bindings, arg.Name)
			outputs = append(outputs, head.Name)
			seenQuery[arg.Name] = true
		default:
			return "", false
		}
	}

	var inputs, tests []string
	membership := request.Mode == Check
	usesMapping := false
	for i, goal := range rule.Body {
		if goal.Comparison != "" {
			return "", false
		}
		target := byRelation[engine.Of(goal.Atom)]
		if target == nil || target.Recursive || len(target.Facts) != 0 {
			return "", false
		}
		alias := fmt.Sprintf("g%d", i)
		var input mappedJoinInput
		switch {
		case len(target.Rules) != 0 && !goal.Negated && len(target.Sources)+len(target.Context) == 0:
			input = draft.scanJoinAlternatives(target, byRelation, alias, membership)
			usesMapping = true
		case len(target.Rules) == 0 && len(target.Sources) == 1 && len(target.Context) == 0:
			input = scanMappedJoin(target.Sources[0], alias, membership || goal.Negated)
			usesMapping = usesMapping || !goal.Negated
		case len(target.Rules)+len(target.Sources) == 0 && len(target.Context) != 0:
			input = draft.scanContextJoin(target.Relation, alias)
		}
		if input.sql == "" {
			return "", false
		}
		conditions, ok := draft.matchJoinArguments(goal.Atom.Terms, input, bindings, !goal.Negated)
		if !ok {
			return "", false
		}
		if goal.Negated {
			tests = append(tests, "NOT EXISTS (SELECT 1 FROM "+input.sql+where(conditions)+")")
		} else {
			inputs = append(inputs, input.sql)
			tests = append(tests, conditions...)
		}
	}
	if !usesMapping {
		return "", false
	}
	from := " FROM " + strings.Join(inputs, " CROSS JOIN ") + where(tests)
	if membership {
		r.output = draft.output
		return "SELECT EXISTS (SELECT 1" + from + ") AS result", true
	}
	selections := make([]string, 0, len(outputs))
	for i, name := range outputs {
		value, found := bindings[name]
		if !found {
			return "", false
		}
		selections = append(selections, fmt.Sprintf("%s AS t%d_tag, %s AS t%d_value", literal(value.tag), i, joinText(value), i))
	}
	if len(selections) == 0 {
		selections = append(selections, "1 AS unit")
	}
	r.output = draft.output
	return "SELECT " + strings.Join(selections, ", ") + from, true
}

// matchJoinArguments adds native filters and binds values from a positive call.
func (r *renderer) matchJoinArguments(terms []values.Term, input mappedJoinInput, bindings map[string]mappedJoinValue, mayBind bool) ([]string, bool) {
	if len(input.values) != len(terms) {
		return nil, false
	}
	tests := slices.Clone(input.tests)
	for index, term := range terms {
		value := input.values[index]
		var other mappedJoinValue
		switch term := term.(type) {
		case values.GroundTerm:
			other = r.joinParameter(term, "program")
		case values.Variable:
			if term.Type != "" {
				return nil, false
			}
			var bound bool
			other, bound = bindings[term.Name]
			if !bound && mayBind {
				bindings[term.Name] = value
				continue
			}
		}
		if value.tag != other.tag {
			return nil, false
		}
		tests = append(tests, joinNativeEquality(value, other))
	}
	return tests, true
}

// scanJoinAlternatives retains each proof of a helper whose rules each read
// one mapped source. It requires every arm to emit a compatible native layout.
func (r *renderer) scanJoinAlternatives(definition *engine.Definition, byRelation map[engine.Relation]*engine.Definition, alias string, membership bool) mappedJoinInput {
	var branches []string
	var layout []mappedJoinValue
	for _, rule := range definition.Rules {
		if len(rule.Body) != 1 {
			return mappedJoinInput{}
		}
		goal := rule.Body[0]
		target := byRelation[engine.Of(goal.Atom)]
		if goal.Negated || goal.Comparison != "" || target == nil || target.Recursive ||
			len(target.Sources) != 1 || len(target.Rules)+len(target.Facts)+len(target.Context) != 0 {
			return mappedJoinInput{}
		}
		input := scanMappedJoin(target.Sources[0], "arm", membership)
		if input.sql == "" {
			return mappedJoinInput{}
		}
		bindings := make(map[string]mappedJoinValue)
		conditions, ok := r.matchJoinArguments(goal.Atom.Terms, input, bindings, true)
		if !ok {
			return mappedJoinInput{}
		}
		var projection []string
		var output []mappedJoinValue
		for i, term := range rule.Head.Terms {
			variable, ok := term.(values.Variable)
			value, bound := bindings[variable.Name]
			if !ok || variable.Type != "" || !bound {
				return mappedJoinInput{}
			}
			if layout != nil && (value.tag != layout[i].tag || value.physical != layout[i].physical) {
				return mappedJoinInput{}
			}
			column := fmt.Sprintf("c%d", i)
			projection = append(projection, value.sql+" AS "+column)
			output = append(output, mappedJoinValue{value.tag, alias + "." + column, value.physical})
		}
		if layout == nil {
			layout = output
		}
		branches = append(branches, "SELECT "+strings.Join(projection, ", ")+" FROM "+input.sql+where(conditions))
	}
	if len(layout) == 0 {
		return mappedJoinInput{}
	}
	return mappedJoinInput{"(" + strings.Join(branches, " UNION ALL ") + ") AS " + alias, layout, nil}
}

// scanMappedJoin rejects nulls and removes storage duplicates before binding
// while leaving the underlying relation visible for a membership probe.
func scanMappedJoin(source language.Source, alias string, membership bool) mappedJoinInput {
	if len(source.Columns) == 0 {
		return mappedJoinInput{}
	}
	var columns, nonnull, tests []string
	seen := make(map[string]bool)
	var tuples []mappedJoinValue
	for _, column := range source.Columns {
		if column.Literal != nil {
			return mappedJoinInput{}
		}
		quoted := Quote(column.Name)
		sql := alias + "." + quoted
		physical := language.PhysicalType(column.Physical)
		tuples = append(tuples, mappedJoinValue{column.Tag, sql, physical})
		if !seen[quoted] {
			seen[quoted] = true
			projection := quoted
			if physical == "text" {
				projection += ` COLLATE "C" AS ` + quoted
			}
			columns = append(columns, projection)
			nonnull = append(nonnull, quoted+" IS NOT NULL")
			tests = append(tests, sql+" IS NOT NULL")
		}
	}
	table := RelationName(source.Schema, source.Table)
	if membership {
		if filter := RenderWhere(source.Where, alias); filter != "" {
			tests = append(tests, filter)
		}
		return mappedJoinInput{table + " AS " + alias, tuples, tests}
	}
	if filter := RenderWhere(source.Where, ""); filter != "" {
		nonnull = append(nonnull, filter)
	}
	return mappedJoinInput{
		"(SELECT DISTINCT " + strings.Join(columns, ", ") + " FROM " + table + where(nonnull) + ") AS " + alias,
		tuples, nil,
	}
}

// scanContextJoin keeps input positions and canonical text values from the
// original request so subsequent cache hits can rebind their own context.
func (r *renderer) scanContextJoin(relation engine.Relation, alias string) mappedJoinInput {
	var tuples []mappedJoinValue
	var rows []string
	if relation.Arity == 0 {
		return mappedJoinInput{}
	}
	for factIndex, fact := range r.request.Context {
		if fact.Name != relation.Name || len(fact.Terms) != relation.Arity {
			continue
		}
		var slots []string
		for position, term := range fact.Terms {
			column := fmt.Sprintf("c%d", position)
			if len(rows) == 0 {
				tuples = append(tuples, mappedJoinValue{term.Tag(), alias + "." + column, "text"})
			} else if term.Tag() != tuples[position].tag {
				return mappedJoinInput{}
			}
			param := r.joinParameter(term, fmt.Sprintf("context:%d:%d", factIndex, position))
			slots = append(slots, param.sql+" AS "+column)
		}
		rows = append(rows, "SELECT "+strings.Join(slots, ", "))
	}
	if len(rows) == 0 {
		return mappedJoinInput{}
	}
	return mappedJoinInput{"(" + strings.Join(rows, " UNION ") + ") AS " + alias, tuples, nil}
}

// joinParameter records the logical origin before using a native SQL cast.
func (r *renderer) joinParameter(term values.GroundTerm, origin string) mappedJoinValue {
	return mappedJoinValue{tag: term.Tag(), sql: r.groundValue(term, origin)}
}

// joinNativeEquality preserves exact typed equality even when identities use
// UUID storage or integer values have different PostgreSQL widths.
func joinNativeEquality(left, right mappedJoinValue) string {
	if left.physical != "" && right.physical == "" {
		switch left.physical {
		case "uuid":
			return left.sql + " = CASE WHEN " + right.sql + ` COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN ` + right.sql + "::uuid END"
		case "integer", "bigint":
			return left.sql + " = " + right.sql + "::bigint"
		case "boolean":
			return left.sql + " = " + right.sql + "::boolean"
		}
	}
	if left.physical == right.physical && left.physical != "" && left.physical != "text" {
		return left.sql + " = " + right.sql
	}
	return joinText(left) + " = " + joinText(right)
}

// joinText uses binary equality for Verdict identities and string constants.
func joinText(value mappedJoinValue) string {
	if value.physical != "" && value.physical != "text" {
		return value.sql + `::text COLLATE "C"`
	}
	return value.sql + ` COLLATE "C"`
}
