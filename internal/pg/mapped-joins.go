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
	tag       string
	sql       string
	physical  string
	parameter string
	input     string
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
		request.Outer != nil || request.Projection != nil {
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
	draft.scanAliases = make(map[string]bool)
	bindings := make(map[string]mappedJoinValue)
	var outputs []string
	seenHead := make(map[string]bool)
	seenQuery := make(map[string]bool)
	for i, arg := range request.Query.Terms {
		if head, literal := rule.Head.Terms[i].(values.GroundTerm); literal {
			if !boundAction || i != 1 || slices.Contains(request.Parameterized, i) || head != action {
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
			term := draft.queryGround(i, arg)
			bindings[head.Name] = mappedJoinValue{tag: arg.Tag(), sql: term.value, parameter: term.parameter}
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
	var mapped []mappedCall
	notes := ruleSteps(rule.Provenance, rule.Head.Terms, nil)
	nonnull := make(map[string]bool)
	skipDistinct := r.membership() || request.distinctBindings()
	usesMapping := false
	for _, goal := range rule.Body {
		if goal.Comparison != "" {
			return "", false
		}
		target := byRelation[engine.Of(goal.Atom)]
		if target == nil || target.Recursive || len(target.Facts) != 0 {
			return "", false
		}
		alias := draft.scanAlias(target.Relation.Name)
		var input mappedJoinInput
		switch {
		case len(target.Rules) != 0 && request.Mode != Check && !goal.Negated && len(target.Sources)+len(target.Context) == 0:
			input = draft.scanJoinAlternatives(target, byRelation, alias, skipDistinct)
			usesMapping = true
		case len(target.Rules) == 0 && len(target.Sources) == 1 && len(target.Context) == 0:
			source := target.Sources[0]
			notes = append(notes, declarationSteps(source.Provenance)...)
			if skipDistinct && !goal.Negated {
				call := mappedCall{source: source, terms: goal.Atom.Terms}
				if redundantMappedCall(mapped, call) {
					continue
				}
				mapped = append(mapped, call)
			}
			input = draft.scanMappedJoin(source, alias, skipDistinct || goal.Negated)
			usesMapping = usesMapping || !goal.Negated
		case len(target.Rules)+len(target.Sources) == 0 && len(target.Context) != 0:
			input = draft.scanContextJoin(target, alias, skipDistinct || goal.Negated)
			for _, context := range target.Context {
				notes = append(notes, declarationSteps(context.Provenance)...)
			}
		}
		if input.sql == "" {
			return "", false
		}
		joinNonnull := nonnull
		if goal.Negated {
			joinNonnull = make(map[string]bool)
		}
		var on []string
		conditions, ok := draft.matchJoinArguments(goal.Atom.Terms, input, bindings, !goal.Negated, joinNonnull, alias, &on)
		if !ok {
			return "", false
		}
		if goal.Negated {
			tests = append(tests, "NOT EXISTS (SELECT 1 FROM "+input.sql+where(withoutNonNullGuards(conditions, joinNonnull))+")")
		} else {
			inputs = appendJoin(inputs, input.sql, on)
			tests = append(tests, conditions...)
		}
	}
	if !usesMapping {
		return "", false
	}
	from := " FROM " + strings.Join(inputs, "") + where(withoutNonNullGuards(tests, nonnull))
	if r.membership() {
		r.output = draft.output
		return annotateSteps("SELECT EXISTS (SELECT 1"+from+") AS result", "", notes), true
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
	return annotateSteps(r.bindingsSQL(selections, from), "", notes), true
}

// matchJoinArguments adds native filters and binds values from a positive call.
func (r *renderer) matchJoinArguments(terms []values.Term, input mappedJoinInput, bindings map[string]mappedJoinValue, mayBind bool, nonnull map[string]bool, alias string, on *[]string) ([]string, bool) {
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
				value.input = alias
				bindings[term.Name] = value
				continue
			}
		}
		if value.tag != other.tag {
			return nil, false
		}
		nonnull[value.sql], nonnull[other.sql] = true, true
		test := r.joinNativeEquality(value, other)
		if on != nil && mayBind && other.input != "" && other.input != alias {
			*on = append(*on, test)
		} else {
			tests = append(tests, test)
		}
	}
	return tests, true
}

// scanJoinAlternatives retains each proof of a helper whose clauses each read
// one mapped source. It requires every arm to emit a compatible native layout.
func (r *renderer) scanJoinAlternatives(definition *engine.Definition, byRelation map[engine.Relation]*engine.Definition, alias string, skipDistinct bool) mappedJoinInput {
	var branches []string
	var layout []mappedJoinValue
	for _, clause := range definition.Clauses {
		if len(clause.Joins) != 1 || len(clause.Tests) != 0 || len(clause.Equalities) != 0 {
			return mappedJoinInput{}
		}
		join := clause.Joins[0]
		target := byRelation[join.Relation]
		if target == nil || target.Recursive ||
			len(target.Sources) != 1 || len(target.Rules)+len(target.Facts)+len(target.Context) != 0 {
			return mappedJoinInput{}
		}
		armAlias := r.scanAlias(target.Sources[0].Table)
		input := r.scanMappedJoin(target.Sources[0], armAlias, skipDistinct)
		if input.sql == "" {
			return mappedJoinInput{}
		}
		bindings := make(map[string]mappedJoinValue)
		nonnull := make(map[string]bool)
		conditions, ok := r.matchJoinArguments(join.Terms, input, bindings, true, nonnull, armAlias, nil)
		if !ok {
			return mappedJoinInput{}
		}
		// Keep the filtered column in the distinct source tuple until projection.
		for _, filter := range clause.LiteralFilters {
			variable, ok := filter.Term.(values.Variable)
			value, bound := bindings[variable.Name]
			if !ok || !bound || value.tag != filter.Values[0].Tag() {
				return mappedJoinInput{}
			}
			term := physicalTerm(literal(value.tag), value.sql, value.physical)
			conditions = append(conditions, r.literalFilter(term, filter.Values))
			nonnull[value.sql] = true
		}
		var projection []string
		var output []mappedJoinValue
		for i, term := range clause.Head.Terms {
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
			output = append(output, mappedJoinValue{tag: value.tag, sql: alias + "." + column, physical: value.physical})
		}
		if layout == nil {
			layout = output
		}
		branch := "SELECT " + strings.Join(projection, ", ") + " FROM " + input.sql + where(withoutNonNullGuards(conditions, nonnull))
		if len(definition.Clauses) > 1 || len(clause.LiteralFilters) != 0 {
			branch = annotateSteps(branch, "", clauseSteps(clause))
		}
		branches = append(branches, branch)
	}
	if len(layout) == 0 {
		return mappedJoinInput{}
	}
	return mappedJoinInput{"(" + strings.Join(branches, " UNION ALL ") + ") AS " + alias, layout, nil}
}

// scanMappedJoin rejects nulls and removes storage duplicates before binding
// while leaving the underlying relation visible for a membership probe.
func (r *renderer) scanMappedJoin(source language.Source, alias string, skipDistinct bool) mappedJoinInput {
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
		tuples = append(tuples, mappedJoinValue{tag: column.Tag, sql: sql, physical: physical})
		if !seen[quoted] {
			seen[quoted] = true
			projection := quoted
			if physical == "text" {
				projection += ` COLLATE "C" AS ` + quoted
			}
			columns = append(columns, projection)
			if !rejectsNull(source.Where, column.Name) {
				nonnull = append(nonnull, quoted+" IS NOT NULL")
				tests = append(tests, sql+" IS NOT NULL")
			}
		}
	}
	table := RelationName(source.Schema, source.Table)
	if skipDistinct {
		if filter := renderWhere(source.Where, alias, r.request.DefensiveCollation, true); filter != "" {
			tests = append(tests, filter)
		}
		return mappedJoinInput{table + " AS " + alias, tuples, tests}
	}
	if filter := renderWhere(source.Where, "", r.request.DefensiveCollation, true); filter != "" {
		nonnull = append(nonnull, filter)
	}
	return mappedJoinInput{
		"(SELECT DISTINCT " + strings.Join(columns, ", ") + " FROM " + table + where(nonnull) + ") AS " + alias,
		tuples, nil,
	}
}

// scanContextJoin retains the native layout for a fixed declaration.
func (r *renderer) scanContextJoin(definition *engine.Definition, alias string, skipDistinct bool) mappedJoinInput {
	layout := r.contextStorage(definition)
	if len(layout) == 0 {
		return mappedJoinInput{}
	}
	for _, column := range layout {
		if column.tag == "" {
			return mappedJoinInput{}
		}
	}
	input, terms, tests := r.contextScan(definition, "incoming")
	projections := make([]string, len(terms))
	tuples := make([]mappedJoinValue, len(terms))
	for i, term := range terms {
		column := fmt.Sprintf("c%d", i)
		projections[i] = term.native + " AS " + column
		tuples[i] = mappedJoinValue{tag: layout[i].tag, sql: alias + "." + column, physical: term.physical}
	}
	sql := "(" + selectPrefix(!skipDistinct) + strings.Join(projections, ", ") + " FROM " + input + where(tests) + ") AS " + alias
	return mappedJoinInput{sql, tuples, nil}
}

// joinParameter records the logical origin before using a native SQL cast.
func (r *renderer) joinParameter(term values.GroundTerm, origin string) mappedJoinValue {
	return mappedJoinValue{tag: term.Tag(), sql: r.groundValue(term, origin)}
}

// joinNativeEquality preserves exact typed equality even when identities use
// UUID storage or integer values have different PostgreSQL widths.
func (r *renderer) joinNativeEquality(left, right mappedJoinValue) string {
	if timestampStorage(left.physical) || timestampStorage(right.physical) {
		operand := func(value mappedJoinValue) termSQL {
			// Context slots and parameters carry integer values as text.
			physical := value.physical
			if physical == "" || physical == "text" {
				physical = "bigint"
			}
			return physicalTerm(literal(value.tag), value.sql, physical)
		}
		return r.scalarEquality(operand(left), operand(right))
	}
	if left.physical != "" && right.physical == "" {
		switch left.physical {
		case "uuid":
			return left.sql + " = " + (termSQL{value: right.sql, parameter: right.parameter}).nativeBound("uuid")
		case "integer", "bigint":
			return left.sql + " = " + right.sql + "::bigint"
		case "boolean":
			return left.sql + " = " + right.sql + "::boolean"
		}
	}
	if left.physical == right.physical && left.physical != "" && left.physical != "text" {
		return left.sql + " = " + right.sql
	}
	a := termSQL{value: joinText(left), rawText: left.physical == "text"}
	b := termSQL{value: joinText(right), rawText: right.physical == "text", constant: right.physical == "" && right.parameter == ""}
	return r.scalarEquality(a, b)
}

// joinText uses binary equality for Verdict identities and string constants.
func joinText(value mappedJoinValue) string {
	if timestampStorage(value.physical) {
		return physicalTerm(literal(value.tag), value.sql, value.physical).value
	}
	if value.physical != "" && value.physical != "text" {
		return value.sql + `::text COLLATE "C"`
	}
	return value.sql + ` COLLATE "C"`
}

type mappedCall struct {
	source  language.Source
	terms   []values.Term
	demands []engine.Demand
}

// One retained row can witness both calls when it satisfies every restriction
// on the second and supplies the same bindings. A shared column alone says
// nothing about uniqueness, and removing a scan would change bag multiplicity.
func redundantMappedCall(previous []mappedCall, call mappedCall) bool {
	return slices.ContainsFunc(previous, func(prior mappedCall) bool {
		if prior.source.Schema != call.source.Schema || prior.source.Table != call.source.Table ||
			call.source.Where != nil && RenderWhere(prior.source.Where, "", true) != RenderWhere(call.source.Where, "", true) {
			return false
		}
		shared := false
		for i, col := range call.source.Columns {
			v, variable := call.terms[i].(values.Variable)
			wildcard := variable && strings.HasPrefix(v.Name, "#") && (v.Type == "" || language.Tag(v.Type) == col.Tag)
			found := false
			for j, other := range prior.source.Columns {
				if col.Name != other.Name || col.Tag != other.Tag || col.Physical != other.Physical ||
					col.Literal != nil && (other.Literal == nil || *col.Literal != *other.Literal) ||
					!demandImplies(prior.demand(j), call.demand(i)) {
					continue
				}
				if wildcard || call.terms[i] == prior.terms[j] {
					shared = shared || !wildcard
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return shared
	})
}

func (call mappedCall) demand(position int) engine.Demand {
	if position < len(call.demands) {
		return call.demands[position]
	}
	return engine.Demand{}
}

func demandImplies(prior, other engine.Demand) bool {
	return (other.Query == 0 || prior.Query == other.Query) &&
		(other.Runtime == "" || prior.Runtime == other.Runtime) &&
		(len(other.Literals) == 0 || literalsWithin(prior.Literals, other.Literals))
}
