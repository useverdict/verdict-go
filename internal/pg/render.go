// Package pg lowers typed relation plans into executable PostgreSQL statements.
package pg

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Mode selects the statement's result layout.
type Mode uint8

const (
	Check Mode = iota
	Bindings
	Proof
)

// Request supplies query inputs and result requirements for one statement.
type Request struct {
	Query      values.Atom
	Context    []values.Fact
	Runtime    map[string]values.GroundTerm
	Mode       Mode
	Distinct   bool
	Limit      int
	Candidates []values.GroundTerm
	Start      int
	Fragment   bool
	Outer      *OuterColumn
	Projection *TypedColumn
}

// Statement contains SQL, positional parameters, and their sources.
type Statement struct {
	SQL                  string
	Parameters           []any
	Origins              []string
	Bindings             []string
	ComparisonValidation bool
	StaticFalse          bool
	NativeProjection     bool
	ProofPath            *ProofPath
}

type termSQL struct {
	tag   string
	value string
}

// TypedColumn describes a native position in the logical query.
type TypedColumn struct {
	Position int
	Tag      string
	Physical string
}

// OuterColumn captures the SQL reference and type of a correlated input.
type OuterColumn struct {
	Reference string
	TypedColumn
}

type renderer struct {
	plan             *engine.Plan
	candidateName    string
	outerName        string
	outerSources     map[engine.Relation]int
	groundSources    map[engine.Relation]map[int]int
	groundBinds      map[int]termSQL
	nativePositions  map[engine.Relation]int
	request          Request
	output           Statement
	names            map[engine.Relation]string
	walk             engine.GrantWalk
	proof            bool
	proofDomain      *proofDomain
	comparisonGuards []string
	err              error
}

func render(plan *engine.Plan, request Request, maxParameters, maxSQLBytes int) (Statement, error) {
	return renderRequest(plan, request, maxParameters, maxSQLBytes, true)
}

func renderRequest(plan *engine.Plan, request Request, maxParameters, maxSQLBytes int, scopeProof bool) (Statement, error) {
	r := renderer{plan: plan, request: request, names: make(map[engine.Relation]string), proof: request.Mode == Proof}
	reserved := plan.MappedNames()
	r.candidateName = allocateName(reserved, "filter_candidates")
	r.outerName = allocateName(reserved, "verdict_outer")
	root := engine.Of(request.Query)
	definitions := plan.Reachable(root)
	if scopeProof && r.proof {
		pathRenderer := r
		if query, ok := pathRenderer.mappedProofPath(definitions, root); ok {
			if pathRenderer.err != nil {
				return Statement{}, pathRenderer.err
			}
			if statement, err := pathRenderer.finish(query, maxParameters, maxSQLBytes); err == nil {
				return statement, nil
			}
		}
	}
	if query, ok := r.mappedForwarding(definitions, root); ok {
		return r.finish(query, maxParameters, maxSQLBytes)
	}
	if query, ok := r.mappedReachability(definitions, root); ok {
		return r.finish(query, maxParameters, maxSQLBytes)
	}
	if request.Outer != nil {
		r.outerSources = engine.CorrelatedSourcePositions(root, request.Outer.Position, definitions)
	}
	if request.Mode != Proof && engine.DemandSafe(definitions) {
		if action, ok := plan.BoundAction(request.Query); ok && !request.Fragment {
			definitions = plan.SelectAction(definitions, root, action)
			if actor, ground := request.Query.Terms[0].(values.GroundTerm); root.Name == "authorize" && ground {
				if walk, eligible := plan.CandidateReachability(definitions, actor, action.Text(), request.Candidates); eligible {
					r.walk = walk
				}
			}
		}
		r.groundSources = make(map[engine.Relation]map[int]int)
		r.groundBinds = make(map[int]termSQL)
		for position, term := range request.Query.Terms {
			if _, ground := term.(values.GroundTerm); !ground {
				continue
			}
			for relation, column := range engine.CorrelatedSourcePositions(root, position, definitions) {
				if r.groundSources[relation] == nil {
					r.groundSources[relation] = make(map[int]int)
				}
				r.groundSources[relation][column] = position
			}
		}
	}
	if query, ok := r.mappedJoins(definitions, root); ok {
		return r.finish(query, maxParameters, maxSQLBytes)
	}
	if projection := request.Projection; projection != nil && projection.Physical != "text" {
		r.nativePositions = plan.NativeProjectionPositions(root, projection.Position, projection.Tag, projection.Physical)
		r.output.NativeProjection = r.nativePositions != nil
	}
	for i, definition := range definitions {
		r.names[definition.Relation] = allocateName(reserved, fmt.Sprintf("r%d", i))
	}
	var ctes []string
	if scopeProof {
		ctes = r.prepareProofDomain(definitions, root, reserved)
	}
	if request.Outer != nil {
		ctes = append(ctes, r.outerName+"(value) AS (SELECT "+request.Outer.Reference+")")
	}
	if len(request.Candidates) > 0 {
		ctes = append(ctes, r.candidateRelation())
	}
	for _, definition := range definitions {
		if definition.Relation == r.walk.Path {
			ctes = append(ctes, r.candidateWalk(definition))
		} else {
			ctes = append(ctes, r.definition(definition))
		}
	}
	query := r.query(root)
	if len(r.comparisonGuards) != 0 {
		if request.Fragment {
			return Statement{}, &engine.Error{Category: "unsupported-evaluation", Code: "unsupported-subquery-comparison", Message: "SQL fragments cannot evaluate dynamic identity ordering"}
		}
		query = r.guardComparisons(query)
		r.output.ComparisonValidation = true
	}
	if r.err != nil {
		return Statement{}, r.err
	}
	if (request.Mode == Check || request.Fragment) && len(r.comparisonGuards) == 0 && engine.Impossible(definitions, root, request.Context) {
		return Statement{SQL: "SELECT FALSE AS result", StaticFalse: true}, nil
	}
	if len(ctes) > 0 {
		query = "WITH RECURSIVE " + strings.Join(ctes, ",\n") + "\n" + query
	}
	statement, err := r.finish(query, maxParameters, maxSQLBytes)
	if err != nil && r.proofDomain != nil {
		return renderRequest(plan, request, maxParameters, maxSQLBytes, false)
	}
	return statement, err
}

// finish applies statement-wide capability limits to every rendering path.
func (r *renderer) finish(query string, maxParameters, maxSQLBytes int) (Statement, error) {
	if len(r.output.Parameters) > maxParameters || len(r.output.Parameters) > 0 && r.request.Start+len(r.output.Parameters)-1 > 65535 {
		return Statement{}, engine.Invalid("parameter-limit-exceeded", "PostgreSQL statement exceeds %d parameters", maxParameters)
	}
	if len(query) > maxSQLBytes {
		return Statement{}, engine.Invalid("sql-length-limit-exceeded", "PostgreSQL statement exceeds %d bytes", maxSQLBytes)
	}
	r.output.SQL = query
	return r.output, nil
}

func (r *renderer) definition(definition *engine.Definition) string {
	name := r.names[definition.Relation]
	var seeds, steps []string
	for _, source := range definition.Sources {
		seeds = append(seeds, r.source(definition.Relation, source))
	}
	for _, fact := range definition.Facts {
		seeds = append(seeds, r.fact(fact, "program"))
	}
	if len(definition.Context) != 0 {
		for i, fact := range r.request.Context {
			if fact.Name == definition.Name && len(fact.Terms) == definition.Arity {
				seeds = append(seeds, r.fact(fact, fmt.Sprintf("context:%d", i)))
			}
		}
	}
	if len(seeds) > 1 {
		seeds = []string{"(" + strings.Join(seeds, "\nUNION\n") + ")"}
	}
	for _, clause := range definition.Clauses {
		if clause.Recursive {
			steps = append(steps, r.rule(clause))
		} else {
			seeds = append(seeds, r.rule(clause))
		}
	}
	if len(seeds) == 0 {
		seeds = append(seeds, r.empty(definition.Arity))
	}
	body := strings.Join(seeds, "\nUNION ALL\n")
	if len(steps) != 0 {
		body = "(" + body + ")\nUNION\nSELECT step.* FROM " + name + " AS recursive_row CROSS JOIN LATERAL (" +
			strings.Join(steps, "\nUNION ALL\n") + ") AS step"
	}
	columns := columns(definition.Arity)
	if _, native := r.nativePositions[definition.Relation]; native {
		columns = append(columns, "verdict_native")
	}
	if r.proof {
		columns = append(columns, "witness", "ancestry")
	}
	return fmt.Sprintf("%s(%s) AS (\n%s\n)", name, strings.Join(columns, ", "), body)
}

func (r *renderer) source(relation engine.Relation, source language.Source) string {
	var terms []termSQL
	var tests []string
	position, correlated := r.outerSources[relation]
	for i, column := range source.Columns {
		identifier := Quote(column.Name)
		value := identifier + "::text COLLATE \"C\""
		if column.Physical == "boolean" || column.Physical == "bool" {
			value = "CASE WHEN " + identifier + " THEN 'true'::text ELSE 'false'::text END"
		}
		terms = append(terms, termSQL{literal(column.Tag), value})
		tests = append(tests, identifier+" IS NOT NULL")
		if correlated && i == position && column.Tag == r.request.Outer.Tag &&
			language.PhysicalType(column.Physical) == r.request.Outer.Physical {
			native := identifier
			if column.Physical == "text" {
				native += ` COLLATE "C"`
			}
			tests = append(tests, native+" = (SELECT value FROM "+r.outerName+")")
		}
		if position, grounded := r.groundSources[relation][i]; grounded {
			physical := language.PhysicalType(column.Physical)
			if term := r.request.Query.Terms[position].(values.GroundTerm); term.Tag() == column.Tag &&
				(physical == "uuid" || physical == "bigint" || physical == "integer") {
				query := r.queryGround(position, term)
				tests = append(tests, identifier+" = "+nativeBound(query.value, physical))
			}
		}
		if column.Literal != nil {
			comparison := ""
			if r.request.Fragment {
				comparison = literal(column.Literal.Text())
			} else {
				comparison = r.parameter(column.Literal.Text(), "program")
			}
			tests = append(tests, value+" = "+comparison)
		}
	}
	if r.proofDomain != nil {
		tests = append(tests, r.proofDomain.sourceTests(source)...)
	}
	projection := r.selectTerms(source.Predicate, terms, nil, "", nil, -1)
	if position, native := r.nativePositions[relation]; native {
		projection += ", " + Quote(source.Columns[position].Name)
	}
	return "SELECT DISTINCT " + projection +
		" FROM " + RelationName(source.Schema, source.Table) + where(tests)
}

func (r *renderer) fact(fact values.Fact, origin string) string {
	terms := make([]termSQL, len(fact.Terms))
	for i, term := range fact.Terms {
		terms[i] = r.ground(term, fmt.Sprintf("%s:%d", origin, i))
	}
	return "SELECT " + r.selectTerms(fact.Name, terms, nil, "", nil, -1)
}

func (r *renderer) rule(clause engine.Clause) string {
	bound := make(map[string]termSQL)
	var from, tests, witness []string
	ancestry := ""
	for _, join := range clause.Joins {
		alias := fmt.Sprintf("g%d", join.Index)
		if join.Self {
			alias = "recursive_row"
			if r.proof {
				ancestry = alias + ".ancestry"
			}
		} else {
			from = append(from, r.names[join.Relation]+" AS "+alias)
		}
		tests = append(tests, r.conditions(join.Terms, alias, bound, true, "program")...)
		if r.proof {
			witness = append(witness, alias+".witness")
		}
	}
	for _, equality := range clause.Equalities {
		bound[equality.Name] = r.expression(equality.Term, bound, "program")
	}
	if demand := r.bindHeadDemand(clause, bound); demand != "" {
		from = append(from, demand)
	}
	positiveTests := slices.Clone(tests)
	var ordered []string
	for _, check := range clause.Tests {
		goal := check.Goal
		if goal.Comparison != "" {
			test, invalid := r.comparison(goal, bound)
			if invalid != "" && (!r.request.Fragment || r.plan.MayCompareIdentity(clause, goal.Left, goal.Right)) {
				ordered = append(ordered, invalid)
			}
			tests = append(tests, test)
		} else if goal.Negated {
			alias := fmt.Sprintf("neg%d", check.Index)
			tests = append(tests, "NOT EXISTS (SELECT 1 FROM "+r.names[engine.Of(goal.Atom)]+" AS "+alias+
				where(r.conditions(goal.Atom.Terms, alias, maps.Clone(bound), true, "program"))+")")
		}
	}
	head := make([]termSQL, len(clause.Head.Terms))
	for i, term := range clause.Head.Terms {
		head[i] = r.expression(term, bound, "program")
		if variable, ok := term.(values.Variable); ok && variable.Type != "" {
			tests = append(tests, head[i].tag+" = "+literal(language.Tag(variable.Type)))
		}
	}
	if len(ordered) != 0 {
		guardFrom := slices.Clone(from)
		if clause.Recursive {
			guardFrom = append(guardFrom, r.names[engine.Of(clause.Head)]+" AS recursive_row")
		}
		input := ""
		if len(guardFrom) != 0 {
			input = " FROM " + strings.Join(guardFrom, " CROSS JOIN ")
		}
		r.comparisonGuards = append(r.comparisonGuards, "EXISTS (SELECT 1"+input+where(append(positiveTests, "("+strings.Join(ordered, " OR ")+")"))+")")
	}
	if ancestry != "" {
		tests = append(tests, "NOT ("+ancestry+" @> "+ancestryEntry(head)+")")
	}
	sql := "SELECT " + r.selectTerms(clause.Head.Name, head, witness, ancestry, bound, clause.Index)
	if position, native := r.nativePositions[engine.Of(clause.Head)]; native {
		variable := clause.Head.Terms[position].(values.Variable)
		for _, join := range clause.Joins {
			index, projected := r.nativePositions[join.Relation]
			if projected {
				input, ok := join.Terms[index].(values.Variable)
				if ok && input.Name == variable.Name {
					sql += fmt.Sprintf(", g%d.verdict_native", join.Index)
					break
				}
			}
		}
	}
	if len(from) != 0 {
		sql += " FROM " + strings.Join(from, " CROSS JOIN ")
	}
	return sql + where(tests)
}

func (r *renderer) bindHeadDemand(clause engine.Clause, bound map[string]termSQL) string {
	demand := ""
	for _, i := range clause.DemandPositions(engine.Of(r.request.Query)) {
		variable := clause.Head.Terms[i].(values.Variable)
		if bound[variable.Name].tag != "" {
			continue
		}
		input := r.request.Query.Terms[i]
		switch input := input.(type) {
		case values.GroundTerm, values.Runtime:
			bound[variable.Name] = r.expression(input, nil, fmt.Sprintf("query:%d", i))
		case values.Variable:
			if input.Name == "candidate" && len(r.request.Candidates) > 0 {
				bound[variable.Name] = termSQL{r.candidateName + ".tag", r.candidateName + ".value"}
				demand = r.candidateName
			} else if input.Name == "value" && r.request.Outer != nil {
				bound[variable.Name] = r.outerTerm()
				demand = r.outerName
			}
		}
	}
	return demand
}

func (r *renderer) candidateRelation() string {
	pairs := make([]string, len(r.request.Candidates))
	for i, candidate := range r.request.Candidates {
		value := r.ground(candidate, fmt.Sprintf("candidate:%d", i))
		pairs[i] = "(" + value.tag + ", " + value.value + ")"
	}
	return r.candidateName + "(tag, value) AS (VALUES " + strings.Join(pairs, ", ") + ")"
}

func (r *renderer) query(root engine.Relation) string {
	var selections, tests []string
	bound := make(map[string]termSQL)
	seen := make(map[string]bool)
	tests = append(tests, r.conditions(r.request.Query.Terms, "root", bound, true, "query")...)
	for _, term := range r.request.Query.Terms {
		variable, ok := term.(values.Variable)
		if !ok {
			continue
		}
		if r.request.Mode != Bindings {
			r.err = engine.Invalid("unbound-output", "%s requires a bound query", root.Name)
			continue
		}
		if !seen[variable.Name] {
			seen[variable.Name] = true
			i := len(r.output.Bindings)
			expression := bound[variable.Name]
			selections = append(selections, fmt.Sprintf("%s AS t%d_tag", expression.tag, i), fmt.Sprintf("%s AS t%d_value", expression.value, i))
			r.output.Bindings = append(r.output.Bindings, variable.Name)
		}
	}
	if len(r.request.Candidates) != 0 {
		projected := bound["candidate"]
		tests = append(tests, "EXISTS (SELECT 1 FROM "+r.candidateName+" WHERE "+
			equal(projected, termSQL{r.candidateName + ".tag", r.candidateName + ".value"})+")")
	}
	from := r.names[root]
	if from == "" {
		from = "(" + r.empty(root.Arity) + ")"
		names := columns(root.Arity)
		if r.proof {
			names = append(names, "witness", "ancestry")
		}
		from += " AS root(" + strings.Join(names, ", ") + ")"
	} else {
		from += " AS root"
	}
	if r.request.Outer != nil {
		tests = append(tests, r.outerName+".value IS NOT NULL", equal(bound["value"], r.outerTerm()))
		return "SELECT 1 FROM " + from + " CROSS JOIN " + r.outerName + where(tests)
	}
	source := " FROM " + from + where(tests)
	if r.output.NativeProjection {
		return "SELECT DISTINCT root.verdict_native AS value" + source
	}
	switch r.request.Mode {
	case Check:
		return "SELECT EXISTS (SELECT 1" + source + ") AS result"
	case Proof:
		return "SELECT root.witness::text AS proof_steps" + source + " LIMIT 1"
	default:
		prefix := "SELECT "
		if len(selections) == 0 {
			selections = []string{"1 AS unit"}
		}
		if r.request.Distinct || r.request.Limit > 0 {
			prefix += "DISTINCT "
		}
		limit := ""
		if r.request.Limit > 0 {
			limit = fmt.Sprintf(" LIMIT %d", r.request.Limit)
		}
		return prefix + strings.Join(selections, ", ") + source + limit
	}
}

func (r *renderer) outerTerm() termSQL {
	column := r.outerName + ".value"
	value := column + "::text COLLATE \"C\""
	if r.request.Outer.Physical == "boolean" {
		value = "CASE " + column + " WHEN TRUE THEN 'true'::text WHEN FALSE THEN 'false'::text END"
	}
	return termSQL{literal(r.request.Outer.Tag), value}
}

func (r *renderer) conditions(terms []values.Term, alias string, bound map[string]termSQL, bind bool, origin string) []string {
	var tests []string
	for i, term := range terms {
		column := termSQL{fmt.Sprintf("%s.t%d_tag", alias, i), fmt.Sprintf("%s.t%d_value", alias, i)}
		variable, isVariable := term.(values.Variable)
		if isVariable {
			if variable.Type != "" {
				tests = append(tests, column.tag+" = "+literal(language.Tag(variable.Type)))
			}
			if _, exists := bound[variable.Name]; !exists && bind {
				bound[variable.Name] = column
				continue
			}
		}
		var expression termSQL
		if ground, ok := term.(values.GroundTerm); origin == "query" && ok {
			expression = r.queryGround(i, ground)
		} else {
			expression = r.expression(term, bound, fmt.Sprintf("%s:%d", origin, i))
		}
		tests = append(tests, equal(column, expression))
	}
	return tests
}

// queryGround reuses a slot first emitted by a mapped scan.
func (r *renderer) queryGround(position int, term values.GroundTerm) termSQL {
	if existing, ok := r.groundBinds[position]; ok {
		return existing
	}
	value := r.ground(term, fmt.Sprintf("query:%d", position))
	if r.groundBinds != nil {
		r.groundBinds[position] = value
	}
	return value
}

// nativeBound preserves exact tagged equality for text-encoded request values.
func nativeBound(value, physical string) string {
	switch physical {
	case "uuid":
		return "CASE WHEN " + value + " ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN " + value + "::uuid END"
	case "integer":
		return "CASE WHEN " + value + "::bigint BETWEEN -2147483648 AND 2147483647 THEN " + value + "::integer END"
	default:
		return value + "::" + physical
	}
}

func (r *renderer) comparison(goal language.Goal, bound map[string]termSQL) (string, string) {
	left := r.expression(goal.Left, bound, "program")
	right := r.expression(goal.Right, bound, "program")
	switch goal.Comparison {
	case "=", "==":
		return negate(equal(left, right), goal.Negated), ""
	case "!=":
		return negate(equal(left, right), !goal.Negated), ""
	}
	// CASE protects the numeric conversion when either operand belongs to a
	// heterogeneous relation. String comparisons use deterministic text ordering.
	order := fmt.Sprintf("CASE WHEN %s = 'integer' AND %s = 'integer' THEN %s::bigint %s %s::bigint "+
		"WHEN %s = 'string' AND %s = 'string' THEN %s COLLATE \"C\" %s %s COLLATE \"C\" "+
		"WHEN %s = 'boolean' AND %s = 'boolean' THEN %s::boolean %s %s::boolean ELSE FALSE END",
		left.tag, right.tag, left.value, goal.Comparison, right.value,
		left.tag, right.tag, left.value, goal.Comparison, right.value,
		left.tag, right.tag, left.value, goal.Comparison, right.value)
	return negate(order, goal.Negated), "(" + left.tag + " LIKE 'identity:%' OR " + right.tag + " LIKE 'identity:%')"
}

func (r *renderer) guardComparisons(query string) string {
	selections := []string{"validation.invalid_identity_operand", "COALESCE(data.found, FALSE)"}
	switch r.request.Mode {
	case Check:
		selections = append(selections, "COALESCE(data.result, FALSE)")
	case Proof:
		selections = append(selections, "COALESCE(data.proof_steps, '')")
	default:
		if len(r.output.Bindings) == 0 {
			selections = append(selections, "COALESCE(data.unit, 0)")
		}
		for i := range r.output.Bindings {
			selections = append(selections, fmt.Sprintf("COALESCE(data.t%d_tag, '')", i), fmt.Sprintf("COALESCE(data.t%d_value, '')", i))
		}
	}
	return "SELECT " + strings.Join(selections, ", ") +
		" FROM (SELECT " + strings.Join(r.comparisonGuards, " OR ") + " AS invalid_identity_operand) AS validation" +
		" LEFT JOIN LATERAL (SELECT result.*, TRUE AS found FROM (" + query +
		") AS result) AS data ON NOT validation.invalid_identity_operand"
}

func (r *renderer) expression(term values.Term, bound map[string]termSQL, origin string) termSQL {
	switch t := term.(type) {
	case values.GroundTerm:
		return r.ground(t, origin)
	case values.Variable:
		if expression, exists := bound[t.Name]; exists {
			return expression
		}
		r.err = engine.Invalid("unbound-output", "unbound variable %q", t.Name)
	case values.Runtime:
		if value, exists := r.request.Runtime[string(t)]; exists {
			return r.ground(value, "runtime:"+string(t))
		}
		r.err = engine.Invalid("missing-runtime-bindings", "missing runtime binding %q", t)
	default:
		r.err = engine.Invalid("invalid-term", "invalid query term")
	}
	return termSQL{}
}

func (r *renderer) ground(value values.GroundTerm, origin string) termSQL {
	if err := value.Validate(); err != nil {
		r.err = engine.Invalid("invalid-term", "%v", err)
	}
	return termSQL{literal(value.Tag()), r.parameter(value.Text(), origin)}
}

func (r *renderer) parameter(value, origin string) string {
	r.output.Parameters = append(r.output.Parameters, value)
	r.output.Origins = append(r.output.Origins, origin)
	return "$" + strconv.Itoa(max(1, r.request.Start)+len(r.output.Parameters)-1) + "::text"
}

func (r *renderer) empty(arity int) string {
	list := make([]string, len(columns(arity)))
	for i := range list {
		list[i] = "NULL::text"
	}
	if r.proof {
		list = append(list, "NULL::jsonb", "NULL::jsonb")
	}
	return "SELECT " + strings.Join(list, ", ") + " WHERE FALSE"
}

func (r *renderer) selectTerms(name string, terms []termSQL, witness []string, ancestry string, bound map[string]termSQL, ruleIndex int) string {
	var list []string
	for _, term := range terms {
		list = append(list, term.tag, term.value)
	}
	if len(list) == 0 {
		list = []string{"'1'::text"}
	}
	if r.proof {
		var bindings []string
		for _, variable := range slices.Sorted(maps.Keys(bound)) {
			term := bound[variable]
			bindings = append(bindings, literal(variable), tuple([]termSQL{term}))
		}
		step := "jsonb_build_array(jsonb_build_array(" + literal(name) + ", " + tuple(terms) +
			", " + strconv.Itoa(ruleIndex) + ", " + strconv.Itoa(len(witness)) +
			", jsonb_build_object(" + strings.Join(bindings, ", ") + ")))"
		trace := strings.Join(append(witness, step), " || ")
		entry := ancestryEntry(terms)
		if ancestry != "" {
			entry = ancestry + " || " + entry
		}
		list = append(list, trace, entry)
	}
	return strings.Join(list, ", ")
}

func columns(arity int) []string {
	if arity == 0 {
		return []string{"unit"}
	}
	columns := make([]string, 0, arity*2)
	for i := range arity {
		columns = append(columns, fmt.Sprintf("t%d_tag", i), fmt.Sprintf("t%d_value", i))
	}
	return columns
}

func tuple(terms []termSQL) string {
	pairs := make([]string, len(terms))
	for i, term := range terms {
		pairs[i] = "jsonb_build_array(" + term.tag + ", " + term.value + ")"
	}
	return "jsonb_build_array(" + strings.Join(pairs, ", ") + ")"
}

func ancestryEntry(terms []termSQL) string {
	return "jsonb_build_array((" + tuple(terms) + ")::text)"
}

func equal(a, b termSQL) string {
	return "(" + a.tag + " = " + b.tag + " AND " + a.value + " = " + b.value + ")"
}

func where(tests []string) string {
	if len(tests) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(tests, " AND ")
}

func negate(test string, negated bool) string {
	if negated {
		return "NOT (" + test + ")"
	}
	return test
}

// Quote escapes an identifier for PostgreSQL.
func Quote(identifier string) string {
	return "\"" + strings.ReplaceAll(identifier, "\"", "\"\"") + "\""
}

// RelationName qualifies a relation when the mapping provides a schema.
func RelationName(schema, table string) string {
	if schema == "" {
		return Quote(table)
	}
	return Quote(schema) + "." + Quote(table)
}

func literal(value string) string {
	escaped := strings.NewReplacer(`\`, `\\`, "'", "''").Replace(value)
	return "E'" + escaped + "'::text"
}
