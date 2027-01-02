// Package sqlplan plans SQL blocks from verified clauses.
package sqlplan

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"useverdict.dev/go/verdict/internal/db"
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

// ContextIDMode selects the identity inputs available to context scans.
type ContextIDMode uint8

const (
	RequestContextIDs ContextIDMode = iota
	TypedContextIDs
	TextContextIDs
)

// Request supplies query inputs and result requirements for one statement.
type Request struct {
	ContextModes engine.ContextModes
	TemplateOnly bool
	AuditID      string
	// Parameterized positions carry a type and bind slot without a known value.
	Parameterized      []int
	DefensiveCollation bool
	// PolymorphicInputs bind both the tag and value of the listed positions.
	PolymorphicInputs []int
	// PolicyLiterals identifies fixed arguments from a generated query definition.
	PolicyLiterals   []int
	StaticInputs     StaticInputs
	Query            values.Atom
	Context          []values.Fact
	Runtime          map[string]values.GroundTerm
	Mode             Mode
	Distinct         bool
	Limit            int
	Candidates       []values.GroundTerm
	Start            int
	Fragment         bool
	Outer            *OuterColumn
	OuterActor       *OuterColumn // Optional second column for direct actor and resource correlation.
	Correlated       bool
	Traversal        string
	Projection       *TypedColumn
	NativeArrayBinds bool
	NativeBindings   bool
	ContextIDs       ContextIDMode

	ContextUUIDTags       map[string]bool
	FilterContextUUIDTags map[string]bool
}

// Statement records result metadata and bind values for the emitter.
type Statement struct {
	Optimizations        []engine.Optimization
	Parameters           []any
	Origins              []string
	UUIDParameters       []int
	UUIDCandidates       bool
	Bindings             []string
	ComparisonValidation bool
	StaticFalse          bool
	NativeProjection     bool
	Predicate            bool
}

type termSQL struct {
	producer     engine.Relation // unary mapped relation known to contain this value
	tag, value   Expr
	native       Expr
	physical     string
	constant     bool
	parameter    Expr
	rawText      bool
	collated     bool
	uuidInput    bool
	column       Expr
	input        string
	staticOrigin string
}

// TypedColumn describes a native position in the logical query.
type TypedColumn struct {
	Position int
	Tag      string
	Physical string
}

// OuterColumn captures the SQL reference and type of a correlated input.
type OuterColumn struct {
	RootTable *RootTable
	Reference string
	Direct    bool
	TypedColumn
}

type planner struct {
	component                                             *workingTable
	foldFacts, setPlan                                    bool
	profile                                               DialectProfile
	plan                                                  *engine.Plan
	request                                               Request
	output                                                Statement
	err                                                   error
	layouts                                               map[engine.Relation][]storage
	names                                                 map[engine.Relation]string
	columnNames                                           map[engine.Relation][]string
	scanAliases, outerQualifiers                          map[string]bool
	candidateName, candidateType, candidateTag, outerName string
	candidateNeedsText                                    bool
	bindSlots                                             map[string]int
	contextUUIDFilters                                    map[engine.Relation][]bool
	recursiveKeys, scanKeys                               map[engine.Relation]int
	directStep, proof, partialProof                       bool
	proofEdges                                            []Expr
	proofGoals                                            string
	gates, comparisonGuards                               []Expr
	membershipInput                                       Expr
}

func Build(plan *engine.Plan, request Request, profile DialectProfile) (SqlPlan, error) {
	return renderRequest(profile, plan, request, true)
}

func renderRequest(profile DialectProfile, plan *engine.Plan, request Request, nativeCandidates bool) (SqlPlan, error) {
	r := planner{profile: profile, plan: plan, request: request, names: make(map[engine.Relation]string), proof: request.Mode == Proof}
	reserved := make(map[string]bool)
	r.outerQualifiers = request.StaticInputs.qualifiers()
	if profile.CaseInsensitiveNames {
		for _, name := range slices.Sorted(maps.Keys(r.outerQualifiers)) {
			r.outerQualifiers[r.identifierKey(name)] = true
		}
	}
	maps.Copy(reserved, r.outerQualifiers)
	for _, outer := range []*OuterColumn{request.Outer, request.OuterActor} {
		if request.StaticInputs != nil || outer == nil || !outer.Direct {
			continue
		}
		parts := strings.Split(outer.Reference, ".")
		if len(parts) < 2 {
			return SqlPlan{}, engine.Invalid("invalid-column", "direct correlated SQL requires a qualified outer column")
		}
		qualifier := r.identifierKey(strings.Trim(parts[len(parts)-2], `"`))
		r.outerQualifiers[qualifier] = true
		reserved[qualifier] = true
	}
	r.candidateTag = CandidateTag(request.Candidates)
	r.scanAliases = map[string]bool{r.alias("recursive_row"): true, r.alias("allowed_row"): true}
	maps.Copy(r.scanAliases, r.outerQualifiers)
	root := engine.Of(request.Query)
	definitions := slices.Clone(plan.Reachable(root))
	for i, def := range definitions {
		definitions[i] = engine.FoldRecursiveSteps(def)
	}

	var walks map[engine.Relation]engine.Walk
	var demands map[engine.Relation][]engine.Demand
	demandSafe := request.AuditID == "" && plan.DemandSafe(definitions, root)
	if demandSafe {
		input := QueryDemands(request)
		r.foldFacts = engine.HasFactJoins(definitions)
		r.setPlan = len(request.Candidates) == 0 && (engine.HasMappedInputs(definitions) || request.Distinct && root.Name != "authorize") && !r.foldFacts && (request.Mode == Check || request.Outer != nil || request.distinctBindings()) &&
			(request.Outer == nil || request.Outer.RootTable == nil && request.OuterActor == nil)
		if r.proof {
			definitions, demands = plan.ProofDemands(definitions, root, input)
		} else if r.setPlan {
			var err error
			definitions, err = plan.SetDemands(definitions, root, input, request.Runtime)
			if err != nil {
				return SqlPlan{}, err
			}
			definitions = engine.PruneSubsumed(definitions)
		} else {
			setQuery := request.Mode == Check || request.Outer != nil || request.distinctBindings()
			if action, ok := plan.BoundAction(request.Query); ok && !slices.Contains(request.Parameterized, 1) {
				definitions = plan.SelectAction(definitions, root, action)
			}
			if request.Outer != nil && request.Traversal == "actor" {
				input[request.Outer.Position].Query = 0
			}
			definitions, demands, walks = plan.SpecializeDemands(definitions, root, input)
			if setQuery {
				definitions = engine.PruneSubsumed(definitions)
			}
		}
	}
	r.planStorage(definitions)
	if len(request.FilterContextUUIDTags) != 0 {
		r.contextUUIDFilters = r.contextTableRequirements(definitions, root)
		r.planStorage(definitions)
	}
	r.columnNames = make(map[engine.Relation][]string)
	if profile.NativeRangeScans {
		r.recursiveKeys = make(map[engine.Relation]int)
		r.scanKeys = make(map[engine.Relation]int)
		for _, def := range definitions {
			if step, ok := def.LinearStep(); ok {
				r.recursiveKeys[step.Edge] = 1 - step.From
			}
			for _, clause := range def.Clauses {
				for _, test := range clause.Tests {
					if !test.Goal.Negated || test.Goal.Comparison != "" {
						continue
					}
					for i, term := range test.Goal.Atom.Terms {
						if _, ok := term.(values.Variable); !ok {
							continue
						}
						if slices.ContainsFunc(clause.Joins, func(j engine.Join) bool { return slices.Contains(j.Terms, term) }) {
							if _, ok := r.scanKeys[test.Relation]; !ok {
								r.scanKeys[test.Relation] = i
							}
						}
					}
				}
			}
		}
	}
	for _, def := range definitions {
		r.columnNames[def.Relation] = headColumns(def)
	}
	r.partialProof = r.proof && !plan.PositiveProof(root)
	// Recursive WITH puts every CTE name in scope for every mapped scan.
	for _, source := range plan.Sources() {
		reserved[source.Table] = true
		reserved[strings.ToLower(source.Table)] = true
		if source.Schema != "" {
			name := source.Schema + "." + source.Table
			reserved[name] = true
			reserved[strings.ToLower(name)] = true
		}
	}
	r.candidateName = allocateName(reserved, "filter_candidates")
	r.outerName = allocateName(reserved, "verdict_outer")
	r.proofGoals = allocateName(reserved, "proof_goals")
	d := decisionPlan{
		planner:            &r,
		reserved:           reserved,
		nodes:              []Expr{{}},
		working:            make(map[engine.Relation]branch),
		guards:             make(map[engine.Relation][]guard),
		sharedAlternatives: make(map[node]bool),
		mapped:             make(map[engine.Relation]Expr),
		definitions:        make(map[engine.Relation]*engine.Definition, len(definitions)),
		shared:             engine.RelationUses(definitions),
		leaves:             make(map[string][]*engine.Definition),
		signatures:         engine.Signatures(definitions, request.Runtime),
		callDemands:        demands,
		walkDemands:        walks,
	}
	for _, def := range definitions {
		d.definitions[def.Relation] = def
		d.leaves[def.Name] = append(d.leaves[def.Name], def)
	}
	if r.setPlan && request.Query.Name == "authorize" && request.Mode == Bindings && request.Outer == nil {
		d.callDemands, walks = plan.WalkDemands(definitions, root, QueryDemands(request))
	}
	d.seedJoins = engine.WalkSeeds(definitions, walks, d.callDemands, d.shared)
	if len(request.Candidates) > 0 {
		for i, t := range request.Query.Terms {
			if v, ok := t.(values.Variable); ok && v.Name == "candidate" && nativeCandidates && r.storage(root, i).physical == "uuid" && strings.HasPrefix(r.candidateTag, "identity:") {
				r.candidateType = "uuid"
			}
		}
		d.ctes = append(d.ctes, CTE{Name: r.candidateName, Body: r.candidateRelation()})
	}
	if !demandSafe {
		// Ordering diagnostics apply before request-specific head bindings.
		for _, def := range definitions {
			for _, clause := range def.Clauses {
				if !clause.Recursive && slices.ContainsFunc(clause.Tests, func(t engine.Test) bool {
					switch t.Goal.Comparison {
					case "<", "<=", ">", ">=":
						return plan.MayCompareIdentity(clause, t.Goal.Left, t.Goal.Right)
					}
					return false
				}) {
					d.lower(clause, make([]termSQL, def.Arity))
				}
			}
		}
	}
	if request.Outer != nil && request.StaticInputs == nil && request.Traversal == "" && slices.ContainsFunc(definitions, func(def *engine.Definition) bool { return def.Recursive }) {
		r.request.Correlated = true
	}
	var query Expr
	if request.AuditID != "" {
		query = d.audit(root)
	} else {
		query = d.compile(root)
	}
	ctes := d.ctes
	if len(r.proofEdges) != 0 {
		ctes = append(ctes, CTE{Name: r.proofGoals, Body: query, Materialized: profile.MaterializationHints})
		goals := table(r.proofGoals, "")
		graph := op(ProofGraph, goals, compound(true, r.proofEdges...))
		query = scan([]Expr{as(r.profile.Cast(graph, "text"), "proof_steps")}, goals)
		query.Data.Block.Limit = 1
	}
	if len(r.comparisonGuards) != 0 {
		if request.Fragment {
			return SqlPlan{}, &engine.Error{Category: "unsupported-evaluation", Code: "unsupported-subquery-comparison", Message: "SQL fragments cannot evaluate dynamic identity ordering"}
		}
		query = r.guardComparisons(query)
		r.output.ComparisonValidation = true
	}
	if r.err != nil {
		return SqlPlan{}, r.err
	}
	if request.AuditID == "" && (request.Fragment || request.Mode == Check) && (r.output.StaticFalse || len(r.comparisonGuards) == 0 &&
		engine.Impossible(definitions, root) && !(request.Distinct && d.recursive && root.Name != "authorize")) {
		return SqlPlan{Body: scan([]Expr{as(no, "result")}, Expr{}), Result: Statement{StaticFalse: true}}, nil
	}
	if r.candidateType == "uuid" && r.candidateNeedsText {
		return renderRequest(profile, plan, request, false)
	}
	if r.membershipInput.empty() {
		r.gates = nil
	}
	return SqlPlan{MaxCompoundTerms: profile.MaxCompoundTerms, CTEs: ctes, Recursive: d.recursive, Membership: r.membershipInput, Gates: r.gates, Body: query, Offset: request.Start, Result: r.output}, nil
}

func (r *planner) sourceScan(source language.Source, alias string, elide bool) (Expr, []termSQL, []Expr) {
	var terms []termSQL
	var tests []Expr
	rejectedNulls := make(map[Expr]bool)

	table := relationSource(source, alias)
	columnRef := func(name string) Expr { return mapped(alias, name) }
	if elide {
		table = Expr{}
		columnRef = r.request.Outer.RootTable.column
	}

	for _, column := range source.Columns {
		identifier := columnRef(column.Name)
		nonnull := false
		physical := language.PhysicalType(column.Physical)
		if r.profile.CheckStorage {
			tests = append(tests, typed(StorageGuard, physical, identifier))
		}
		term := r.physicalTerm(r.literal(column.Tag), identifier, physical)
		term.rawText = physical == "text" && !r.profile.PreserveTextCollation
		term.input = alias
		term.column = identifier
		terms = append(terms, term)
		if column.Literal != nil {
			var comparison termSQL
			if r.request.Fragment {
				comparison = r.literalTerm(*column.Literal, r.literal(column.Literal.Text()))
			} else {
				comparison = r.ground(*column.Literal, "program")
			}
			tests = append(tests, r.scalarEquality(term, comparison))
			nonnull = true
		}
		if nonnull || rejectsNull(source.Where, column.Name) {
			rejectedNulls[identifier] = true
		} else {
			guard := op(NotNull, identifier)
			if !containsExpr(tests, guard) {
				tests = append(tests, guard)
			}
		}
	}
	if filter := r.profile.filter(source.Where, columnRef, r.request.DefensiveCollation, true); !filter.empty() {
		tests = append(tests, filter)
	}
	return table, terms, withoutNonNullGuards(tests, rejectedNulls)
}

func (r *planner) candidateRelation() Expr {
	r.output.UUIDCandidates = r.candidateType == "uuid"
	physical := "text"
	if r.request.NativeArrayBinds && r.candidateType != "" {
		physical = r.candidateType
	}
	value := r.arrayParameter(CandidateColumn(r.request.Candidates, false, r.output.UUIDCandidates), "candidate-array:value", physical)
	if r.candidateType != "" && r.candidateType != physical {
		value = r.profile.Cast(value, r.candidateType+"[]")
	}
	input := typed(Candidate, r.candidateType, value)
	if r.candidateType == "" && r.candidateTag == "" {
		input.Data.Args = append(input.Data.Args, r.arrayParameter(CandidateColumn(r.request.Candidates, true, false), "candidate-array:tag", "text"))
	}
	return input
}

func (r *planner) arrayParameter(value any, origin, physical string) Expr {
	if input, ok := r.request.StaticInputs[origin]; ok {
		if input.Physical == physical {
			return external(input.SQL)
		}
		return r.profile.Cast(group(external(input.SQL)), physical+"[]")
	}
	return r.profile.Cast(r.bindParameter(value, origin), physical+"[]")
}

// candidateTag returns a constant tag only when all candidates share it.
func CandidateTag(candidates []values.GroundTerm) string {
	if len(candidates) == 0 {
		return ""
	}
	tag := candidates[0].Tag()
	for _, candidate := range candidates[1:] {
		if candidate.Tag() != tag {
			return ""
		}
	}
	return tag
}

func CandidateColumn(candidates []values.GroundTerm, tags, uuid bool) []string {
	column := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if tags {
			column = append(column, candidate.Tag())
		} else if text := candidate.Text(); !uuid || db.ValidUUID(text) {
			column = append(column, text)
		}
	}
	return column
}

func (r *planner) outerTerm() termSQL { return r.outerColumnTerm(r.request.Outer) }

func (r *planner) outerColumnTerm(outer *OuterColumn) termSQL {
	column := col(r.outerName, "value")
	if outer.Direct {
		column = external(outer.Reference)
	}
	term := r.physicalTerm(r.literal(outer.Tag), column, outer.Physical)
	term.rawText = outer.Physical == "text"
	return term
}

func (r *planner) queryGround(position int, term values.GroundTerm) termSQL {
	if slices.Contains(r.request.PolymorphicInputs, position) {
		tag := r.parameter(term.Tag(), fmt.Sprintf("query-tag:%d", position))
		value := r.parameter(term.Text(), fmt.Sprintf("query:%d", position))
		return r.physicalTerm(tag, value, "text")
	}
	if r.queryIsLiteral(position, term) {
		value := r.ground(term, "program")
		if position == 1 && r.plan.BindsActionVariable() || term.Kind() == "string" && term.Text() == "" {
			value.constant = false
		}
		return value
	}
	return r.ground(term, fmt.Sprintf("query:%d", position))
}

func (r *planner) queryIsLiteral(position int, term values.GroundTerm) bool {
	if slices.Contains(r.request.PolicyLiterals, position) {
		return true
	}
	action, ok := r.plan.BoundAction(r.request.Query)
	return !r.proof && ok && position == 1 && action == term &&
		!slices.Contains(r.request.Parameterized, position) && r.plan.HasLiteral(term)
}

func (r *planner) comparison(goal language.Goal, bound map[string]termSQL) (Expr, Expr) {
	left := r.expression(goal.Left, bound, "program")
	right := r.expression(goal.Right, bound, "program")
	switch goal.Comparison {
	case "=":
		return r.comparisonEquality(left, right, goal.Negated), Expr{}
	case "!=", "<>":
		return r.comparisonEquality(left, right, !goal.Negated), Expr{}
	}
	if reflect.DeepEqual(left.tag, right.tag) {
		switch {
		case reflect.DeepEqual(left.tag, r.literal("integer")) && integerStorage(left.physical) && integerStorage(right.physical),
			reflect.DeepEqual(left.tag, r.literal("boolean")) && left.physical == "boolean" && right.physical == "boolean":
			return negate(typed(Compare, goal.Comparison, left.native, right.native), goal.Negated), Expr{}
		case reflect.DeepEqual(left.tag, r.literal("string")) && left.physical == "text" && right.physical == "text":
			leftSQL, rightSQL := r.comparableText(left, right)
			return negate(typed(Compare, goal.Comparison, r.profile.collate(leftSQL), rightSQL), goal.Negated), Expr{}
		}
	}
	if a, b, ok := r.timestampOperands(left, right, true); ok {
		return negate(typed(Compare, goal.Comparison, a, b), goal.Negated), Expr{}
	}
	// CASE protects the numeric conversion when either operand belongs to a
	// heterogeneous relation. String comparisons use deterministic text ordering.
	var branches []Expr
	for _, typ := range []string{"integer", "string", "boolean"} {
		tag := literal(typ)
		condition := op(And, eq(left.tag, tag), eq(right.tag, tag))
		a, b := r.profile.collate(left.value), r.profile.collate(right.value)
		if typ != "string" {
			physical := typ
			if typ == "integer" {
				physical = "bigint"
			}
			a, b = r.profile.Cast(left.value, physical), r.profile.Cast(right.value, physical)
		}
		branches = append(branches, condition, typed(Compare, goal.Comparison, a, b))
	}
	order := op(Case, append(branches, no)...)
	return negate(order, goal.Negated), group(op(Or, op(Identity, left.tag), op(Identity, right.tag)))
}

func (r *planner) guardComparisons(query Expr) Expr {
	fallback := func(name string, value Expr) Expr { return op(Coalesce, col("data", name), value) }
	selections := []Expr{col("validation", "invalid_identity_operand"), fallback("found", no)}
	switch r.request.Mode {
	case Check:
		selections = append(selections, fallback("result", no))
	case Proof:
		selections = append(selections, fallback("proof_steps", literal("")))
	case Bindings:
		if r.output.NativeProjection && r.request.Projection.Physical == "uuid" {
			selections = append(selections, fallback("value", r.profile.Cast(literal("00000000-0000-0000-0000-000000000000"), "uuid")))
			break
		}
		if len(r.output.Bindings) == 0 {
			selections = append(selections, fallback("unit", Expr{Op: Number}))
		}
		for i := range r.output.Bindings {
			selections = append(selections, fallback(fmt.Sprintf("t%d_tag", i), literal("")), fallback(fmt.Sprintf("t%d_value", i), literal("")))
		}
	}
	e := op(Validate, append(append([]Expr{query}, r.comparisonGuards...), selections...)...)
	e.Index = len(r.comparisonGuards)
	return e
}

func (r *planner) expression(term values.Term, bound map[string]termSQL, origin string) termSQL {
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

func (r *planner) ground(value values.GroundTerm, origin string) termSQL {
	if term, ok := r.staticInput(origin, value); ok {
		return term
	}
	if err := value.Validate(); err != nil {
		r.err = engine.Invalid("invalid-term", "%v", err)
	}
	sql := r.groundValue(value, origin)
	term := r.literalTerm(value, sql)
	term.constant = isProgramOrigin(origin)
	if strings.HasPrefix(value.Tag(), "identity:") && (strings.HasPrefix(origin, "query:") || strings.HasPrefix(origin, "runtime:")) {
		term.parameter = stripText(sql)
		term.uuidInput = r.request.ContextUUIDTags[value.Tag()]
	}
	return term
}

func (r *planner) candidateTagSQL() Expr {
	if r.candidateTag != "" {
		return r.literal(r.candidateTag)
	}
	return col(r.candidateName, "tag")
}

// candidateMatch keeps mixed candidate types safe to compare even if PostgreSQL
// reorders the tag and scalar predicates.
func (r *planner) candidateMatch(value termSQL) Expr {
	tag, text := r.candidateTagSQL(), col(r.candidateName, "value")
	if r.profile.CandidateMembership && !value.tag.empty() && value.tag.Op == Cast && value.tag.Data.Args[0].Op == Literal && value.physical != "" {
		var filters []Expr
		if !reflect.DeepEqual(tag, value.tag) {
			filters = append(filters, eq(tag, value.tag))
		}
		left, right := value.native, text
		if value.physical == "text" {
			left = r.profile.collate(left)
		} else {
			right = r.profile.NativeBound(text, value.physical)
		}
		return op(In, left, scan([]Expr{right}, table(r.candidateName, ""), filters...))
	}
	if r.candidateType != "" && value.physical == r.candidateType {
		candidate := r.physicalTerm(tag, col(r.candidateName, "native"), r.candidateType)
		return op(Exists, probe(table(r.candidateName, ""), r.equal(value, candidate)))
	}
	r.candidateNeedsText = true
	candidate := termSQL{tag: tag, value: text}
	switch value.physical {
	case "text", "uuid":
		candidate = r.physicalTerm(tag, text, "text")
	case "integer", "bigint", "boolean", "timestamptz:s", "timestamptz:ms":
		kind := "integer"
		if value.physical == "boolean" {
			kind = "boolean"
		}
		native := op(Case, eq(tag, r.literal(kind)), r.profile.NativeBound(text, value.physical))
		candidate = r.physicalTerm(tag, group(native), value.physical)
	}
	return op(Exists, probe(table(r.candidateName, ""), r.equal(value, candidate)))
}

// groundValue embeds policy constants while preserving bind slots for caller values.
func (r *planner) groundValue(value values.GroundTerm, origin string) Expr {
	if isProgramOrigin(origin) {
		return r.literal(value.Text())
	}
	return r.parameter(value.Text(), origin)
}

func isProgramOrigin(origin string) bool {
	return origin == "program" || strings.HasPrefix(origin, "program:")
}

func (r *planner) parameter(value, origin string) Expr {
	return r.profile.Cast(r.bindParameter(value, origin), "text")
}

// bindParameter assigns one slot to each request input in the statement.
func (r *planner) bindParameter(value any, origin string) Expr {
	if r.bindSlots == nil {
		r.bindSlots = make(map[string]int)
	}
	index, exists := r.bindSlots[origin]
	if !exists {
		index = max(1, r.request.Start) + len(r.output.Parameters)
		r.output.Parameters = append(r.output.Parameters, value)
		r.output.Origins = append(r.output.Origins, origin)
		r.bindSlots[origin] = index
	}
	return Expr{Op: BindSlot, Index: index}
}

// An unseeded recursive relation still needs the exact working layout.
func (r *planner) empty(id engine.Relation) Expr {
	var list []Expr
	for i := range id.Arity {

		slot := r.storage(id, i)
		if slot.tag == "" {
			list = append(list, r.profile.Cast(null, "text"))
		}
		physical := slot.physical
		if physical == "" {
			physical = "text"
		}
		value := r.profile.Cast(null, physical)
		if physical == "text" && r.directStep {
			value = r.profile.collate(value)
		}
		list = append(list, value)
	}
	if len(list) == 0 {
		list = append(list, one)
	}
	if r.proof {
		list = append(list, r.profile.Cast(null, "proof"))
	}
	return scan(list, Expr{}, no)
}

func (r *planner) trace(relation engine.Relation, terms []termSQL, witness []Expr, bound map[string]termSQL, ruleIndex int) Expr {
	step := ProofStep{Name: r.literal(relation.Name), Terms: proofTerms(terms), Rule: ruleIndex, Children: len(witness)}
	for _, variable := range slices.Sorted(maps.Keys(bound)) {
		term := bound[variable]
		step.Bindings = append(step.Bindings, ProofBinding{Name: r.literal(variable), Term: proofTerm(term)})
	}
	trace := Expr{Op: ProofStepOp, Data: &Operands{Step: &step}}
	if len(witness) > 0 {
		trace = group(op(ProofAppend, append(witness, trace)...))
		if r.partialProof {
			var missing []Expr
			for _, child := range witness {
				missing = append(missing, op(IsNull, child))
			}
			trace = op(Case, op(Or, missing...), r.profile.Cast(null, "proof"), trace)
		}
	}
	return trace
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

// JSON preserves native scalar values, including full-width integers.
func proofTerm(term termSQL) ProofTerm {
	value := term.value
	if term.physical == "uuid" || integerStorage(term.physical) {
		value = term.native
	}
	return ProofTerm{term.tag, value}
}

func proofTerms(terms []termSQL) []ProofTerm {
	pairs := make([]ProofTerm, len(terms))
	for i, term := range terms {
		pairs[i] = proofTerm(term)
	}
	return pairs
}

func (r *planner) equal(a, b termSQL) Expr {
	sameTag := reflect.DeepEqual(a.tag, b.tag)
	if sameTag && reflect.DeepEqual(a.value, b.value) &&
		(a.staticOrigin != "" && a.staticOrigin == b.staticOrigin ||
			a.column.empty() && b.column.empty() && a.value.bind() ||
			a.constant && b.constant) {
		return yes
	}
	if a.constant && b.constant {
		return no
	}
	if sameTag {
		return r.scalarEquality(a, b)
	}
	return group(op(And, eq(a.tag, b.tag), r.scalarEquality(a, b)))
}

func withoutNonNullGuards(tests []Expr, nonnull map[Expr]bool) []Expr {
	return slices.DeleteFunc(tests, func(test Expr) bool { return test.Op == NotNull && nonnull[test.Data.Args[0]] })
}

func appendJoin(from []Join, input Expr, on []Expr) []Join {
	if len(from) == 0 {
		on = nil
	}
	return append(from, Join{Source: input, On: on})
}

func containsExpr(list []Expr, x Expr) bool {
	return slices.ContainsFunc(list, func(y Expr) bool { return reflect.DeepEqual(x, y) })
}

func where(tests []Expr) []Expr {
	var result []Expr
	for _, test := range tests {
		if test != yes && !containsExpr(result, test) {
			result = append(result, test)
		}
	}
	return result
}

func negate(test Expr, negated bool) Expr {
	if negated {
		return op(Not, test)
	}
	return test
}

func relationSource(source language.Source, alias string) Expr {
	return relation(source.Schema, source.Table, alias)
}

func (r *planner) literal(value string) Expr { return r.profile.Cast(literal(value), "text") }

func (request Request) distinctBindings() bool {
	return request.Distinct || request.Projection != nil || request.Limit > 0
}

func QueryDemands(request Request) []engine.Demand {
	input := make([]engine.Demand, len(request.Query.Terms))
	for i, term := range request.Query.Terms {
		switch term := term.(type) {
		case values.GroundTerm:
			if slices.Contains(request.PolymorphicInputs, i) {
				continue
			}
			input[i] = engine.Demand{Tag: term.Tag(), Query: i + 1}
			if !slices.Contains(request.Parameterized, i) {
				input[i].Literals = []values.GroundTerm{term}
			}
		case values.Variable:
			if term.Type != "" && term.Type != "any" && term.Type != "primitive" {
				input[i].Tag = language.Tag(term.Type)
			}
			if term.Name == "candidate" && len(request.Candidates) != 0 {
				input[i].Tag = CandidateTag(request.Candidates)
				input[i].Query = i + 1
			}
		}
	}
	if outer := request.Outer; outer != nil {
		input[outer.Position] = engine.Demand{Tag: outer.Tag, Query: outer.Position + 1}
	}
	return input
}

func (r *planner) checkResult(predicate Expr) Expr {
	if len(r.gates) > 0 {
		predicate = group(op(And, append(slices.Clone(r.gates), predicate)...))
	}
	return scan([]Expr{as(predicate, "result")}, Expr{})
}

// rangePosition selects a single native range for a shared scan that has
// no equality restriction. Prefer the demanded key over a free projection.
func (r *planner) rangePosition(id engine.Relation, source language.Source) int {
	for _, c := range source.Columns {
		if c.Literal != nil {
			return -1
		}
	}
	if pos, ok := r.recursiveKeys[id]; ok {
		return pos
	}
	if pos, ok := r.scanKeys[id]; ok {
		return pos
	}
	if r.request.Query.Name != id.Name {
		for _, def := range r.plan.Reachable(engine.Of(r.request.Query)) {
			for _, clause := range def.Clauses {
				for _, join := range clause.Joins {
					if join.Relation.Name != id.Name {
						continue
					}
					for i, term := range join.Terms {
						if _, ok := term.(values.Variable); !ok {
							continue
						}
						for _, other := range clause.Joins {
							if other.Index != join.Index && slices.Contains(other.Terms, term) {
								if r.request.Query.Name == "authorize" && i > 0 && slices.Contains(clause.Head.Terms, term) {
									continue
								}
								return i
							}
						}
					}
				}
			}
		}
	}
	if len(r.request.Query.Terms) == 2 {
		if _, bound := r.request.Query.Terms[1].(values.GroundTerm); bound {
			return 1
		}
	}
	return 0
}
