// Package sqlplan plans SQL blocks from verified clauses.
package sqlplan

import (
	"fmt"
	"maps"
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
	// Parameterized positions carry a type and bind slot without a known value.
	Parameterized      []int
	DefensiveCollation bool
	// PolymorphicInputs bind both the tag and value of the listed positions.
	PolymorphicInputs []int
	// MaxStorageVariants enables splitting non-recursive intermediate layouts.
	MaxStorageVariants int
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

// Statement contains SQL, positional parameters, and their sources.
type Statement struct {
	MembershipInput      string
	SQL                  string
	Parameters           []any
	Origins              []string
	UUIDParameters       []int
	UUIDCandidates       bool
	Bindings             []string
	ComparisonValidation bool
	StaticFalse          bool
	NativeProjection     bool
	Predicate            bool
	ProofPath            *ProofPath
}

type termSQL struct {
	tag, value       string
	native, physical string
	constant         bool
	parameter        string
	rawText          bool
	collated         bool
	uuidInput        bool
	column           string
	input            string
	staticOrigin     string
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
	profile            DialectProfile
	plan               *engine.Plan
	candidateName      string
	candidateType      string
	candidateTag       string
	gateInput          *TypedColumn
	candidateNeedsText bool
	outerName          string
	outerQualifiers    map[string]bool
	gates              []string
	deduplicateSeeds   map[engine.Relation]bool
	outerSources       map[engine.Relation]int
	demands            map[engine.Relation][]engine.Demand
	bindSlots          map[string]int
	nativePositions    map[engine.Relation]int
	request            Request
	output             Statement
	names              map[engine.Relation]string
	columnNames        map[engine.Relation][]string
	scanAliases        map[string]bool
	inline             map[engine.Relation]string
	inlineScopes       map[engine.Relation]*SelectBlock
	boundArms          map[engine.Relation][]sqlArm
	literalScans       map[engine.Relation][][]values.GroundTerm
	queryScans         map[engine.Relation][]int
	fixed              map[engine.Relation][]engine.Demand
	dead               map[engine.Relation][]bool
	flat               map[engine.Relation]language.Source
	flatContext        map[engine.Relation]*engine.Definition
	hasContext         bool
	contextUUIDFilters map[engine.Relation][]bool
	emptyRelations     map[engine.Relation]bool
	layouts            map[engine.Relation][]storage
	walks              map[engine.Relation]engine.Walk
	seedJoins          map[engine.Relation][]engine.SeedJoin
	actorWalk          bool
	proof              bool
	proofDomain        *proofDomain
	comparisonGuards   []string
	err                error
}

func Build(plan *engine.Plan, request Request, profile DialectProfile) (Statement, error) {
	return renderRequest(profile, plan, request, true, true, true)
}

func renderRequest(profile DialectProfile, plan *engine.Plan, request Request, scopeProof, inlineMembership, nativeCandidates bool) (Statement, error) {
	r := planner{profile: profile, plan: plan, request: request, names: make(map[engine.Relation]string), proof: request.Mode == Proof}
	reserved := make(map[string]bool)
	r.outerQualifiers = request.StaticInputs.qualifiers()
	maps.Copy(reserved, r.outerQualifiers)
	for _, outer := range []*OuterColumn{request.Outer, request.OuterActor} {
		if request.StaticInputs != nil || outer == nil || !outer.Direct {
			continue
		}
		parts := strings.Split(outer.Reference, ".")
		if len(parts) < 2 {
			return Statement{}, engine.Invalid("invalid-column", "direct correlated SQL requires a qualified outer column")
		}
		qualifier := strings.Trim(parts[len(parts)-2], `"`)
		r.outerQualifiers[qualifier] = true
		reserved[qualifier] = true
	}
	r.candidateTag = CandidateTag(request.Candidates)
	r.scanAliases = map[string]bool{r.alias("recursive_row"): true, r.alias(allowedRow): true}
	maps.Copy(r.scanAliases, r.outerQualifiers)
	root := engine.Of(request.Query)
	definitions := plan.Reachable(root)

	stratified := slices.ContainsFunc(definitions, func(d *engine.Definition) bool { return d.IsStratum() })
	scopeProof = scopeProof && !stratified
	if scopeProof && r.proof {
		pathRenderer := r
		if query, ok := pathRenderer.mappedProofPath(definitions, root); ok {
			if pathRenderer.err != nil {
				return Statement{}, pathRenderer.err
			}
			if statement, err := profile.Emit(SqlPlan{Body: query, Offset: request.Start, Result: pathRenderer.output}); err == nil {
				return statement, nil
			}
		}
	}

	optimize := !r.proof && plan.DemandSafe(definitions, root)
	if optimize {
		if action, ok := plan.BoundAction(request.Query); ok && !slices.Contains(request.Parameterized, 1) {
			definitions = plan.SelectAction(definitions, root, action)
		}
	}
	r.hasContext = slices.ContainsFunc(definitions, func(def *engine.Definition) bool { return len(def.Context) != 0 })
	if optimize && len(request.FilterContextUUIDTags) != 0 {
		r.planStorage(definitions)
		r.contextUUIDFilters = r.contextTableRequirements(definitions, root)
		r.layouts = nil
	}

	if optimize {
		input := QueryDemands(request)
		r.actorWalk = request.OuterActor == nil && request.Outer != nil && request.Outer.Position == 2 && request.Traversal == "actor" &&
			slices.ContainsFunc(definitions, func(d *engine.Definition) bool { return d.Recursive })
		if r.actorWalk {
			input[2].Query = 0
		}
		if request.Outer != nil && request.Outer.RootTable == nil && (request.Outer.Direct || request.StaticInputs != nil && !request.Correlated) {
			// Put the correlation in the EXISTS scope. Offline analyzers
			// can resolve its outer column without traversing a derived scan.
			input[request.Outer.Position].Query = 0
		}
		definitions, r.demands, r.walks = plan.SpecializeDemands(definitions, root, input)
		r.planStorage(definitions)
		if request.MaxStorageVariants > 0 {
			var err error
			definitions, err = r.splitStorage(definitions, root, request.MaxStorageVariants)
			if err != nil {
				return Statement{}, err
			}
			r.planStorage(definitions)
		}
		if nativeCandidates && profile.NativeTypes["uuid"] && strings.HasPrefix(r.candidateTag, "identity:") {
			for i, term := range request.Query.Terms {
				if v, ok := term.(values.Variable); ok && v.Name == "candidate" && r.storage(root, i).physical == "uuid" {
					r.candidateType = "uuid"
				}
			}
		}
		r.inline = make(map[engine.Relation]string)
		r.inlineScopes = make(map[engine.Relation]*SelectBlock)
		r.literalScans = make(map[engine.Relation][][]values.GroundTerm)
		r.fixed = make(map[engine.Relation][]engine.Demand)
		r.dead = make(map[engine.Relation][]bool)
		r.flat = make(map[engine.Relation]language.Source)
		r.flatContext = make(map[engine.Relation]*engine.Definition)
		if r.hasContext {
			r.queryScans = make(map[engine.Relation][]int)
		}
		r.emptyRelations = make(map[engine.Relation]bool)
	} else {
		// Timestamp comparisons need native storage even when the rule cannot
		// use demand specialization.
		if hasTimestampSource(definitions) {
			r.planStorage(definitions)
		}
		if request.Outer != nil {
			if !request.Outer.Direct {
				r.outerSources = engine.CorrelatedSourcePositions(root, request.Outer.Position, definitions)
			}
		}
		if projection := request.Projection; r.layouts == nil && projection != nil && projection.Physical != "text" {
			r.nativePositions = plan.NativeProjectionPositions(root, projection.Position, projection.Tag, projection.Physical)
			r.output.NativeProjection = r.nativePositions != nil
		}
	}
	for _, definition := range definitions {
		for _, source := range definition.Sources {
			if source.Schema == "" {
				reserved[source.Table] = true
			}
		}
	}
	r.candidateName = allocateName(reserved, "filter_candidates")
	r.outerName = allocateName(reserved, "verdict_outer")

	// Only positive paths to a non-distinct result can expose duplicate derivations.
	if !r.membership() && !request.distinctBindings() {
		r.deduplicateSeeds = map[engine.Relation]bool{root: true}
		for _, def := range slices.Backward(definitions) {
			if !r.deduplicateSeeds[def.Relation] {
				continue
			}
			for _, clause := range def.Clauses {
				for _, join := range clause.Joins {
					r.deduplicateSeeds[join.Relation] = true
				}
			}
		}
	}
	r.columnNames = make(map[engine.Relation][]string)
	for _, definition := range definitions {
		if r.layouts[definition.Relation] != nil {
			r.columnNames[definition.Relation] = headColumns(definition)
		}
	}
	var ctes []CTE
	if scopeProof {
		for _, body := range r.prepareProofDomain(definitions, root, reserved) {
			ctes = append(ctes, CTE{Body: body})
		}
	}
	bounded := request.Mode == Check || request.Outer != nil && request.Correlated
	inline := optimize && inlineMembership && inlineForMembership(definitions, root, bounded)
	if bounded && inline {
		r.boundArms = make(map[engine.Relation][]sqlArm, len(definitions))
	}
	r.output.Predicate = r.actorWalk || request.Outer != nil &&
		(inline && (!request.Outer.Direct || r.boundArms != nil) || request.StaticInputs != nil && !request.Correlated)
	if request.Outer != nil && !request.Outer.Direct && !r.output.Predicate {
		ctes = append(ctes, CTE{Body: r.outerName + "(value) AS (SELECT " + request.Outer.Reference + ")"})
	}
	uses := engine.RelationUses(definitions)
	edges := make(map[engine.Relation]bool)
	if len(r.walks) > 0 {
		r.seedJoins = engine.WalkSeeds(definitions, r.walks, r.demands, uses)
		for id, walk := range r.walks {
			edges[walk.Edge] = true
			if r.candidateTag == "integer" && walk.Start.Query == 3 && r.canReverse(id, walk.LinearStep) {
				r.candidateType = IntegerCandidateType(request.Candidates)
			}
		}
	}
	if len(request.Candidates) > 0 {
		if !profile.ArrayUnnest {
			return Statement{}, engine.Invalid("unsupported-batch", "candidate arrays require unnest")
		}
		ctes = append(ctes, CTE{Body: r.candidateRelation()})
	}
	recursive := slices.ContainsFunc(definitions, func(d *engine.Definition) bool { return d.Recursive })
	if r.output.Predicate || recursive && request.Outer != nil && optimize && !request.Correlated {
		r.gateInput = &request.Outer.TypedColumn
	}
	if optimize && root == (engine.Relation{Name: "authorize", Arity: 3}) && r.candidateTag != "" {
		r.gateInput = &TypedColumn{Position: 2, Tag: r.candidateTag}
	}
	if r.boundArms != nil && request.Outer != nil && !request.Outer.Direct {
		if r.queryScans == nil {
			r.queryScans = make(map[engine.Relation][]int)
		}
	}
	syntheticAuthorize := root == (engine.Relation{Name: "authorize", Arity: 3}) &&
		slices.ContainsFunc(definitions, func(d *engine.Definition) bool {
			return d.Relation == root && len(d.Clauses) == 1 && d.Clauses[0].Index == -1
		})
	if request.Mode == Check && request.Outer == nil && optimize && syntheticAuthorize && len(request.PolymorphicInputs) == 0 {
		if resource, ground := request.Query.Terms[2].(values.GroundTerm); ground {
			if _, actor := request.Query.Terms[0].(values.GroundTerm); actor {
				if _, action := request.Query.Terms[1].(values.GroundTerm); action {
					r.gateInput = &TypedColumn{Position: 2, Tag: resource.Tag()}
				}
			}
		}
	}
	hoist := r.gateInput != nil
	cteFree := make(map[engine.Relation]bool)
	var consumers map[engine.Relation][]literalConsumer
	if optimize {
		consumers = literalConsumers(definitions)
	}
	for _, definition := range definitions {
		id := definition.Relation
		if hoist && id == (engine.Relation{Name: "deny", Arity: 3}) && uses[id] == 1 {
			definition = r.extractGates(definition, cteFree)
		}
		if hoist && syntheticAuthorize && id == (engine.Relation{Name: "allow", Arity: 3}) && uses[id] == 1 {
			definition = r.extractPositiveGate(definition, cteFree)
		}
		if optimize && !definition.Recursive {
			r.recordLiteralScans(definition)
			r.recordQueryScans(definition)
			r.recordFixed(definition)
			if id != root && !r.deduplicateSeeds[id] {
				r.recordDeadLiterals(definition, consumers[id])
			}
		}
		if optimize && len(definition.Clauses)+len(definition.Sources)+len(definition.Facts)+len(definition.Context) == 0 {
			r.emptyRelations[id] = true
		}
		inlined := optimize && !definition.Recursive && (inline && r.membership() || uses[id] <= 1 || r.emptyRelations[id])
		if !inlined {
			r.names[id] = Quote(allocateName(reserved, sqlIdentifier(id.Name, "relation")))
		}
		body, columns, scope := r.definition(definition)
		if inlined {
			r.inline[id] = body
			r.inlineScopes[id] = scope
			if !r.deduplicateSeeds[id] && len(definition.Sources) == 1 && len(definition.Facts)+len(definition.Context)+len(definition.Clauses) == 0 {
				r.flat[id] = definition.Sources[0]
			}
			if !r.deduplicateSeeds[id] && len(definition.Context) != 0 && len(definition.Facts)+len(definition.Sources)+len(definition.Clauses) == 0 {
				r.flatContext[id] = definition
			}
			if hoist {
				// A demand can reach a gate through an equality assignment.
				// Its SQL still needs the resource input's scope in that case.
				cteFree[id] = !slices.ContainsFunc(r.demands[id], func(demand engine.Demand) bool {
					return request.Mode != Check && demand.Query == r.gateInput.Position+1
				}) && !slices.ContainsFunc(definition.Clauses, func(clause engine.Clause) bool {
					return !inlineInputs(clause, cteFree)
				})
			}
		} else {
			cte := CTE{Name: r.names[id], Columns: columns, Body: body, InlineHint: edges[id] && !definition.Recursive && r.profile.MaterializationHints}
			if slices.ContainsFunc(definition.Sources, func(source language.Source) bool { return source.Provenance != nil }) ||
				slices.ContainsFunc(definition.Context, func(context language.Context) bool { return context.Provenance != nil }) ||
				slices.ContainsFunc(definition.Clauses, func(clause engine.Clause) bool { return clause.Provenance != nil }) {
				label := "Shared predicate: %s/%d"
				if definition.Recursive {
					label = "Recursive predicate: %s/%d"
				}
				cte.Label = fmt.Sprintf(label, id.Name, id.Arity)
			}
			ctes = append(ctes, cte)
		}
	}
	query := r.query(root)
	if scope := r.inlineScopes[root]; scope != nil && len(r.boundArms[root]) == 0 {
		if r.output.MembershipInput != "" {
			r.output.MembershipInput = (sqlArm{sql: r.output.MembershipInput, provenance: scope.provenance}).render("")
		} else {
			query = (sqlArm{sql: query, provenance: scope.provenance}).render("")
		}
	}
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
	if (request.Fragment || request.Mode == Check) && len(r.comparisonGuards) == 0 &&
		!slices.ContainsFunc(definitions, func(definition *engine.Definition) bool { return len(definition.Context) != 0 }) &&
		engine.Impossible(definitions, root, request.Context) {
		return Statement{SQL: "SELECT FALSE AS result", StaticFalse: true}, nil
	}
	result := SqlPlan{CTEs: ctes, Recursive: recursive, Body: query, Offset: request.Start, Result: r.output}
	if len(r.gates) > 0 && request.Outer != nil {
		result.Gates = r.gates
		result.WrapExists = !r.output.Predicate
		result.Result.Predicate = true
	}
	if r.candidateType == "uuid" && r.candidateNeedsText {
		// Retain the original spellings for any branch that consumes text.
		return renderRequest(profile, plan, request, scopeProof, inlineMembership, false)
	}
	statement, err := profile.Emit(result)
	if err != nil && inline && r.membership() {
		return renderRequest(profile, plan, request, scopeProof, false, nativeCandidates)
	}
	if err != nil && r.proofDomain != nil {
		return renderRequest(profile, plan, request, false, inlineMembership, nativeCandidates)
	}
	return statement, err
}

// definition renders the producer separately from its CTE or derived-table declaration.
func (r *planner) definition(definition *engine.Definition) (string, []string, *SelectBlock) {
	name := r.names[definition.Relation]
	var seeds []sqlArm
	var steps []string
	walk, linear := r.walks[definition.Relation]
	reverse := linear && r.canReverse(definition.Relation, walk.LinearStep)
	for _, source := range definition.Sources {
		arm := r.source(definition.Relation, source)
		arm.provenance = declarationSteps(source.Provenance)
		seeds = append(seeds, arm)
	}
	for _, fact := range definition.Facts {
		seeds = append(seeds, sqlArm{sql: r.fact(definition.Relation, fact, "program")})
	}
	if len(definition.Context) != 0 {
		input, terms, tests := r.contextScan(definition, r.alias("incoming"))
		arm := sqlArm{sql: selectPrefix(r.deduplicateSeeds[definition.Relation]) + r.selectTerms(definition.Relation, terms, nil, "", nil, -1) + " FROM " + input + where(tests)}
		if !r.deduplicateSeeds[definition.Relation] {
			arm.scope = r.selectBlock(definition.Relation, input, tests, terms)
		}
		for _, context := range definition.Context {
			arm.provenance = append(arm.provenance, declarationSteps(context.Provenance)...)
		}
		seeds = append(seeds, arm)
	}
	if len(seeds) > 1 && r.deduplicateSeeds[definition.Relation] {
		parts := make([]string, len(seeds))
		for i, seed := range seeds {
			parts[i] = seed.render("")
		}
		seeds = []sqlArm{{sql: "(" + strings.Join(parts, "\nUNION\n") + ")"}}
	}
	for _, clause := range definition.Clauses {
		if clause.Recursive {
			if !reverse {
				step := r.ruleArm(definition.Relation, clause, false, nil)
				steps = append(steps, step.render("Recursive step: "))
			}
		} else if r.boundArms != nil {
			seeds = append(seeds, r.distributeRule(definition.Relation, clause)...)
		} else {
			seeds = append(seeds, r.ruleArm(definition.Relation, clause, false, nil))
		}
	}
	if limit := r.profile.MaxCompoundTerms; limit > 0 && len(seeds)+len(steps) > limit {
		r.err = engine.Invalid("compound-limit-exceeded", "compound query exceeds %d terms", limit)
	}
	if len(seeds) == 0 {
		seeds = append(seeds, sqlArm{sql: r.empty(definition.Arity)})
	}
	if r.boundArms != nil {
		r.boundArms[definition.Relation] = seeds
	}
	label := ""
	if definition.Recursive {
		label = "Recursive seed: "
	}
	body := renderArms(seeds, "\nUNION ALL\n", func(arm sqlArm) string {
		return arm.render(label)
	})
	if reverse {
		body = r.reverseWalk(definition, walk.LinearStep, body)
	} else if linear {
		body = r.forwardSeeds(definition.Relation, walk.LinearStep, body)
	}
	if len(steps) != 0 {
		if !r.profile.LateralInRecursiveStep {
			r.err = engine.Invalid("unsupported-recursion", "recursive steps require lateral joins")
		}
		step := r.alias("step")
		body = "(" + body + ")\nUNION\n" + r.profile.RecursiveStep(name, r.alias("recursive_row"), step, steps)
	}
	columns := r.relationColumns(definition.Relation)
	if _, native := r.nativePositions[definition.Relation]; native {
		columns = append(columns, "verdict_native")
	}
	if r.proof {
		columns = append(columns, "witness", "ancestry")
	}
	var scope *SelectBlock
	if len(seeds) == 1 && !linear && !definition.Recursive {
		scope = seeds[0].scope
		if scope != nil {
			scope.provenance = seeds[0].provenance
		}
	}
	return body, columns, scope
}

func (r *planner) source(relation engine.Relation, source language.Source) sqlArm {
	alias := ""
	if r.layouts != nil || len(r.outerQualifiers) != 0 {
		alias = r.scanAlias(source.Table)
	}
	table, terms, tests := r.sourceScan(relation, source, alias)
	projection := r.selectTerms(relation, terms, nil, "", nil, -1)
	if position, native := r.nativePositions[relation]; native {
		projection += ", " + whereColumn(alias, source.Columns[position].Name)
	}
	from := ""
	if table != "" {
		from = " FROM " + table
	}
	arm := sqlArm{sql: selectPrefix(r.deduplicateSeeds[relation]) + projection + from + where(tests)}
	if !r.deduplicateSeeds[relation] {
		arm.scope = r.selectBlock(relation, table, tests, terms)
	}
	return arm
}

func (r *planner) sourceScan(relation engine.Relation, source language.Source, alias string) (string, []termSQL, []string) {
	var terms []termSQL
	var tests []string
	rejectedNulls := make(map[string]bool)
	elided := r.elideRootSource(relation, source)
	if elided {
		alias = r.request.Outer.RootTable.Qualifier
	}
	table := RelationName(source.Schema, source.Table)
	if alias == "" {
		for _, demand := range r.demands[relation] {
			if demand.Query != 0 {
				if variable, ok := r.request.Query.Terms[demand.Query-1].(values.Variable); ok &&
					variable.Name == "candidate" && len(r.request.Candidates) != 0 {
					alias = "mapped_source"
					break
				}
			}
		}
	}
	position, correlated := r.outerSources[relation]
	for i, column := range source.Columns {
		identifier := Quote(column.Name)
		if alias != "" {
			identifier = alias + "." + identifier
		}
		nonnull := false
		value := r.profile.collate(r.profile.Cast(identifier, "text"))
		if column.Physical == "boolean" || column.Physical == "bool" {
			value = "CASE WHEN " + identifier + " THEN " + r.profile.Cast("'true'", "text") + " ELSE " + r.profile.Cast("'false'", "text") + " END"
		}
		physical := language.PhysicalType(column.Physical)
		term := termSQL{tag: r.literal(column.Tag), value: value}
		if r.layouts != nil {
			term = r.physicalTerm(term.tag, identifier, physical)
			term.rawText = physical == "text"
			term.input = alias
		}
		term.column = identifier
		terms = append(terms, term)
		if correlated && i == position && column.Tag == r.request.Outer.Tag && physical == r.request.Outer.Physical {
			ref := r.physicalTerm(term.tag, "(SELECT value FROM "+r.outerName+")", physical)
			tests = append(tests, r.scalarEquality(term, ref))
			nonnull = true
		}
		if demand := r.demands[relation]; len(demand) != 0 && demand[i].Query != 0 {
			position := demand[i].Query - 1
			if input, ground := r.request.Query.Terms[position].(values.GroundTerm); ground && input.Tag() == column.Tag {
				query := r.queryGround(position, input)
				tests = append(tests, r.sourceEquality(term, query))
				nonnull = true
			} else if outer := r.request.Outer; outer != nil && position == outer.Position && outer.Tag == column.Tag && (!r.output.Predicate || r.boundArms != nil) {
				ref := r.outerTerm()
				if !outer.Direct && r.boundArms == nil {
					ref = r.physicalTerm(r.literal(outer.Tag), "(SELECT value FROM "+r.outerName+")", outer.Physical)
				}
				tests = append(tests, r.scalarEquality(term, ref))
				nonnull = true
			} else if variable, free := r.request.Query.Terms[position].(values.Variable); free &&
				variable.Name == "candidate" && len(r.request.Candidates) != 0 {
				// The candidate relation also has columns named tag and value.
				// Qualify the mapped operand inside the correlated probe.
				tests = append(tests, r.candidateMatch(term))
				nonnull = true
			}
		}
		if demand := r.demands[relation]; len(demand) != 0 && demand[i].Query == 0 && len(demand[i].Literals) != 0 {
			var alternatives []values.GroundTerm
			for _, v := range demand[i].Literals {
				if v.Tag() == column.Tag {
					alternatives = append(alternatives, v)
				}
			}
			if len(alternatives) > 0 {
				tests = append(tests, r.literalFilter(term, alternatives))
				nonnull = true
			}
		}
		if demand := r.demands[relation]; len(demand) != 0 && demand[i].Runtime != "" && demand[i].Tag == column.Tag {
			tests = append(tests, r.sourceEquality(term, r.expression(values.Runtime(demand[i].Runtime), nil, "")))
			nonnull = true
		}
		if column.Literal != nil {
			comparison := termSQL{value: r.literal(column.Literal.Text())}
			if !r.request.Fragment {
				comparison = r.ground(*column.Literal, "program")
			} else if r.layouts != nil {
				comparison = r.literalTerm(*column.Literal, comparison.value)
			}
			tests = append(tests, r.scalarEquality(term, comparison))
			nonnull = true
		}
		if nonnull || rejectsNull(source.Where, column.Name) {
			rejectedNulls[identifier] = true
		} else {
			guard := identifier + " IS NOT NULL"
			if !slices.Contains(tests, guard) {
				tests = append(tests, guard)
			}
		}
	}
	if elided {
		table = ""
	} else if alias != "" {
		table += " AS " + alias
	}
	if filter := r.profile.filter(source.Where, alias, r.request.DefensiveCollation, true); filter != "" {
		tests = append(tests, filter)
	}
	if r.proofDomain != nil {
		tests = append(tests, r.proofDomain.sourceTests(source)...)
	}
	return table, terms, withoutNonNullGuards(tests, rejectedNulls)
}

func (r *planner) fact(relation engine.Relation, fact values.Fact, origin string) string {
	terms := make([]termSQL, len(fact.Terms))
	for i, term := range fact.Terms {
		terms[i] = r.ground(term, fmt.Sprintf("%s:%d", origin, i))
	}
	return "SELECT " + r.selectTerms(relation, terms, nil, "", nil, -1)
}

const allowedRow = "allow_row"

func (r *planner) rule(relation engine.Relation, clause engine.Clause, gate bool, arms map[int]sqlArm) sqlArm {
	bound := make(map[string]termSQL)
	var from, tests, witness, scanTests []string
	var mapped []mappedCall
	var provenance []provenanceStep
	joinAliases := make(map[int]string)
	nonnull := make(map[string]bool)
	ancestry := ""
	for _, join := range clause.Joins {
		alias := r.alias("recursive_row")
		if clause.Index == -1 {
			alias = r.alias(allowedRow)
		} else if !join.Self {
			alias = r.scanAlias(join.Relation.Name)
		}
		joinAliases[join.Index] = alias
		var input string
		var columns []termSQL
		arm, chosen := arms[join.Index]
		scope := r.inlineScopes[join.Relation]
		if chosen {
			scope = arm.scope
		}
		// A live synthetic antijoin can refer to allowed_row from inside
		// its deny arm, so that scope must keep the allow row alias.
		if scope != nil && len(clause.Joins) == 1 && !join.Self && !clause.Recursive &&
			(clause.Index != -1 || r.emptyRelations[engine.Relation{Name: "deny", Arity: 3}]) {
			input, columns = scope.from, scope.columns
			if !chosen {
				provenance = appendInputSteps(provenance, scope.provenance)
			}
			scanTests = append(scanTests, scope.tests...)
		} else if join.Self {
			if r.proof {
				ancestry = alias + ".ancestry"
			}
		} else if source, ok := r.flat[join.Relation]; ok {
			if !chosen {
				provenance = appendInputSteps(provenance, declarationSteps(source.Provenance))
			}
			if !clause.Recursive && (r.membership() || r.request.distinctBindings()) {
				call := mappedCall{source: source, terms: join.Terms, demands: r.demands[join.Relation]}
				if r.redundantMappedCall(mapped, call) {
					continue
				}
				mapped = append(mapped, call)
			}
			var filters []string
			input, columns, filters = r.sourceScan(join.Relation, source, alias)
			scanTests = append(scanTests, filters...)
		} else if definition := r.flatContext[join.Relation]; definition != nil {
			if !chosen {
				for _, context := range definition.Context {
					provenance = appendInputSteps(provenance, declarationSteps(context.Provenance))
				}
			}
			var filters []string
			input, columns, filters = r.contextScan(definition, alias)
			scanTests = append(scanTests, filters...)
		} else if chosen {
			input = r.derivedInput(join.Relation, alias, arm.sql)
		} else {
			input = r.input(join.Relation, alias)
		}
		var on []string
		if len(from) != 0 && !join.Self && input != "" {
			on = []string{}
		}
		conditions, predicates := r.matchTerms(join.Relation, join.Terms, alias, columns, bound, "program", nonnull, on)
		tests = append(tests, conditions...)
		if input != "" {
			from = appendJoin(from, input, predicates)
		}
		if r.proof {
			witness = append(witness, alias+".witness")
		}
	}
	tests = append(tests, withoutNonNullGuards(scanTests, nonnull)...)
	for _, equality := range clause.Equalities {
		bound[equality.Name] = r.expression(equality.Term, bound, "program")
	}
	if demand := r.bindHeadDemand(clause, bound, gate); demand != "" {
		from = appendJoin(from, demand, nil)
	}
	for _, filter := range clause.LiteralFilters {
		if r.mappedLiteralFilter(clause, filter) {
			continue
		}
		term := r.expression(filter.Term, bound, "program")
		tests = append(tests, r.literalFilter(term, filter.Values))
	}
	positiveTests := slices.Clone(tests)
	var ordered []string
	for _, check := range clause.Tests {
		goal := check.Goal
		if goal.Comparison != "" {
			test, invalid := r.comparison(goal, bound)
			if invalid != "" && r.layouts == nil && (!r.request.Fragment || r.plan.MayCompareIdentity(clause, goal.Left, goal.Right)) {
				ordered = append(ordered, invalid)
			}
			tests = append(tests, test)
		} else if goal.Negated {
			alias := r.scanAlias(check.Relation.Name)
			input := check.Relation
			if r.emptyRelations[input] {
				continue
			}
			tests = append(tests, "NOT EXISTS (SELECT 1 FROM "+r.input(input, alias)+
				where(r.conditions(input, goal.Atom.Terms, alias, maps.Clone(bound), "program"))+")")
		}
	}
	head := make([]termSQL, len(clause.Head.Terms))
	for i, term := range clause.Head.Terms {
		if gate && i == r.gateInput.Position {
			continue
		}
		head[i] = r.expression(term, bound, "program")
		if r.fixedColumn(relation, i) && r.fixedRuntimeAssignment(clause, i, r.fixed[relation][i]) {
			input := r.fixed[relation][i].Query - 1
			tests = append(tests, r.equal(head[i], r.queryGround(input, r.request.Query.Terms[input].(values.GroundTerm))))
		}
		if gate && !r.clauseEnforces(clause, term, engine.Demand{Query: i + 1}) {
			tests = append(tests, r.equal(head[i], r.gateArgument(i)))
		}
		if variable, ok := term.(values.Variable); ok && variable.Type != "" {
			tests = r.checkTag(tests, head[i], variable.Type)
		}
	}
	if len(ordered) != 0 {
		guardFrom := slices.Clone(from)
		if clause.Recursive {
			guardFrom = appendJoin(guardFrom, r.names[relation]+" AS "+r.alias("recursive_row"), nil)
		}
		input := ""
		if len(guardFrom) != 0 {
			input = " FROM " + strings.Join(guardFrom, "")
		}
		r.comparisonGuards = append(r.comparisonGuards, "EXISTS (SELECT 1"+input+where(append(positiveTests, "("+strings.Join(ordered, " OR ")+")"))+")")
	}
	if ancestry != "" {
		tests = append(tests, "NOT ("+r.profile.ProofContains(ancestry, r.profile.ProofEntry(proofTerms(head)))+")")
	}
	sql := "SELECT 1"
	if !gate {
		sql = "SELECT " + r.selectTerms(relation, head, witness, ancestry, bound, clause.Index)
	}
	if position, native := r.nativePositions[relation]; native {
		variable := clause.Head.Terms[position].(values.Variable)
		for _, join := range clause.Joins {
			index, projected := r.nativePositions[join.Relation]
			if projected {
				input, ok := join.Terms[index].(values.Variable)
				if ok && input.Name == variable.Name {
					sql += ", " + joinAliases[join.Index] + ".verdict_native"
					break
				}
			}
		}
	}
	arm := sqlArm{sql: sql + where(tests), provenance: provenance}
	if len(from) != 0 {
		input := strings.Join(from, "")
		arm.sql = sql + " FROM " + input + where(tests)
		if !gate && !clause.Recursive {
			arm.scope = r.selectBlock(relation, input, tests, head)
		}
	} else if !gate && !clause.Recursive && r.request.Outer != nil && r.request.Outer.RootTable != nil {
		arm.scope = r.selectBlock(relation, "", tests, head)
	}
	return arm
}

// SelectBlock lets a containing SELECT reference the producer's projected
// values directly. Keep the same casts and collations as the derived columns.
func (r *planner) selectBlock(relation engine.Relation, from string, tests []string, head []termSQL) *SelectBlock {
	if r.layouts[relation] == nil || r.proof {
		return nil
	}
	columns := make([]termSQL, len(head))
	for i, term := range head {
		if !r.omitted(relation, i) {
			dst := r.storage(relation, i)
			value := r.projectValue(term, dst.physical)
			columns[i] = r.physicalTerm(term.tag, value, dst.physical)
			columns[i].collated = dst.physical == "text" && strings.HasSuffix(value, r.profile.Collation)
			if value == term.column {
				columns[i].column = term.column
			}
		}
	}
	return &SelectBlock{from: from, tests: tests, columns: columns}
}

func (r *planner) bindHeadDemand(clause engine.Clause, bound map[string]termSQL, gate bool) string {
	demand := ""
	for _, i := range clause.DemandPositions(engine.Of(r.request.Query)) {
		variable := clause.Head.Terms[i].(values.Variable)
		if bound[variable.Name].tag != "" {
			continue
		}
		if gate {
			if i != r.gateInput.Position {
				bound[variable.Name] = r.gateArgument(i)
			}
			continue
		}
		// The generated antijoin inlines deny under the current allow row.
		// That row also supplies positions left open for enumeration.
		if r.layouts != nil && clause.Head.Name == "deny" && r.request.Query.Name == "authorize" {
			if input, ok := r.request.Query.Terms[i].(values.GroundTerm); ok {
				bound[variable.Name] = r.queryGround(i, input)
			} else {
				bound[variable.Name] = r.relationTerm(engine.Relation{Name: "allow", Arity: 3}, r.alias(allowedRow), i)
			}
			continue
		}
		input := r.request.Query.Terms[i]
		switch input := input.(type) {
		case values.GroundTerm:
			bound[variable.Name] = r.queryGround(i, input)
		case values.Runtime:
			bound[variable.Name] = r.expression(input, nil, "")
		case values.Variable:
			if input.Name == "candidate" && len(r.request.Candidates) > 0 {
				r.candidateNeedsText = true
				bound[variable.Name] = termSQL{tag: r.candidateTagSQL(), value: r.candidateName + ".value"}
				demand = r.candidateName
			} else if input.Name == "value" && r.request.Outer != nil {
				bound[variable.Name] = r.outerTerm()
				if !r.request.Outer.Direct {
					demand = r.outerName
				}
			}
		}
	}
	return demand
}

func (r *planner) candidateRelation() string {
	r.output.UUIDCandidates = r.candidateType == "uuid"
	physical := "text"
	if r.request.NativeArrayBinds && r.candidateType != "" {
		physical = r.candidateType
	}
	value := r.arrayParameter(CandidateColumn(r.request.Candidates, false, r.output.UUIDCandidates), "candidate-array:value", physical)
	if r.candidateType != "" && r.candidateType != physical {
		value = r.profile.Cast(value, r.candidateType+"[]")
	}
	input := CandidateRows{Name: r.candidateName, Physical: r.candidateType, Values: value}
	if r.candidateType == "" && r.candidateTag == "" {
		input.Tags = r.arrayParameter(CandidateColumn(r.request.Candidates, true, false), "candidate-array:tag", "text")
	}
	return r.profile.CandidateRows(input)
}

func (r *planner) arrayParameter(value any, origin, physical string) string {
	if input, ok := r.request.StaticInputs[origin]; ok {
		if input.Physical == physical {
			return input.SQL
		}
		return r.profile.Cast("("+input.SQL+")", physical+"[]")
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

func (r *planner) query(root engine.Relation) string {
	var selections, tests []string
	bound := make(map[string]termSQL)
	seen := make(map[string]bool)
	rootAlias := r.alias("root")
	if arms := r.boundArms[root]; len(arms) != 0 {
		for _, term := range r.request.Query.Terms {
			if variable, ok := term.(values.Variable); ok && !slices.Contains(r.output.Bindings, variable.Name) {
				r.output.Bindings = append(r.output.Bindings, variable.Name)
			}
		}
		return r.boundPredicate(root, arms, rootAlias)
	}
	from := r.input(root, rootAlias)
	var projected []termSQL
	if scope := r.inlineScopes[root]; scope != nil {
		from, projected = scope.from, scope.columns
		tests = append(tests, scope.tests...)
	}
	conditions, _ := r.matchTerms(root, r.request.Query.Terms, rootAlias, projected, bound, "query", nil, nil)
	tests = append(tests, conditions...)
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
			if r.request.NativeBindings && r.profile.NativeTypes[expression.physical] && expression.native != "" {
				switch {
				case timestampStorage(expression.physical):
					expression.value = r.profile.Epoch(expression.native, expression.physical)
				case integerStorage(expression.physical), expression.physical == "uuid", expression.physical == "boolean":
					expression.value = expression.native
				}
			}
			selections = append(selections, fmt.Sprintf("%s AS t%d_tag", expression.tag, i), fmt.Sprintf("%s AS t%d_value", expression.value, i))
			r.output.Bindings = append(r.output.Bindings, variable.Name)
		}
	}
	if len(r.request.Candidates) != 0 && !r.scansCandidates(root) {
		tests = append(tests, r.candidateMatch(bound["candidate"]))
	}
	if r.names[root] == "" && r.inline[root] == "" {
		from = "(" + r.empty(root.Arity) + ")"
		names := columns(root.Arity)
		if r.proof {
			names = append(names, "witness", "ancestry")
		}
		from += " AS " + rootAlias + "(" + strings.Join(names, ", ") + ")"
	}
	if r.output.Predicate {
		return r.membershipPredicate(bound["value"], from, tests)
	}
	if r.request.Outer != nil {
		if r.request.Outer.Direct {
			tests = r.correlate(tests, bound["value"], r.request.Outer)
			if actor := r.request.OuterActor; actor != nil {
				tests = r.correlate(tests, bound["actor"], actor)
			}
			return "SELECT 1 FROM " + from + where(tests)
		}
		tests = r.correlate(append(tests, r.outerName+".value IS NOT NULL"), bound["value"], r.request.Outer)
		return "SELECT 1 FROM " + from + " CROSS JOIN " + r.outerName + where(tests)
	}
	if r.request.Mode == Bindings && len(r.gates) != 0 {
		tests = append(slices.Clone(r.gates), tests...)
	}
	source := " FROM " + from + where(tests)
	if projection := r.request.Projection; projection != nil {
		column := r.storage(root, projection.Position)
		if column.tag == projection.Tag && column.physical == projection.Physical {
			r.output.NativeProjection = true
			value := r.relationTerm(root, rootAlias, projection.Position)
			if projected != nil && !r.omitted(root, projection.Position) {
				value = projected[projection.Position]
			}
			return "SELECT DISTINCT " + value.native + " AS value" + source
		}
		if r.output.NativeProjection {
			return "SELECT DISTINCT root.verdict_native AS value" + source
		}
	}
	switch r.request.Mode {
	case Check:
		return r.checkResult("EXISTS (SELECT 1" + source + ")")
	case Proof:
		return "SELECT " + r.profile.Cast("root.witness", "text") + " AS proof_steps" + source + " LIMIT 1"
	default:
		if len(selections) == 0 {
			selections = []string{"1 AS unit"}
		}
		return r.bindingsSQL(selections, source)
	}
}

func (r *planner) outerTerm() termSQL { return r.outerColumnTerm(r.request.Outer) }

func (r *planner) outerColumnTerm(outer *OuterColumn) termSQL {
	column := r.outerName + ".value"
	if outer.Direct {
		column = outer.Reference
	}
	value := r.profile.collate(r.profile.Cast(column, "text"))
	if outer.Physical == "boolean" {
		value = "CASE " + column + " WHEN TRUE THEN " + r.profile.Cast("'true'", "text") + " WHEN FALSE THEN " + r.profile.Cast("'false'", "text") + " END"
	}
	tag := r.literal(outer.Tag)
	if r.layouts != nil || outer.Physical == "uuid" || timestampStorage(outer.Physical) {
		term := r.physicalTerm(tag, column, outer.Physical)
		term.rawText = outer.Physical == "text"
		return term
	}
	return termSQL{tag: tag, value: value, rawText: outer.Physical == "text"}
}

func (r *planner) conditions(relation engine.Relation, terms []values.Term, alias string, bound map[string]termSQL, origin string) []string {
	tests, _ := r.matchTerms(relation, terms, alias, nil, bound, origin, nil, nil)
	return tests
}

func (r *planner) matchTerms(relation engine.Relation, terms []values.Term, alias string, columns []termSQL, bound map[string]termSQL, origin string, nonnull map[string]bool, on []string) ([]string, []string) {
	var tests []string
	for i, term := range terms {
		if r.deadColumn(relation, i) {
			continue
		}
		column := r.relationTerm(relation, alias, i)
		if columns != nil && !r.omitted(relation, i) {
			column = columns[i]
		}
		if !r.omitted(relation, i) {
			column.input = alias
		}
		variable, isVariable := term.(values.Variable)
		if isVariable {
			if variable.Type != "" {
				tests = r.checkTag(tests, column, variable.Type)
			}
			_, exists := bound[variable.Name]
			if !exists {
				bound[variable.Name] = column
				continue
			}

		}
		ground, isGround := term.(values.GroundTerm)
		if isGround && origin == "program" {
			if filters := r.literalScans[relation]; len(filters) > i && len(filters[i]) == 1 && filters[i][0] == ground {
				continue
			}
		}
		var expression termSQL
		if origin == "query" && isGround {
			expression = r.queryGround(i, ground)
		} else {
			expression = r.expression(term, bound, fmt.Sprintf("%s:%d", origin, i))
		}
		test := r.equal(column, expression)
		if nonnull != nil && test != "TRUE" {
			nonnull[column.column], nonnull[expression.column] = true, true
		}
		if on != nil && isVariable && expression.input != "" && expression.input != alias && expression.input != r.alias("recursive_row") && column.input != "" && test != "TRUE" {
			on = append(on, test)
		} else {
			tests = append(tests, test)
		}
	}
	return tests, on
}

func (r *planner) queryGround(position int, term values.GroundTerm) termSQL {
	if slices.Contains(r.request.PolymorphicInputs, position) {
		tag := r.parameter(term.Tag(), fmt.Sprintf("query-tag:%d", position))
		value := r.parameter(term.Text(), fmt.Sprintf("query:%d", position))
		return r.physicalTerm(tag, value, "text")
	}
	if r.queryIsLiteral(position, term) {
		return r.ground(term, "program")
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

func (r *planner) comparison(goal language.Goal, bound map[string]termSQL) (string, string) {
	left := r.expression(goal.Left, bound, "program")
	right := r.expression(goal.Right, bound, "program")
	switch goal.Comparison {
	case "=":
		return r.comparisonEquality(left, right, goal.Negated), ""
	case "!=":
		return r.comparisonEquality(left, right, !goal.Negated), ""
	}
	if r.layouts != nil && left.tag == right.tag {
		switch {
		case left.tag == r.literal("integer") && integerStorage(left.physical) && integerStorage(right.physical),
			left.tag == r.literal("boolean") && left.physical == "boolean" && right.physical == "boolean":
			return negate(left.native+" "+goal.Comparison+" "+right.native, goal.Negated), ""
		case left.tag == r.literal("string") && left.physical == "text" && right.physical == "text":
			leftSQL, rightSQL := r.comparableText(left, right)
			return negate(r.profile.collate(leftSQL)+" "+goal.Comparison+" "+rightSQL, goal.Negated), ""
		}
	}
	if a, b, ok := r.timestampOperands(left, right, true); ok {
		return negate(a+" "+goal.Comparison+" "+b, goal.Negated), ""
	}
	// CASE protects the numeric conversion when either operand belongs to a
	// heterogeneous relation. String comparisons use deterministic text ordering.
	order := fmt.Sprintf("CASE WHEN %s = 'integer' AND %s = 'integer' THEN %s %s %s "+
		"WHEN %s = 'string' AND %s = 'string' THEN %s %s %s "+
		"WHEN %s = 'boolean' AND %s = 'boolean' THEN %s %s %s ELSE FALSE END",
		left.tag, right.tag, r.profile.Cast(left.value, "bigint"), goal.Comparison, r.profile.Cast(right.value, "bigint"),
		left.tag, right.tag, r.profile.collate(left.value), goal.Comparison, r.profile.collate(right.value),
		left.tag, right.tag, r.profile.Cast(left.value, "boolean"), goal.Comparison, r.profile.Cast(right.value, "boolean"))
	return negate(order, goal.Negated), "(" + left.tag + " LIKE 'identity:%' OR " + right.tag + " LIKE 'identity:%')"
}

func (r *planner) guardComparisons(query string) string {
	selections := []string{"validation.invalid_identity_operand", "COALESCE(data.found, FALSE)"}
	switch r.request.Mode {
	case Check:
		selections = append(selections, "COALESCE(data.result, FALSE)")
	case Proof:
		selections = append(selections, "COALESCE(data.proof_steps, '')")
	case Bindings:
		if r.output.NativeProjection && r.request.Projection.Physical == "uuid" {
			selections = append(selections, "COALESCE(data.value, "+r.profile.Cast("'00000000-0000-0000-0000-000000000000'", "uuid")+")")
			break
		}
		if len(r.output.Bindings) == 0 {
			selections = append(selections, "COALESCE(data.unit, 0)")
		}
		for i := range r.output.Bindings {
			selections = append(selections, fmt.Sprintf("COALESCE(data.t%d_tag, '')", i), fmt.Sprintf("COALESCE(data.t%d_value, '')", i))
		}
	}
	return r.profile.ValidateComparisons(query, r.comparisonGuards, selections)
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
	term := termSQL{tag: r.literal(value.Tag()), value: sql}
	if r.layouts != nil {
		term = r.literalTerm(value, sql)
	}
	term.constant = isProgramOrigin(origin)
	if strings.HasPrefix(value.Tag(), "identity:") && (strings.HasPrefix(origin, "query:") || strings.HasPrefix(origin, "runtime:")) {
		term.parameter, _ = strings.CutSuffix(sql, r.profile.TextSuffix)
		term.uuidInput = r.request.ContextUUIDTags[value.Tag()]
	}
	return term
}

func (r *planner) candidateTagSQL() string {
	if r.candidateTag != "" {
		return r.literal(r.candidateTag)
	}
	return r.candidateName + ".tag"
}

// candidateMatch keeps mixed candidate types safe to compare even if PostgreSQL
// reorders the tag and scalar predicates.
func (r *planner) candidateMatch(value termSQL) string {
	tag, text := r.candidateTagSQL(), r.candidateName+".value"
	if r.candidateType != "" && value.physical == r.candidateType {
		candidate := r.physicalTerm(tag, r.candidateName+".native", r.candidateType)
		return "EXISTS (SELECT 1 FROM " + r.candidateName + " WHERE " + r.equal(value, candidate) + ")"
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
		native := "CASE WHEN " + tag + " = " + r.literal(kind) + " THEN " + r.profile.NativeBound(text, value.physical) + " END"
		candidate = r.physicalTerm(tag, "("+native+")", value.physical)
	}
	return "EXISTS (SELECT 1 FROM " + r.candidateName + " WHERE " + r.equal(value, candidate) + ")"
}

// groundValue embeds policy constants while preserving bind slots for caller values.
func (r *planner) groundValue(value values.GroundTerm, origin string) string {
	if isProgramOrigin(origin) {
		return r.literal(value.Text())
	}
	return r.parameter(value.Text(), origin)
}

func isProgramOrigin(origin string) bool {
	return origin == "program" || strings.HasPrefix(origin, "program:")
}

func (r *planner) parameter(value, origin string) string {
	return r.profile.Cast(r.bindParameter(value, origin), "text")
}

// bindParameter assigns one slot to each request input in the statement.
func (r *planner) bindParameter(value any, origin string) string {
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
	return r.profile.Placeholder(index)
}

func (r *planner) empty(arity int) string {
	list := make([]string, len(columns(arity)))
	for i := range list {
		list[i] = r.profile.Cast("NULL", "text")
	}
	if r.proof {
		list = append(list, r.profile.Cast("NULL", r.profile.ProofStorage), r.profile.Cast("NULL", r.profile.ProofStorage))
	}
	return "SELECT " + strings.Join(list, ", ") + " WHERE FALSE"
}

func (r *planner) selectTerms(relation engine.Relation, terms []termSQL, witness []string, ancestry string, bound map[string]termSQL, ruleIndex int) string {
	projection := r.project(relation, terms)
	if r.proof {
		step := ProofStep{Name: r.literal(relation.Name), Terms: proofTerms(terms), Rule: ruleIndex, Children: len(witness)}
		for _, variable := range slices.Sorted(maps.Keys(bound)) {
			term := bound[variable]
			step.Bindings = append(step.Bindings, ProofBinding{Name: r.literal(variable), Term: ProofTerm{term.tag, term.value}})
		}
		trace := strings.Join(append(witness, r.profile.ProofStep(step)), " || ")
		entry := r.profile.ProofEntry(step.Terms)
		if ancestry != "" {
			entry = r.profile.ProofAppend(ancestry, entry)
		}
		projection += ", " + trace + ", " + entry
	}
	return projection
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

func proofTerms(terms []termSQL) []ProofTerm {
	pairs := make([]ProofTerm, len(terms))
	for i, term := range terms {
		pairs[i] = ProofTerm{term.tag, term.value}
	}
	return pairs
}

func (r *planner) checkTag(tests []string, term termSQL, typ string) []string {
	tag := r.literal(language.Tag(typ))
	if term.tag == tag {
		return tests
	}
	return append(tests, term.tag+" = "+tag)
}

func (r *planner) equal(a, b termSQL) string {
	if a.staticOrigin != "" && a.staticOrigin == b.staticOrigin && a.tag == b.tag && a.value == b.value {
		return "TRUE"
	}
	// The non-direct bound predicate rejects a NULL outer value before any
	// probe can authorize it. Virtual columns can both refer to that value.
	if outer := r.request.Outer; outer != nil && !outer.Direct && r.boundArms != nil &&
		a.tag == b.tag && a.physical == b.physical && a.value == b.value && a.value == r.outerTerm().value {
		return "TRUE"
	}
	if a.tag == b.tag && a.value == b.value && a.column == "" && b.column == "" && strings.HasPrefix(a.value, "$") {
		return "TRUE"
	}
	if a.constant && b.constant {
		if a.tag == b.tag && a.value == b.value {
			return "TRUE"
		}
		return "FALSE"
	}
	if a.tag == b.tag {
		return r.scalarEquality(a, b)
	}
	return "(" + a.tag + " = " + b.tag + " AND " + r.scalarEquality(a, b) + ")"
}

func withoutNonNullGuards(tests []string, nonnull map[string]bool) []string {
	return slices.DeleteFunc(tests, func(test string) bool {
		column, guard := strings.CutSuffix(test, " IS NOT NULL")
		return guard && nonnull[column]
	})
}

func appendJoin(from []string, input string, on []string) []string {
	if len(from) == 0 {
		return append(from, input)
	}
	if len(on) == 0 {
		return append(from, " CROSS JOIN "+input)
	}
	return append(from, " JOIN "+input+" ON "+strings.Join(on, " AND "))
}

func where(tests []string) string {
	var sql strings.Builder
	separator := " WHERE "
	seen := make(map[string]bool, len(tests))
	for _, test := range tests {
		if test == "TRUE" || seen[test] {
			continue
		}
		seen[test] = true
		sql.WriteString(separator)
		sql.WriteString(test)
		separator = " AND "
	}
	return sql.String()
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

func (r *planner) literal(value string) string {
	return r.profile.Cast(r.profile.QuoteString(value), "text")
}

// input references a CTE or inserts the definition at the call site.
func (r *planner) input(relation engine.Relation, alias string) string {
	if body := r.inline[relation]; body != "" {
		return r.derivedInput(relation, alias, body)
	}
	return r.names[relation] + " AS " + alias
}

func (r *planner) derivedInput(relation engine.Relation, alias, body string) string {
	return "(" + body + ") AS " + alias + "(" + strings.Join(r.relationColumns(relation), ", ") + ")"
}

func (r *planner) membership() bool {
	return r.request.Mode == Check || r.request.Outer != nil
}

func (request Request) distinctBindings() bool {
	return request.Distinct || request.Projection != nil || request.Limit > 0
}

func selectPrefix(distinct bool) string {
	if distinct {
		return "SELECT DISTINCT "
	}
	return "SELECT "
}

func (r *planner) bindingsSQL(selections []string, source string) string {
	sql := selectPrefix(r.request.distinctBindings()) + strings.Join(selections, ", ") + source
	if r.request.Limit > 0 {
		sql += fmt.Sprintf(" LIMIT %d", r.request.Limit)
	}
	return sql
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
