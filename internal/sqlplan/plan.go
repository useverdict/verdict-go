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

// Statement records result metadata and bind values for the emitter.
type Statement struct {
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
	profile            DialectProfile
	plan               *engine.Plan
	candidateName      string
	candidateType      string
	candidateTag       string
	gateInput          *TypedColumn
	candidateNeedsText bool
	recursiveKeys      map[engine.Relation]int
	scanKeys           map[engine.Relation]int
	outerName          string
	outerQualifiers    map[string]bool
	gates              []Expr
	membershipInput    Expr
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
	inline             map[engine.Relation]Expr
	inlineScopes       map[engine.Relation]*scope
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
	comparisonGuards   []Expr
	err                error
}

func Build(plan *engine.Plan, request Request, profile DialectProfile) (SqlPlan, error) {
	return renderRequest(profile, plan, request, true, true, true)
}

func Fallback(plan *engine.Plan, request Request, profile DialectProfile) (SqlPlan, error) {
	return renderRequest(profile, plan, request, false, false, true)
}

func renderRequest(profile DialectProfile, plan *engine.Plan, request Request, scopeProof, inlineMembership, nativeCandidates bool) (SqlPlan, error) {
	r := planner{profile: profile, plan: plan, request: request, names: make(map[engine.Relation]string), proof: request.Mode == Proof}
	reserved := make(map[string]bool)
	r.outerQualifiers = request.StaticInputs.qualifiers()
	if profile.CaseInsensitiveNames {
		for name := range r.outerQualifiers {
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
	r.scanAliases = map[string]bool{r.alias("recursive_row"): true, r.alias(allowedRow): true}
	maps.Copy(r.scanAliases, r.outerQualifiers)
	root := engine.Of(request.Query)
	definitions := plan.Reachable(root)

	stratified := slices.ContainsFunc(definitions, func(d *engine.Definition) bool { return d.IsStratum() })
	scopeProof = scopeProof && !stratified
	if scopeProof && r.proof && profile.LateralInRecursiveStep {
		pathRenderer := r
		if query, ok := pathRenderer.mappedProofPath(definitions, root); ok {
			if pathRenderer.err != nil {
				return SqlPlan{}, pathRenderer.err
			}
			return SqlPlan{Body: query, Offset: request.Start, Result: pathRenderer.output}, nil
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
		r.actorWalk = request.OuterActor == nil && request.Outer != nil && request.Outer.Position == 2 && (request.Traversal == "actor" || !profile.LateralInRecursiveStep && !request.Correlated && request.Traversal == "") &&
			slices.ContainsFunc(definitions, func(d *engine.Definition) bool { return d.Recursive })
		if r.actorWalk {
			input[2].Query = 0
		}
		if request.Outer != nil && request.Outer.RootTable == nil && (request.Outer.Direct || request.StaticInputs != nil && !request.Correlated ||
			!profile.LateralInRecursiveStep && !request.Correlated && !slices.ContainsFunc(definitions, func(d *engine.Definition) bool { return d.Recursive })) {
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
				return SqlPlan{}, err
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
		r.inline = make(map[engine.Relation]Expr)
		r.inlineScopes = make(map[engine.Relation]*scope)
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
		if hasTimestampSource(definitions) || profile.UseNativeLayouts {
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
				reserved[r.identifierKey(source.Table)] = true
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
	if profile.NativeRangeScans {
		r.recursiveKeys = make(map[engine.Relation]int)
		r.scanKeys = make(map[engine.Relation]int)
		for _, definition := range definitions {
			for _, clause := range definition.Clauses {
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
			if step, ok := definition.LinearStep(); ok {
				r.recursiveKeys[step.Edge] = 1 - step.From
				for _, other := range definitions {
					if other.Name == step.Edge.Name && other.Arity == step.Edge.Arity {
						r.recursiveKeys[other.Relation] = 1 - step.From
					}
				}
			}
		}
	}
	var ctes []CTE
	if scopeProof {
		ctes = append(ctes, r.prepareProofDomain(definitions, root, reserved)...)
	}
	bounded := request.Mode == Check || request.Outer != nil && request.Correlated
	inline := optimize && inlineMembership && inlineForMembership(definitions, root, bounded)
	if bounded && inline {
		r.boundArms = make(map[engine.Relation][]sqlArm, len(definitions))
	}
	r.output.Predicate = r.actorWalk || request.Outer != nil &&
		(inline && (!request.Outer.Direct || r.boundArms != nil) || request.StaticInputs != nil && !request.Correlated)
	if request.Outer != nil && !request.Outer.Direct && !r.output.Predicate {
		ctes = append(ctes, CTE{Name: r.outerName, Columns: []string{"value"}, Body: scan([]Expr{external(request.Outer.Reference)}, Expr{}), Compact: true})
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
		ctes = append(ctes, CTE{Name: r.candidateName, Body: r.candidateRelation()})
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
			r.names[id] = allocateName(reserved, sqlIdentifier(id.Name, "relation"))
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
			cte := CTE{Quoted: true, Name: r.names[id], Columns: columns, Body: body, InlineHint: edges[id] && !definition.Recursive && r.profile.MaterializationHints}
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
		if !r.membershipInput.empty() {
			r.membershipInput = (sqlArm{sql: r.membershipInput, provenance: scope.provenance}).render("")
		} else {
			query = (sqlArm{sql: query, provenance: scope.provenance}).render("")
		}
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
	if r.output.StaticFalse || (request.Fragment || request.Mode == Check) && len(r.comparisonGuards) == 0 &&
		!slices.ContainsFunc(definitions, func(definition *engine.Definition) bool { return len(definition.Context) != 0 }) &&
		engine.Impossible(definitions, root, request.Context) {
		return SqlPlan{Body: scan([]Expr{as(no, "result")}, Expr{}), Result: Statement{StaticFalse: true}}, nil
	}
	if r.emptyRelations[root] && profile.PruneEmpty {
		ctes = nil
		recursive = false
	}
	result := SqlPlan{MaxCompoundTerms: profile.MaxCompoundTerms, Membership: r.membershipInput, CTEs: ctes, Recursive: recursive, Body: query, Offset: request.Start, Result: r.output}
	if len(r.gates) > 0 && request.Outer != nil {
		result.Gates = r.gates
		result.WrapExists = !r.output.Predicate
		result.Result.Predicate = true
	}
	if r.candidateType == "uuid" && r.candidateNeedsText {
		// Retain the original spellings for any branch that consumes text.
		return renderRequest(profile, plan, request, scopeProof, inlineMembership, false)
	}
	return result, nil
}

// definition renders the producer separately from its CTE or derived-table declaration.
func (r *planner) definition(definition *engine.Definition) (Expr, []string, *scope) {
	name := r.names[definition.Relation]
	var seeds []sqlArm
	var steps []Expr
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
		arm := sqlArm{sql: scan(r.selectTerms(definition.Relation, terms, nil, Expr{}, nil, -1), input, tests...)}
		arm.sql.Data.Block.Distinct = r.deduplicateSeeds[definition.Relation]
		if !r.deduplicateSeeds[definition.Relation] {
			arm.scope = r.selectBlock(definition.Relation, input, tests, terms)
		}
		for _, context := range definition.Context {
			arm.provenance = append(arm.provenance, declarationSteps(context.Provenance)...)
		}
		seeds = append(seeds, arm)
	}
	if len(seeds) > 1 && r.deduplicateSeeds[definition.Relation] {
		parts := make([]Expr, len(seeds))
		for i, seed := range seeds {
			parts[i] = seed.render("")
		}
		combined := compound(false, parts...)
		if r.profile.LateralInRecursiveStep {
			combined = group(combined)
		} else {
			combined = scan([]Expr{{Op: Star}}, derived(combined, "seeds", r.relationColumns(definition.Relation)...))
		}
		seeds = []sqlArm{{sql: combined}}
	}
	for _, clause := range definition.Clauses {
		if r.profile.PruneEmpty && !definition.Recursive && slices.ContainsFunc(clause.Joins, func(j engine.Join) bool { return r.emptyRelations[j.Relation] }) {
			continue
		}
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

	if len(seeds) == 0 && r.profile.PruneEmpty && !definition.Recursive && r.emptyRelations != nil {
		r.emptyRelations[definition.Relation] = true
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
	body := renderArms(seeds, Compound, func(arm sqlArm) Expr {
		return arm.render(label)
	})
	if reverse {
		body = r.reverseWalk(definition, walk.LinearStep, body)
	} else if linear {
		body = r.forwardSeeds(definition.Relation, walk.LinearStep, body)
	}
	if len(steps) != 0 {
		rec := typed(Recursive, name, body)
		rec.Qualifier = r.alias("recursive_row")
		rec.Data.Columns = []string{r.alias("step")}
		rec.Data.Arms = steps
		body = rec
	}
	columns := r.relationColumns(definition.Relation)
	if _, native := r.nativePositions[definition.Relation]; native {
		columns = append(columns, "verdict_native")
	}
	if r.proof {
		columns = append(columns, "witness", "ancestry")
	}
	var scope *scope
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
	projection := r.selectTerms(relation, terms, nil, Expr{}, nil, -1)
	if position, native := r.nativePositions[relation]; native {
		projection = append(projection, terms[position].column)
	}
	arm := sqlArm{sql: scan(projection, table, tests...)}
	arm.sql.Data.Block.Distinct = r.deduplicateSeeds[relation]

	if !r.deduplicateSeeds[relation] {
		arm.scope = r.selectBlock(relation, table, tests, terms)
	}
	return arm
}

func (r *planner) sourceScan(relation engine.Relation, source language.Source, alias string) (Expr, []termSQL, []Expr) {
	var terms []termSQL
	var tests []Expr
	rejectedNulls := make(map[Expr]bool)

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
	table := relationSource(source, alias)
	columnRef := func(name string) Expr { return mapped(alias, name) }
	if r.elideRootSource(relation, source) {
		table = Expr{}
		columnRef = r.request.Outer.RootTable.column
	}
	position, correlated := r.outerSources[relation]
	for i, column := range source.Columns {
		identifier := columnRef(column.Name)
		nonnull := false
		value := r.profile.collate(r.profile.Cast(identifier, "text"))
		if column.Physical == "boolean" || column.Physical == "bool" {
			value = op(BooleanText, identifier)
		}
		physical := language.PhysicalType(column.Physical)
		if r.profile.CheckStorage {
			tests = append(tests, typed(StorageGuard, physical, identifier))
		}
		term := termSQL{tag: r.literal(column.Tag), value: value}
		if r.layouts != nil {
			term = r.physicalTerm(term.tag, identifier, physical)
			term.rawText = physical == "text" && !r.profile.PreserveTextCollation
			term.input = alias
		}
		term.column = identifier
		terms = append(terms, term)
		if correlated && i == position && column.Tag == r.request.Outer.Tag && physical == r.request.Outer.Physical {
			ref := r.physicalTerm(term.tag, outerValue(r.outerName), physical)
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
					ref = r.physicalTerm(r.literal(outer.Tag), outerValue(r.outerName), outer.Physical)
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
			guard := op(NotNull, identifier)
			if r.profile.NativeRangeScans && len(source.Columns) > 1 && r.rangePosition(relation, source) == i {
				// Keep unconstrained nullable scans on the native storage range.
				min := literal("")
				if physical != "text" {
					min = Expr{Op: Number, Name: "-9223372036854775808"}
				}
				guard = typed(Compare, ">=", identifier, min)
			}
			if !containsExpr(tests, guard) {
				tests = append(tests, guard)
			}
		}
	}
	if filter := r.profile.filter(source.Where, columnRef, r.request.DefensiveCollation, true); !filter.empty() {
		tests = append(tests, filter)
	}
	if r.proofDomain != nil {
		tests = append(tests, r.proofDomain.sourceTests(source)...)
	}
	return table, terms, withoutNonNullGuards(tests, rejectedNulls)
}

func (r *planner) fact(relation engine.Relation, fact values.Fact, origin string) Expr {
	terms := make([]termSQL, len(fact.Terms))
	for i, term := range fact.Terms {
		terms[i] = r.ground(term, fmt.Sprintf("%s:%d", origin, i))
	}
	return scan(r.selectTerms(relation, terms, nil, Expr{}, nil, -1), Expr{})
}

const allowedRow = "allow_row"

func (r *planner) rule(relation engine.Relation, clause engine.Clause, gate bool, arms map[int]sqlArm) sqlArm {
	bound := make(map[string]termSQL)
	var from []Join
	var tests, witness, scanTests []Expr
	var mapped []mappedCall
	var provenance []provenanceStep
	joinAliases := make(map[int]string)
	nonnull := make(map[Expr]bool)
	ancestry := Expr{}
	for _, join := range clause.Joins {
		alias := r.alias("recursive_row")
		if clause.Index == -1 {
			alias = r.alias(allowedRow)
		} else if !join.Self {
			alias = r.scanAlias(join.Relation.Name)
		}
		joinAliases[join.Index] = alias
		var input Expr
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
			if !r.profile.LateralInRecursiveStep {
				input = r.input(relation, alias)
			}
			if r.proof {
				ancestry = col(alias, "ancestry")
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
			var filters []Expr
			input, columns, filters = r.sourceScan(join.Relation, source, alias)
			scanTests = append(scanTests, filters...)
		} else if definition := r.flatContext[join.Relation]; definition != nil {
			if !chosen {
				for _, context := range definition.Context {
					provenance = appendInputSteps(provenance, declarationSteps(context.Provenance))
				}
			}
			var filters []Expr
			input, columns, filters = r.contextScan(definition, alias)
			scanTests = append(scanTests, filters...)
		} else if chosen {
			input = r.derivedInput(join.Relation, alias, arm.sql)
		} else {
			input = r.input(join.Relation, alias)
		}
		var on []Expr
		if len(from) != 0 && !join.Self && !input.empty() {
			on = []Expr{}
		}
		conditions, predicates := r.matchTerms(join.Relation, join.Terms, alias, columns, bound, "program", nonnull, on)
		tests = append(tests, conditions...)
		if !input.empty() {
			from = appendJoin(from, input, predicates)
		}
		if r.proof {
			witness = append(witness, col(alias, "witness"))
		}
	}
	tests = append(tests, withoutNonNullGuards(scanTests, nonnull)...)
	for _, equality := range clause.Equalities {
		bound[equality.Name] = r.expression(equality.Term, bound, "program")
	}
	if demand := r.bindHeadDemand(clause, bound, gate); !demand.empty() {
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
	var ordered []Expr
	for _, check := range clause.Tests {
		goal := check.Goal
		if goal.Comparison != "" {
			test, invalid := r.comparison(goal, bound)
			if !invalid.empty() && r.layouts == nil && (!r.request.Fragment || r.plan.MayCompareIdentity(clause, goal.Left, goal.Right)) {
				ordered = append(ordered, invalid)
			}
			tests = append(tests, test)
		} else if goal.Negated {
			alias := r.scanAlias(check.Relation.Name)
			input := check.Relation
			if r.emptyRelations[input] {
				continue
			}
			source := r.input(input, alias)
			if !r.profile.LateralInRecursiveStep && source.Op == Derived && source.Data.Args[0].Op == Compound && r.hasGroundDemand(input) && !r.hasOpenDemand(input) {
				independent := scan([]Expr{{Op: Star}}, derived(source.Data.Args[0], "matched", source.Data.Columns...))
				independent.Data.Block.Barrier = true
				source = derived(independent, alias)
			}
			if !r.profile.LateralInRecursiveStep && source.Op == Derived && source.Data.Args[0].Op == Select && r.hasGroundDemand(input) {
				// Keep the bound scan independent of the outer row when SQLite
				// would flatten the antijoin and repeat a secondary lookup.
				block := *source.Data.Args[0].Data.Block
				block.Barrier = true
				source = derived(Expr{Op: Select, Data: &Operands{Block: &block}}, alias, source.Data.Columns...)
			}
			tests = append(tests, op(Not, op(Exists, probe(source, r.conditions(input, goal.Atom.Terms, alias, maps.Clone(bound), "program")...))))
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
		if clause.Recursive && r.profile.LateralInRecursiveStep {
			guardFrom = appendJoin(guardFrom, r.input(relation, r.alias("recursive_row")), nil)
		}
		r.comparisonGuards = append(r.comparisonGuards, op(Exists, selectBlock([]Expr{one}, guardFrom, append(positiveTests, group(op(Or, ordered...))))))
	}
	if !ancestry.empty() {
		tests = append(tests, op(Not, op(ProofContains, ancestry, proofEntry(head))))
	}
	projection := []Expr{one}
	if !gate {
		projection = r.selectTerms(relation, head, witness, ancestry, bound, clause.Index)
	}
	if position, native := r.nativePositions[relation]; native {
		variable := clause.Head.Terms[position].(values.Variable)
		for _, join := range clause.Joins {
			index, projected := r.nativePositions[join.Relation]
			if projected {
				input, ok := join.Terms[index].(values.Variable)
				if ok && input.Name == variable.Name {
					projection = append(projection, col(joinAliases[join.Index], "verdict_native"))
					break
				}
			}
		}
	}
	arm := sqlArm{sql: selectBlock(projection, from, tests), provenance: provenance}
	if !gate && !clause.Recursive && (len(from) > 0 || r.request.Outer != nil && r.request.Outer.RootTable != nil) {
		arm.scope = r.selectBlock(relation, joined(from), tests, head)
	}
	return arm
}

// SelectBlock lets a containing SELECT reference the producer's projected
// values directly. Keep the same casts and collations as the derived columns.
func (r *planner) selectBlock(relation engine.Relation, from Expr, tests []Expr, head []termSQL) *scope {
	if r.layouts[relation] == nil || r.proof {
		return nil
	}
	columns := make([]termSQL, len(head))
	for i, term := range head {
		if !r.omitted(relation, i) {
			dst := r.storage(relation, i)
			value := r.projectValue(term, dst.physical)
			columns[i] = r.physicalTerm(term.tag, value, dst.physical)
			columns[i].collated = dst.physical == "text" && value.Op == Collate
			if value == term.column {
				columns[i].column = term.column
			}
		}
	}
	return &scope{from: from, tests: tests, columns: columns}
}

func (r *planner) bindHeadDemand(clause engine.Clause, bound map[string]termSQL, gate bool) Expr {
	demand := Expr{}
	for _, i := range clause.DemandPositions(engine.Of(r.request.Query)) {
		variable := clause.Head.Terms[i].(values.Variable)
		if !bound[variable.Name].tag.empty() {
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
				bound[variable.Name] = termSQL{tag: r.candidateTagSQL(), value: col(r.candidateName, "value")}
				demand = table(r.candidateName, "")
			} else if input.Name == "value" && r.request.Outer != nil {
				bound[variable.Name] = r.outerTerm()
				if !r.request.Outer.Direct {
					demand = table(r.outerName, "")
				}
			}
		}
	}
	return demand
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

func (r *planner) query(root engine.Relation) Expr {
	var selections, tests []Expr
	bound := make(map[string]termSQL)
	seen := make(map[string]bool)
	rootAlias := r.alias("root")
	if r.profile.PruneEmpty && r.emptyRelations[root] {
		if r.request.Mode == Check || r.request.Outer != nil {
			r.output.StaticFalse = true
			return scan([]Expr{as(no, "result")}, Expr{})
		}
		for _, term := range r.request.Query.Terms {
			if variable, ok := term.(values.Variable); ok && !slices.Contains(r.output.Bindings, variable.Name) {
				i := len(r.output.Bindings)
				r.output.Bindings = append(r.output.Bindings, variable.Name)
				tag := language.Tag(variable.Type)
				if variable.Type == "" {
					tag = r.candidateTag
				}
				if tag == "" {
					tag = "string"
				}
				selections = append(selections, as(r.literal(tag), fmt.Sprintf("t%d_tag", i)), as(null, fmt.Sprintf("t%d_value", i)))
			}
		}
		if len(selections) == 0 {
			selections = []Expr{as(one, "unit")}
		}
		return scan(selections, Expr{}, no)
	}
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
			if r.request.NativeBindings && !(r.profile.BooleanTextOutput && expression.physical == "boolean") && r.profile.NativeTypes[expression.physical] && !expression.native.empty() {
				switch {
				case timestampStorage(expression.physical):
					expression.value = r.profile.Epoch(expression.native, expression.physical)
				case integerStorage(expression.physical), expression.physical == "uuid", expression.physical == "boolean":
					expression.value = expression.native
				}
			}
			if r.profile.PreserveTextCollation && expression.physical == "text" {
				expression.value = r.profile.collate(expression.value)
			}
			selections = append(selections, as(expression.tag, fmt.Sprintf("t%d_tag", i)), as(expression.value, fmt.Sprintf("t%d_value", i)))
			r.output.Bindings = append(r.output.Bindings, variable.Name)
		}
	}
	if len(r.request.Candidates) != 0 && !r.scansCandidates(root) {
		tests = append(tests, r.candidateMatch(bound["candidate"]))
	}
	if r.names[root] == "" && r.inline[root].empty() {

		names := columns(root.Arity)
		if r.proof {
			names = append(names, "witness", "ancestry")
		}
		from = derived(r.empty(root.Arity), rootAlias, names...)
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
			return probe(from, tests...)
		}
		tests = r.correlate(append(tests, op(NotNull, col(r.outerName, "value"))), bound["value"], r.request.Outer)
		return selectBlock([]Expr{one}, []Join{{Source: from}, {Source: table(r.outerName, "")}}, tests)
	}
	if r.request.Mode == Bindings && len(r.gates) != 0 {
		tests = append(slices.Clone(r.gates), tests...)
	}

	if projection := r.request.Projection; projection != nil {
		column := r.storage(root, projection.Position)
		if column.tag == projection.Tag && column.physical == projection.Physical {
			r.output.NativeProjection = true
			value := r.relationTerm(root, rootAlias, projection.Position)
			if projected != nil && !r.omitted(root, projection.Position) {
				value = projected[projection.Position]
			}
			if r.profile.PreserveTextCollation && value.physical == "text" {
				value.native = r.profile.collate(value.native)
			}
			return distinct(as(value.native, "value"), from, tests)
		}
		if r.output.NativeProjection {
			return distinct(as(col("root", "verdict_native"), "value"), from, tests)
		}
	}
	switch r.request.Mode {
	case Check:
		return r.checkResult(op(Exists, probe(from, tests...)))
	case Proof:
		q := scan([]Expr{as(r.profile.Cast(col("root", "witness"), "text"), "proof_steps")}, from, tests...)
		q.Data.Block.Limit = 1
		return q
	default:
		if len(selections) == 0 {
			selections = []Expr{as(one, "unit")}
		}
		q := scan(selections, from, tests...)
		q.Data.Block.Distinct = r.request.distinctBindings()
		q.Data.Block.Limit = r.request.Limit
		return q
	}
}

func distinct(value, from Expr, tests []Expr) Expr {
	q := scan([]Expr{value}, from, tests...)
	q.Data.Block.Distinct = true
	return q
}

func (r *planner) outerTerm() termSQL { return r.outerColumnTerm(r.request.Outer) }

func (r *planner) outerColumnTerm(outer *OuterColumn) termSQL {
	column := col(r.outerName, "value")
	if outer.Direct {
		column = external(outer.Reference)
	}
	value := r.profile.collate(r.profile.Cast(column, "text"))
	if outer.Physical == "boolean" {
		value = op(BooleanText, column)
		value.Index = 1
	}
	tag := r.literal(outer.Tag)
	if r.layouts != nil || outer.Physical == "uuid" || timestampStorage(outer.Physical) {
		term := r.physicalTerm(tag, column, outer.Physical)
		term.rawText = outer.Physical == "text"
		return term
	}
	return termSQL{tag: tag, value: value, rawText: outer.Physical == "text"}
}

func (r *planner) conditions(relation engine.Relation, terms []values.Term, alias string, bound map[string]termSQL, origin string) []Expr {
	tests, _ := r.matchTerms(relation, terms, alias, nil, bound, origin, nil, nil)
	return tests
}

func (r *planner) matchTerms(relation engine.Relation, terms []values.Term, alias string, columns []termSQL, bound map[string]termSQL, origin string, nonnull map[Expr]bool, on []Expr) ([]Expr, []Expr) {
	var tests []Expr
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
		if nonnull != nil && test != yes {
			nonnull[column.column], nonnull[expression.column] = true, true
		}
		if on != nil && isVariable && expression.input != "" && expression.input != alias && expression.input != r.alias("recursive_row") && column.input != "" && test != yes {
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

func (r *planner) comparison(goal language.Goal, bound map[string]termSQL) (Expr, Expr) {
	left := r.expression(goal.Left, bound, "program")
	right := r.expression(goal.Right, bound, "program")
	switch goal.Comparison {
	case "=":
		return r.comparisonEquality(left, right, goal.Negated), Expr{}
	case "!=":
		return r.comparisonEquality(left, right, !goal.Negated), Expr{}
	}
	if r.layouts != nil && reflect.DeepEqual(left.tag, right.tag) {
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
	term := termSQL{tag: r.literal(value.Tag()), value: sql}
	if r.layouts != nil {
		term = r.literalTerm(value, sql)
	}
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

func (r *planner) empty(arity int) Expr {
	list := make([]Expr, len(columns(arity)))
	for i := range list {
		list[i] = r.profile.Cast(null, "text")
	}
	if r.proof {
		list = append(list, r.profile.Cast(null, "proof"), r.profile.Cast(null, "proof"))
	}
	return scan(list, Expr{}, no)
}

func (r *planner) selectTerms(relation engine.Relation, terms []termSQL, witness []Expr, ancestry Expr, bound map[string]termSQL, ruleIndex int) []Expr {
	projection := r.project(relation, terms)
	if r.proof {
		step := ProofStep{Name: r.literal(relation.Name), Terms: proofTerms(terms), Rule: ruleIndex, Children: len(witness)}
		for _, variable := range slices.Sorted(maps.Keys(bound)) {
			term := bound[variable]
			step.Bindings = append(step.Bindings, ProofBinding{Name: r.literal(variable), Term: ProofTerm{term.tag, term.value}})
		}
		trace := Expr{Op: ProofStepOp, Data: &Operands{Step: &step}}
		if len(witness) > 0 {
			trace = op(ProofAppend, append(witness, trace)...)
		}
		entry := proofEntry(terms)
		if !ancestry.empty() {
			entry = op(ProofAppend, ancestry, entry)
		}
		projection = append(projection, trace, entry)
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

func (r *planner) checkTag(tests []Expr, term termSQL, typ string) []Expr {
	tag := r.literal(language.Tag(typ))
	if reflect.DeepEqual(term.tag, tag) {
		return tests
	}
	return append(tests, eq(term.tag, tag))
}

func (r *planner) equal(a, b termSQL) Expr {
	if a.staticOrigin != "" && a.staticOrigin == b.staticOrigin && reflect.DeepEqual(a.tag, b.tag) && reflect.DeepEqual(a.value, b.value) {
		return yes
	}
	// The non-direct bound predicate rejects a NULL outer value before any
	// probe can authorize it. Virtual columns can both refer to that value.
	if outer := r.request.Outer; outer != nil && !outer.Direct && r.boundArms != nil &&
		reflect.DeepEqual(a.tag, b.tag) && a.physical == b.physical && reflect.DeepEqual(a.value, b.value) && reflect.DeepEqual(a.value, r.outerTerm().value) {
		return yes
	}
	if reflect.DeepEqual(a.tag, b.tag) && reflect.DeepEqual(a.value, b.value) && a.column.empty() && b.column.empty() && a.value.bind() {
		return yes
	}
	if a.constant && b.constant {
		if reflect.DeepEqual(a.tag, b.tag) && reflect.DeepEqual(a.value, b.value) {
			return yes
		}
		return no
	}
	if reflect.DeepEqual(a.tag, b.tag) {
		return r.scalarEquality(a, b)
	}
	return group(op(And, eq(a.tag, b.tag), r.scalarEquality(a, b)))
}

func proofEntry(terms []termSQL) Expr {
	var args []Expr
	for _, term := range terms {
		args = append(args, term.tag, term.value)
	}
	return op(ProofEntry, args...)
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

func joined(from []Join) Expr {
	if len(from) == 0 {
		return Expr{}
	}
	if len(from) == 1 {
		return from[0].Source
	}
	return Expr{Op: Joined, Data: &Operands{Block: &SelectBlock{From: from}}}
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

func (r *planner) input(relation engine.Relation, alias string) Expr {
	if body := r.inline[relation]; !body.empty() {
		return r.derivedInput(relation, alias, body)
	}
	input := table(r.names[relation], alias)
	input.Index = 1
	return input
}

func (r *planner) derivedInput(relation engine.Relation, alias string, body Expr) Expr {
	return derived(body, alias, r.relationColumns(relation)...)
}

func (r *planner) membership() bool {
	return r.request.Mode == Check || r.request.Outer != nil
}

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

// rangePosition selects a single native range for a shared scan that has
// no equality restriction. Prefer the demanded key over a free projection.
func (r *planner) rangePosition(id engine.Relation, source language.Source) int {
	for _, d := range r.demands[id] {
		if d.Query != 0 && !r.isOpenInput(d.Query-1) || d.Runtime != "" || len(d.Literals) > 0 {
			return -1
		}
	}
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

func (r *planner) isOpenInput(i int) bool {
	_, free := r.request.Query.Terms[i].(values.Variable)
	return free
}

func (r *planner) hasGroundDemand(id engine.Relation) bool {
	for _, d := range r.demands[id] {
		if d.Query != 0 && !r.isOpenInput(d.Query-1) {
			return true
		}
	}
	return false
}

func (r *planner) hasOpenDemand(id engine.Relation) bool {
	for _, d := range r.demands[id] {
		if d.Query != 0 && r.isOpenInput(d.Query-1) {
			return true
		}
	}
	return false
}
