package pg

import (
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// distributeRule pushes the surrounding conjunction into each combination of
// positive producer arms. Negated producers retain their whole union so a
// matching row in any arm still denies the result.
func (r *renderer) distributeRule(relation engine.Relation, clause engine.Clause) []sqlArm {
	if r.hasContext && clause.Index == -1 &&
		len(clause.Joins) == 1 && len(clause.Tests) == 1 && r.emptyRelations[clause.Tests[0].Relation] &&
		len(r.fixed[relation]) != 0 && !slices.ContainsFunc(r.fixed[relation], func(d engine.Demand) bool { return d.Tag == "" }) {
		return r.boundArms[clause.Joins[0].Relation]
	}
	var branches []sqlArm
	chosen := make(map[int]sqlArm)
	selected := make([]sqlArm, len(clause.Joins))
	var expand func(int)
	expand = func(position int) {
		if position == len(clause.Joins) {
			arm := r.ruleArm(relation, clause, false, chosen)
			for _, input := range selected {
				arm.provenance = appendInputSteps(arm.provenance, input.provenance)
			}
			branches = append(branches, arm)
			return
		}
		join := clause.Joins[position]
		for _, arm := range r.boundArms[join.Relation] {
			chosen[join.Index] = arm
			selected[position] = arm
			expand(position + 1)
		}
	}
	expand(0)
	return branches
}

// boundPredicate uses a separate probe for each arm. Scoping the caller's
// column before introducing mapped tables also keeps unqualified references
// from binding to an identically named column inside a probe.
func (r *renderer) boundPredicate(root engine.Relation, arms []sqlArm, alias string) string {
	outer := r.request.Outer
	probes := make([]sqlArm, 0, len(arms))
	for _, arm := range arms {
		source := r.derivedInput(root, alias, arm.sql)
		var columns []termSQL
		var tests []string
		if arm.scope != nil {
			source, columns = arm.scope.from, arm.scope.columns
			tests = append(tests, arm.scope.tests...)
		}
		bound := make(map[string]termSQL)
		conditions, _ := r.matchTerms(root, r.request.Query.Terms, alias, columns, bound, "query", nil, nil)
		tests = append(tests, conditions...)
		if outer != nil && !r.omitted(root, outer.Position) {
			tests = r.correlate(tests, bound["value"], outer)
		}
		if actor := r.request.OuterActor; actor != nil && !r.omitted(root, actor.Position) {
			tests = r.correlate(tests, bound["actor"], actor)
		}
		filter := where(tests)
		probe := "SELECT 1"
		if source != "" {
			probe += " FROM " + source
		}
		probe += filter
		if arm.scope == nil && filter == "" && (r.hasContext || r.correlatedRootUnit(root)) {
			probe = arm.sql
		}
		probes = append(probes, sqlArm{sql: probe, provenance: arm.provenance})
	}
	predicate := renderArms(probes, " OR ", func(arm sqlArm) string {
		return "EXISTS (" + arm.render("") + ")"
	})
	if outer == nil {
		if len(probes) > 1 || len(r.gates) == 0 {
			predicate = "(" + predicate + ")"
		}
		return r.checkResult(predicate)
	}
	if outer.Direct {
		nonnull := outer.Reference + " IS NOT NULL"
		if actor := r.request.OuterActor; actor != nil {
			nonnull = actor.Reference + " IS NOT NULL AND " + nonnull
		}
		return "(" + nonnull + " AND (" + predicate + "))"
	}
	return "(SELECT " + r.outerName + ".value IS NOT NULL AND (" + predicate +
		") FROM (SELECT " + outer.Reference + " AS value) AS " + r.outerName + ")"
}

// A successful correlation equality already rejects a NULL mapped value.
func (r *renderer) correlate(tests []string, value termSQL, column *OuterColumn) []string {
	outer := r.outerColumnTerm(column)
	if outer.physical == "uuid" && value.physical == "" {
		value.physical = "text"
	}
	test := r.equal(value, outer)
	if test != "TRUE" && value.column != "" {
		tests = withoutNonNullGuards(tests, map[string]bool{value.column: true})
	}
	return append(tests, test)
}

func (r *renderer) checkResult(predicate string) string {
	if len(r.gates) > 0 {
		predicate = "(" + strings.Join(r.gates, " AND ") + " AND " + predicate + ")"
	}
	return "SELECT " + predicate + " AS result"
}

// extractPositiveGate hoists a common actor/action check from every allow arm.
// Keeping the head variables bound inside each arm preserves its result rows.
func (r *renderer) extractPositiveGate(def *engine.Definition, cteFree map[engine.Relation]bool) *engine.Definition {
	if len(def.Clauses) == 0 || len(def.Sources)+len(def.Facts)+len(def.Context) != 0 {
		return def
	}
	representative := def.Clauses[0]
	for _, join := range representative.Joins {
		key, ok := r.gateTerms(representative, join)
		if !ok || !cteFree[join.Relation] {
			continue
		}
		indexes := make([]int, 0, len(def.Clauses))
		for _, clause := range def.Clauses {
			index := slices.IndexFunc(clause.Joins, func(other engine.Join) bool {
				if other.Relation != join.Relation {
					return false
				}
				terms, ok := r.gateTerms(clause, other)
				return ok && slices.Equal(key, terms)
			})
			if index == -1 {
				break
			}
			indexes = append(indexes, index)
		}
		if len(indexes) != len(def.Clauses) {
			continue
		}
		rest := *def
		rest.Clauses = slices.Clone(def.Clauses)
		for i, index := range indexes {
			clause := &rest.Clauses[i]
			clause.Joins = slices.Delete(slices.Clone(clause.Joins), index, index+1)
		}
		alias := r.alias("actor_gate")
		bound := make(map[string]termSQL)
		for i, term := range representative.Head.Terms {
			variable, variableHead := term.(values.Variable)
			if variableHead && r.hasGateArgument(i) {
				bound[variable.Name] = r.gateArgument(i)
			}
		}
		source := r.input(join.Relation, alias)
		var columns []termSQL
		var tests []string
		if scope := r.inlineScopes[join.Relation]; scope != nil {
			source, columns = scope.from, scope.columns
			tests = append(tests, scope.tests...)
		}
		conditions, _ := r.matchTerms(join.Relation, join.Terms, alias, columns, bound, "program", nil, nil)
		tests = append(tests, conditions...)
		probe := "SELECT 1 FROM " + source + where(tests)
		if representative.Provenance != nil {
			probe = annotateSQL(probe, "Actor gate: "+join.Relation.Name)
		}
		r.gates = append(r.gates, "EXISTS ("+probe+")")
		return &rest
	}
	return def
}

func (r *renderer) gateTerms(clause engine.Clause, join engine.Join) ([]values.Term, bool) {
	key := slices.Clone(join.Terms)
	for i, term := range join.Terms {
		variable, ok := term.(values.Variable)
		if !ok {
			continue
		}
		matches := func(term values.Term) bool {
			other, ok := term.(values.Variable)
			return ok && other.Name == variable.Name
		}
		if matches(clause.Head.Terms[r.gateInput.Position]) {
			return nil, false
		}
		position := slices.IndexFunc(clause.Head.Terms, matches)
		if position < 0 {
			return nil, false
		}
		if !r.hasGateArgument(position) {
			return nil, false
		}
		if !slices.ContainsFunc(clause.Joins, func(other engine.Join) bool {
			return other.Index != join.Index && slices.ContainsFunc(other.Terms, matches)
		}) {
			return nil, false
		}
		// The position makes equivalent gates share a key across renamed rules.
		variable.Name = [...]string{"actor", "action", "resource"}[position]
		key[i] = variable
	}
	return key, true
}

func (r *renderer) hasGateArgument(position int) bool {
	_, ground := r.request.Query.Terms[position].(values.GroundTerm)
	return ground || r.request.OuterActor != nil && position == r.request.OuterActor.Position
}

func (r *renderer) gateArgument(position int) termSQL {
	if actor := r.request.OuterActor; actor != nil && position == actor.Position {
		return r.outerColumnTerm(actor)
	}
	return r.queryGround(position, r.request.Query.Terms[position].(values.GroundTerm))
}

// recordLiteralScans tracks restrictions that every row inherited from a
// mapped scan. A projection can forward the restriction through a helper.
func (r *renderer) recordLiteralScans(def *engine.Definition) {
	if len(def.Sources)+len(def.Facts)+len(def.Clauses)+len(def.Context) == 0 {
		return
	}
	positions := make([][]values.GroundTerm, def.Arity)
	for i, demand := range r.demands[def.Relation] {
		if demand.Query != 0 || len(demand.Literals) == 0 {
			continue
		}
		if slices.ContainsFunc(def.Sources, func(source language.Source) bool {
			return !slices.ContainsFunc(demand.Literals, func(v values.GroundTerm) bool {
				return v.Tag() == source.Columns[i].Tag
			})
		}) {
			continue
		}
		if slices.ContainsFunc(def.Facts, func(fact values.Fact) bool {
			return !slices.Contains(demand.Literals, fact.Terms[i])
		}) || slices.ContainsFunc(def.Clauses, func(clause engine.Clause) bool {
			if ground, ok := clause.Head.Terms[i].(values.GroundTerm); ok {
				return !slices.Contains(demand.Literals, ground)
			}
			return !r.joinEnforcesLiterals(clause, clause.Head.Terms[i], demand.Literals)
		}) {
			continue
		}
		positions[i] = demand.Literals
	}
	r.literalScans[def.Relation] = positions
}

func (r *renderer) mappedLiteralFilter(clause engine.Clause, filter engine.LiteralFilter) bool {
	return r.joinEnforcesLiterals(clause, filter.Term, filter.Values)
}

func (r *renderer) joinEnforcesLiterals(clause engine.Clause, term values.Term, allowed []values.GroundTerm) bool {
	variable, ok := term.(values.Variable)
	if !ok {
		return false
	}
	// A binding assignment can replace a join's value before projection.
	if slices.ContainsFunc(clause.Equalities, func(assignment engine.Assignment) bool {
		return assignment.Name == variable.Name
	}) {
		return false
	}
	for _, join := range clause.Joins {
		for i, literals := range r.literalScans[join.Relation] {
			if v, ok := join.Terms[i].(values.Variable); ok && v.Name == variable.Name &&
				len(literals) != 0 && !slices.ContainsFunc(literals, func(v values.GroundTerm) bool {
				return !slices.Contains(allowed, v)
			}) {
				return true
			}
		}
	}
	return false
}

// recordQueryScans tracks candidate and correlated inputs already enforced by
// every producer. Candidate values still have to be projected in the result.
func (r *renderer) recordQueryScans(def *engine.Definition) {
	if r.queryScans == nil || len(def.Facts) != 0 || len(def.Sources)+len(def.Clauses)+len(def.Context) == 0 {
		return
	}
	var scanned []int
	for i, demand := range r.demands[def.Relation] {
		if demand.Query == 0 {
			continue
		}
		position := demand.Query - 1
		input, free := r.request.Query.Terms[position].(values.Variable)
		if !free {
			continue
		}
		outer := r.request.Outer
		correlated := outer != nil && outer.Position == position && r.boundArms != nil
		candidate := input.Name == "candidate" && len(r.request.Candidates) != 0
		if !correlated && !candidate {
			continue
		}
		if correlated && len(def.Context) != 0 {
			column := r.contextStorage(def)[i]
			if column.tag != outer.Tag || column.physical != outer.Physical {
				continue
			}
		}
		if slices.ContainsFunc(def.Sources, func(source language.Source) bool {
			column := source.Columns[i]
			return correlated && (column.Tag != outer.Tag || language.PhysicalType(column.Physical) != outer.Physical)
		}) || slices.ContainsFunc(def.Clauses, func(clause engine.Clause) bool {
			return !r.joinEnforcesQuery(clause, clause.Head.Terms[i], demand.Query)
		}) {
			continue
		}
		if scanned == nil {
			scanned = make([]int, def.Arity)
		}
		scanned[i] = demand.Query
	}
	r.queryScans[def.Relation] = scanned
}

func (r *renderer) joinEnforcesQuery(clause engine.Clause, term values.Term, query int) bool {
	variable, ok := term.(values.Variable)
	if !ok || slices.ContainsFunc(clause.Equalities, func(assignment engine.Assignment) bool {
		return assignment.Name == variable.Name
	}) {
		return false
	}
	for _, join := range clause.Joins {
		for i, term := range join.Terms {
			if v, ok := term.(values.Variable); ok && v.Name == variable.Name {
				scanned := r.queryScans[join.Relation]
				return len(scanned) != 0 && scanned[i] == query
			}
		}
	}
	return false
}

func (r *renderer) scansCandidates(root engine.Relation) bool {
	for _, scanned := range r.queryScans[root] {
		if scanned > 0 {
			if input, ok := r.request.Query.Terms[scanned-1].(values.Variable); ok && input.Name == "candidate" {
				return true
			}
		}
	}
	return false
}

// recordFixed keeps a bound column virtual when every producer guarantees
// exactly the same value. Recursive definitions never use virtual columns.
func (r *renderer) recordFixed(def *engine.Definition) {
	if r.layouts[def.Relation] == nil {
		return
	}
	var context []storage
	if len(def.Context) != 0 {
		context = r.contextStorage(def)
	}
	for i, demand := range r.demands[def.Relation] {
		if demand.Query != 0 {
			ground, ok := r.request.Query.Terms[demand.Query-1].(values.GroundTerm)
			if !ok {
				outer := r.request.Outer
				if outer != nil && !outer.Direct && r.boundArms != nil && outer.Position == demand.Query-1 &&
					len(r.queryScans[def.Relation]) != 0 && r.queryScans[def.Relation][i] == demand.Query {
					if r.fixed[def.Relation] == nil {
						r.fixed[def.Relation] = make([]engine.Demand, def.Arity)
					}
					r.fixed[def.Relation][i] = demand
				}
				continue
			}
			if r.queryIsLiteral(demand.Query-1, ground) {
				demand = engine.Demand{Tag: ground.Tag(), Literals: []values.GroundTerm{ground}}
			} else {
				demand.Literals = nil
			}
		}
		if demand.Runtime != "" {
			if _, exists := r.request.Runtime[demand.Runtime]; !exists {
				continue
			}
		} else if demand.Query == 0 && len(demand.Literals) != 1 {
			continue
		}
		if len(context) != 0 && (demand.Tag == "" || context[i].tag != demand.Tag) {
			continue
		}
		if slices.ContainsFunc(def.Sources, func(source language.Source) bool {
			column := source.Columns[i]
			return column.Tag != demand.Tag
		}) || slices.ContainsFunc(def.Facts, func(fact values.Fact) bool {
			return len(demand.Literals) != 1 || demand.Literals[0] != fact.Terms[i]
		}) || slices.ContainsFunc(def.Clauses, func(clause engine.Clause) bool {
			return !r.clauseEnforces(clause, clause.Head.Terms[i], demand) &&
				!r.headInputEnforces(clause, i, demand) && !r.fixedRuntimeAssignment(clause, i, demand)
		}) {
			continue
		}
		if r.fixed[def.Relation] == nil {
			r.fixed[def.Relation] = make([]engine.Demand, def.Arity)
		}
		r.fixed[def.Relation][i] = demand
	}
}

// A head assigned from a runtime binding can be virtual after the producer
// checks equality against the query input.
func (r *renderer) fixedRuntimeAssignment(clause engine.Clause, position int, demand engine.Demand) bool {
	if !r.hasContext || demand.Query == 0 || demand.Tag == "" {
		return false
	}
	variable, ok := clause.Head.Terms[position].(values.Variable)
	if !ok {
		return false
	}
	return slices.ContainsFunc(clause.Equalities, func(assignment engine.Assignment) bool {
		runtime, ok := assignment.Term.(values.Runtime)
		return ok && assignment.Name == variable.Name && r.request.Runtime[string(runtime)].Tag() == demand.Tag
	})
}

// Head demand supplies unbound variables in checks, including wildcard deny
// arguments. The first occurrence supplies the value for a repeated variable.
func (r *renderer) headInputEnforces(clause engine.Clause, position int, demand engine.Demand) bool {
	variable, ok := clause.Head.Terms[position].(values.Variable)
	if !ok {
		return false
	}
	for _, i := range clause.DemandPositions(engine.Of(r.request.Query)) {
		if clause.Head.Terms[i].(values.Variable).Name == variable.Name {
			input, ok := r.request.Query.Terms[i].(values.GroundTerm)
			if !ok {
				return false
			}
			return i == position && (demand.Query == i+1 ||
				len(demand.Literals) == 1 && demand.Literals[0] == input && r.queryIsLiteral(i, input))
		}
	}
	return false
}

func (r *renderer) fixedColumn(relation engine.Relation, position int) bool {
	return len(r.fixed[relation]) != 0 && r.fixed[relation][position].Tag != ""
}

func (r *renderer) clauseEnforces(clause engine.Clause, term values.Term, demand engine.Demand) bool {
	if ground, ok := term.(values.GroundTerm); ok {
		return len(demand.Literals) == 1 && demand.Literals[0] == ground
	}
	if runtime, ok := term.(values.Runtime); ok {
		return demand.Runtime == string(runtime)
	}
	variable, ok := term.(values.Variable)
	if !ok || slices.ContainsFunc(clause.Equalities, func(assignment engine.Assignment) bool {
		return assignment.Name == variable.Name
	}) {
		return false
	}
	for _, join := range clause.Joins {
		for i, fixed := range r.fixed[join.Relation] {
			v, ok := join.Terms[i].(values.Variable)
			if ok && v.Name == variable.Name && fixed.Tag != "" &&
				fixed.Query == demand.Query && fixed.Runtime == demand.Runtime && slices.Equal(fixed.Literals, demand.Literals) {
				return true
			}
		}
	}
	return false
}
