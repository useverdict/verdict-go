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
func (r *renderer) distributeRule(relation engine.Relation, clause engine.Clause) []string {
	var branches []string
	chosen := make(map[int]string)
	var expand func(int)
	expand = func(position int) {
		if position == len(clause.Joins) {
			branches = append(branches, r.rule(relation, clause, false, chosen))
			return
		}
		join := clause.Joins[position]
		for _, arm := range r.boundArms[join.Relation] {
			chosen[join.Index] = arm
			expand(position + 1)
		}
	}
	expand(0)
	return branches
}

// boundPredicate uses a separate probe for each arm. Scoping the caller's
// column before introducing mapped tables also keeps unqualified references
// from binding to an identically named column inside a probe.
func (r *renderer) boundPredicate(root engine.Relation, arms []string, value termSQL, tests []string) string {
	outer := r.request.Outer
	if outer != nil {
		tests = append(tests, equal(value, r.outerTerm()))
	}
	probes := make([]string, 0, len(arms))
	for _, arm := range arms {
		source := r.derivedInput(root, "root", arm)
		probes = append(probes, "EXISTS (SELECT 1 FROM "+source+where(tests)+")")
	}
	predicate := strings.Join(probes, " OR ")
	if outer == nil {
		return "SELECT (" + predicate + ") AS result"
	}
	return "(SELECT " + r.outerName + ".value IS NOT NULL AND (" + predicate +
		") FROM (SELECT " + outer.Reference + " AS value) AS " + r.outerName + ")"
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
		const alias = "actor_gate"
		bound := make(map[string]termSQL)
		for i, term := range representative.Head.Terms {
			variable, variableHead := term.(values.Variable)
			ground, groundInput := r.request.Query.Terms[i].(values.GroundTerm)
			if variableHead && groundInput {
				bound[variable.Name] = r.queryGround(i, ground)
			}
		}
		tests := r.conditions(join.Relation, join.Terms, alias, bound, "program")
		r.gates = append(r.gates, "EXISTS (SELECT 1 FROM "+r.input(join.Relation, alias)+where(tests)+")")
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
		if matches(clause.Head.Terms[r.request.Outer.Position]) {
			return nil, false
		}
		position := slices.IndexFunc(clause.Head.Terms, matches)
		if position < 0 {
			return nil, false
		}
		if _, ok := r.request.Query.Terms[position].(values.GroundTerm); !ok {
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

// recordLiteralScans tracks restrictions that every row inherited from a
// mapped scan. A projection can forward the restriction through a helper.
func (r *renderer) recordLiteralScans(def *engine.Definition) {
	if len(def.Facts)+len(def.Context) != 0 || len(def.Sources)+len(def.Clauses) == 0 {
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
		if slices.ContainsFunc(def.Clauses, func(clause engine.Clause) bool {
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

func (r *renderer) findUUIDDemands(definitions []*engine.Definition) {
	r.uuidDemands = make([]bool, len(r.request.Query.Terms)+1)
	for _, def := range definitions {
		for i, demand := range r.demands[def.Relation] {
			if demand.Query == 0 || r.uuidDemands[demand.Query] {
				continue
			}
			term, ok := r.request.Query.Terms[demand.Query-1].(values.GroundTerm)
			if ok && slices.ContainsFunc(def.Sources, func(source language.Source) bool {
				column := source.Columns[i]
				return column.Tag == term.Tag() && language.PhysicalType(column.Physical) == "uuid"
			}) {
				r.uuidDemands[demand.Query] = true
			}
		}
	}
}

// recordQueryScans tracks request identity filters enforced by every producer.
func (r *renderer) recordQueryScans(def *engine.Definition) {
	demands := r.demands[def.Relation]
	if len(demands) == 0 || len(def.Facts)+len(def.Context) != 0 || len(def.Sources)+len(def.Clauses) == 0 {
		return
	}
	scans := make([]int, def.Arity)
	for i, demand := range demands {
		if !r.uuidDemands[demand.Query] {
			continue
		}
		term := r.request.Query.Terms[demand.Query-1].(values.GroundTerm)
		if slices.ContainsFunc(def.Sources, func(source language.Source) bool {
			return source.Columns[i].Tag != term.Tag()
		}) || slices.ContainsFunc(def.Clauses, func(clause engine.Clause) bool {
			return !r.joinEnforcesQuery(clause, clause.Head.Terms[i], demand.Query)
		}) {
			continue
		}
		scans[i] = demand.Query
	}
	r.queryScans[def.Relation] = scans
}

func (r *renderer) joinEnforcesQuery(clause engine.Clause, term values.Term, position int) bool {
	variable, ok := term.(values.Variable)
	if !ok || slices.ContainsFunc(clause.Equalities, func(assignment engine.Assignment) bool {
		return assignment.Name == variable.Name
	}) {
		return false
	}
	for _, join := range clause.Joins {
		for i, query := range r.queryScans[join.Relation] {
			if v, ok := join.Terms[i].(values.Variable); ok && v.Name == variable.Name && query == position {
				return true
			}
		}
	}
	return false
}
