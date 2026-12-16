package pg

import (
	"slices"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type literalConsumer struct {
	clause   engine.Clause
	terms    []values.Term
	positive bool
}

func literalConsumers(definitions []*engine.Definition) map[engine.Relation][]literalConsumer {
	consumers := make(map[engine.Relation][]literalConsumer)
	for _, def := range definitions {
		for _, clause := range def.Clauses {
			for _, join := range clause.Joins {
				consumers[join.Relation] = append(consumers[join.Relation], literalConsumer{clause, join.Terms, true})
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					consumers[test.Relation] = append(consumers[test.Relation], literalConsumer{clause, test.Goal.Atom.Terms, false})
				}
			}
		}
	}
	return consumers
}

// recordDeadLiterals removes a finite-domain column only if every call leaves
// it unused or relies solely on literal filters already enforced by its producer.
func (r *renderer) recordDeadLiterals(def *engine.Definition, consumers []literalConsumer) {
	if len(def.Sources) > 1 || len(def.Sources) == 1 && len(def.Clauses)+len(def.Facts)+len(def.Context) != 0 {
		return
	}
	for i, literals := range r.literalScans[def.Relation] {
		if len(literals) > 1 && !slices.ContainsFunc(consumers, func(use literalConsumer) bool {
			return !use.leavesLiteralUnused(i, literals)
		}) {
			r.omitColumn(def.Relation, i)
		}
	}
}

func (use literalConsumer) leavesLiteralUnused(position int, literals []values.GroundTerm) bool {
	variable, ok := use.terms[position].(values.Variable)
	if !ok || variable.Type != "" && slices.ContainsFunc(literals, func(v values.GroundTerm) bool {
		return language.Tag(variable.Type) != v.Tag()
	}) {
		return false
	}
	matches := func(term values.Term) bool {
		v, ok := term.(values.Variable)
		return ok && v.Name == variable.Name
	}
	clause := use.clause
	if slices.ContainsFunc(clause.Head.Terms, matches) ||
		slices.ContainsFunc(clause.Equalities, func(a engine.Assignment) bool {
			return a.Name == variable.Name || matches(a.Term)
		}) || slices.ContainsFunc(clause.LiteralFilters, func(f engine.LiteralFilter) bool {
		return matches(f.Term) && (!use.positive || !literalsWithin(literals, f.Values))
	}) {
		return false
	}

	// Count the call itself, along with references in other joins and tests.
	occurrences := 0
	for _, join := range clause.Joins {
		for _, term := range join.Terms {
			if matches(term) {
				occurrences++
			}
		}
	}
	for _, test := range clause.Tests {
		goal := test.Goal
		if matches(goal.Left) || matches(goal.Right) {
			return false
		}
		for _, term := range goal.Atom.Terms {
			if matches(term) {
				occurrences++
			}
		}
	}
	return occurrences == 1
}

func literalsWithin(actual, allowed []values.GroundTerm) bool {
	return len(actual) != 0 && !slices.ContainsFunc(actual, func(v values.GroundTerm) bool {
		return !slices.Contains(allowed, v)
	})
}

func (r *renderer) omitColumn(relation engine.Relation, position int) {
	if r.dead[relation] == nil {
		r.dead[relation] = make([]bool, relation.Arity)
	}
	r.dead[relation][position] = true
}

func (r *renderer) deadColumn(relation engine.Relation, position int) bool {
	return r.dead[relation] != nil && r.dead[relation][position]
}

func (r *renderer) omitted(relation engine.Relation, position int) bool {
	return r.deadColumn(relation, position) || r.fixedColumn(relation, position)
}

func (r *renderer) correlatedRootUnit(root engine.Relation) bool {
	outer := r.request.Outer
	return outer != nil && r.fixedColumn(root, outer.Position) &&
		slices.Equal(r.relationColumns(root), []string{"unit"})
}
