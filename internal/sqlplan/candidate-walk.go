package sqlplan

import (
	"strings"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// A reverse walk carries the requested key alongside each visited node.
// Joining the original base rules at the visited node preserves the distinction
// between a direct grant and a strict ancestor relation.
func (r *planner) canReverse(id engine.Relation, step engine.LinearStep) bool {
	d := r.walks[id].Start
	key := r.storage(id, step.Moving)
	if d.Query == 0 || key.tag == "" || key.tag != d.Tag ||
		key.tag != r.storage(step.Edge, 0).tag || key.tag != r.storage(step.Edge, 1).tag {
		return false
	}
	if key.physical != r.storage(step.Edge, 1-step.From).physical && key.physical != "text" && key.physical != "bigint" {
		return false
	}
	if QueryDemands(r.request)[d.Query-1].Tag != key.tag {
		return false
	}
	// Reversing replaces the step's tag checks with native comparisons.
	// Keep the original step when any type qualifier could reject a row.
	matches := func(rel engine.Relation, terms []values.Term) bool {
		for i, term := range terms {
			variable, ok := term.(values.Variable)
			if !ok {
				if literal, ground := term.(values.GroundTerm); ground && literal.Tag() == r.storage(rel, i).tag {
					continue
				}
				return false
			}
			if variable.Type != "" && language.Tag(variable.Type) != r.storage(rel, i).tag {
				return false
			}
		}
		return true
	}
	for _, j := range step.Rule.Joins {
		if !matches(j.Relation, j.Terms) {
			return false
		}
	}
	return matches(id, step.Rule.Head.Terms)
}

func (r *planner) reverseWalk(def *engine.Definition, step engine.LinearStep, base string) string {
	id := def.Relation
	m := step.Moving
	key := r.storage(id, m)
	pos := r.walks[id].Start.Query - 1
	var value, from string
	if input, ok := r.request.Query.Terms[pos].(values.GroundTerm); ok {
		value = r.queryGround(pos, input).nativeBound(r.profile, key.physical)
	} else if outer := r.request.Outer; outer != nil && outer.Position == pos {
		if !outer.Direct {
			from = " FROM " + r.outerName
		}
		value = r.outerTerm().native
		if key.physical == "text" || key.physical != outer.Physical {
			value = r.profile.NativeBound(r.outerTerm().value, key.physical)
		}
	} else {
		from = " FROM " + r.candidateName
		value = "native"
		if r.candidateType != key.physical {
			r.candidateNeedsText = true
			value = r.profile.NativeBound("value", key.physical)
		}
	}
	if key.physical == "text" {
		value = r.profile.collate(value)
	}
	walk := allocateName(r.plan.MappedNames(), "verdict_walk")
	node := r.physicalTerm(r.literal(key.tag), "w.node", key.physical)
	edge := r.relationTerm(step.Edge, "e", step.From)
	next := r.relationTerm(step.Edge, "e", 1-step.From)
	nextValue := next.native
	if key.physical != next.physical {
		// A literal grant can widen UUID storage to canonical text.
		if key.physical == "text" {
			nextValue = next.value
		} else if numeric(key.physical) {
			nextValue = r.projectValue(next, key.physical)
		}
	}
	terms := make([]termSQL, id.Arity)
	for i := range terms {
		terms[i] = r.relationTerm(id, "b", i)
	}
	match := r.equal(node, terms[m])
	terms[m] = r.physicalTerm(r.literal(key.tag), "w.candidate", key.physical)
	// Keep index probes parameterized even when PostgreSQL overestimates
	// the size of the recursive work table for a batch of candidates.
	hop := r.profile.EdgeProbe(r.input(step.Edge, "e"), nextValue, r.equal(edge, node))
	input := "(SELECT " + value + " AS node" + from + ") AS w"
	seed := "SELECT w.node, w.node FROM " + input + " WHERE w.node IS NOT NULL"
	result := "SELECT DISTINCT " + r.project(id, terms) + " FROM " + walk + " AS w JOIN (" + base + ") AS b(" + strings.Join(r.relationColumns(id), ", ") + ") ON " + match
	if def.StrictClosure(step) {
		seed = "SELECT w.node, hop.node FROM " + input + hop
		for _, clause := range def.Clauses {
			if !clause.Recursive {
				seed = annotateSteps(seed, "Recursive seed: ", clauseSteps(clause))
			}
		}
		terms[1-m] = node
		result = "SELECT " + r.project(id, terms) + " FROM " + walk + " AS w"
	} else if reflexiveBase(def) {
		// Several candidates can reach the same ancestor. Test its existence
		// once, including any row filter on the reflexive base.
		terms[1-m] = node
		result = "SELECT " + r.project(id, terms) + " FROM " + walk + " AS w JOIN (" +
			"SELECT n.node FROM (SELECT DISTINCT node FROM " + walk + ") AS n WHERE EXISTS (" +
			"SELECT 1 FROM (" + base + ") AS b(" + strings.Join(r.relationColumns(id), ", ") + ") WHERE " +
			r.equal(r.physicalTerm(node.tag, "n.node", key.physical), r.relationTerm(id, "b", m)) + " OFFSET 0)) AS active ON active.node = w.node"
	}
	recursive := annotateSteps("SELECT w.candidate, hop.node FROM "+walk+" AS w"+hop,
		"Recursive step: ", clauseSteps(step.Rule))
	return "WITH RECURSIVE " + walk + "(candidate, node) AS (\n" + seed +
		"\nUNION\n" + recursive + "\n) " + result
}

func reflexiveBase(def *engine.Definition) bool {
	if def.Arity != 2 || len(def.Sources)+len(def.Context)+len(def.Facts) != 0 || len(def.Clauses) != 2 {
		return false
	}
	for _, c := range def.Clauses {
		if !c.Recursive {
			v, ok := c.Head.Terms[0].(values.Variable)
			return ok && v == c.Head.Terms[1]
		}
	}
	return false
}
