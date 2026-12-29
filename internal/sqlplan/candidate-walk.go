package sqlplan

import (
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

func (r *planner) reverseWalk(def *engine.Definition, step engine.LinearStep, base Expr) Expr {
	id := def.Relation
	m := step.Moving
	key := r.storage(id, m)
	pos := r.walks[id].Start.Query - 1
	var value, from Expr
	if input, ok := r.request.Query.Terms[pos].(values.GroundTerm); ok {
		value = r.queryGround(pos, input).nativeBound(r.profile, key.physical)
	} else if outer := r.request.Outer; outer != nil && outer.Position == pos {
		if !outer.Direct {
			from = table(r.outerName, "")
		}
		value = r.outerTerm().native
		if key.physical == "text" || key.physical != outer.Physical {
			value = r.profile.NativeBound(r.outerTerm().value, key.physical)
		}
	} else {
		from = table(r.candidateName, "")
		value = col("", "native")
		if r.candidateType != key.physical {
			r.candidateNeedsText = true
			value = r.profile.NativeBound(col("", "value"), key.physical)
		}
	}
	if key.physical == "text" {
		value = r.profile.collate(value)
	}
	walk := allocateName(r.plan.MappedNames(), "verdict_walk")
	node := r.physicalTerm(r.literal(key.tag), col("w", "node"), key.physical)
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
	terms[m] = r.physicalTerm(r.literal(key.tag), col("w", "candidate"), key.physical)
	// Keep index probes parameterized even when PostgreSQL overestimates
	// the size of the recursive work table for a batch of candidates.
	hop := Join{Probe: &EdgeProbe{Source: r.input(step.Edge, "e"), Value: nextValue, Condition: r.equal(edge, node)}}
	input := derived(scan([]Expr{as(value, "node")}, from), "w")
	seed := scan([]Expr{node.native, node.native}, input, op(NotNull, node.native))
	baseInput := derived(base, "b", r.relationColumns(id)...)
	walkInput := table(walk, "w")
	result := selectBlock(r.project(id, terms), []Join{{Source: walkInput}, {Source: baseInput, On: []Expr{match}}}, nil)
	result.Data.Block.Distinct = true
	if def.StrictClosure(step) {
		seed = selectBlock([]Expr{node.native, col("hop", "node")}, []Join{{Source: input}, hop}, nil)
		for _, clause := range def.Clauses {
			if !clause.Recursive {
				seed = annotateSteps(seed, "Recursive seed: ", clauseSteps(clause))
			}
		}
		terms[1-m] = node
		result = scan(r.project(id, terms), walkInput)
	} else if reflexiveBase(def) {
		terms[1-m] = node
		nodes := distinct(col("", "node"), table(walk, ""), nil)
		active := probe(baseInput, r.equal(r.physicalTerm(node.tag, col("n", "node"), key.physical), r.relationTerm(id, "b", m)))
		active.Data.Block.Barrier = true
		filtered := scan([]Expr{col("n", "node")}, derived(nodes, "n"), op(Exists, active))
		result = selectBlock(r.project(id, terms), []Join{{Source: walkInput}, {Source: derived(filtered, "active"), On: []Expr{eq(col("active", "node"), node.native)}}}, nil)
	}
	recursive := annotateSteps(selectBlock([]Expr{col("w", "candidate"), col("hop", "node")}, []Join{{Source: walkInput}, hop}, nil), "Recursive step: ", clauseSteps(step.Rule))
	query := op(With, result)
	query.Data.CTEs = []CTE{{Name: walk, Columns: []string{"candidate", "node"}, Body: compound(false, seed, recursive)}}
	return query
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
