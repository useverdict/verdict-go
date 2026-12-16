package pg

import (
	"fmt"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// mappedForwarding renders a set of fully mapped text tuples directly. A chain of
// variable permutations permits bound predicates and final projection to move to
// the mapped table. More general rules retain the ordinary relation renderer.
func (r *renderer) mappedForwarding(definitions []*engine.Definition, root engine.Relation) (string, bool) {
	if root.Arity == 0 || r.proof || r.request.Fragment || len(r.request.Candidates) != 0 ||
		r.request.Outer != nil || r.request.Projection != nil {
		return "", false
	}
	sources, positions := forwardingSources(definitions, root)
	if len(sources) == 0 {
		return "", false
	}

	var bounds []int
	var outputs []int
	seen := make(map[string]bool)
	for position, term := range r.request.Query.Terms {
		switch term := term.(type) {
		case values.GroundTerm:
			bounds = append(bounds, position)
		case values.Variable:
			if r.request.Mode != Bindings || term.Type != "" || seen[term.Name] {
				return "", false
			}
			seen[term.Name] = true
			outputs = append(outputs, position)
		default:
			return "", false
		}
	}

	draft := *r
	var branches []string
	for _, source := range sources {
		if source.Where != nil || slices.ContainsFunc(source.Columns, func(col language.Column) bool {
			return language.PhysicalType(col.Physical) != "text" || col.Literal != nil
		}) {
			return "", false
		}
		if slices.ContainsFunc(bounds, func(pos int) bool {
			return r.request.Query.Terms[pos].(values.GroundTerm).Tag() != source.Columns[positions[pos]].Tag
		}) {
			continue
		}
		var predicates, selections []string
		for _, col := range source.Columns {
			if !slices.ContainsFunc(bounds, func(position int) bool {
				return source.Columns[positions[position]].Name == col.Name
			}) {
				predicates = append(predicates, "s."+Quote(col.Name)+" IS NOT NULL")
			}
		}
		for _, pos := range bounds {
			col := source.Columns[positions[pos]]
			bound := draft.queryGround(pos, r.request.Query.Terms[pos].(values.GroundTerm))
			predicates = append(predicates, draft.scalarEquality(termSQL{value: "s." + Quote(col.Name), rawText: true}, bound))
		}
		for i, pos := range outputs {
			col := source.Columns[positions[pos]]
			selections = append(selections, fmt.Sprintf("%s COLLATE \"C\" AS t%d_tag, s.%s::text COLLATE \"C\" AS t%d_value", literal(col.Tag), i, Quote(col.Name), i))
		}

		selectSQL := "SELECT 1"
		if r.request.Mode == Bindings {
			if len(selections) == 0 {
				selections = append(selections, "1 AS unit")
			}
			selectSQL = selectPrefix(!r.request.distinctBindings()) + strings.Join(selections, ", ")
		}
		branches = append(branches, selectSQL+" FROM "+RelationName(source.Schema, source.Table)+" AS s WHERE "+strings.Join(predicates, " AND "))
	}
	if len(branches) == 0 {
		return "", false
	}
	*r = draft
	for _, pos := range outputs {
		r.output.Bindings = append(r.output.Bindings, r.request.Query.Terms[pos].(values.Variable).Name)
	}
	if r.request.Mode == Check {
		return "SELECT EXISTS (" + strings.Join(branches, " UNION ALL ") + ") AS result", true
	}
	if r.request.distinctBindings() {
		return r.bindingsSQL([]string{"*"}, " FROM ("+strings.Join(branches, " UNION ALL ")+") AS forwarded"), true
	}
	return strings.Join(branches, " UNION "), true
}

// forwardingSources follows a single positive call per derived relation and
// tracks each query position to its mapped column. A permutation retains the
// entire tuple so that set deduplication can move to the leaf.
func forwardingSources(definitions []*engine.Definition, root engine.Relation) ([]language.Source, []int) {
	target, positions := followForwarding(definitions, root)
	if target == nil || target.Recursive || len(target.Rules) != 0 {
		return nil, nil
	}
	return target.Sources, positions
}

// followForwarding retains the first relation that needs its own evaluation.
func followForwarding(definitions []*engine.Definition, root engine.Relation) (*engine.Definition, []int) {
	positions := make([]int, root.Arity)
	for pos := range positions {
		positions[pos] = pos
	}
	seen := make(map[engine.Relation]bool)
	for {
		i := slices.IndexFunc(definitions, func(def *engine.Definition) bool { return def.Relation == root })
		if i < 0 || seen[root] {
			return nil, nil
		}
		seen[root] = true
		def := definitions[i]
		if len(def.Context) != 0 || len(def.Facts) != 0 {
			return nil, nil
		}
		if def.Recursive || len(def.Sources) != 0 || len(def.Rules) != 1 {
			return def, positions
		}
		target, permutation, ok := forwardingStep(def.Rules[0])
		if !ok {
			return def, positions
		}
		for pos := range positions {
			positions[pos] = permutation[positions[pos]]
		}
		root = target
	}
}

// forwardingStep recognizes a bijection between the rule head and one plain atom.
func forwardingStep(rule language.Rule) (engine.Relation, []int, bool) {
	if len(rule.Body) != 1 {
		return engine.Relation{}, nil, false
	}
	goal := rule.Body[0]
	if goal.Negated || goal.Comparison != "" || len(goal.Atom.Terms) != len(rule.Head.Terms) {
		return engine.Relation{}, nil, false
	}
	body := make(map[string]int)
	for i, term := range goal.Atom.Terms {
		v, ok := term.(values.Variable)
		if !ok || v.Type != "" {
			return engine.Relation{}, nil, false
		}
		body[v.Name] = i
	}
	permutation := make([]int, len(rule.Head.Terms))
	for i, term := range rule.Head.Terms {
		v, ok := term.(values.Variable)
		pos, exists := body[v.Name]
		if !ok || v.Type != "" || !exists {
			return engine.Relation{}, nil, false
		}
		permutation[i] = pos
		delete(body, v.Name)
	}
	return engine.Of(goal.Atom), permutation, len(body) == 0
}
