package sqlplan

import (
	"slices"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type storageBranch struct {
	layout    []storage
	producers *engine.Definition
}

// splitStorage gives positive consumers a concrete producer for each storage
// layout. The merged definition is still available for recursive references,
// antijoins, and the query's result boundary.
func (r *planner) splitStorage(definitions []*engine.Definition, root engine.Relation, limit int) ([]*engine.Definition, error) {
	alternatives := make(map[engine.Relation][]engine.Relation)
	var expanded []*engine.Definition
	nextVariant := 0
	for _, original := range definitions {
		id := original.Relation
		if original.Recursive || slices.ContainsFunc(original.Clauses, func(c engine.Clause) bool {
			return c.Index == -1 || len(c.Unbound) != 0
		}) {
			expanded = append(expanded, original)
			continue
		}
		def := *original
		def.Clauses = nil
		var branches []storageBranch
		get := func(layout []storage) *engine.Definition {
			for _, branch := range branches {
				if slices.Equal(branch.layout, layout) {
					return branch.producers
				}
			}
			producers := &engine.Definition{Relation: id}
			branches = append(branches, storageBranch{layout, producers})
			return producers
		}
		for _, source := range original.Sources {
			layout := make([]storage, len(source.Columns))
			for i, column := range source.Columns {
				layout[i] = storage{column.Tag, language.PhysicalType(column.Physical)}
			}
			group := get(layout)
			group.Sources = append(group.Sources, source)
		}
		for _, fact := range original.Facts {
			group := get(factStorage(fact))
			group.Facts = append(group.Facts, fact)
		}
		if len(original.Context) != 0 {
			get(r.contextStorage(original)).Context = original.Context
		}
		tooMany := func() error {
			return engine.Invalid("storage-variant-limit", "predicate %s/%d exceeds go.max_variants (%d) while specializing SQL storage, increase the limit or use sql_variants: shared", id.Name, id.Arity, limit)
		}
		for _, clause := range original.Clauses {
			if !r.expandStorageClause(clause, alternatives, limit, func(arm engine.Clause) {
				def.Clauses = append(def.Clauses, arm)
				group := get(r.clauseStorage(arm))
				group.Clauses = append(group.Clauses, arm)
			}) {
				return nil, tooMany()
			}
		}
		if len(branches) > limit {
			return nil, tooMany()
		}
		// The single-layout case needs only its original relation ID.
		if len(branches) == 1 {
			r.layouts[id] = branches[0].layout
		}
		if id != root && len(branches) > 1 {
			for _, branch := range branches {
				nextVariant++
				variant := id.StorageVariant(nextVariant)
				branch.producers.Relation = variant
				r.layouts[variant] = branch.layout
				r.demands[variant] = r.demands[id]
				alternatives[id] = append(alternatives[id], variant)
				expanded = append(expanded, branch.producers)
			}
		}
		expanded = append(expanded, &def)
	}
	// Prune the unspecialized copies once all consumers are known.
	used := map[engine.Relation]bool{root: true}
	for _, def := range slices.Backward(expanded) {
		if !used[def.Relation] {
			continue
		}
		for _, clause := range def.Clauses {
			for _, join := range clause.Joins {
				used[join.Relation] = true
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					used[test.Relation] = true
				}
			}
		}
	}
	return slices.DeleteFunc(expanded, func(def *engine.Definition) bool { return !used[def.Relation] }), nil
}

func (r *planner) expandStorageClause(clause engine.Clause, alternatives map[engine.Relation][]engine.Relation, limit int, emit func(engine.Clause)) bool {
	joins := slices.Clone(clause.Joins)
	attempts := 0
	var visit func(int) bool
	visit = func(position int) bool {
		if position == len(joins) {
			attempts++
			if attempts > limit {
				return false
			}
			if r.compatibleStorageJoins(joins) {
				arm := clause
				arm.Joins = slices.Clone(joins)
				emit(arm)
			}
			return true
		}
		join := clause.Joins[position]
		options := alternatives[join.Relation]
		if len(options) == 0 {
			return visit(position + 1)
		}
		for _, variant := range options {
			joins[position].Relation = variant
			if !visit(position + 1) {
				return false
			}
		}
		joins[position] = join
		return true
	}
	return visit(0)
}

func (r *planner) compatibleStorageJoins(joins []engine.Join) bool {
	variables := make(map[string]string)
	for _, join := range joins {
		for i, term := range join.Terms {
			tag := r.storage(join.Relation, i).tag
			if tag == "" {
				continue
			}
			switch term := term.(type) {
			case values.GroundTerm:
				if term.Tag() != tag {
					return false
				}
			case values.Variable:
				if term.Type != "" && language.Tag(term.Type) != tag {
					return false
				}
				if last := variables[term.Name]; last != "" && last != tag {
					return false
				}
				variables[term.Name] = tag
			}
		}
	}
	return true
}

// ReachablePhysicalTypes reports the mapped storage types for each logical tag
// after specializing the query's action and argument types.
func ReachablePhysicalTypes(plan *engine.Plan, request Request) map[string]map[string]bool {
	root := engine.Of(request.Query)
	definitions := plan.Reachable(root)
	if plan.DemandSafe(definitions, root) {
		if action, ok := plan.BoundAction(request.Query); ok && !slices.Contains(request.Parameterized, 1) {
			definitions = plan.SelectAction(definitions, root, action)
		}
		definitions, _, _ = plan.SpecializeDemands(definitions, root, QueryDemands(request))
	}
	types := make(map[string]map[string]bool)
	for _, definition := range definitions {
		for _, source := range definition.Sources {
			for _, column := range source.Columns {
				if types[column.Tag] == nil {
					types[column.Tag] = make(map[string]bool)
				}
				types[column.Tag][language.PhysicalType(column.Physical)] = true
			}
		}
	}
	return types
}
