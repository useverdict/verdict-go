package pg

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// storage describes a SQL value and an optional compile-time logical tag.
type storage struct {
	tag      string
	physical string
}

// planStorage merges producer layouts in dependency order. Recursive steps
// can widen the seed layout, so their shared layout must stabilize before SQL
// is emitted. Specialized candidate walks have their own fixed layout.
func (r *renderer) planStorage(definitions []*engine.Definition) {
	r.layouts = make(map[engine.Relation][]storage, len(definitions))
	for _, definition := range definitions {
		id := definition.Relation
		if id == r.walk.Path {
			continue
		}
		var layout []storage
		for _, source := range definition.Sources {
			arm := make([]storage, definition.Arity)
			for i, column := range source.Columns {
				arm[i] = storage{column.Tag, language.PhysicalType(column.Physical)}
			}
			mergeStorage(&layout, arm)
		}
		for _, fact := range definition.Facts {
			mergeStorage(&layout, factStorage(fact))
		}
		if len(definition.Context) != 0 {
			for _, fact := range r.request.Context {
				if fact.Name == id.Name && len(fact.Terms) == id.Arity {
					mergeStorage(&layout, factStorage(fact))
				}
			}
		}
		for _, clause := range definition.Clauses {
			if !clause.Recursive {
				mergeStorage(&layout, r.clauseStorage(clause))
			}
		}
		r.layouts[id] = layout
		if definition.Recursive && layout != nil {
			for changed := true; changed; {
				changed = false
				for _, clause := range definition.Clauses {
					if clause.Recursive && mergeStorage(&layout, r.clauseStorage(clause)) {
						changed = true
					}
				}
			}
		}
	}
}

func mergeStorage(layout *[]storage, arm []storage) bool {
	if *layout == nil {
		*layout = arm
		return true
	}
	changed := false
	for i, column := range arm {
		merged := (*layout)[i]
		if column.tag != merged.tag {
			merged.tag = ""
		}
		if column.physical != merged.physical {
			if numeric(column.physical) && numeric(merged.physical) {
				merged.physical = "bigint"
			} else {
				merged.physical = "text"
			}
		}
		changed = changed || merged != (*layout)[i]
		(*layout)[i] = merged
	}
	return changed
}

func factStorage(fact values.Fact) []storage {
	arm := make([]storage, len(fact.Terms))
	for i, term := range fact.Terms {
		arm[i] = literalStorage(term)
	}
	return arm
}

func (r *renderer) clauseStorage(clause engine.Clause) []storage {
	bound := make(map[string]storage)
	for _, join := range clause.Joins {
		for i, term := range join.Terms {
			if variable, ok := term.(values.Variable); ok {
				if _, exists := bound[variable.Name]; !exists {
					bound[variable.Name] = r.storage(join.Relation, i)
				}
			}
		}
	}
	for _, assignment := range clause.Equalities {
		bound[assignment.Name] = expressionStorage(assignment.Term, bound)
	}
	arm := make([]storage, len(clause.Head.Terms))
	for i, term := range clause.Head.Terms {
		arm[i] = expressionStorage(term, bound)
	}
	return arm
}

func expressionStorage(term values.Term, bound map[string]storage) storage {
	switch term := term.(type) {
	case values.GroundTerm:
		return literalStorage(term)
	case values.Variable:
		return bound[term.Name]
	default:
		return storage{}
	}
}

func literalStorage(term values.GroundTerm) storage {
	physical := "text"
	switch term.Tag() {
	case "integer":
		physical = "bigint"
	case "boolean":
		physical = "boolean"
	}
	return storage{term.Tag(), physical}
}

func numeric(physical string) bool {
	return physical == "integer" || physical == "bigint"
}

func (r *renderer) storage(relation engine.Relation, index int) storage {
	if layout := r.layouts[relation]; layout != nil {
		return layout[index]
	}
	return storage{}
}

// relationTerm reads either a known native column or the tagged text fallback.
func (r *renderer) relationTerm(relation engine.Relation, alias string, index int) termSQL {
	column := r.storage(relation, index)
	tag := fmt.Sprintf("%s.t%d_tag", alias, index)
	if column.tag != "" {
		tag = literal(column.tag)
	}
	value := fmt.Sprintf("%s.t%d_value", alias, index)
	return physicalTerm(tag, value, column.physical)
}

func physicalTerm(tag, sql, physical string) termSQL {
	switch physical {
	case "":
		return termSQL{tag: tag, value: sql}
	case "text":
		return termSQL{tag: tag, value: sql + ` COLLATE "C"`, native: sql, physical: physical}
	default:
		return termSQL{tag: tag, value: "(" + sql + `)::text COLLATE "C"`, native: sql, physical: physical}
	}
}

func (r *renderer) relationColumns(relation engine.Relation) []string {
	if relation.Arity == 0 || r.layouts[relation] == nil {
		return columns(relation.Arity)
	}
	var names []string
	for i, column := range r.layouts[relation] {
		if column.tag == "" {
			names = append(names, fmt.Sprintf("t%d_tag", i))
		}
		names = append(names, fmt.Sprintf("t%d_value", i))
	}
	return names
}

// project serializes only mixed positions; native positions keep their storage
// across rules, UNION arms, and every consumer of the definition.
func (r *renderer) project(relation engine.Relation, terms []termSQL) string {
	if len(terms) == 0 {
		return "'1'::text"
	}
	var list []string
	for i, term := range terms {
		dst := r.storage(relation, i)
		if dst.tag == "" {
			list = append(list, term.tag)
		}
		expression := term.value
		switch dst.physical {
		case "":
		case "text":
			if term.physical == "text" {
				expression = "(" + term.native + `)::text COLLATE "C"`
			} else if term.physical == "" {
				expression += ` COLLATE "C"`
			}
		default:
			expression = term.native
			if dst.physical != term.physical {
				expression = "(" + expression + ")::" + dst.physical
			}
		}
		list = append(list, expression)
	}
	return strings.Join(list, ", ")
}

// scalarEquality preserves canonical UUID identity when comparing UUID storage
// to text. Ordering still uses the existing logical comparison and diagnostics.
func scalarEquality(a, b termSQL) string {
	if a.physical == b.physical && a.physical != "" && a.physical != "text" ||
		numeric(a.physical) && numeric(b.physical) {
		return a.native + " = " + b.native
	}
	if a.physical == "uuid" && b.physical == "text" {
		return a.native + " = " + nativeBound(b.value, "uuid")
	}
	if b.physical == "uuid" && a.physical == "text" {
		return b.native + " = " + nativeBound(a.value, "uuid")
	}
	return a.value + " = " + b.value
}

func (r *renderer) literalTerm(term values.GroundTerm, sql string) termSQL {
	column := literalStorage(term)
	result := physicalTerm(literal(column.tag), sql, "text")
	if column.physical != "text" {
		result.native = "(" + sql + ")::" + column.physical
		result.physical = column.physical
	}
	return result
}

func comparisonEquality(left, right termSQL, negated bool) string {
	test := equal(left, right)
	if negated {
		// A failed canonical UUID conversion compares unequal to a valid UUID.
		return "(" + test + " IS NOT TRUE)"
	}
	return test
}
