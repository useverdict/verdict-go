package sqlplan

import (
	"fmt"
	"slices"
	"useverdict.dev/go/verdict/internal/engine"
)

// workingTable describes the physical row shared by one recursive component.
// Tags identify predicates even when their projected tuples are identical.
type workingTable struct {
	name   string
	tags   map[engine.Relation]Expr
	layout []storage
}

func (w *workingTable) match(id engine.Relation, alias string) Expr {
	return eq(col(alias, "member"), w.tags[id])
}

func (r *planner) workingTerm(w *workingTable, alias string, i int) termSQL {
	column := w.layout[i]
	tag := col(alias, fmt.Sprintf("t%d_tag", i))
	if column.tag != "" {
		tag = r.literal(column.tag)
	}
	return r.physicalTerm(tag, col(alias, fmt.Sprintf("t%d_value", i)), column.physical)
}

// componentProjection pads unused positions with typed NULLs so every
// branch of the recursive UNION has the same physical signature.
func (r *planner) componentProjection(id engine.Relation, terms []termSQL) []Expr {
	w := r.component
	list := []Expr{w.tags[id]}
	for i, column := range w.layout {
		value := r.profile.Cast(null, column.physical)
		tag := r.profile.Cast(null, "text")
		if i < len(terms) {
			value = r.projectValue(terms[i], column.physical)
			tag = terms[i].tag
		}
		if column.tag == "" {
			list = append(list, tag)
		}
		// A padded text seed must have the same collation as a mapped step.
		if column.physical == "text" {
			value = r.profile.collate(value)
		}
		list = append(list, value)
	}
	return list
}

// recursiveStorage propagates seed types through recursive heads until
// each member's layout stabilizes. An unseeded cycle has no reachable rows.
func (r *planner) recursiveStorage(group []*engine.Definition) {
	for changed := true; changed; {
		changed = false
		for _, def := range group {
			id := def.Relation
			layout := r.layouts[id]
			for _, clause := range def.Clauses {
				if !clause.Recursive {
					continue
				}
				if slices.ContainsFunc(clause.Joins, func(join engine.Join) bool { return join.Self && r.layouts[join.Relation] == nil }) {
					continue
				}
				if mergeStorage(&layout, r.clauseStorage(clause)) {
					changed = true
				}
			}
			r.layouts[id] = layout
		}
	}
}

// padLayout supplies physical columns for members of an unseeded component.
func (r *planner) padLayout(def *engine.Definition) {
	if r.layouts[def.Relation] == nil {
		r.layouts[def.Relation] = make([]storage, def.Arity)
	}
	for i, col := range r.layouts[def.Relation] {
		if col.physical == "" {
			r.layouts[def.Relation][i].physical = "text"
		}
	}
}
