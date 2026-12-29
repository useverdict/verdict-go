package pg

import (
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
)

func (r *renderer) elideRootSource(relation engine.Relation, source language.Source) bool {
	outer := r.request.Outer
	if outer == nil || outer.RootTable == nil || source.PrimaryKey == "" {
		return false
	}
	root := outer.RootTable
	if source.Schema != root.Schema || source.Table != root.Table || source.PrimaryKey != root.PrimaryKey {
		return false
	}
	for i, column := range source.Columns {
		if column.Name == source.PrimaryKey && column.Tag == outer.Tag && language.PhysicalType(column.Physical) == outer.Physical {
			demand := r.demands[relation]
			return len(demand) > i && demand[i].Query == outer.Position+1
		}
	}
	return false
}
