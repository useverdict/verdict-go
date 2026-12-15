package pg

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

// contextStorage derives transport types from declarations even when no facts
// were supplied. Heterogeneous positions retain the tag alongside the value.
func contextStorage(definition *engine.Definition) []storage {
	layout := make([]storage, definition.Arity)
	for i := range layout {
		tag := definition.Context[0].Terms[i].Tag
		for _, signature := range definition.Context[1:] {
			if signature.Terms[i].Tag != tag {
				tag = ""
				break
			}
		}
		switch tag {
		case "integer":
			layout[i] = storage{tag, "bigint"}
		case "boolean":
			layout[i] = storage{tag, "boolean"}
		case "any", "", "primitive":
			layout[i] = storage{}
		default:
			layout[i] = storage{tag, "text"}
		}
	}
	return layout
}

func (r *renderer) contextScan(definition *engine.Definition, layout []storage) (string, []termSQL) {
	var params, columns []string
	add := func(position int, column, physical, encoding string) {
		origin := fmt.Sprintf("context-array:%s:%d:%d:%s", definition.Name, definition.Arity, position, encoding)
		value := contextColumn(r.request.Context, definition.Relation, position, encoding)
		params = append(params, r.arrayParameter(value, origin, physical))
		columns = append(columns, column)
	}
	terms := make([]termSQL, len(layout))
	for i, col := range layout {
		tag, column := literal(col.tag), fmt.Sprintf("v%d", i)
		physical := col.physical
		if col.tag == "" {
			name := fmt.Sprintf("t%d", i)
			add(i, name, "text", "tag")
			tag, physical = "incoming."+name, "text"
		}
		add(i, column, physical, physical)
		terms[i] = physicalTerm(tag, "incoming."+column, physical)
	}
	if len(layout) == 0 {
		add(0, "unit", "boolean", "unit")
	}
	return "unnest(" + strings.Join(params, ", ") + ") AS incoming(" + strings.Join(columns, ", ") + ")", terms
}

func contextColumn(facts []values.Fact, relation engine.Relation, position int, encoding string) any {
	matches := func(fact values.Fact) bool { return fact.Name == relation.Name && len(fact.Terms) == relation.Arity }
	switch encoding {
	case "boolean", "unit":
		column := make([]bool, 0)
		for _, fact := range facts {
			if matches(fact) {
				column = append(column, encoding == "unit" || fact.Terms[position].BoolValue())
			}
		}
		return column
	case "bigint":
		column := make([]int64, 0)
		for _, fact := range facts {
			if matches(fact) {
				column = append(column, fact.Terms[position].IntValue())
			}
		}
		return column
	default:
		column := make([]string, 0)
		for _, fact := range facts {
			if matches(fact) {
				term := fact.Terms[position]
				if encoding == "tag" {
					column = append(column, term.Tag())
				} else {
					column = append(column, term.Text())
				}
			}
		}
		return column
	}
}
