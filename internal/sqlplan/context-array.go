package sqlplan

import (
	"fmt"
	"strconv"
	"strings"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

// contextStorage derives transport types from declarations even when no facts
// were supplied. Heterogeneous positions retain the tag alongside the value.
func (r *planner) contextStorage(definition *engine.Definition) []storage {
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
			physical := "text"
			if r.request.ContextUUIDTags[tag] || r.filterContextUUID(definition.Relation, i, tag) {
				physical = "uuid"
			}
			layout[i] = storage{tag, physical}
		}
	}
	return layout
}

func (r *planner) filterContextUUID(relation engine.Relation, i int, tag string) bool {
	required := r.contextUUIDFilters[engine.Relation{Name: relation.Name, Arity: relation.Arity}]
	return r.request.FilterContextUUIDTags[tag] && len(required) != 0 && required[i]
}

func (r *planner) contextScan(definition *engine.Definition, alias string) (string, []termSQL, []string) {
	if !r.profile.ArrayUnnest {
		r.err = engine.Invalid("unsupported-batch", "context arrays require unnest")
		return "", nil, nil
	}
	layout := r.contextStorage(definition)
	var positions []string
	for i, column := range layout {
		if r.filterContextUUID(definition.Relation, i, column.tag) {
			positions = append(positions, strconv.Itoa(i))
		}
	}
	filter := strings.Join(positions, ",")
	rows := (ContextInput{Relation: definition.Relation, Filter: filter}).Rows(r.request.Context)
	var params, columns, tests []string
	add := func(position int, column, physical, encoding string) {
		origin := fmt.Sprintf("context-array:%s:%d:%d:%s", definition.Name, definition.Arity, position, encoding)
		if filter != "" {
			origin += "/" + filter
		}
		value := ContextColumn(rows, position, encoding)
		bindType := physical
		if physical == "uuid" && r.request.ContextIDs != TypedContextIDs && !r.request.NativeArrayBinds {
			bindType = "text"
		}
		parameter := r.arrayParameter(value, origin, bindType)
		if bindType != physical {
			parameter = r.profile.Cast(parameter, physical+"[]")
		}
		params = append(params, parameter)
		columns = append(columns, column)
	}
	terms := make([]termSQL, len(layout))
	for i, col := range layout {
		tag, column := r.literal(col.tag), fmt.Sprintf("v%d", i)
		physical := col.physical
		if col.tag == "" {
			name := fmt.Sprintf("t%d", i)
			add(i, name, "text", "tag")
			tag, physical = alias+"."+name, "text"
		}
		add(i, column, physical, physical)
		term := r.physicalTerm(tag, alias+"."+column, physical)
		term.rawText = physical == "text"
		terms[i] = term
		if demands := r.demands[definition.Relation]; len(demands) != 0 {
			tests = append(tests, r.contextDemandTests(term, demands[i])...)
		}
	}
	if len(layout) == 0 {
		add(0, "unit", "boolean", "unit")
	}
	return r.profile.ArrayScan(alias, columns, params), terms, tests
}

func (r *planner) contextDemandTests(term termSQL, demand engine.Demand) []string {
	var tests []string
	if demand.Query != 0 {
		position := demand.Query - 1
		switch input := r.request.Query.Terms[position].(type) {
		case values.GroundTerm:
			tests = append(tests, r.equal(term, r.queryGround(position, input)))
		case values.Variable:
			if outer := r.request.Outer; outer != nil && position == outer.Position && (!r.output.Predicate || r.boundArms != nil) {
				ref := r.outerTerm()
				if !outer.Direct && r.boundArms == nil {
					ref = r.physicalTerm(r.literal(outer.Tag), "(SELECT value FROM "+r.outerName+")", outer.Physical)
				}
				tests = append(tests, r.equal(term, ref))
			} else if input.Name == "candidate" && len(r.request.Candidates) != 0 {
				tests = append(tests, r.candidateMatch(term))
			}
		}
	}
	if demand.Runtime != "" {
		tests = append(tests, r.equal(term, r.expression(values.Runtime(demand.Runtime), nil, "")))
	}
	if demand.Query == 0 && len(demand.Literals) != 0 {
		tests = append(tests, r.literalFilter(term, demand.Literals))
	}
	return tests
}

type ContextInput struct {
	Relation engine.Relation
	Filter   string
}

// Each array must encode the same rows because unnest pairs columns by index.
func (input ContextInput) Rows(facts []values.Fact) []values.Fact {
	var positions []int
	for part := range strings.SplitSeq(input.Filter, ",") {
		if part != "" {
			position, _ := strconv.Atoi(part)
			positions = append(positions, position)
		}
	}
	var rows []values.Fact
	for _, fact := range facts {
		if fact.Name != input.Relation.Name || len(fact.Terms) != input.Relation.Arity {
			continue
		}
		valid := true
		for _, position := range positions {
			if !db.ValidUUID(fact.Terms[position].Text()) {
				valid = false
				break
			}
		}
		if valid {
			rows = append(rows, fact)
		}
	}
	return rows
}

func ContextColumn(facts []values.Fact, position int, encoding string) any {
	switch encoding {
	case "boolean", "unit":
		column := make([]bool, 0, len(facts))
		for _, fact := range facts {
			column = append(column, encoding == "unit" || fact.Terms[position].BoolValue())
		}
		return column
	case "bigint":
		column := make([]int64, 0, len(facts))
		for _, fact := range facts {
			column = append(column, fact.Terms[position].IntValue())
		}
		return column
	default:
		column := make([]string, 0, len(facts))
		for _, fact := range facts {
			term := fact.Terms[position]
			if encoding == "tag" {
				column = append(column, term.Tag())
			} else {
				column = append(column, term.Text())
			}
		}
		return column
	}
}
