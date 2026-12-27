package pg

import (
	"fmt"
	"slices"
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
// is emitted.
func (r *renderer) planStorage(definitions []*engine.Definition) {
	r.layouts = make(map[engine.Relation][]storage, len(definitions))
	for _, definition := range definitions {
		id := definition.Relation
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
			mergeStorage(&layout, r.contextStorage(definition))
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
		bound[assignment.Name] = r.expressionStorage(assignment.Term, bound)
	}
	arm := make([]storage, len(clause.Head.Terms))
	for i, term := range clause.Head.Terms {
		arm[i] = r.expressionStorage(term, bound)
	}
	return arm
}

func (r *renderer) expressionStorage(term values.Term, bound map[string]storage) storage {
	switch term := term.(type) {
	case values.GroundTerm:
		return literalStorage(term)
	case values.Runtime:
		if value, ok := r.request.Runtime[string(term)]; ok {
			return literalStorage(value)
		}
		return storage{}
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
	return integerStorage(physical) || timestampStorage(physical)
}

func integerStorage(physical string) bool {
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
	if r.fixedColumn(relation, index) {
		fixed := r.fixed[relation][index]
		var term termSQL
		switch {
		case fixed.Query != 0:
			if input, ok := r.request.Query.Terms[fixed.Query-1].(values.GroundTerm); ok {
				term = r.queryGround(fixed.Query-1, input)
			} else {
				return r.outerTerm()
			}
		case fixed.Runtime != "":
			term = r.expression(values.Runtime(fixed.Runtime), nil, "")
		default:
			term = r.ground(fixed.Literals[0], "program")
		}
		if physical := r.storage(relation, index).physical; physical == "uuid" {
			term.native = term.nativeBound(physical)
			term.physical = physical
		}
		return term
	}
	column := r.storage(relation, index)
	tag := fmt.Sprintf("%s.t%d_tag", alias, index)
	if column.tag != "" {
		tag = literal(column.tag)
	}
	value := alias + "." + r.valueColumn(relation, index)
	return physicalTerm(tag, value, column.physical)
}

func physicalTerm(tag, sql, physical string) termSQL {
	switch physical {
	case "":
		return termSQL{tag: tag, value: sql}
	case "timestamptz:s", "timestamptz:ms":
		return termSQL{tag: tag, value: "(" + epochBigintExpr(sql, physical) + `)::text COLLATE "C"`, native: sql, physical: physical}
	case "text":
		return termSQL{tag: tag, value: sql, native: sql, physical: physical}
	default:
		return termSQL{tag: tag, value: "(" + sql + `)::text COLLATE "C"`, native: sql, physical: physical}
	}
}

func (r *renderer) valueColumn(relation engine.Relation, index int) string {
	if names := r.columnNames[relation]; names != nil {
		return names[index]
	}
	return fmt.Sprintf("t%d_value", index)
}

func (r *renderer) relationColumns(relation engine.Relation) []string {
	if relation.Arity == 0 || r.layouts[relation] == nil {
		return columns(relation.Arity)
	}
	var names []string
	for i, column := range r.layouts[relation] {
		if r.omitted(relation, i) {
			continue
		}
		if column.tag == "" {
			names = append(names, fmt.Sprintf("t%d_tag", i))
		}
		names = append(names, r.valueColumn(relation, i))
	}
	if len(names) == 0 {
		return []string{"unit"}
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
		if r.omitted(relation, i) {
			continue
		}
		dst := r.storage(relation, i)
		if dst.tag == "" {
			list = append(list, term.tag)
		}
		expression := projectValue(term, dst.physical)
		list = append(list, expression)
	}
	if len(list) == 0 {
		return "1"
	}
	return strings.Join(list, ", ")
}

func projectValue(term termSQL, physical string) string {
	expression := term.value
	switch physical {
	case "":
	case "text":
		if term.rawText || term.physical == "" {
			if term.rawText {
				// Mappings accept both text and varchar. Recursive CTEs
				// require the seed and recursive step to agree exactly.
				expression += "::text"
			}
			expression = collateC(expression)
		}
	default:
		expression = term.native
		if physical != term.physical {
			if timestampStorage(term.physical) && physical == "bigint" {
				expression = epochBigintExpr(expression, term.physical)
			} else if timestampStorage(physical) {
				expression = timestampBound(term.value, physical, false)
			} else {
				expression = "(" + expression + ")::" + physical
			}
		}
	}
	return expression
}

// scalarEquality preserves canonical UUID identity when comparing UUID storage
// to text.
func (r *renderer) scalarEquality(a, b termSQL) string {
	if a.uuidInput && b.uuidInput && a.parameter != "" && b.parameter != "" && a.tag == b.tag {
		return a.parameter + "::uuid = " + b.parameter + "::uuid"
	}
	if left, right, ok := timestampOperands(a, b, false); ok {
		return left + " = " + right
	}
	if a.physical == b.physical && a.physical != "" && a.physical != "text" ||
		integerStorage(a.physical) && integerStorage(b.physical) {
		return a.native + " = " + b.native
	}
	if a.physical == "uuid" && (b.physical == "text" || b.parameter != "") {
		return a.native + " = " + b.nativeBound("uuid")
	}
	if b.physical == "uuid" && (a.physical == "text" || a.parameter != "") {
		return b.native + " = " + a.nativeBound("uuid")
	}
	left, right := comparableText(a, b)
	if r.request.DefensiveCollation || a.collated || b.collated ||
		(a.rawText || b.rawText) && !a.bindOrConstant() && !b.bindOrConstant() {
		left = collateC(left)
	}
	return left + " = " + right
}

func comparableText(a, b termSQL) (string, string) {
	left, right := strings.TrimSuffix(a.value, cCollation), strings.TrimSuffix(b.value, cCollation)
	if a.anchorsText() && b.constant {
		right = strings.TrimSuffix(right, "::text")
	}
	if b.anchorsText() && a.constant {
		left = strings.TrimSuffix(left, "::text")
	}
	return left, right
}

func (term termSQL) anchorsText() bool {
	return term.rawText || term.physical == "text" && term.input != ""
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

func (r *renderer) comparisonEquality(left, right termSQL, negated bool) string {
	if negated {
		left.parameter, right.parameter = "", ""
		// A failed canonical UUID conversion compares unequal to a valid UUID.
		return "(" + r.equal(left, right) + ") IS NOT TRUE"
	}
	return r.equal(left, right)
}

const cCollation = ` COLLATE "C"`

func collateC(sql string) string { return strings.TrimSuffix(sql, cCollation) + cCollation }

func (term termSQL) bindOrConstant() bool {
	return term.constant || strings.HasPrefix(term.value, "$")
}

func (r *renderer) sourceEquality(column, bound termSQL) string {
	if column.physical != "" && column.physical != "text" {
		return column.native + " = " + bound.nativeBound(column.physical)
	}
	return r.scalarEquality(column, bound)
}

func (r *renderer) literalFilter(term termSQL, literals []values.GroundTerm) string {
	ground := func(value values.GroundTerm) termSQL {
		v := r.ground(value, "program")
		// Mapped joins know the column's storage before the layout pass.
		if term.physical != "" && v.native == "" {
			v = r.literalTerm(value, v.value)
			v.constant = true
		}
		return v
	}
	literalTag := literal(literals[0].Tag())
	if len(literals) > 1 && term.tag == literalTag && term.physical != "uuid" &&
		allSameTag(literals) && (term.physical == "text" || integerStorage(term.physical) || term.physical == "boolean") {
		left := term.native
		if r.request.DefensiveCollation && term.physical == "text" {
			left = collateC(left)
		}
		items := make([]string, len(literals))
		for i, v := range literals {
			items[i] = ground(v).native
			if term.physical == "text" {
				items[i] = strings.TrimSuffix(items[i], "::text")
			}
		}
		return left + " IN (" + strings.Join(items, ", ") + ")"
	}
	tests := make([]string, len(literals))
	for i, value := range literals {
		tests[i] = r.equal(term, ground(value))
	}
	if len(tests) == 1 {
		test := tests[0]
		if strings.HasPrefix(test, "(") {
			return test[1 : len(test)-1]
		}
		return test
	}
	return "(" + strings.Join(tests, " OR ") + ")"
}

func allSameTag(literals []values.GroundTerm) bool {
	return !slices.ContainsFunc(literals[1:], func(v values.GroundTerm) bool {
		return v.Tag() != literals[0].Tag()
	})
}
