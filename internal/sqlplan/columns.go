package sqlplan

import (
	"fmt"
	"reflect"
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
func (r *planner) planStorage(definitions []*engine.Definition) {
	r.layouts = make(map[engine.Relation][]storage, len(definitions))
	for index, definition := range definitions {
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
		if !definition.Recursive {
			continue
		}
		members := definition.Component
		if len(members) == 0 {
			if layout != nil {
				r.recursiveStorage(definitions[index : index+1])
			} else {
				r.padLayout(definition)
				for i, tag := range definition.Logical {
					r.layouts[id][i] = literalStorage(values.Sample(tag))
					if strings.HasPrefix(tag, "identity:") {
						for _, def := range definitions {
							for _, src := range def.Sources {
								for _, col := range src.Columns {
									if col.Tag == tag && col.Physical == "uuid" {
										r.layouts[id][i].physical = "uuid"
									}
								}
							}
						}
					}
				}
			}
		} else if id == members[len(members)-1] {
			group := definitions[index+1-len(members) : index+1]
			r.recursiveStorage(group)
			for _, member := range group {
				r.padLayout(member)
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
		if mergeColumn(&(*layout)[i], column) {
			changed = true
		}
	}
	return changed
}

func mergeColumn(dst *storage, column storage) bool {
	merged := *dst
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
	if *dst == merged {
		return false
	}
	*dst = merged
	return true
}

func factStorage(fact values.Fact) []storage {
	arm := make([]storage, len(fact.Terms))
	for i, term := range fact.Terms {
		arm[i] = literalStorage(term)
	}
	return arm
}

func (r *planner) clauseStorage(clause engine.Clause) []storage {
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

func (r *planner) expressionStorage(term values.Term, bound map[string]storage) storage {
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

func (r *planner) storage(relation engine.Relation, index int) storage {
	if layout := r.layouts[relation]; layout != nil {
		return layout[index]
	}
	return storage{}
}

// relationTerm reads either a known native column or the tagged text fallback.
func (r *planner) relationTerm(relation engine.Relation, alias string, index int) termSQL {
	if r.component != nil && alias == r.alias("recursive_row") {
		return r.workingTerm(r.component, alias, index)
	}
	column := r.storage(relation, index)
	tag := col(alias, fmt.Sprintf("t%d_tag", index))
	if column.tag != "" {
		tag = r.literal(column.tag)
	}
	value := col(alias, r.valueColumn(relation, index))
	if names := r.columnNames[relation]; names != nil && value.Name != fmt.Sprintf("c%d", index) {
		value.Op = MappedColumn
	}
	return r.physicalTerm(tag, value, column.physical)
}

func (r *planner) physicalTerm(tag, sql Expr, physical string) termSQL {
	switch physical {
	case "":
		return termSQL{tag: tag, value: sql}
	case "timestamptz:s", "timestamptz:ms":
		return termSQL{tag: tag, value: r.profile.collate(r.profile.Cast(group(r.profile.Epoch(sql, physical)), "text")), native: sql, physical: physical}
	case "text":
		return termSQL{tag: tag, value: sql, native: sql, physical: physical}
	case "boolean":
		if r.profile.BooleanTextOutput {
			return termSQL{tag: tag, value: op(BooleanText, sql), native: sql, physical: physical}
		}
		fallthrough
	default:
		return termSQL{tag: tag, value: r.profile.collate(r.profile.Cast(group(sql), "text")), native: sql, physical: physical}
	}
}

func (r *planner) valueColumn(relation engine.Relation, index int) string {
	if names := r.columnNames[relation]; names != nil {
		return names[index]
	}
	return fmt.Sprintf("t%d_value", index)
}

func (r *planner) relationColumns(relation engine.Relation) []string {
	if relation.Arity == 0 || r.layouts[relation] == nil {
		return columns(relation.Arity)
	}
	var names []string
	for i, column := range r.layouts[relation] {
		if column.tag == "" {
			names = append(names, fmt.Sprintf("t%d_tag", i))
		}
		names = append(names, r.valueColumn(relation, i))
	}
	return names
}

// project serializes only mixed positions; native positions keep their storage
// across rules, UNION arms, and every consumer of the definition.
func (r *planner) project(relation engine.Relation, terms []termSQL) []Expr {
	if r.component != nil {
		return r.componentProjection(relation, terms)
	}
	if len(terms) == 0 {
		return []Expr{r.profile.Cast(literal("1"), "text")}
	}
	var list []Expr
	for i, term := range terms {
		dst := r.storage(relation, i)
		if dst.tag == "" {
			list = append(list, term.tag)
		}
		expression := r.projectValue(term, dst.physical)
		// Recursive UNIONs require the same collation on the seed and
		// the step, even when the seed is a context column or a bind.
		if r.directStep && (dst.physical == "text" || dst.physical == "") {
			expression = r.profile.collate(expression)
		}
		list = append(list, expression)
	}
	return list
}

func (r *planner) projectValue(term termSQL, physical string) Expr {
	expression := term.value
	switch physical {
	case "":
	case "text":
		if r.profile.PreserveTextCollation {
			return r.profile.collate(expression)
		}
		if term.rawText || term.physical == "" {
			if term.rawText {
				// Mappings accept both text and varchar. Recursive CTEs
				// require the seed and recursive step to agree exactly.
				expression = r.profile.Cast(expression, "text")
			}
			expression = r.profile.collate(expression)
		}
	default:
		expression = term.native
		if physical != term.physical {
			if timestampStorage(term.physical) && physical == "bigint" {
				expression = r.profile.Epoch(expression, term.physical)
			} else if timestampStorage(physical) {
				expression = r.profile.TimestampBound(term.value, physical, false)
			} else {
				expression = r.profile.Cast(group(expression), physical)
			}
		}
	}
	return expression
}

// scalarEquality preserves canonical UUID identity when comparing UUID storage
// to text.
func (r *planner) scalarEquality(a, b termSQL) Expr {
	if a.uuidInput && b.uuidInput && a.parameter != (Expr{}) && b.parameter != (Expr{}) && reflect.DeepEqual(a.tag, b.tag) {
		return eq(r.profile.Cast(a.parameter, "uuid"), r.profile.Cast(b.parameter, "uuid"))
	}
	if left, right, ok := r.timestampOperands(a, b, false); ok {
		return eq(left, right)
	}
	if a.physical == b.physical && a.physical != "" && a.physical != "text" ||
		integerStorage(a.physical) && integerStorage(b.physical) {
		return eq(a.native, b.native)
	}
	if a.physical == "uuid" && (b.physical == "text" || b.parameter != (Expr{})) {
		return eq(a.native, b.nativeBound(r.profile, "uuid"))
	}
	if b.physical == "uuid" && (a.physical == "text" || a.parameter != (Expr{})) {
		return eq(b.native, a.nativeBound(r.profile, "uuid"))
	}
	left, right := r.comparableText(a, b)
	if r.request.DefensiveCollation || a.collated || b.collated ||
		(a.rawText || b.rawText) && !a.bindOrConstant() && !b.bindOrConstant() {
		left = r.profile.collate(left)
	}
	return eq(left, right)
}

func (r *planner) comparableText(a, b termSQL) (Expr, Expr) {
	left, right := unwrap(a.value, Collate), unwrap(b.value, Collate)
	if a.anchorsText() && b.constant {
		right = stripText(right)
	}
	if b.anchorsText() && a.constant {
		left = stripText(left)
	}
	return left, right
}

func (term termSQL) anchorsText() bool {
	return term.rawText || term.physical == "text" && term.input != ""
}

func (r *planner) literalTerm(term values.GroundTerm, sql Expr) termSQL {
	column := literalStorage(term)
	result := r.physicalTerm(r.literal(column.tag), sql, "text")
	if column.physical != "text" {
		result.native = r.profile.Cast(group(sql), column.physical)
		result.physical = column.physical
	}
	return result
}

func (r *planner) comparisonEquality(left, right termSQL, negated bool) Expr {
	if negated {
		if r.request.AuditID != "" && (left.physical == "uuid" && right.physical == "text" || left.physical == "text" && right.physical == "uuid") {
			a, b := r.comparableText(left, right)
			return typed(Compare, "<>", r.profile.collate(a), b)
		}
		if r.profile.IndexedInequality && reflect.DeepEqual(left.tag, right.tag) {
			if right.native.Op == MappedColumn && left.input == "" {
				left, right = right, left
			}
			if left.native.Op == MappedColumn && right.input == "" && right.column.empty() {
				switch {
				case timestampStorage(left.physical) && integerStorage(right.physical):
					return unequalRanges(left.native, r.profile.TimestampBound(right.value, left.physical, true))
				case integerStorage(left.physical) && integerStorage(right.physical):
					return unequalRanges(left.native, right.native)
				case left.physical == "text" && right.physical == "text" && reflect.DeepEqual(left.tag, r.literal("string")):
					column, bound := r.comparableText(left, right)
					return unequalRanges(r.profile.collate(column), bound)
				}
			}
		}
		left.parameter, right.parameter = Expr{}, Expr{}
		// A failed canonical UUID conversion compares unequal to a valid UUID.
		return op(NotTrue, r.equal(left, right))
	}
	return r.equal(left, right)
}

// unequalRanges exposes both sides of a scalar inequality to PostgreSQL B-trees.
func unequalRanges(column, bound Expr) Expr {
	return group(op(Or, typed(Compare, "<", column, bound), typed(Compare, ">", column, bound)))
}

func (term termSQL) bindOrConstant() bool {
	return term.constant || term.value.bind()
}

func (r *planner) literalFilter(term termSQL, literals []values.GroundTerm) Expr {
	literalTag := r.literal(literals[0].Tag())
	if len(literals) > 1 && reflect.DeepEqual(term.tag, literalTag) && term.physical != "uuid" &&
		allSameTag(literals) && (term.physical == "text" || integerStorage(term.physical) || term.physical == "boolean") {
		left := term.native
		if r.request.DefensiveCollation && term.physical == "text" {
			left = r.profile.collate(left)
		}
		items := make([]Expr, len(literals))
		for i, v := range literals {
			items[i] = r.ground(v, "program").native
			if term.physical == "text" {
				items[i] = stripText(items[i])
			}
		}
		return op(In, append([]Expr{left}, items...)...)
	}
	tests := make([]Expr, len(literals))
	for i, value := range literals {
		tests[i] = r.equal(term, r.ground(value, "program"))
	}
	if len(tests) == 1 {
		return unwrap(tests[0], Group)
	}
	return group(op(Or, tests...))
}

func allSameTag(literals []values.GroundTerm) bool {
	return !slices.ContainsFunc(literals[1:], func(v values.GroundTerm) bool {
		return v.Tag() != literals[0].Tag()
	})
}
