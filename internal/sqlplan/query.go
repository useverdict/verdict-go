package sqlplan

import (
	"fmt"
	"reflect"
	"slices"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

// query projects each surviving branch directly. A repeated query variable
// constrains the later fields even when the producer has no join.
func (d *decisionPlan) query(root engine.Relation, inputs []termSQL) Expr {
	if outer := d.request.Outer; outer != nil {
		if def := d.definitions[root]; def != nil && len(def.Clauses) == 1 && def.Clauses[0].Index == -1 {
			rule := def.Clauses[0]
			if d.closedDeny(rule.Tests[0].Relation, outer.Position) {
				for _, blocked := range d.relation(rule.Tests[0].Relation, inputs) {
					d.gates = append(d.gates, op(Not, d.exists(blocked)))
				}
				root = rule.Joins[0].Relation
			}
		}
	}
	var rows []branch
	if def := d.definitions[root]; !d.proof && (d.request.Outer != nil || d.request.distinctBindings()) && def != nil && len(def.Clauses) == 1 && def.Clauses[0].Index == -1 {
		rule := def.Clauses[0]
		deny := d.definitions[rule.Tests[0].Relation]
		if deny != nil && !slices.ContainsFunc(deny.Clauses, func(c engine.Clause) bool { return len(c.Unbound) > 0 }) {
			grants := d.relation(rule.Joins[0].Relation, inputs)
			rows = d.subtract(grants, d.relation(deny.Relation, inputs), inputs)
		}
	}
	if rows == nil {
		rows = d.relation(root, inputs)
	}
	if d.proof {
		var arms []Expr
		for _, row := range rows {
			arm := d.selectRow(row, []Expr{as(d.profile.Cast(row.trace, "text"), "proof_steps")})
			arms = append(arms, arm.render(""))
		}
		if len(arms) == 0 {
			if d.request.Outer != nil {
				d.output.StaticFalse = true
				return no
			}
			return scan([]Expr{as(d.profile.Cast(null, "text"), "proof_steps")}, Expr{}, no)
		}
		if len(arms) == 1 && !d.partialProof {
			body := arms[0]
			for body.Op == Annotated {
				body = body.Data.Args[0]
			}
			body.Data.Block.Limit = 1
			return arms[0]
		}
		body := scan([]Expr{col("goal", "proof_steps")}, derived(compound(true, arms...), "goal"))
		if d.partialProof {
			body.Data.Block.Order = op(IsNull, col("goal", "proof_steps"))
		}
		body.Data.Block.Limit = 1
		return body
	}
	var positions []int
	for i, t := range d.request.Query.Terms {
		if v, ok := t.(values.Variable); ok && !slices.Contains(d.output.Bindings, v.Name) {
			d.output.Bindings = append(d.output.Bindings, v.Name)
			positions = append(positions, i)
		}
	}
	var arms []Expr
	var members []sqlArm
	projection := d.request.Projection
	if projection != nil {
		d.output.NativeProjection = projection.Physical != "" && !slices.ContainsFunc(rows, func(row branch) bool {
			field := row.fields[projection.Position]
			return field.physical != projection.Physical || field.native.empty()
		})
	}
	for _, row := range rows {
		seen := map[string]termSQL{}
		valid := true
		for i, t := range d.request.Query.Terms {
			v, ok := t.(values.Variable)
			if !ok {
				continue
			}
			field := row.fields[i]
			if field.value.empty() {
				valid = false
				break
			}
			if v.Type != "" && v.Type != "any" && v.Type != "primitive" && !d.matchTag(&row, field, v.Type) {
				valid = false
				break
			}
			if prior, ok := seen[v.Name]; ok && !d.match(&row, field, prior) {
				valid = false
				break
			}
			seen[v.Name] = field
		}
		if !valid {
			continue
		}
		if outer := d.request.Outer; outer != nil {
			arm := d.selectRow(row, []Expr{one})
			block := arm.sql.Data.Block
			membership := d.membershipPredicate(row.fields[outer.Position], Expr{}, block.Tests)
			membership.Data.Block.From = block.From
			arm.sql = membership
			members = append(members, arm)
			continue
		}
		if len(d.request.Candidates) > 0 && seen["candidate"].native.Qualifier != d.candidateName {
			row.checks = append(row.checks, d.add(d.candidateMatch(seen["candidate"])))
		}
		var columns []Expr
		for i, pos := range positions {
			field := row.fields[pos]
			if d.output.NativeProjection {
				value := field.native
				if d.profile.PreserveTextCollation && field.physical == "text" {
					value = d.profile.collate(value)
				}
				columns = append(columns, as(value, "value"))
				continue
			}
			value := field.value
			homogeneous := !slices.ContainsFunc(rows, func(other branch) bool { return other.fields[pos].physical != field.physical })
			if homogeneous && d.profile.NativeTypes[field.physical] && !field.native.empty() && (field.physical != "boolean" || d.request.NativeBindings && !d.profile.BooleanTextOutput) {
				value = field.native
				if timestampStorage(field.physical) {
					value = d.profile.Epoch(value, field.physical)
				}
			}
			if d.profile.PreserveTextCollation && field.physical == "text" {
				value = d.profile.collate(value)
			}
			columns = append(columns, as(field.tag, fmt.Sprintf("t%d_tag", i)), as(value, fmt.Sprintf("t%d_value", i)))
		}
		if len(columns) == 0 {
			columns = []Expr{as(one, "unit")}
		}
		arm := d.selectRow(row, columns)
		arms = append(arms, arm.render(""))
	}
	if d.request.Outer != nil {
		if len(members) == 0 {
			d.output.StaticFalse = true
			return no
		}
		return renderArms(members, Compound, func(arm sqlArm) Expr { return arm.render("") })
	}
	if len(arms) == 0 {
		// A statically empty result has no consumer for its domain or walks.
		d.ctes = nil
		d.recursive = false
		d.proofEdges = nil
		var columns []Expr
		for i := range positions {
			columns = append(columns, as(d.literal("string"), fmt.Sprintf("t%d_tag", i)), as(null, fmt.Sprintf("t%d_value", i)))
		}
		if d.output.NativeProjection {
			columns = []Expr{as(d.profile.Cast(null, projection.Physical), "value")}
		}
		if len(columns) == 0 {
			columns = []Expr{as(one, "unit")}
		}
		return scan(columns, Expr{}, no)
	}
	distinct := d.request.distinctBindings()
	if len(arms) == 1 {
		body := arms[0]
		for body.Op == Annotated {
			body = body.Data.Args[0]
		}
		body.Data.Block.Distinct = distinct
		body.Data.Block.Limit = d.request.Limit
		return arms[0]
	}
	body := compound(!distinct, arms...)
	if d.request.Limit > 0 {
		body = scan([]Expr{{Op: Star}}, derived(body, "results"))
		body.Data.Block.Limit = d.request.Limit
	}
	return body
}

// domainField binds an open head position only when the caller supplied
// a finite domain for that position of the requested predicate.
func (d *decisionPlan) domainField(i int, clause engine.Clause) termSQL {
	if len(d.request.Candidates) == 0 || !slices.Contains(clause.DemandPositions(engine.Of(d.request.Query)), i) {
		return termSQL{}
	}
	v, ok := d.request.Query.Terms[i].(values.Variable)
	if !ok || v.Name != "candidate" {
		return termSQL{}
	}
	name, physical := "value", "text"
	if d.candidateType != "" {
		name, physical = "native", d.candidateType
	}
	return d.physicalTerm(d.candidateTagSQL(), col(d.candidateName, name), physical)
}
func (r *planner) membershipPredicate(value termSQL, from Expr, tests []Expr) Expr {
	outer := r.request.Outer
	left, right := external(outer.Reference), value.native
	if outer.Physical == "uuid" && value.physical != "uuid" {
		right = r.profile.NativeBound(value.value, "uuid")
		tests = append(tests, op(NotNull, group(right)))
	} else if timestampStorage(outer.Physical) && outer.Physical != value.physical {
		right = r.profile.TimestampBound(value.value, outer.Physical, false)
	} else if outer.Physical != value.physical && timestampStorage(value.physical) {
		right = r.profile.Epoch(value.native, value.physical)
	} else if outer.Physical == "text" || outer.Physical != value.physical {
		left = r.profile.collate(r.profile.Cast(left, "text"))
		right = value.value
	}
	if r.profile.PreserveTextCollation && value.physical == "text" {
		right = r.profile.collate(right)
	}
	r.membershipInput = left
	query := scan([]Expr{right}, from, tests...)
	query.Data.Block.Distinct = true
	return query
}

// closedDeny checks the entire negative producer before moving it out of
// the host row scope. An unbound head may still occur in a negative call.
func (d *decisionPlan) closedDeny(id engine.Relation, pos int) bool {
	def := d.definitions[id]
	if def == nil || len(def.Sources)+len(def.Context)+len(def.Facts) > 0 {
		return false
	}
	for _, c := range def.Clauses {
		if !slices.Contains(c.Unbound, pos) {
			return false
		}
		v := c.Head.Terms[pos].(values.Variable)
		for i, t := range c.Head.Terms {
			if other, ok := t.(values.Variable); ok && i != pos && other.Name == v.Name {
				return false
			}
		}
		for _, test := range c.Tests {
			for _, t := range test.Goal.Atom.Terms {
				if other, ok := t.(values.Variable); ok && other.Name == v.Name {
					return false
				}
			}
		}
	}
	return true
}

// subtract compares projected grant and denial keys once. A missing field
// denotes a wildcard and needs the original correlated rule instead.
func (d *decisionPlan) subtract(grants, blocks []branch, inputs []termSQL) []branch {
	if len(grants) == 0 || len(blocks) == 0 {
		return grants
	}
	var positions []int
	for i, v := range inputs {
		if v.value.empty() {
			positions = append(positions, i)
		}
	}
	if len(positions) != 1 {
		return nil
	}
	pos := positions[0]
	first := grants[0].fields[pos]
	if first.value.empty() {
		return nil
	}
	physical := first.physical
	for _, rows := range [][]branch{grants, blocks} {
		for _, row := range rows {
			field := row.fields[pos]
			if field.value.empty() || !reflect.DeepEqual(field.tag, first.tag) {
				return nil
			}
		}
	}
	// Only grant storage determines the returned key. Denials are
	// probes and can use their own physical types for comparison.
	mixed := slices.ContainsFunc(grants, func(row branch) bool { return row.fields[pos].physical != first.physical })
	if mixed {
		physical = "text"
	}
	var arms []Expr
	for _, row := range grants {
		value := row.fields[pos].native
		if mixed {
			value = d.profile.collate(row.fields[pos].value)
		}
		arm := d.selectRow(row, []Expr{as(value, "value")})
		arms = append(arms, arm.render(""))
	}
	allowed := derived(compound(false, arms...), "permitted")
	fields := slices.Clone(inputs)
	fields[pos] = d.physicalTerm(first.tag, col("permitted", "value"), physical)
	result := branch{fields: fields, sources: []node{d.add(allowed)}}
	// Each negative arm rules out a key independently. Keeping the
	// probes separate avoids a compound set in the correlated scope.
	for _, block := range blocks {
		key := block.fields[pos]
		blocked := d.selectRow(block, []Expr{as(key.native, "value")}).render("")
		// Keep the actor lookup in the negative producer before matching
		// against the driving set. Flattening can favor the output index.
		if d.profile.NativeRangeScans && blocked.Op == Select {
			blocked.Data.Block.Distinct = true
		}
		denied := derived(blocked, "blocked")
		denial := d.physicalTerm(key.tag, col("blocked", "value"), key.physical)
		test := probe(denied, d.equal(denial, fields[pos]))
		result.checks = append(result.checks, d.add(op(Not, op(Exists, test))))
	}
	return []branch{result}
}
