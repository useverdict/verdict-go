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
	if !d.proof && root.Name == "allow" && len(rows) > 1 && d.request.Outer != nil {
		rows = d.groupProjection(rows, d.request.Outer.Position)
	}
	if !d.proof && d.generalQuery() && len(rows) > 1 {
		pos := -1
		for i, t := range d.request.Query.Terms {
			if _, ok := t.(values.Variable); ok {
				if pos >= 0 {
					pos = -1
					break
				}
				pos = i
			}
		}
		if pos >= 0 {
			rows = d.groupProjection(rows, pos)
		}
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
	if len(positions) == 0 && d.request.Outer == nil && len(rows) > 0 {
		if len(rows) > 1 {
			rows = []branch{d.existence(rows, inputs)}
		}
		row := rows[0]
		var tests []Expr
		if len(row.sources) > 0 {
			tests = append(tests, d.exists(row))
		} else {
			tests = d.predicates(row)
		}
		return scan([]Expr{as(one, "unit")}, Expr{}, tests...)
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
			if homogeneous && d.profile.NativeTypes[field.physical] && !field.native.empty() && (field.physical != "boolean" || (d.request.NativeBindings || d.request.Distinct) && !d.profile.BooleanTextOutput) {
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
		if d.request.Query.Name == "authorize" {
			d.output.StaticFalse = true
		}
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
		body.Data.Block.Distinct = distinct && len(positions) > 0
		if body.Data.Block.Distinct && d.plan.HasInvariants() && len(d.request.Candidates) == 0 {
			if unique, events := d.plan.UniqueProjection(root); unique {
				body.Data.Block.Distinct = false
				d.output.Optimizations = append(d.output.Optimizations, events...)
			}
		}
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
		if len(grants) > 1 && d.request.Query.Name == "authorize" {
			return d.groupProjection(grants, 2)
		}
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
	if pos == 2 && d.request.Query.Name == "authorize" {
		grants = d.groupProjection(grants, pos)
		blocks = d.groupProjection(blocks, pos)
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
	allowed := derived(compound(true, arms...), "permitted")
	fields := slices.Clone(inputs)
	fields[pos] = d.physicalTerm(first.tag, col("permitted", "value"), physical)
	result := branch{fields: fields, sources: []node{d.add(allowed)}}
	// A homogeneous key can use set subtraction. Mixed storage needs
	// a correlated comparison with the projected representation.
	deniedType := blocks[0].fields[pos].physical
	mixedDenials := slices.ContainsFunc(blocks, func(row branch) bool { return row.fields[pos].physical != deniedType })
	var deniedArms []Expr
	for _, block := range blocks {
		key := block.fields[pos]
		value := key.native
		if mixedDenials {
			value = d.profile.collate(key.value)
		}
		blocked := d.selectRow(block, []Expr{as(value, "value")}).render("")
		if d.profile.NativeRangeScans && blocked.Op == Select && mixed {
			blocked.Data.Block.Distinct = true
		}
		deniedArms = append(deniedArms, blocked)
	}
	denials := compound(true, deniedArms...)
	if d.setPlan && !mixed && !mixedDenials && deniedType == physical {
		result.sources = []node{d.add(derived(op(Except, allowed.Data.Args[0], denials), "permitted"))}
		return []branch{result}
	}
	if mixedDenials {
		deniedType = "text"
	}
	denied := derived(denials, "blocked")
	denial := d.physicalTerm(blocks[0].fields[pos].tag, col("blocked", "value"), deniedType)
	test := probe(denied, d.equal(denial, fields[pos]))
	result.checks = append(result.checks, d.add(op(Not, op(Exists, test))))
	return []branch{result}
}

// groupProjection shares a mapped output across decision alternatives. Each
// remaining join is an existence test correlated to the common projection.
func (d *decisionPlan) groupProjection(rows []branch, pos int) []branch {
	type key struct {
		body                  *Operands
		table, schema, filter string
		lookup                Expr
		column                string
	}
	var groups [][]branch
	var keys []key
	indices := map[key]int{}
	for _, row := range rows {
		field := row.fields[pos].native
		index := len(groups)
		for _, n := range row.sources {
			src := d.nodes[n]
			var k key
			if src.Op == Table && src.Data != nil && src.Qualifier == field.Qualifier && n == row.sources[0] {
				k = key{table: src.Name, schema: src.Data.Columns[0], column: field.Name}
				for _, check := range row.checks {
					col, bind := projectionLookup(d.nodes[check], field.Qualifier)
					if col != "" {
						k.filter, k.lookup = col, bind
						break
					}
				}
				if k.filter == "" && len(row.sources) > 1 {
					continue
				}
			} else if src.Op == Derived && src.Name == field.Qualifier && src.Data.Args[0].Op == Reuse {
				k = key{body: src.Data.Args[0].Data, column: field.Name}
			} else {
				continue
			}

			if prior, ok := indices[k]; ok {
				index = prior
			} else {
				indices[k] = index
				keys = append(keys, k)
			}
			break
		}
		if index == len(groups) {
			groups = append(groups, nil)
			if len(keys) < len(groups) {
				keys = append(keys, key{})
			}
		}
		groups[index] = append(groups[index], row)
	}
	var result []branch
	for i, members := range groups {
		k := keys[i]
		if k.table != "" {
			members = d.mergeProbes(members)
			if k.filter == "" {
				result = append(result, members...)
				continue
			}
		}
		first := members[0]
		if len(members) == 1 {
			result = append(result, first)
			continue
		}
		alias := first.fields[pos].native.Qualifier
		row := branch{fields: first.fields}
		for _, n := range first.sources {
			if d.nodes[n].Op == Derived && d.nodes[n].Name == alias || d.nodes[n].Op == Table && d.nodes[n].Qualifier == alias {
				row.sources = append(row.sources, n)
			}
		}
		for _, n := range first.checks {
			filter, lookup := projectionLookup(d.nodes[n], alias)
			if filter == "" || k.table != "" && (filter != k.filter || lookup != k.lookup) {
				continue
			}
			if slices.ContainsFunc(members[1:], func(m branch) bool {
				return !slices.ContainsFunc(m.checks, func(c node) bool {
					f, v := projectionLookup(d.nodes[c], m.fields[pos].native.Qualifier)
					return f == filter && v == lookup
				})
			}) {
				continue
			}
			row.checks = append(row.checks, n)
		}
		var tests []Expr
		for _, member := range members {
			name := member.fields[pos].native.Qualifier
			member.checks = slices.DeleteFunc(slices.Clone(member.checks), func(c node) bool {
				f, v := projectionLookup(d.nodes[c], name)
				return f != "" && slices.ContainsFunc(row.checks, func(n node) bool {
					col, bind := projectionLookup(d.nodes[n], alias)
					return col == f && bind == v
				})
			})
			member.sources = slices.DeleteFunc(slices.Clone(member.sources), func(n node) bool {
				return d.nodes[n].Op == Derived && d.nodes[n].Name == name || d.nodes[n].Op == Table && d.nodes[n].Qualifier == name
			})
			var test Expr
			if len(member.sources) > 0 {
				test = d.exists(member)
			} else {
				if len(member.checks)+len(member.guards) == 0 {
					if k.body != nil && d.recursive && slices.ContainsFunc(members, func(m branch) bool {
						return slices.ContainsFunc(m.sources, func(n node) bool { return d.nodes[n].Op == Table && d.nodes[n].Data == nil })
					}) {
						tests = append(tests, yes)
						continue
					}
					tests = nil
					break
				}
				test = conjunction(d.predicates(member))
			}
			if name != alias {
				test = renameQualifier(test, name, alias)
			}
			tests = append(tests, test)
		}
		if len(tests) > 0 {
			row.checks = append(row.checks, d.add(disjunction(tests)))
		}
		result = append(result, row)
	}
	return result
}

// renameQualifier copies the affected expression path, preserving cached
// scans and sibling predicates that use the original alias.
func renameQualifier(x Expr, from, to string) Expr {
	if x.Qualifier == from {
		x.Qualifier = to
	}
	if x.Data == nil {
		return x
	}
	data := *x.Data
	x.Data = &data
	data.Args = slices.Clone(data.Args)
	for i, v := range data.Args {
		data.Args[i] = renameQualifier(v, from, to)
	}
	if data.Block != nil {
		b := *data.Block
		data.Block = &b
		b.Tests = slices.Clone(b.Tests)
		for i, test := range b.Tests {
			b.Tests[i] = renameQualifier(test, from, to)
		}
		b.From = slices.Clone(b.From)
		for i, j := range b.From {
			b.From[i].On = slices.Clone(j.On)
			for k, test := range j.On {
				b.From[i].On[k] = renameQualifier(test, from, to)
			}
		}
	}
	return x
}

// projectionLookup identifies a bound equality on the projected scan.
func projectionLookup(test Expr, alias string) (string, Expr) {
	if test.Op == Equal && test.Data.Args[1].bind() {
		col := test.Data.Args[0]
		if (col.Op == Column || col.Op == MappedColumn) && col.Qualifier == alias {
			return col.Name, test.Data.Args[1]
		}
	}
	return "", Expr{}
}
