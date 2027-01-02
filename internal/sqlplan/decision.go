package sqlplan

import (
	"maps"
	"reflect"
	"slices"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// A decision owns its node pool. Shared bindings retain their IDs across
// alternatives, so factoring never needs to rename or compare SQL text.
type node int
type branch struct {
	fields                  []termSQL
	sources, checks, guards []node
	provenance              []provenanceStep
	shared                  bool
	trace                   Expr
	children                []Expr
}
type decisionPlan struct {
	*planner
	reserved           map[string]bool
	working            map[engine.Relation]branch
	walks              []walk
	seedJoins          map[engine.Relation][]engine.SeedJoin
	walkDemands        map[engine.Relation]engine.Walk
	callDemands        map[engine.Relation][]engine.Demand
	ctes               []CTE
	recursive          bool
	definitions        map[engine.Relation]*engine.Definition
	signatures         map[engine.Relation][]engine.Signature
	nodes              []Expr
	shared             map[engine.Relation]int
	leaves             map[string][]*engine.Definition
	guards             map[engine.Relation][]guard
	sharedAlternatives map[node]bool
	mapped             map[engine.Relation]Expr
	drivers            map[string][]driver
}
type guard struct {
	inputs []termSQL
	check  node
}

func (d *decisionPlan) compile(root engine.Relation) Expr {
	r := d.planner
	outer := r.request.Outer
	// Bind at the call site, including joins to a previously bound column.
	inputs := make([]termSQL, root.Arity)
	for i, t := range r.request.Query.Terms {
		if outer != nil && outer.Position == i {
			inputs[i] = r.outerTerm()
			continue
		}
		if actor := r.request.OuterActor; actor != nil && actor.Position == i {
			inputs[i] = r.outerColumnTerm(actor)
			continue
		}
		v, ok := t.(values.GroundTerm)
		if !ok {
			if runtime, ok := t.(values.Runtime); ok {
				inputs[i] = r.expression(runtime, nil, "")
			}
			continue
		}
		inputs[i] = r.queryGround(i, v)
	}
	if outer != nil && (!r.request.Correlated || r.request.Traversal == "actor") && r.request.Traversal != "resource" && r.request.OuterActor == nil {
		inputs[outer.Position] = termSQL{}
		r.output.Predicate = true
		return d.query(root, inputs)
	}
	if r.request.Mode == Bindings && outer == nil || r.proof {
		return d.query(root, inputs)
	}
	var rows []branch
	var closed []Expr
	if def := d.definitions[root]; def != nil && len(def.Clauses) == 1 && def.Clauses[0].Index == -1 {
		clause := def.Clauses[0]
		rows = d.relation(clause.Joins[0].Relation, inputs)
		for _, denied := range d.relation(clause.Tests[0].Relation, inputs) {
			gate := op(Not, d.exists(denied))
			if outer != nil && d.closedDeny(clause.Tests[0].Relation, outer.Position) {
				closed = append(closed, gate)
			} else {
				r.gates = append(r.gates, gate)
			}
		}
	} else {
		rows = d.relation(root, inputs)
	}
	if len(rows) > 1 {
		rows = []branch{d.existence(rows, inputs)}
	}
	predicate := no
	if len(rows) > 0 {
		row := rows[0]
		tests := d.predicates(row)
		if len(row.sources) == 0 && len(tests) == 1 && tests[0].Op == Exists {
			predicate = tests[0]
		} else {
			predicate = d.exists(row)
		}
	}
	if len(rows) == 0 {
		// A bound decision may have a recursive denial even when no
		// positive action matches. Retain that decision's guard and
		// its working table together. Fragments can elide both.
		if outer == nil && d.recursive && len(r.gates) > 0 && !r.setPlan {
			return r.checkResult(no)
		}
		// The SDK substitutes FALSE for a statically empty fragment.
		// Discard the deny probes and their binds before template caching.
		r.output.StaticFalse = true
		return scan([]Expr{as(no, "result")}, Expr{})
	}
	if outer != nil {
		r.output.Predicate = true
		reference := external(outer.Reference)
		if !outer.Direct {
			reference = col(r.outerName, "value")
		}
		tests := []Expr{op(NotNull, reference)}
		if actor := r.request.OuterActor; actor != nil {
			tests = append(tests, op(NotNull, external(actor.Reference)))
		}
		tests = append(tests, r.gates...)
		tests = append(tests, predicate)
		body := group(op(And, tests...))
		if len(d.ctes) > 0 {
			body = op(With, scan([]Expr{body}, Expr{}))
			if d.recursive {
				body.Index = 1
			}
			body.Data.CTEs = d.ctes
			d.ctes = nil
			body = group(body)
		}
		if !outer.Direct {
			input := derived(scan([]Expr{as(external(outer.Reference), "value")}, Expr{}), r.outerName)
			body = group(scan([]Expr{body}, input))
		}
		if len(closed) > 0 {
			body = group(op(And, append(closed, body)...))
		}
		return body
	}
	return r.checkResult(predicate)
}

func (d *decisionPlan) add(e Expr) node {
	d.nodes = append(d.nodes, e)
	return node(len(d.nodes) - 1)
}

func (d *decisionPlan) relation(id engine.Relation, inputs []termSQL) []branch {
	def := d.definitions[id]
	if def == nil {
		return nil
	}
	// Reject incompatible tuples before allocating a scan or walking a
	// recursive component. Runtime-polymorphic parameters have no fixed tag.
	if choices := d.signatures[id]; len(choices) > 1 {
		compatible := slices.ContainsFunc(choices, func(sig engine.Signature) bool {
			for i, t := range inputs {
				if t.tag.Op == Cast && t.tag.Data.Args[0].Op == Literal && sig[i] != "" && sig[i] != "any" && sig[i] != "primitive" && sig[i] != t.tag.Data.Args[0].Name {
					return false
				}
			}
			return true
		})
		if !compatible {
			return nil
		}
	}
	if row, ok := d.working[id]; ok {
		row.checks = slices.Clone(row.checks)
		if d.bind(&row, inputs) {
			return []branch{row}
		}
		return nil
	}
	if def.Recursive {
		return d.walk(def, inputs)
	}
	return d.seeds(def, inputs)
}

func (d *decisionPlan) seeds(def *engine.Definition, inputs []termSQL) []branch {
	id := def.Relation
	var rows []branch
	for _, source := range def.Sources {
		name := id.Name
		if d.request.Outer != nil {
			name = source.Table
		}
		alias := d.scanAlias(name)
		elide := d.elideRootSource(source, inputs)
		scan, fields, tests := d.sourceScan(source, alias, elide)
		if d.profile.NativeRangeScans && len(fields) > 1 {
			pos := -1
			if !elide {
				pos = d.rangePosition(id, source)
			}
			// A join to a prior relation is outside the set boundary.
			// Keep a searchable range on that key in the mapped scan.
			if d.request.Mode == Bindings && !d.request.distinctBindings() {
				for i, input := range inputs {
					if input.input != "" {
						pos = i
						break
					}
				}
			}
			if pos >= 0 && (inputs[pos].value.empty() || inputs[pos].input != "" || d.proof && len(d.working) > 0) {
				column := fields[pos].column
				minimum := literal("")
				if fields[pos].physical != "text" {
					minimum = Expr{Op: Number, Name: "-9223372036854775808"}
				}
				for j, test := range tests {
					if test.Op == NotNull && test.Data.Args[0] == column {
						tests[j] = typed(Compare, ">=", column, minimum)
					}
				}
			}
		}
		remaining := inputs
		// A fully bound call can still be a join to another tuple. Its
		// mapped inputs must be distinct before that join as well.
		local := slices.ContainsFunc(inputs, func(t termSQL) bool { return t.input != "" })
		bag := d.request.Mode == Bindings && d.request.Outer == nil && !d.request.distinctBindings() &&
			(!fullyBound(inputs) || local && !d.profile.NativeRangeScans)
		// For a correlated two-key probe, keep the actor lookup inside
		// the scan before matching the host key. The latter can otherwise
		// displace the actor index even on a highly selective input.
		outer := d.request.Outer
		point := d.profile.NativeRangeScans && outer != nil && outer.RootTable == nil && !d.proof && len(inputs) == 2 &&
			!inputs[0].value.empty() && inputs[1].native == d.outerTerm().native
		if len(d.working) == 0 && (bag || point) {
			remaining = slices.Clone(inputs)
			// Preserve distinct source tuples before projecting away join variables.
			// Keep the projected relation separate from the mapped scan
			// in EXPLAIN, where SQLite reports both by alias.
			if d.profile.CaseInsensitiveNames {
				alias = d.scanAlias(id.Name)
			}
			projection := make([]Expr, len(fields))
			names := make([]string, len(fields))
			for i, field := range fields {
				if input := inputs[i]; !input.value.empty() && input.input == "" && input.column.empty() && input.native.Qualifier == "" {
					// Preserve the bound lookup inside the DISTINCT scan.
					tests = append(tests, d.equal(field, input))
					// Equality already rejects nulls inside the set boundary.
					tests = withoutNonNullGuards(tests, map[Expr]bool{field.column: true})
					remaining[i] = termSQL{}
				}
				projection[i] = field.native
				if field.physical == "text" {
					projection[i] = d.profile.collate(field.native)
				}
				names[i] = d.valueColumn(id, i)
				fields[i] = d.physicalTerm(field.tag, col(alias, names[i]), field.physical)
				fields[i].input = alias
				fields[i].collated = field.physical == "text"
			}
			inner := selectBlock(projection, []Join{{Source: scan}}, tests)
			inner.Data.Block.Distinct = true
			scan = derived(inner, alias, names...)
			tests = nil
		}
		if id.Arity == 1 && d.shared[id] > 1 {
			fields[0].producer = id
		}
		row := branch{fields: fields, provenance: declarationSteps(source.Provenance)}
		if !scan.empty() {
			row.sources = []node{d.add(scan)}
		}
		for _, test := range tests {
			row.checks = append(row.checks, d.add(test))
		}
		if d.bind(&row, remaining) {
			if d.proof {
				row.trace = d.trace(id, row.fields, nil, nil, -1)
			}
			rows = append(rows, row)
		}
	}
	if len(def.Context) > 0 {
		scan, fields := d.contextScan(def, d.scanAlias(id.Name))
		row := branch{fields: fields, sources: []node{d.add(scan)}}
		for _, context := range def.Context {
			row.provenance = append(row.provenance, declarationSteps(context.Provenance)...)
		}
		if d.bind(&row, inputs) {
			if d.proof {
				row.trace = d.trace(id, row.fields, nil, nil, -1)
			}
			rows = append(rows, row)
		}
	}
	for _, fact := range def.Facts {
		var row branch
		for _, v := range fact.Terms {
			row.fields = append(row.fields, d.ground(v, "program"))
		}
		if d.bind(&row, inputs) {
			if d.proof {
				row.trace = d.trace(id, row.fields, nil, nil, -1)
			}
			rows = append(rows, row)
		}
	}
	var drivers []driver
	if d.setPlan && fullyBound(inputs) && len(d.leaves[id.Name]) > 1 {
		if d.drivers == nil {
			d.drivers = make(map[string][]driver)
		}
		drivers = d.drivers[id.Name]
		defer func() { d.drivers[id.Name] = drivers }()
	}
	for _, clause := range def.Clauses {
		if !clause.Recursive {
			rows = append(rows, d.lowerRule(clause, inputs, &drivers)...)
		}
	}
	if len(drivers) > 0 && len(rows) > 1 && !d.generalQuery() {
		if d.setPlan && fullyBound(inputs) {
			return rows
		}
		return d.factor(rows)
	}
	return rows
}

func (d *decisionPlan) bind(row *branch, inputs []termSQL) bool {
	for i, input := range inputs {
		if !input.value.empty() && !d.match(row, row.fields[i], input) {
			return false
		}
	}
	return true
}

func (d *decisionPlan) match(row *branch, left, right termSQL) bool {
	if left.value.empty() || right.value.empty() {
		return true
	}
	if reflect.DeepEqual(left.value, right.value) && reflect.DeepEqual(left.tag, right.tag) {
		return true
	}
	if left.tag.Op == Cast && right.tag.Op == Cast && left.tag.Data.Args[0].Op == Literal && right.tag.Data.Args[0].Op == Literal && left.tag.Data.Args[0] != right.tag.Data.Args[0] {
		return false
	}
	test := d.equal(left, right)
	if test == no {
		return false
	}
	if test != yes {
		row.checks = append(row.checks, d.add(test))
	}
	return true
}

type binding struct {
	branch
	vars map[string]termSQL
}

// A driver is scoped to sibling rules. A scan already in the current
// branch cannot be reused for another independent join.
type driver struct {
	id   engine.Relation
	args []termSQL
	row  branch
}

func (d *decisionPlan) lower(clause engine.Clause, inputs []termSQL) []branch {
	return d.lowerRule(clause, inputs, nil)
}

func (d *decisionPlan) lowerRule(clause engine.Clause, inputs []termSQL, drivers *[]driver) []branch {
	initial := binding{vars: make(map[string]termSQL)}
	if d.proof {
		initial.children = make([]Expr, len(clause.Joins))
	}
	initial.provenance = clauseSteps(clause)
	for i, term := range clause.Head.Terms {
		v := inputs[i]
		if v.value.empty() {
			continue
		}
		if variable, ok := term.(values.Variable); ok {
			if prior, found := initial.vars[variable.Name]; found && !d.match(&initial.branch, prior, v) {
				return nil
			}
			if variable.Type != "" && !d.matchTag(&initial.branch, v, variable.Type) {
				return nil
			}
			initial.vars[variable.Name] = v
		} else if !d.match(&initial.branch, d.expression(term, nil, "program"), v) {
			return nil
		}
	}
	pending := slices.Clone(clause.Joins)
	// Under set semantics a repeated call with identical arguments
	// imposes the same constraint. Keep every occurrence for bags and proofs.
	if !d.proof && (d.request.Outer != nil || d.request.distinctBindings()) {
		pending = slices.DeleteFunc(pending, func(join engine.Join) bool {
			return slices.ContainsFunc(clause.Joins, func(other engine.Join) bool {
				return other.Index < join.Index && other.Relation == join.Relation && reflect.DeepEqual(other.Terms, join.Terms)
			})
		})
	}
	bindings := []binding{initial}
	for len(pending) > 0 && len(bindings) > 0 {
		best, score := 0, -1
		for i, join := range pending {
			rank := d.rank(join, bindings[0].vars, fullyBound(inputs))
			if rank > score {
				best, score = i, rank
			}
		}
		join := pending[best]
		pending[best] = pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		var next []binding
		for _, b := range bindings {
			children := d.premise(join.Relation, join.Terms, b.vars, false)
			if drivers != nil && !d.proof && !d.generalQuery() && len(d.working) == 0 && (d.request.distinctBindings() || d.request.Outer != nil || d.request.Mode == Check) &&
				len(children) == 1 && len(children[0].sources) == 1 && (d.names[join.Relation] != "" || d.foldFacts || d.setPlan && (fullyBound(d.arguments(join.Terms, b.vars)) || len(b.sources) == 0 && fullyBound(inputs) && d.shared[join.Relation] > 1)) {
				args := d.arguments(join.Terms, b.vars)
				index := slices.IndexFunc(*drivers, func(s driver) bool {
					return s.id == join.Relation && reflect.DeepEqual(s.args, args)
				})
				if index < 0 {
					*drivers = append(*drivers, driver{join.Relation, args, children[0]})
				} else if !slices.Contains(b.sources, (*drivers)[index].row.sources[0]) {
					children[0] = (*drivers)[index].row
				}
			}
			for _, child := range children {
				item := binding{branch: b.branch, vars: maps.Clone(b.vars)}
				if d.proof {
					item.children = slices.Clone(b.children)
					item.children[slices.IndexFunc(clause.Joins, func(j engine.Join) bool { return j.Index == join.Index })] = child.trace
				}
				item.sources = append(slices.Clone(b.sources), child.sources...)
				item.checks = append(slices.Clone(b.checks), child.checks...)
				item.guards = append(slices.Clone(b.guards), child.guards...)
				item.provenance = appendInputSteps(slices.Clone(b.provenance), child.provenance)
				item.shared = b.shared || child.shared
				valid := true
				for i, t := range join.Terms {
					v, ok := t.(values.Variable)
					if !ok {
						continue
					}
					field := child.fields[i]
					if !field.value.empty() && v.Type != "" && !d.matchTag(&item.branch, field, v.Type) {
						valid = false
						break
					}
					if prior, found := item.vars[v.Name]; found {
						if _, bound := b.vars[v.Name]; !bound && !d.match(&item.branch, field, prior) {
							valid = false
							break
						}
					} else {
						item.vars[v.Name] = field
					}
				}
				if valid {
					next = append(next, item)
				}
			}
		}
		bindings = next
	}
	var rows []branch
	for _, b := range bindings {
		if d.finish(&b, clause) {
			rows = append(rows, b.branch)
		}
	}
	if !d.proof && len(d.working) == 0 && len(rows) > 1 && !d.pendingGuards(rows) && !d.generalQuery() {
		if fullyBound(inputs) {
			if d.setPlan && len(clause.Joins) == 1 && (len(clause.Tests) == 0 || clause.Index == -1) {
				return rows
			}
			return []branch{d.existence(rows, inputs)}
		}
		if !d.setPlan && (d.request.distinctBindings() || d.request.Outer != nil) {
			return d.factor(rows)
		}
	}
	return rows
}

func (d *decisionPlan) matchTag(row *branch, field termSQL, typ string) bool {
	if typ == "any" || typ == "primitive" {
		return true
	}
	tag := d.literal(language.Tag(typ))
	if field.tag.Op == Cast && field.tag.Data.Args[0].Op == Literal {
		return field.tag.Data.Args[0] == tag.Data.Args[0]
	}
	row.checks = append(row.checks, d.add(eq(field.tag, tag)))
	return true
}

func (d *decisionPlan) rank(join engine.Join, vars map[string]termSQL, bound bool) int {
	def := d.definitions[join.Relation]
	if def == nil {
		return 0
	}
	if _, ok := d.working[join.Relation]; ok {
		return 100
	}
	if bound && d.setPlan && len(def.Sources) == 1 && d.shared[join.Relation] > 1 && len(d.leaves[join.Relation.Name]) == 1 && len(d.leaves[d.request.Query.Name]) > 1 {
		return 5
	}
	if def.Recursive && !d.setPlan {
		return 10
	}
	if !def.Recursive && len(def.Clauses)+len(def.Facts) > 1 {
		if len(def.Facts) > 0 {
			return 0
		}
		return 1
	}
	rank := 2
	if len(def.Facts) > 0 {
		rank += 10
	}
	for _, t := range join.Terms {
		v, ok := t.(values.Variable)
		if !ok || !vars[v.Name].value.empty() {
			rank++
		}
	}
	return rank
}

func (d *decisionPlan) finish(b *binding, c engine.Clause) bool {
	for _, a := range c.Equalities {
		term := d.expression(a.Term, b.vars, "program")
		if prior, ok := b.vars[a.Name]; ok && !d.match(&b.branch, prior, term) {
			return false
		}
		b.vars[a.Name] = term
	}
	for _, filter := range c.LiteralFilters {
		term := d.expression(filter.Term, b.vars, "program")
		if term.constant && slices.ContainsFunc(filter.Values, func(v values.GroundTerm) bool { return d.equal(term, d.ground(v, "program")) == yes }) {
			continue
		}
		b.checks = append(b.checks, d.add(d.literalFilter(term, filter.Values)))
	}
	for _, test := range c.Tests {
		goal := test.Goal
		if goal.Comparison != "" {
			condition, invalid := d.comparison(goal, b.vars)
			if !invalid.empty() && d.plan.MayCompareIdentity(c, goal.Left, goal.Right) {
				guard := d.selectRow(b.branch, []Expr{one}).sql
				guard.Data.Block.Tests = append(guard.Data.Block.Tests, invalid)
				d.comparisonGuards = append(d.comparisonGuards, op(Exists, guard))
			}
			b.checks = append(b.checks, d.add(condition))
		} else {
			for _, row := range d.premise(test.Relation, goal.Atom.Terms, b.vars, true) {
				b.checks = append(b.checks, d.add(op(Not, d.exists(row))))
			}
		}
	}
	for i, t := range c.Head.Terms {
		if v, ok := t.(values.Variable); ok && b.vars[v.Name].value.empty() {
			if domain := d.domainField(i, c); !domain.value.empty() {
				b.sources = append(b.sources, d.add(table(d.candidateName, "")))
				b.vars[v.Name] = domain
				b.fields = append(b.fields, domain)
				continue
			}
			if !slices.Contains(c.Unbound, i) {
				return false
			}
			b.fields = append(b.fields, termSQL{})
			continue
		}
		field := d.expression(t, b.vars, "program")
		if v, ok := t.(values.Variable); ok && v.Type != "" && !d.matchTag(&b.branch, field, v.Type) {
			return false
		}
		b.fields = append(b.fields, field)
	}
	if d.proof {
		children := slices.Clone(b.children)
		for _, item := range c.Evidence {
			children = append(children, d.assumed(item, b.vars))
		}
		if c.Index == -1 {
			for _, assumption := range d.plan.DenyEvidence {
				children = append(children, d.assumed(language.Evidence{Assumption: assumption}, b.vars))
			}
		}
		if d.request.Query.Name == "authorize" {
			for _, assumption := range c.DenyEvidence {
				children = append(children, d.assumed(language.Evidence{Assumption: assumption}, b.vars))
			}
		}
		b.trace = d.trace(engine.Of(c.Head), b.fields, children, b.vars, c.Index)
		if d.partialProof && c.Index != -1 && (len(c.LiteralFilters) > 0 || len(c.Tests) > 0 && (!d.plan.HasInvariants() || slices.ContainsFunc(c.Tests, func(t engine.Test) bool { return t.Goal.Negated }))) {
			if d.plan.HasInvariants() {
				var citations []Expr
				for _, e := range c.Evidence {
					citations = append(citations, d.assumed(language.Evidence{Assumption: e.Assumption}, b.vars))
				}
				b.trace = d.literal("[]")
				if len(citations) > 0 {
					b.trace = group(op(ProofAppend, citations...))
				}
			} else {
				b.trace = d.profile.Cast(null, "proof")
			}
		}
	}
	return true
}

func fullyBound(inputs []termSQL) bool {
	return !slices.ContainsFunc(inputs, func(t termSQL) bool { return t.value.empty() })
}

func (d *decisionPlan) arguments(terms []values.Term, vars map[string]termSQL) []termSQL {
	inputs := make([]termSQL, len(terms))
	for i, t := range terms {
		if v, ok := t.(values.Variable); ok {
			inputs[i] = vars[v.Name]
		} else {
			inputs[i] = d.expression(t, vars, "program")
		}
	}
	return inputs
}

func (d *decisionPlan) premise(id engine.Relation, terms []values.Term, vars map[string]termSQL, negative bool) []branch {
	inputs := d.arguments(terms, vars)
	def := d.definitions[id]
	if def == nil {
		return nil
	}
	if !negative && !d.proof && (d.request.Outer == nil || d.request.Outer.RootTable == nil) && len(def.Clauses)+len(def.Facts) == 0 && len(def.Sources)+len(def.Context) > 1 && len(d.signatures[id]) == 1 {
		return d.mappedUnion(def, inputs)
	}
	closed := true
	for i := range inputs {
		// The derived outer value is fixed for one correlated evaluation.
		// It can be used by a closed guard scoped inside that evaluation.
		if d.request.Outer != nil && !d.request.Outer.Direct && inputs[i].native == d.outerTerm().native {
			continue
		}
		if !inputs[i].column.empty() || inputs[i].input != "" || inputs[i].native.Qualifier != "" {
			closed = false
		}
	}
	// A second positive lookup of the same unary tuple adds no restriction.
	// This also applies to negation, where the matching tuple is known.
	if !d.proof && (d.request.Outer != nil || d.request.distinctBindings()) && len(inputs) == 1 && inputs[0].producer == id {
		return []branch{{fields: inputs}}
	}
	if !d.proof && !d.generalQuery() && len(def.Facts) > 1 && len(def.Clauses)+len(def.Sources)+len(def.Context) == 0 {
		if row, ok := d.factMembership(def, inputs); ok {
			return []branch{row}
		}
	}
	if d.proof || !fullyBound(inputs) || len(d.working) > 0 || d.generalQuery() {
		return d.relation(id, inputs)
	}
	if closed {
		for _, cached := range d.guards[id] {
			if slices.EqualFunc(cached.inputs, inputs, func(a, b termSQL) bool { return reflect.DeepEqual(a, b) }) {
				return []branch{{fields: inputs, guards: []node{cached.check}}}
			}
		}
	}
	rows := d.relation(id, inputs)
	if len(rows) == 0 {
		return nil
	}
	if len(rows) > 1 && d.setPlan && d.shared[id] == 1 && len(d.leaves[id.Name]) > 1 && closed && !negative && !def.Recursive {
		return rows
	}
	if len(rows) > 1 && d.pendingGuards(rows) {
		return rows
	}
	row := rows[0]
	if len(rows) > 1 {
		row = d.existence(rows, inputs)
	}
	sharedChoice := len(rows) > 1 && d.shared[id] > 1
	// Nested closed guards can form an exponentially large expression
	// when a rule calls the same helper twice at each level.
	sharedContext := sharedChoice && len(d.definitions[id].Context) > 0 && len(d.definitions[id].Sources) > 0
	if closed && d.shared[id] > 1 && (sharedContext || len(row.guards) > 1 || len(row.sources) == 0 && len(row.checks) > 1) && !d.setPlan {
		name := allocateName(d.reserved, sqlIdentifier(id.Name, "guard"))
		d.ctes = append(d.ctes, CTE{Name: name, Body: d.selectRow(row, []Expr{one}).render("")})
		check := d.add(op(Exists, probe(table(name, ""))))
		d.guards[id] = append(d.guards[id], guard{inputs, check})
		return []branch{{fields: inputs, guards: []node{check}}}
	}
	// A closed rule can carry a recursive condition alongside a shared
	// guard. Keep the rule's conjunction intact at the call site.

	guardedRule := !d.setPlan && d.recursive && len(def.Clauses) > 0 && len(row.checks) > 0 && len(row.guards) > 0
	sharedGuard := d.shared[id] > 1 && (!d.setPlan || d.request.Query.Name != "authorize" && !d.generalQuery())
	if closed && (guardedRule || len(row.sources) > 0 && (len(def.Clauses) > 0 && (!d.setPlan || d.shared[id] > 1 || len(d.leaves[id.Name]) == 1) || sharedGuard) || !d.setPlan && sharedChoice) {
		check := d.add(d.exists(row))
		d.sharedAlternatives[check] = sharedChoice
		d.guards[id] = append(d.guards[id], guard{inputs, check})
		return []branch{{fields: inputs, guards: []node{check}}}
	}
	return []branch{row}
}

// Keep a closed guard visible to the enclosing disjunction when no
// earlier scan needs to be shared. This lets a sibling rule reuse it.
func (d *decisionPlan) pendingGuards(rows []branch) bool {
	if !slices.ContainsFunc(rows, func(row branch) bool {
		return slices.ContainsFunc(row.guards, func(n node) bool { return d.sharedAlternatives[n] })
	}) {
		return false
	}
	for _, source := range rows[0].sources {
		if !slices.ContainsFunc(rows[1:], func(row branch) bool { return !slices.Contains(row.sources, source) }) {
			return false
		}
	}
	return true
}

// Factor the scans and conjuncts that were bound before the first split.
func (d *decisionPlan) existence(rows []branch, inputs []termSQL) branch {
	common := branch{fields: inputs, shared: true, provenance: slices.Clone(rows[0].provenance), sources: slices.Clone(rows[0].sources), checks: slices.Clone(rows[0].checks), guards: slices.Clone(rows[0].guards)}
	for _, row := range rows[1:] {
		n := 0
		for n < min(len(common.provenance), len(row.provenance)) && row.provenance[n] == common.provenance[n] {
			n++
		}
		common.provenance = common.provenance[:n]
		common.sources = intersection(common.sources, row.sources)
		common.checks = intersection(common.checks, row.checks)
		common.guards = intersection(common.guards, row.guards)
	}
	type alternatives struct {
		guard         node
		rows          []branch
		unconditional bool
	}
	var groups []alternatives
	for _, row := range rows {
		row.provenance = row.provenance[len(common.provenance):]
		row.sources = difference(row.sources, common.sources)
		row.checks = difference(row.checks, common.checks)
		row.guards = difference(row.guards, common.guards)
		var key node
		if n := len(row.guards); n > 0 {
			key = row.guards[n-1]
			row.guards = row.guards[:n-1]
		}
		index := slices.IndexFunc(groups, func(g alternatives) bool { return g.guard == key })
		if index < 0 {
			index = len(groups)
			groups = append(groups, alternatives{guard: key})
		}
		groups[index].rows = append(groups[index].rows, row)
	}
	var choices []Expr
	for _, g := range groups {
		var tests []Expr
		for _, row := range d.mergeProbes(d.shareLeadingScans(g.rows)) {
			if len(row.sources) > 0 {
				tests = append(tests, d.exists(row))
			} else if len(row.checks)+len(row.guards) > 0 {
				tests = append(tests, conjunction(d.predicates(row)))
			} else if g.guard == 0 {
				return common
			} else {
				g.unconditional = true
			}
		}
		choice := disjunction(tests)
		if g.unconditional {
			choice = d.nodes[g.guard]
		} else if g.guard != 0 {
			choice = group(op(And, d.nodes[g.guard], choice))
		}
		choices = append(choices, choice)
	}
	common.checks = append(common.checks, d.add(disjunction(choices)))
	return common
}

func intersection(a, b []node) []node {
	return slices.DeleteFunc(a, func(n node) bool { return !slices.Contains(b, n) })
}
func difference(a, b []node) []node {
	return slices.DeleteFunc(slices.Clone(a), func(n node) bool { return slices.Contains(b, n) })
}
func (d *decisionPlan) predicates(row branch) []Expr {
	var tests []Expr
	for _, n := range row.checks {
		tests = append(tests, d.nodes[n])
	}
	for _, n := range row.guards {
		tests = append(tests, d.nodes[n])
	}
	return tests
}

func (d *decisionPlan) exists(row branch) Expr {
	label := ""
	if row.shared {
		label = "Shared: "
	}
	return op(Exists, d.selectRow(row, []Expr{one}).render(label))
}
func (d *decisionPlan) selectRow(row branch, projection []Expr) sqlArm {
	tests := d.predicates(row)
	var from []Join
	prior := make(map[string]bool)
	nonnull := make(map[Expr]bool)
	for _, test := range tests {
		if test.Op == Equal || test.Op == In || test.Op == Compare {
			for _, arg := range test.Data.Args {
				nonnull[unwrap(arg, Collate)] = true
			}
		}
	}
	tests = withoutNonNullGuards(tests, nonnull)
	for _, n := range row.sources {
		source := d.nodes[n]
		alias := source.Qualifier
		if source.Op == Derived {
			alias = source.Name
		}
		if source.Op == ArrayScan {
			alias = source.Name
		}
		var on []Expr
		tests = slices.DeleteFunc(tests, func(test Expr) bool {
			if test.Op != Equal {
				return false
			}
			a, b := unwrap(test.Data.Args[0], Collate), unwrap(test.Data.Args[1], Collate)
			if a.Qualifier == alias && prior[b.Qualifier] || b.Qualifier == alias && prior[a.Qualifier] {
				on = append(on, test)
				return true
			}
			return false
		})
		if d.profile.NativeRangeScans && len(d.working) > 0 && len(from) > 0 && from[0].Source.Qualifier == d.alias("recursive_row") {
			// The working row supplies the indexed lookup in each step.
			// Keep it first even when a mapped table also has a row filter.
			tests = append(on, tests...)
			on = nil
		}
		from = appendJoin(from, source, on)
		prior[alias] = true
	}
	return sqlArm{sql: selectBlock(projection, from, tests), provenance: row.provenance}
}

// factor keeps an output only when every alternative projects the same
// fields from the same driving scan. Different values remain separate arms.
func (d *decisionPlan) factor(rows []branch) []branch {
	var groups [][]branch
	for _, row := range rows {
		index := slices.IndexFunc(groups, func(group []branch) bool {
			return reflect.DeepEqual(row.fields, group[0].fields) && len(intersection(slices.Clone(row.sources), group[0].sources)) > 0
		})
		if index < 0 {
			groups = append(groups, []branch{row})
		} else {
			groups[index] = append(groups[index], row)
		}
	}
	result := make([]branch, 0, len(groups))
	for _, group := range groups {
		if len(group) == 1 {
			result = append(result, group[0])
			continue
		}
		shared := d.existence(group, group[0].fields)
		if len(shared.sources) == 0 {
			result = append(result, group...)
			continue
		}
		result = append(result, shared)
	}
	return result
}

func (d *decisionPlan) generalQuery() bool {
	return d.request.Mode == Bindings && d.request.Distinct && slices.ContainsFunc(d.request.Query.Terms, func(t values.Term) bool { _, ok := t.(values.Variable); return ok }) && d.request.Outer == nil && d.request.Projection == nil && d.request.Query.Name != "authorize"
}

// mappedUnion retains one physical projection per logical mapping. Bindings
// belong to each use, so the emitter can share only repeated projections.
func (d *decisionPlan) mappedUnion(def *engine.Definition, inputs []termSQL) []branch {
	id := def.Relation
	body := d.mapped[id]
	if body.empty() {
		var arms []Expr
		for _, row := range d.seeds(def, make([]termSQL, id.Arity)) {
			arms = append(arms, d.selectRow(row, d.project(id, row.fields)).render(""))
		}
		body = typed(Reuse, id.Name, compound(true, arms...))
		body.Data.Columns = d.relationColumns(id)
		d.mapped[id] = body
		for _, other := range d.leaves[id.Name] {
			if reflect.DeepEqual(other.Sources, def.Sources) && reflect.DeepEqual(other.Context, def.Context) && slices.Equal(d.relationColumns(id), d.relationColumns(other.Relation)) {
				d.mapped[other.Relation] = body
			}
		}
	}
	alias := d.scanAlias(id.Name)
	row := d.walkRow(id, "", alias)
	row.sources = []node{d.add(derived(body, alias, d.relationColumns(id)...))}
	if !d.bind(&row, inputs) {
		return nil
	}
	return []branch{row}
}

// factMembership only folds a single varying string slot. Other positions
// must already agree with every tuple so correlated facts stay together.
func (d *decisionPlan) factMembership(def *engine.Definition, inputs []termSQL) (branch, bool) {
	slot := -1
	for i, t := range inputs {
		if !t.constant {
			if slot >= 0 || t.physical != "text" || t.tag.Data == nil || t.tag.Data.Args[0].Name != "string" {
				return branch{}, false
			}
			slot = i
		}
	}
	if slot < 0 {
		return branch{}, false
	}
	var literals []values.GroundTerm
	for _, fact := range def.Facts {
		for i, v := range fact.Terms {
			if v.Kind() != "string" || i != slot && !reflect.DeepEqual(d.ground(v, "program").value, inputs[i].value) {
				return branch{}, false
			}
		}
		literals = append(literals, fact.Terms[slot])
	}
	return branch{fields: inputs, checks: []node{d.add(d.literalFilter(inputs[slot], literals))}}, true
}
