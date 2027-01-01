package sqlplan

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

type walk struct {
	id    engine.Relation
	slots []termSQL
	name  string
}

// walk shares a fixed point only when the invariant inputs agree. Correlated
// columns stay outside the CTE unless the CTE belongs to that outer probe.
func (d *decisionPlan) walk(def *engine.Definition, inputs []termSQL) []branch {
	id := def.Relation
	slots := slices.Clone(inputs)
	for i, t := range slots {
		if !t.column.empty() || t.input != "" || len(def.Component) > 0 {
			slots[i] = termSQL{}
		}
	}
	step, linear := def.LinearStep()
	moving := reverseSlot(def, slots)
	reverse := !d.proof && moving >= 0
	legacy := !d.setPlan || d.request.Outer != nil && d.request.Traversal == "" && !d.request.Outer.Direct && d.request.StaticInputs == nil
	if !d.proof && linear && legacy && !slots[step.Moving].value.empty() && !slots[step.Moving].constant {
		reverse = true
		moving = step.Moving
	}
	if reverse {
		step.Moving = moving
	}
	if linear && !d.proof && !reverse && len(d.request.Candidates) > 0 && d.storage(id, step.Moving).tag == d.candidateTag {
		reverse = d.candidateType != "" && d.candidateType == d.storage(id, step.Moving).physical && inputs[step.Moving].value.empty() && d.candidateEndpoint(id, step.Moving)
	}
	if reverse && linear && (legacy || !fullyBound(slots) || d.request.Mode == Check && !d.request.Distinct && d.request.Outer == nil) {
		return d.reverseWalk(def, step, slots)
	}
	if reverse {
		name := allocateName(d.reserved, sqlIdentifier(id.Name, "walk"))
		for _, prior := range d.walks {
			if prior.id == id && reflect.DeepEqual(prior.slots, slots) {
				name = prior.name
				break
			}
		}
		if !slices.ContainsFunc(d.walks, func(w walk) bool { return w.name == name }) {
			d.walks = append(d.walks, walk{id, slots, name})
			d.buildWalk(def, name, slots, step.Moving)
		}
		row := d.walkRow(id, name, d.scanAlias(id.Name))
		base := slices.Clone(inputs)
		base[step.Moving] = row.fields[step.Moving]
		rows := d.seeds(def, base)
		for i := range rows {
			rows[i].sources = append(rows[i].sources, row.sources...)
			rows[i].fields[step.Moving] = inputs[step.Moving]
		}
		return rows
	}
	if len(def.Component) == 0 {
		for _, rule := range def.Clauses {
			if !rule.Recursive {
				continue
			}
			for _, j := range rule.Joins {
				if !j.Self {
					continue
				}
				for i, t := range j.Terms {
					// A type annotation on one occurrence does not change
					// which variable flows through the recursive step.
					if v, ok := t.(values.Variable); ok {
						if h, ok := rule.Head.Terms[i].(values.Variable); ok && h.Name == v.Name {
							continue
						}
					}
					if t != rule.Head.Terms[i] {
						slots[i] = termSQL{}
					}
				}
			}
		}
	}
	name := ""
	for _, prior := range d.walks {
		if prior.id == id && reflect.DeepEqual(prior.slots, slots) {
			name = prior.name
			break
		}
	}
	if name == "" {
		name = allocateName(d.reserved, sqlIdentifier(id.Name, "walk"))
		d.walks = append(d.walks, walk{id, slots, name})
		d.buildWalk(def, name, slots, -1)
	}
	row := d.walkRow(id, name, d.scanAlias(id.Name))
	if !d.bind(&row, inputs) {
		return nil
	}
	return []branch{row}
}

// candidateEndpoint checks the actual demand path. Another recursive
// predicate may use the same logical type for an intermediate variable.
func (d *decisionPlan) candidateEndpoint(id engine.Relation, pos int) bool {
	walk, ok := d.walkDemands[id]
	if !ok || walk.Moving != pos || walk.Query == 0 {
		return false
	}
	v, ok := d.request.Query.Terms[walk.Query-1].(values.Variable)
	return ok && v.Name == "candidate"
}

func (d *decisionPlan) walkRow(id engine.Relation, name, alias string) branch {
	row := branch{sources: []node{d.add(table(name, alias))}}
	for i := range id.Arity {
		t := d.relationTerm(id, alias, i)
		t.input = alias
		row.fields = append(row.fields, t)
	}
	if d.proof {
		row.trace = d.witness(id, alias)
	}
	return row
}

// buildWalk lowers seeds and steps with the same binding arena as the caller.
// A mutual component shares a tagged working row with typed NULL padding.
func (d *decisionPlan) buildWalk(def *engine.Definition, name string, slots []termSQL, reverse int) {
	id := def.Relation
	members := def.Component
	if len(members) == 0 {
		members = []engine.Relation{id}
	}
	prior := d.component
	priorDirect := d.directStep
	d.directStep = true
	d.component = nil
	if len(members) > 1 {
		w := &workingTable{name: allocateName(d.reserved, "verdict_walk"), tags: map[engine.Relation]Expr{}}
		for i, m := range members {
			w.tags[m] = d.literal(strconv.Itoa(i))
			for j, t := range d.layouts[m] {
				if j == len(w.layout) {
					w.layout = append(w.layout, t)
				} else {
					mergeColumn(&w.layout[j], t)
				}
			}
		}
		d.component = w
	}
	d.names[id] = name
	working := name
	if d.component != nil {
		working = d.component.name
	}
	alias := d.alias("recursive_row")
	for _, m := range members {
		row := d.walkRow(m, working, alias)
		if d.component != nil {
			row.checks = append(row.checks, d.add(d.component.match(m, alias)))
		}
		d.working[m] = row
	}
	var seeds, steps []Expr
	for _, m := range members {
		source := d.definitions[m]
		demand := slots
		if len(members) > 1 {
			demand = make([]termSQL, m.Arity)
		}
		if reverse >= 0 {
			seeds = append(seeds, d.walkSelect(m, branch{fields: slots}, false))
			demand = slices.Clone(slots)
			demand[reverse] = termSQL{}
		} else {
			for _, row := range d.seeds(source, demand) {
				if keys := d.seedJoins[m]; len(keys) > 0 {
					row.checks = append(row.checks, d.add(d.seedFilter(row, keys)))
				}
				seeds = append(seeds, d.walkSelect(m, row, false))
			}
		}
		for _, rule := range source.Clauses {
			if !rule.Recursive {
				continue
			}
			if reverse >= 0 {
				rule.Head.Terms = slices.Clone(rule.Head.Terms)
				rule.Joins = slices.Clone(rule.Joins)
				for i, j := range rule.Joins {
					if j.Self {
						terms := slices.Clone(j.Terms)
						terms[reverse], rule.Head.Terms[reverse] = rule.Head.Terms[reverse], terms[reverse]
						rule.Joins[i].Terms = terms
					}
				}
			} else if !d.proof && len(members) == 1 {
				rule = rule.ContractStep(d.definitions)
			}
			for _, row := range d.lower(rule, demand) {
				steps = append(steps, d.walkSelect(m, row, true))
			}
		}
	}
	for _, m := range members {
		delete(d.working, m)
	}
	if len(seeds) == 0 {
		seeds = append(seeds, d.empty(id))
	}
	body := compound(false, seeds...)
	if len(steps) > 0 {
		d.recursive = true
		rec := typed(Recursive, working, body)
		rec.Qualifier = alias
		rec.Data.Columns = []string{d.alias("step")}
		rec.Data.Arms = steps
		if d.profile.LateralInRecursiveStep && len(steps) > 1 {
			for _, step := range steps {
				for step.Op == Annotated {
					step = step.Data.Args[0]
				}
				b := step.Data.Block
				if len(b.From) > 0 && b.From[0].Source.Qualifier == alias {
					b.From = b.From[1:]
					if len(b.From) > 0 {
						b.Tests = append(b.From[0].On, b.Tests...)
						b.From[0].On = nil
					}
				}
			}
		}
		if d.profile.LateralInRecursiveStep && len(steps) == 1 {
			rec.Index = 1
		}
		body = rec
	}
	cols := d.relationColumns(id)
	if w := d.component; w != nil {
		cols = []string{"member"}
		for i, t := range w.layout {
			if t.tag == "" {
				cols = append(cols, fmt.Sprintf("t%d_tag", i))
			}
			cols = append(cols, fmt.Sprintf("t%d_value", i))
		}
		d.component = nil
		d.ctes = append(d.ctes, CTE{Name: working, Quoted: true, Columns: cols, Body: body})
		for _, m := range members {
			a := d.scanAlias(working)
			fields := make([]termSQL, m.Arity)
			for i := range fields {
				fields[i] = d.workingTerm(w, a, i)
			}
			n := name
			if m != id {
				n = allocateName(d.reserved, sqlIdentifier(m.Name, "relation"))
			}
			d.ctes = append(d.ctes, CTE{Name: n, Quoted: true, Columns: d.relationColumns(m), Body: scan(d.project(m, fields), table(working, a), w.match(m, a))})
		}
	} else {
		d.ctes = append(d.ctes, CTE{Name: name, Quoted: true, Columns: cols, Body: body})
	}
	d.component = prior
	d.directStep = priorDirect
}

func (d *decisionPlan) walkSelect(id engine.Relation, row branch, step bool) Expr {
	projection := d.project(id, row.fields)
	if d.proof {
		projection = append(projection, row.trace)
	}
	arm := d.selectRow(row, projection)
	// A binary closure in a bag query can lead another walk. Keep its
	// moving-key lookup driven by the current row even if the mapped
	// edge has an independently selective filter.
	if step && !d.proof && d.profile.LateralInRecursiveStep && d.request.Mode == Bindings && d.request.Outer == nil && !d.request.distinctBindings() &&
		len(row.fields) == 2 && len(projection) == 2 && len(d.definitions[id].Component) == 0 &&
		len(d.definitions[id].Sources) == 0 && len(d.definitions[id].Clauses) == 2 &&
		len(row.sources) == 2 {
		block := arm.sql.Data.Block
		if len(block.From) == 2 && len(block.From[1].On) > 0 &&
			row.fields[0].input == block.From[1].Source.Qualifier && row.fields[1].input == block.From[0].Source.Qualifier {
			edge := block.From[1]
			block.From[1] = Join{Probe: &EdgeProbe{
				Source: edge.Source, Value: projection[0], Condition: op(And, append(edge.On, block.Tests...)...),
			}}
			block.Tests = nil
			block.Projection[0] = col("hop", "node")
		}
	}
	if d.proof {
		d.proofEdge(&arm)
	}
	if step {
		return arm.render("Recursive step: ")
	}
	return arm.render("Recursive seed: ")
}

// reverseWalk keeps the requested endpoint alongside the moving key. The
// nonrecursive producers still decide which visited tuples are valid seeds.
func (d *decisionPlan) reverseWalk(def *engine.Definition, step engine.LinearStep, inputs []termSQL) []branch {
	id, k := def.Relation, step.Moving
	key := d.storage(id, k)
	bound := inputs[k]
	name := allocateName(d.reserved, "verdict_walk")
	alias := d.scanAlias(name)
	current := d.physicalTerm(d.literal(key.tag), col(alias, "node"), key.physical)
	current.input = alias
	var source Expr
	if bound.value.empty() {
		source = table(d.candidateName, "")
		bound = d.physicalTerm(current.tag, col(d.candidateName, "native"), key.physical)
	}
	start := bound.nativeBound(d.profile, key.physical)
	if key.physical == "text" {
		start = d.profile.collate(d.profile.Cast(start, "text"))
	}
	seed := scan([]Expr{start, start}, source, op(NotNull, start))
	edgeInputs := make([]termSQL, 2)
	edgeInputs[step.From] = current
	var steps []Expr
	for _, edge := range d.relation(step.Edge, edgeInputs) {
		edge.sources = append([]node{d.add(table(name, alias))}, edge.sources...)
		next := d.projectValue(edge.fields[1-step.From], key.physical)
		if key.physical == "text" {
			next = d.profile.collate(next)
		}
		arm := d.selectRow(edge, []Expr{col(alias, "candidate"), next})
		// Keep the recursive key on the driving side of an indexed lookup.
		// A cost-based reorder can otherwise select a row filter instead.
		block := arm.sql.Data.Block
		if d.profile.NativeRangeScans && len(block.From) == 2 {
			block.Tests = append(block.From[1].On, block.Tests...)
			block.From[1].On = nil
		}
		if (!source.empty() || d.request.Outer != nil && d.request.Traversal == "" && !d.request.Outer.Direct && d.request.StaticInputs == nil) && d.profile.LateralInRecursiveStep {
			if len(block.From) == 2 && len(block.From[1].On) > 0 {
				edge := block.From[1]
				block.From[1] = Join{Probe: &EdgeProbe{Source: edge.Source, Value: next, Condition: op(And, append(edge.On, block.Tests...)...)}}
				block.Tests = nil
				block.Projection[1] = col("hop", "node")
			}
		}
		steps = append(steps, arm.render("Recursive step: "))
	}
	if len(steps) == 0 {
		return d.seeds(def, inputs)
	}
	d.recursive = true
	d.ctes = append(d.ctes, CTE{Name: name, Columns: []string{"candidate", "node"}, Body: compound(false, append([]Expr{seed}, steps...)...)})
	base := slices.Clone(inputs)
	base[k] = current
	rows := d.seeds(def, base)
	for i := range rows {
		rows[i].sources = append([]node{d.add(table(name, alias))}, rows[i].sources...)
		rows[i].fields[k] = d.physicalTerm(current.tag, col(alias, "candidate"), key.physical)
	}
	return rows
}

// seedFilter limits an unbound walk to keys supplied by all its consumers.
// Lower the supporting joins with the same bindings as ordinary premises.
func (d *decisionPlan) seedFilter(row branch, joins []engine.SeedJoin) Expr {
	var tests []Expr
	for _, seed := range joins {
		head := values.Atom{}
		inputs := make([]termSQL, len(seed.Keys))
		for i, key := range seed.Keys {
			head.Terms = append(head.Terms, values.Variable{Name: key.Name})
			inputs[i] = row.fields[key.Position]
		}
		for _, join := range seed.Joins {
			for i, arg := range d.callDemands[join.Relation] {
				if arg.Query == 0 {
					continue
				}
				v, ok := join.Terms[i].(values.Variable)
				if !ok || slices.Contains(head.Terms, values.Term(v)) {
					continue
				}
				if ground, ok := d.request.Query.Terms[arg.Query-1].(values.GroundTerm); ok {
					head.Terms = append(head.Terms, v)
					inputs = append(inputs, d.queryGround(arg.Query-1, ground))
				}
			}
		}
		for _, probe := range d.lower(engine.Clause{Head: head, Joins: seed.Joins}, inputs) {
			tests = append(tests, d.exists(probe))
		}
	}
	return group(op(Or, tests...))
}

// reverseSlot requires one changing variable across every recursive call
// and a nonrecursive source against which to replay the visited endpoints.
func reverseSlot(def *engine.Definition, inputs []termSQL) int {
	if len(def.Component) != 0 || !fullyBound(inputs) {
		return -1
	}
	seeded := len(def.Sources)+len(def.Facts)+len(def.Context) > 0
	moving := -1
	for _, rule := range def.Clauses {
		if !rule.Recursive {
			seeded = true
			continue
		}
		for _, j := range rule.Joins {
			if !j.Self {
				continue
			}
			changed := 0
			for i, t := range j.Terms {
				head, ok := rule.Head.Terms[i].(values.Variable)
				old, prior := t.(values.Variable)
				if !ok && !prior && t == rule.Head.Terms[i] {
					continue
				}
				if !ok || !prior || head.Type != old.Type {
					return -1
				}
				if head.Name != old.Name {
					if moving >= 0 && moving != i {
						return -1
					}
					moving = i
					changed++
				}
			}
			if changed != 1 {
				return -1
			}
		}
	}
	if !seeded {
		return -1
	}
	return moving
}
