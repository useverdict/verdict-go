package engine

import (
	"slices"

	"useverdict.dev/go/verdict/internal/values"
)

// Walk identifies the moving slot and its one-based query input, if bound.
type Walk struct {
	Moving int
	Query  int
}

// SeedJoin supplies possible values for a walk's fixed argument.
type SeedJoin struct {
	Joins []Join
	Keys  []SeedKey
}

type SeedKey struct {
	Position int
	Name     string
}

// WalkSeeds finds the grant joins that supply roots for ancestor(child, root).
// Every consumer must supply a root, including uses in other rules. Exclude
// dependencies on unbound walks to avoid introducing cycles between CTEs.
func WalkSeeds(defs []*Definition, walks map[Relation]Walk, demands map[Relation][]Demand, uses map[Relation]int) map[Relation][]SeedJoin {
	unbound := func(id Relation) bool {
		walk, ok := walks[id]
		return ok && walk.Query == 0 && !slices.ContainsFunc(demands[id], func(d Demand) bool { return d.Query != 0 })
	}
	blocked := make(map[Relation]bool)
	for _, def := range defs {
		id := def.Relation
		blocked[id] = unbound(id)
		for input := range def.inputs() {
			blocked[id] = blocked[id] || blocked[*input]
		}
	}
	seeds := make(map[Relation][]SeedJoin)
	for _, consumer := range defs {
		for _, c := range consumer.Clauses {
			if c.Recursive {
				continue
			}
			for _, call := range c.Joins {
				id := call.Relation
				if !unbound(id) {
					continue
				}
				var seed SeedJoin
				for _, j := range c.Joins {
					if j.Index != call.Index && !blocked[j.Relation] {
						seed.Joins = append(seed.Joins, j)
					}
				}
				for pos, term := range call.Terms {
					v, ok := term.(values.Variable)
					if !ok || pos == walks[id].Moving {
						continue
					}
					if slices.ContainsFunc(seed.Joins, func(j Join) bool { return variablePosition(j.Terms, v.Name) >= 0 }) {
						seed.Keys = append(seed.Keys, SeedKey{pos, v.Name})
					}
				}
				if len(seed.Keys) > 0 {
					seeds[id] = append(seeds[id], seed)
				}
			}
		}
	}
	for id, joins := range seeds {
		// The recursive step accounts for one use.
		if len(joins)+1 != uses[id] {
			delete(seeds, id)
			continue
		}
	}
	return seeds
}

// LinearStep describes a relation that keeps its context arguments fixed and
// moves the other along an edge. From indexes the edge at the new head value.
type LinearStep struct {
	Moving int
	Edge   Relation
	From   int
	Rule   Clause
}

// LinearStep recognizes a single recursive edge in either argument order.
func (d *Definition) LinearStep() (LinearStep, bool) {
	var step LinearStep
	if len(d.Component) > 0 || !d.Recursive || (d.Arity != 2 && d.Arity != 3) {
		return step, false
	}
	for _, c := range d.Clauses {
		if !c.Recursive {
			continue
		}
		if step.Edge.Name != "" || len(c.Joins) != 2 || len(c.Tests) != 0 {
			return step, false
		}
		edge, self := c.Joins[0], c.Joins[1]
		if edge.Self {
			edge, self = self, edge
		}
		if !self.Self || edge.Self || len(edge.Terms) != 2 || len(self.Terms) != d.Arity || len(c.Equalities)+len(c.LiteralFilters) != 0 {
			return step, false
		}
		moving := -1
		for i, term := range c.Head.Terms {
			head, headVar := term.(values.Variable)
			prior, priorVar := self.Terms[i].(values.Variable)
			if headVar && priorVar && head.Name == prior.Name {
				continue
			}
			if term == self.Terms[i] && d.constantContext(i, term) {
				continue
			}
			if moving >= 0 {
				return step, false
			}
			moving = i
		}
		if moving < 0 {
			return step, false
		}
		head, headOK := c.Head.Terms[moving].(values.Variable)
		prior, priorOK := self.Terms[moving].(values.Variable)
		if !headOK || !priorOK || head.Name == prior.Name ||
			variablePosition(c.Head.Terms, prior.Name) >= 0 || variablePosition(self.Terms, head.Name) >= 0 {
			return step, false
		}
		for from := range 2 {
			a, aOK := edge.Terms[from].(values.Variable)
			b, bOK := edge.Terms[1-from].(values.Variable)
			if aOK && bOK && a.Name == head.Name && b.Name == prior.Name {
				step = LinearStep{moving, edge.Relation, from, c}
			}
		}
		if step.Edge.Name == "" {
			return step, false
		}
	}
	return step, step.Edge.Name != ""
}

// A literal shared by the recursive call and head can only be treated as
// invariant when all seeds carry it as well.
func (d *Definition) constantContext(position int, term values.Term) bool {
	if _, ok := term.(values.GroundTerm); !ok || len(d.Sources)+len(d.Context)+len(d.Facts) != 0 {
		return false
	}
	for _, clause := range d.Clauses {
		if !clause.Recursive && clause.Head.Terms[position] != term {
			return false
		}
	}
	return true
}

// StrictClosure reports whether the base case is exactly one step along
// the same edge. A reverse walk can start at that first neighbor.
func (d *Definition) StrictClosure(step LinearStep) bool {
	if d.Arity != 2 || !rulesOnly(d, 2) {
		return false
	}
	for _, c := range d.Clauses {
		if c.Recursive {
			continue
		}
		if len(c.Joins) != 1 || len(c.Tests) != 0 || !plainVariables(c.Head.Terms) {
			return false
		}
		j := c.Joins[0]
		return j.Relation == step.Edge && j.Terms[step.From] == c.Head.Terms[step.Moving] &&
			j.Terms[1-step.From] == c.Head.Terms[1-step.Moving]
	}
	return false
}

func variablePosition(terms []values.Term, name string) int {
	for i, term := range terms {
		if variable, ok := term.(values.Variable); ok && variable.Name == name {
			return i
		}
	}
	return -1
}

// AllowsAction reports whether the allow relation can produce the requested action.
// A variable head or external source prevents elimination.
func (p *Plan) AllowsAction(action string) bool {
	definition := p.definitions[Relation{Name: "allow", Arity: 3}]
	if definition == nil {
		return false
	}
	if len(definition.Sources) != 0 || len(definition.Context) != 0 {
		return true
	}
	requested := values.String(action)
	for _, fact := range definition.Facts {
		if fact.Terms[1] == requested {
			return true
		}
	}
	for _, clause := range definition.Clauses {
		if ground, ok := clause.Head.Terms[1].(values.GroundTerm); !ok || ground == requested {
			return true
		}
	}
	return false
}

func rulesOnly(definition *Definition, count int) bool {
	return len(definition.Clauses) == count &&
		len(definition.Sources)+len(definition.Context)+len(definition.Facts) == 0
}

func plainVariables(terms []values.Term) bool {
	seen := make(map[string]bool, len(terms))
	for _, term := range terms {
		variable, ok := term.(values.Variable)
		if !ok || variable.Type != "" || seen[variable.Name] {
			return false
		}
		seen[variable.Name] = true
	}
	return true
}

// ContractStep follows base edges when the outer fixed point already computes
// the closure. Only the moving argument may depend on the transitive edge.
func (step Clause) ContractStep(defs map[Relation]*Definition) Clause {
	if len(step.Joins) != 2 || len(step.Equalities) != 0 || !plainVariables(step.Head.Terms) {
		return step
	}
	self, edge := step.Joins[0], step.Joins[1]
	if edge.Self {
		self, edge = edge, self
	}
	if !self.Self || edge.Self || !plainVariables(self.Terms) || !plainVariables(edge.Terms) || len(edge.Terms) != 2 {
		return step
	}
	from, to := edge.Terms[0], edge.Terms[1]
	pos := slices.Index(step.Head.Terms, from)
	if pos < 0 || self.Terms[pos] != to || slices.Contains(step.Head.Terms, to) || slices.Contains(self.Terms, from) {
		return step
	}
	for i, term := range step.Head.Terms {
		if i != pos && term != self.Terms[i] {
			return step
		}
	}
	for _, test := range step.Tests {
		g := test.Goal
		if g.Comparison == "" || g.Left == from || g.Right == from || g.Left == to || g.Right == to {
			return step
		}
	}
	if slices.ContainsFunc(step.LiteralFilters, func(f LiteralFilter) bool { return f.Term == from || f.Term == to }) {
		return step
	}
	inner := defs[edge.Relation]
	if inner == nil {
		return step
	}
	walk, ok := inner.LinearStep()
	if !ok || walk.Moving != 0 || walk.From != 0 || !inner.StrictClosure(walk) || !plainVariables(walk.Rule.Head.Terms) {
		return step
	}
	base := inner.Clauses[0]
	if base.Recursive {
		base = inner.Clauses[1]
	}
	if len(base.Equalities)+len(base.LiteralFilters) != 0 || !slices.Equal(base.Joins[0].Terms, base.Head.Terms) {
		return step
	}
	if slices.ContainsFunc(walk.Rule.Joins, func(j Join) bool { return !plainVariables(j.Terms) }) {
		return step
	}
	step.Joins = slices.Clone(step.Joins)
	for i, join := range step.Joins {
		if !join.Self {
			step.Joins[i].Relation = walk.Edge
		}
	}
	return step
}
