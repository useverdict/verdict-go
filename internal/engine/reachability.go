package engine

import (
	"slices"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// GrantWalk describes the mapped paths that can prove an actor's grant.
type GrantWalk struct {
	Path   Relation
	Grants []language.Source
	Edges  language.Source
}

// Walk keeps the requested endpoint separate from demands on the base rows.
type Walk struct {
	LinearStep
	Start Demand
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
		w, ok := walks[id]
		return ok && w.Start.Query == 0 && !slices.ContainsFunc(demands[id], func(d Demand) bool { return d.Query != 0 })
	}
	blocked := make(map[Relation]bool)
	for _, def := range defs {
		id := def.Relation
		blocked[id] = unbound(id)
		for _, clause := range def.Clauses {
			for _, join := range clause.Joins {
				blocked[id] = blocked[id] || blocked[join.Relation]
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					blocked[id] = blocked[id] || blocked[test.Relation]
				}
			}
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
		for _, seed := range joins {
			for _, j := range seed.Joins {
				uses[j.Relation]++
			}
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
	if !d.Recursive || (d.Arity != 2 && d.Arity != 3) {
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

// MappedTextReachability is the narrower shape used by the proof renderer.
// It reconstructs a witness from individual mapped text rows.
func (p *Plan) MappedTextReachability(id Relation, actor, node values.GroundTerm) (GrantWalk, bool) {
	walk := GrantWalk{Path: id}
	path := p.definitions[id]
	if path == nil || !rulesOnly(path, len(path.Clauses)) {
		return walk, false
	}
	step, ok := path.LinearStep()
	if !ok || path.Arity != 2 || step.Moving != 1 || step.From != 0 || !plainVariables(step.Rule.Head.Terms) {
		return walk, false
	}
	for _, j := range step.Rule.Joins {
		if !plainVariables(j.Terms) {
			return walk, false
		}
	}
	mapped := func(rel Relation, first string) (language.Source, bool) {
		src, ok := p.singleMapped(rel)
		return src, ok && src.Columns[0].Tag == first && src.Columns[1].Tag == node.Tag() &&
			language.PhysicalType(src.Columns[0].Physical) == "text" && language.PhysicalType(src.Columns[1].Physical) == "text"
	}
	walk.Edges, ok = mapped(step.Edge, node.Tag())
	if !ok {
		return walk, false
	}
	for _, c := range path.Clauses {
		if c.Recursive {
			continue
		}
		if len(c.Tests) != 0 || len(c.Joins) != 1 || !plainVariables(c.Head.Terms) || !slices.Equal(c.Joins[0].Terms, c.Head.Terms) {
			return walk, false
		}
		src, ok := mapped(c.Joins[0].Relation, actor.Tag())
		if !ok {
			return walk, false
		}
		walk.Grants = append(walk.Grants, src)
	}
	return walk, len(walk.Grants) != 0
}

// CorrelatedSourcePositions follows a bound output through positive acyclic
// joins. A relation referenced elsewhere keeps its unrestricted definition
// because another join or anti-join can need a different value.
func CorrelatedSourcePositions(root Relation, position int, definitions []*Definition) map[Relation]int {
	uses := RelationUses(definitions)
	byRelation := make(map[Relation]*Definition, len(definitions))
	for _, definition := range definitions {
		byRelation[definition.Relation] = definition
	}
	sources := make(map[Relation]int)
	var visit func(Relation, int)
	visit = func(relation Relation, position int) {
		definition := byRelation[relation]
		if definition == nil || definition.Recursive {
			return
		}
		if len(definition.Sources) != 0 {
			sources[relation] = position
		}
		for _, clause := range definition.Clauses {
			output, ok := clause.Head.Terms[position].(values.Variable)
			if !ok {
				continue
			}
			for _, join := range clause.Joins {
				if uses[join.Relation] != 1 {
					continue
				}
				if position := variablePosition(join.Terms, output.Name); position >= 0 {
					visit(join.Relation, position)
				}
			}
		}
	}
	visit(root, position)
	return sources
}

// NativeProjectionPositions identifies an acyclic output whose producers
// all preserve the requested native type. The renderer uses the positions
// to carry the native value alongside the logical tuple used in joins.
func (p *Plan) NativeProjectionPositions(root Relation, position int, tag, physical string) map[Relation]int {
	positions := make(map[Relation]int)
	var visit func(Relation, int) bool
	visit = func(relation Relation, position int) bool {
		if previous, exists := positions[relation]; exists {
			return position == previous
		}
		definition := p.definitions[relation]
		if definition == nil || definition.Recursive || len(definition.Facts)+len(definition.Context) != 0 ||
			len(definition.Clauses)+len(definition.Sources) == 0 {
			return false
		}
		positions[relation] = position
		for _, source := range definition.Sources {
			column := source.Columns[position]
			if column.Tag != tag || language.PhysicalType(column.Physical) != physical {
				return false
			}
		}
		for _, clause := range definition.Clauses {
			output, ok := clause.Head.Terms[position].(values.Variable)
			if !ok {
				return false
			}
			producer := false
			for _, join := range clause.Joins {
				if index := variablePosition(join.Terms, output.Name); index >= 0 {
					producer = visit(join.Relation, index)
					break
				}
			}
			if !producer {
				return false
			}
		}
		return true
	}
	if !visit(root, position) {
		return nil
	}
	return positions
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

func (p *Plan) singleMapped(id Relation) (language.Source, bool) {
	definition := p.definitions[id]
	if definition == nil || id.Arity != 2 || len(definition.Sources) != 1 ||
		len(definition.Clauses) != 0 || len(definition.Facts) != 0 || len(definition.Context) != 0 {
		return language.Source{}, false
	}
	source := definition.Sources[0]
	if source.Where != nil {
		return language.Source{}, false
	}
	for _, column := range source.Columns {
		if column.Literal != nil {
			return language.Source{}, false
		}
	}
	return source, true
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
