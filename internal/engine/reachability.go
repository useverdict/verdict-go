package engine

import (
	"slices"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Reachability describes a mapped seed and a reverse traversal for a linear
// authorization rule. All positions refer to native columns with matching types.
type Reachability struct {
	Grants language.Source
	Edges  language.Source
	Denied []values.GroundTerm
}

// ResourceReachability recognizes a single grant plus a linear parent traversal.
// Static deny facts can be tested directly against the bound actor, action,
// and correlated resource.
func (p *Plan) ResourceReachability(actor values.GroundTerm, action, resourceTag, physical string) (Reachability, bool) {
	var plan Reachability
	allow := p.definitions[Relation{"allow", 3}]
	deny := p.definitions[Relation{"deny", 3}]
	if allow == nil || deny == nil || len(deny.Clauses)+len(deny.Sources)+len(deny.Context) != 0 || !rulesOnly(allow, 1) {
		return plan, false
	}
	path, ok := forwardedPath(allow, action)
	if !ok {
		return plan, false
	}
	walk, ok := p.linearGrantWalk(path, actor, resourceTag, physical)
	if !ok || len(walk.Grants) != 1 {
		return plan, false
	}
	plan.Grants, plan.Edges = walk.Grants[0], walk.Edges
	for _, fact := range deny.Facts {
		if fact.Terms[0] == actor && fact.Terms[1] == values.String(action) && fact.Terms[2].Tag() == resourceTag {
			plan.Denied = append(plan.Denied, fact.Terms[2])
		}
	}
	return plan, plan.Grants.Table != "" && plan.Edges.Table != ""
}

// GrantWalk describes the mapped paths that can prove an actor's grant.
type GrantWalk struct {
	Path   Relation
	Grants []language.Source
	Edges  language.Source
}

// MappedTextReachability recognizes a two-position graph with one invariant
// bound actor and one bound starting node. The renderer consumes mapped text
// grants and edges with matching logical types.
func (p *Plan) MappedTextReachability(id Relation, actor, node values.GroundTerm) (GrantWalk, bool) {
	if id.Arity != 2 {
		return GrantWalk{}, false
	}
	walk, ok := p.linearGrantWalk(id, actor, node.Tag(), "text")
	if !ok {
		return GrantWalk{}, false
	}
	for _, grant := range walk.Grants {
		if language.PhysicalType(grant.Columns[0].Physical) != "text" {
			return GrantWalk{}, false
		}
	}
	return walk, true
}

// CandidateReachability selects a reverse walk used only by the allow route.
// The regular authorization root still applies denies to the candidate itself.
func (p *Plan) CandidateReachability(definitions []*Definition, actor values.GroundTerm, action string, candidates []values.GroundTerm) (GrantWalk, bool) {
	var walk GrantWalk
	if len(candidates) == 0 {
		return walk, false
	}
	uses := RelationUses(definitions)
	for _, definition := range definitions {
		if definition.Relation != (Relation{"allow", 3}) {
			continue
		}
		path, ok := forwardedPath(definition, action)
		if !ok || uses[definition.Relation] != 1 || uses[path] != 2 {
			return walk, false
		}
		// In a self-recursive definition the self-reference also reads the path.
		return p.linearGrantWalk(path, actor, candidates[0].Tag(), "text")
	}
	return walk, false
}

func forwardedPath(allow *Definition, action string) (Relation, bool) {
	if !rulesOnly(allow, 1) {
		return Relation{}, false
	}
	root := allow.Clauses[0]
	if len(root.Tests) != 0 || len(root.Joins) != 1 ||
		!slices.Equal(root.Joins[0].Terms, []values.Term{root.Head.Terms[0], root.Head.Terms[2]}) ||
		root.Head.Terms[1] != values.String(action) || !plainVariables(root.Joins[0].Terms) {
		return Relation{}, false
	}
	return root.Joins[0].Relation, true
}

func (p *Plan) linearGrantWalk(id Relation, actor values.GroundTerm, resourceTag, physical string) (GrantWalk, bool) {
	physical = language.PhysicalType(physical)
	walk := GrantWalk{Path: id}
	path := p.definitions[id]
	if path == nil || len(path.Clauses) < 2 || !rulesOnly(path, len(path.Clauses)) {
		return walk, false
	}
	for _, clause := range path.Clauses {
		if len(clause.Tests) != 0 || !plainVariables(clause.Head.Terms) {
			return walk, false
		}
		head := clause.Head.Terms
		if !clause.Recursive {
			if len(clause.Joins) != 1 || !slices.Equal(clause.Joins[0].Terms, head) {
				return walk, false
			}
			source, ok := p.singleMapped(clause.Joins[0].Relation)
			if !ok || source.Columns[0].Tag != actor.Tag() ||
				source.Columns[1].Tag != resourceTag || language.PhysicalType(source.Columns[1].Physical) != physical {
				return walk, false
			}
			walk.Grants = append(walk.Grants, source)
			continue
		}
		if len(clause.Joins) != 2 {
			return walk, false
		}
		edge, self := clause.Joins[0], clause.Joins[1]
		if edge.Self {
			edge, self = self, edge
		}
		if !self.Self || len(edge.Terms) != 2 || len(self.Terms) != 2 ||
			!plainVariables(edge.Terms) || !plainVariables(self.Terms) ||
			edge.Terms[0] != head[1] || self.Terms[0] != head[0] || edge.Terms[1] != self.Terms[1] ||
			edge.Terms[1] == head[0] || edge.Terms[1] == head[1] {
			return walk, false
		}
		source, ok := p.singleMapped(edge.Relation)
		if !ok || source.Columns[0].Tag != resourceTag || source.Columns[1].Tag != resourceTag ||
			language.PhysicalType(source.Columns[0].Physical) != physical || language.PhysicalType(source.Columns[1].Physical) != physical {
			return walk, false
		}
		if walk.Edges.Table != "" {
			return walk, false
		}
		walk.Edges = source
	}
	return walk, len(walk.Grants) != 0 && walk.Edges.Table != ""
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
	definition := p.definitions[Relation{"allow", 3}]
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
