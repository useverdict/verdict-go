package sqlplan

import (
	"slices"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// proofDomain restricts witness construction to the ancestors of one requested
// resource. The domain itself contains typed nodes only, so distinct evidence
// paths cannot enlarge its recursive state.
type proofDomain struct {
	syntax   DialectProfile
	walk     engine.GrantWalk
	nodes    string
	admitted string
	actor    Expr
}

type mappedProofGraph struct {
	walk                    engine.GrantWalk
	actor, node             values.GroundTerm
	action, requestedAction values.GroundTerm
	nodePosition            int
	wrapper                 *engine.Definition
}

func (r *planner) describeProofDomain(definitions []*engine.Definition, root engine.Relation) (mappedProofGraph, bool) {
	if !r.proof || r.request.Fragment || len(r.request.Context) != 0 || len(r.request.Candidates) != 0 {
		return mappedProofGraph{}, false
	}
	path, nodePosition := root, 1
	var action values.GroundTerm
	var wrapper *engine.Definition
	if root.Arity == 3 {
		var ruleFound bool
		for _, definition := range definitions {
			if definition.Relation == root {
				path, action, ruleFound = forwardedWalkAction(definition)
				wrapper = definition
				break
			}
		}
		if !ruleFound {
			return mappedProofGraph{}, false
		}
		nodePosition = 2
	} else if root.Arity != 2 {
		return mappedProofGraph{}, false
	}
	actor, actorBound := r.request.Query.Terms[0].(values.GroundTerm)
	node, nodeBound := r.request.Query.Terms[nodePosition].(values.GroundTerm)
	if !actorBound || !nodeBound {
		return mappedProofGraph{}, false
	}
	walk, eligible := r.plan.MappedTextReachability(path, actor, node)
	if !eligible {
		return mappedProofGraph{}, false
	}
	for _, grant := range walk.Grants {
		if grant.Predicate == walk.Edges.Predicate {
			return mappedProofGraph{}, false
		}
	}
	var requestedAction values.GroundTerm
	if root.Arity == 3 {
		var bound bool
		requestedAction, bound = r.request.Query.Terms[1].(values.GroundTerm)
		if !bound || requestedAction.Tag() != action.Tag() {
			return mappedProofGraph{}, false
		}
	}
	return mappedProofGraph{walk, actor, node, action, requestedAction, nodePosition, wrapper}, true
}

func (r *planner) prepareProofDomain(definitions []*engine.Definition, root engine.Relation, reserved map[string]bool) []CTE {
	graph, ok := r.describeProofDomain(definitions, root)
	if !ok {
		return nil
	}
	walk, actor, node := graph.walk, graph.actor, graph.node
	nodePosition := graph.nodePosition
	domain := proofDomain{
		syntax:   r.profile,
		walk:     walk,
		nodes:    allocateName(reserved, "verdict_proof_nodes"),
		admitted: allocateName(reserved, "verdict_proof_admitted"),
		actor:    r.queryGround(0, actor).value,
	}
	r.proofDomain = &domain
	start := r.queryGround(nodePosition, node).value
	var filters []Expr
	if root.Arity == 3 {
		requested := r.queryGround(1, graph.requestedAction).value
		filters = append(filters, eq(r.profile.collate(requested), r.groundValue(graph.action, "program")))
	}
	edge := walk.Edges
	parent := mapped("e", edge.Columns[1].Name)
	child := mapped("e", edge.Columns[0].Name)
	seed := scan([]Expr{r.profile.collate(start)}, Expr{}, filters...)
	step := selectBlock([]Expr{r.profile.collate(r.profile.Cast(parent, "text"))}, []Join{{Source: table(domain.nodes, "w")}, {Source: relationSource(edge, "e"), On: []Expr{eq(r.profile.collate(child), col("w", "node"))}}}, []Expr{op(NotNull, parent)})
	var grants []Expr
	for _, grant := range walk.Grants {
		actor := r.profile.collate(mapped("g", grant.Columns[0].Name))
		node := r.profile.collate(mapped("g", grant.Columns[1].Name))
		grants = append(grants, op(Exists, probe(relationSource(grant, "g"), eq(actor, domain.actor), eq(node, col("w", "node")))))
	}
	admitted := probe(table(domain.nodes, "w"), op(Or, grants...))
	admitted.Data.Block.Limit = 1
	return []CTE{{Name: domain.nodes, Columns: []string{"node"}, Body: compound(false, seed, step), Compact: true}, {Name: domain.admitted, Body: admitted, Compact: true}}
}

func (d *proofDomain) sourceTests(source language.Source) []Expr {
	inDomain := func(column language.Column) Expr {
		return op(In, d.syntax.collate(mapped("", column.Name)), scan([]Expr{col("", "node")}, table(d.nodes, "")))
	}
	admitted := op(Exists, probe(table(d.admitted, "")))
	if source.Predicate == d.walk.Edges.Predicate && len(source.Columns) == 2 {
		return []Expr{admitted, inDomain(source.Columns[0]), inDomain(source.Columns[1])}
	}
	for _, grant := range d.walk.Grants {
		if source.Predicate == grant.Predicate && len(source.Columns) == 2 {
			return []Expr{admitted, eq(d.syntax.collate(mapped("", source.Columns[0].Name)), d.actor), inDomain(source.Columns[1])}
		}
	}
	return nil
}

// singleWalkRule rejects alternative facts and sources that a native walk
// could otherwise drop.
func singleWalkRule(definition *engine.Definition) (language.Rule, bool) {
	if definition == nil || definition.Recursive || len(definition.Rules) != 1 ||
		len(definition.Sources)+len(definition.Facts)+len(definition.Context) != 0 {
		return language.Rule{}, false
	}
	return definition.Rules[0], true
}

// forwardedWalkAction keeps every actor and resource position and records the
// bound action guard as an independent SQL parameter.
func forwardedWalkAction(definition *engine.Definition) (engine.Relation, values.GroundTerm, bool) {
	rule, ok := singleWalkRule(definition)
	if !ok || len(rule.Head.Terms) != 3 || len(rule.Body) != 1 {
		return engine.Relation{}, values.GroundTerm{}, false
	}
	goal := rule.Body[0]
	actor, actorVariable := rule.Head.Terms[0].(values.Variable)
	node, nodeVariable := rule.Head.Terms[2].(values.Variable)
	action, literal := rule.Head.Terms[1].(values.GroundTerm)
	if goal.Negated || goal.Comparison != "" || !actorVariable || !nodeVariable ||
		actor.Type != "" || node.Type != "" || actor.Name == node.Name ||
		!literal || action.Kind() != "string" ||
		!slices.Equal(goal.Atom.Terms, []values.Term{actor, node}) {
		return engine.Relation{}, values.GroundTerm{}, false
	}
	return engine.Of(goal.Atom), action, true
}
