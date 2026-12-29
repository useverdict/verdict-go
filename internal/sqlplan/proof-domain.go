package sqlplan

import (
	"fmt"
	"slices"
	"strings"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// proofDomain restricts witness construction to the ancestors of one requested
// resource. The domain itself contains typed nodes only, so distinct evidence
// paths cannot enlarge its recursive state.
type proofDomain struct {
	syntax   ScalarSyntax
	walk     engine.GrantWalk
	nodes    string
	admitted string
	actor    string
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

func (r *planner) prepareProofDomain(definitions []*engine.Definition, root engine.Relation, reserved map[string]bool) []string {
	graph, ok := r.describeProofDomain(definitions, root)
	if !ok {
		return nil
	}
	walk, actor, node := graph.walk, graph.actor, graph.node
	nodePosition := graph.nodePosition
	domain := proofDomain{
		syntax:   r.profile.ScalarSyntax,
		walk:     walk,
		nodes:    allocateName(reserved, "verdict_proof_nodes"),
		admitted: allocateName(reserved, "verdict_proof_admitted"),
		actor:    r.queryGround(0, actor).value,
	}
	r.proofDomain = &domain
	start := r.queryGround(nodePosition, node).value
	filter := ""
	if root.Arity == 3 {
		requested := r.queryGround(1, graph.requestedAction).value
		filter = ` WHERE ` + r.profile.collate(requested) + " = " + r.groundValue(graph.action, "program")
	}
	edge := walk.Edges
	parent := "e." + Quote(edge.Columns[1].Name)
	child := "e." + Quote(edge.Columns[0].Name)
	walkSQL := fmt.Sprintf("%s(node) AS (SELECT %s%s UNION SELECT %s FROM %s AS w JOIN %s AS e ON %s = w.node WHERE %s IS NOT NULL)",
		domain.nodes, r.profile.collate(start), filter, r.profile.collate(r.profile.Cast(parent, "text")), domain.nodes, RelationName(edge.Schema, edge.Table), r.profile.collate(child), parent)
	grants := make([]string, 0, len(walk.Grants))
	for _, grant := range walk.Grants {
		actor := r.profile.collate("g." + Quote(grant.Columns[0].Name))
		node := r.profile.collate("g." + Quote(grant.Columns[1].Name))
		grants = append(grants, fmt.Sprintf("EXISTS (SELECT 1 FROM %s AS g WHERE %s = %s AND %s = w.node)",
			RelationName(grant.Schema, grant.Table), actor, domain.actor, node))
	}
	return []string{walkSQL, fmt.Sprintf("%s AS (SELECT 1 FROM %s AS w WHERE %s LIMIT 1)", domain.admitted, domain.nodes, strings.Join(grants, " OR "))}
}

// sourceTests preserves the original evidence rows while excluding tuples that
// cannot support the admitted root. It is used only for the verified walk's
// stored edges and grants.
func (d *proofDomain) sourceTests(source language.Source) []string {
	inDomain := func(column language.Column) string {
		return fmt.Sprintf(`%s IN (SELECT node FROM %s)`, d.syntax.collate(Quote(column.Name)), d.nodes)
	}
	admitted := "EXISTS (SELECT 1 FROM " + d.admitted + ")"
	if source.Predicate == d.walk.Edges.Predicate && len(source.Columns) == 2 {
		return []string{admitted, inDomain(source.Columns[0]), inDomain(source.Columns[1])}
	}
	for _, grant := range d.walk.Grants {
		if source.Predicate == grant.Predicate && len(source.Columns) == 2 {
			return []string{admitted, d.syntax.collate(Quote(source.Columns[0].Name)) + " = " + d.actor, inDomain(source.Columns[1])}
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
