package pg

import (
	"fmt"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// mappedReachability moves a bound membership check to a resource-first walk.
// It is eligible only when both query inputs and every mapped edge and grant
// column have the types needed to compare native text values directly.
func (r *renderer) mappedReachability(definitions []*engine.Definition, root engine.Relation) (string, bool) {
	if r.request.Fragment || len(r.request.Context) != 0 {
		return "", false
	}
	if r.request.Mode == Bindings {
		return r.mappedCollection(definitions, root)
	}
	if r.request.Mode != Check {
		return "", false
	}
	var target engine.Relation
	var denial *walkDenial
	var actorPos, nodePos int
	switch root.Arity {
	case 2:
		definition, positions := followForwarding(definitions, root)
		if definition == nil || !definition.Recursive {
			return "", false
		}
		target = definition.Relation
		actorPos, nodePos = slices.Index(positions, 0), slices.Index(positions, 1)
	case 3:
		action, bound := r.request.Query.Terms[1].(values.GroundTerm)
		if !bound || action.Kind() != "string" {
			return "", false
		}
		target, denial = authorizationWalk(definitions, root)
		if denial == nil || denial.allowAction != action {
			return "", false
		}
		actorPos, nodePos = 0, 2
	default:
		return "", false
	}
	actor, actorBound := r.request.Query.Terms[actorPos].(values.GroundTerm)
	node, nodeBound := r.request.Query.Terms[nodePos].(values.GroundTerm)
	if !actorBound || !nodeBound {
		return "", false
	}
	if denial != nil && (denial.source.Columns[0].Tag != actor.Tag() || denial.source.Columns[1].Tag != node.Tag()) {
		return "", false
	}
	descriptor, eligible := r.plan.MappedTextReachability(target, actor, node)
	if !eligible {
		return "", false
	}

	column := func(mapping language.Source, index int) string {
		return "s." + Quote(mapping.Columns[index].Name)
	}
	walk := allocateName(r.plan.MappedNames(), "verdict_walk")
	bounds := make([]string, root.Arity)
	for i, term := range r.request.Query.Terms {
		bounds[i] = r.queryGround(i, term.(values.GroundTerm)).value
	}
	edges := descriptor.Edges
	steps := fmt.Sprintf("SELECT %s::text COLLATE \"C\" FROM %s AS path JOIN %s AS s ON %s COLLATE \"C\" = path.node WHERE %s IS NOT NULL",
		column(edges, 1), walk, RelationName(edges.Schema, edges.Table), column(edges, 0), column(edges, 1))
	var matches []string
	for _, grant := range descriptor.Grants {
		matches = append(matches, fmt.Sprintf("EXISTS (SELECT 1 FROM %s AS s WHERE %s COLLATE \"C\" = %s AND %s COLLATE \"C\" = path.node)",
			RelationName(grant.Schema, grant.Table), column(grant, 0), bounds[actorPos], column(grant, 1)))
	}
	seed := "SELECT " + bounds[nodePos] + ` COLLATE "C"`
	predicate := strings.Join(matches, " OR ")
	if denial != nil {
		actionMatch := func(value values.GroundTerm) string {
			return bounds[1] + ` COLLATE "C" = ` + r.groundValue(value, "program")
		}
		seed += " WHERE " + actionMatch(denial.allowAction)
		predicate = fmt.Sprintf("(%s) AND NOT EXISTS (SELECT 1 FROM %s AS s WHERE %s AND %s COLLATE \"C\" = %s AND %s COLLATE \"C\" = %s)",
			predicate, RelationName(denial.source.Schema, denial.source.Table), actionMatch(denial.denyAction),
			column(denial.source, 0), bounds[actorPos], column(denial.source, 1), bounds[nodePos])
	}
	return fmt.Sprintf("WITH RECURSIVE %s(node) AS (%s UNION %s) SELECT EXISTS (SELECT 1 FROM %s AS path WHERE %s) AS result",
		walk, seed, steps, walk, predicate), true
}

type walkDenial struct {
	source      language.Source
	allowAction values.GroundTerm
	denyAction  values.GroundTerm
}

// authorizationWalk recognizes the generated deny-overrides shape and one
// guarded mapped route on each side. The deny probe keeps the original node.
func authorizationWalk(definitions []*engine.Definition, root engine.Relation) (engine.Relation, *walkDenial) {
	if root.Name != "authorize" {
		return engine.Relation{}, nil
	}
	byRelation := make(map[engine.Relation]*engine.Definition, len(definitions))
	for _, definition := range definitions {
		byRelation[definition.Relation] = definition
	}
	rule, ok := singleWalkRule(byRelation[root])
	if !ok || len(rule.Body) != 2 {
		return engine.Relation{}, nil
	}
	// Both calls must use the same complete tuple so denial does not observe
	// a resource produced only by the traversal.
	var checked = map[string]bool{}
	for _, term := range rule.Head.Terms {
		variable, ok := term.(values.Variable)
		if !ok || variable.Type != "" || checked[variable.Name] {
			return engine.Relation{}, nil
		}
		checked[variable.Name] = true
	}
	allow, deny := rule.Body[0], rule.Body[1]
	if allow.Negated || !deny.Negated || allow.Comparison != "" || deny.Comparison != "" ||
		allow.Atom.Name != "allow" || deny.Atom.Name != "deny" ||
		!slices.Equal(allow.Atom.Terms, rule.Head.Terms) || !slices.Equal(deny.Atom.Terms, rule.Head.Terms) {
		return engine.Relation{}, nil
	}
	target, allowAction, ok := forwardedWalkAction(byRelation[engine.Of(allow.Atom)])
	if !ok {
		return engine.Relation{}, nil
	}
	blocked, denyAction, ok := forwardedWalkAction(byRelation[engine.Of(deny.Atom)])
	if !ok {
		return engine.Relation{}, nil
	}
	relation := byRelation[blocked]
	if relation == nil || relation.Recursive || len(relation.Sources) != 1 ||
		len(relation.Facts)+len(relation.Context)+len(relation.Rules) != 0 {
		return engine.Relation{}, nil
	}
	source := relation.Sources[0]
	if source.Where != nil {
		return engine.Relation{}, nil
	}
	for _, column := range source.Columns {
		if language.PhysicalType(column.Physical) != "text" || column.Literal != nil {
			return engine.Relation{}, nil
		}
	}
	return target, &walkDenial{source, allowAction, denyAction}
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
