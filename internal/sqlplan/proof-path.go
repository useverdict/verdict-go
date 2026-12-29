package sqlplan

import (
	"encoding/json"
	"fmt"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// ProofPath is immutable source metadata for the compact mapped proof wire.
type ProofPath struct {
	edge       string
	recursive  engine.Clause
	terminals  map[string]engine.Clause
	forwarding *engine.Clause
}

// ProofPathStep is an original source fact or rule in postorder.
type ProofPathStep struct {
	Fact      values.Fact
	RuleIndex int
	Supports  int
	Bindings  map[string]values.GroundTerm
}

// mappedProofPath renders a typed ancestor admission and ranked finite path.
func (r *planner) mappedProofPath(definitions []*engine.Definition, root engine.Relation) (string, bool) {
	graph, ok := r.describeProofDomain(definitions, root)
	if !ok {
		return "", false
	}
	path := ProofPath{edge: graph.walk.Edges.Predicate, terminals: make(map[string]engine.Clause)}
	if graph.wrapper != nil {
		if len(graph.wrapper.Clauses) != 1 {
			return "", false
		}
		path.forwarding = &graph.wrapper.Clauses[0]
	}
	for _, definition := range definitions {
		if definition.Relation != graph.walk.Path {
			continue
		}
		for _, clause := range definition.Clauses {
			if clause.Recursive {
				path.recursive = clause
				continue
			}
			predicate := clause.Joins[0].Relation.Name
			if _, exists := path.terminals[predicate]; exists {
				return "", false
			}
			path.terminals[predicate] = clause
		}
	}
	if len(path.recursive.Joins) != 2 || len(path.terminals) != len(graph.walk.Grants) {
		return "", false
	}

	actor := r.queryGround(0, graph.actor).value
	node := r.queryGround(graph.nodePosition, graph.node).value
	guard := ""
	if graph.wrapper != nil {
		action := r.queryGround(1, graph.requestedAction).value
		guard = " WHERE " + r.profile.collate(action) + " = " + r.groundValue(graph.action, "program")
	}
	names := r.plan.MappedNames()
	nodes := allocateName(names, "verdict_proof_nodes")
	grants := allocateName(names, "verdict_proof_grants")
	admitted := allocateName(names, "verdict_proof_admitted")
	distances := allocateName(names, "verdict_proof_distances")
	ranks := allocateName(names, "verdict_proof_ranks")
	recovery := allocateName(names, "verdict_proof_path")
	table := func(source language.Source) string { return RelationName(source.Schema, source.Table) }
	column := func(source language.Source, i int) string {
		return r.profile.collate("s." + Quote(source.Columns[i].Name))
	}
	projected := func(source language.Source, i int) string {
		return r.profile.collate(r.profile.Cast("s."+Quote(source.Columns[i].Name), "text"))
	}
	edge := graph.walk.Edges
	child, parent := column(edge, 0), column(edge, 1)
	childText, parentText := projected(edge, 0), projected(edge, 1)
	var grantRows []string
	for _, grant := range graph.walk.Grants {
		resource := column(grant, 1)
		grantRows = append(grantRows, fmt.Sprintf("SELECT %s, %s FROM %s AS s WHERE %s = %s AND %s IN (SELECT node FROM %s)",
			projected(grant, 1), r.literal(grant.Predicate), table(grant), column(grant, 0), actor, resource, nodes))
	}
	r.output.ProofPath = &path
	return r.profile.PathQuery(PathQuery{
		Nodes: nodes, Grants: grants, Admitted: admitted, Distances: distances, Ranks: ranks, Recovery: recovery,
		Node: node, Guard: guard, Edge: table(edge), Child: child, Parent: parent, ChildText: childText, ParentText: parentText,
		GrantRows: grantRows,
	}), true
}

// Decode reconstructs original source evidence from one admitted path.
func (p *ProofPath) Decode(witness string, request Request) ([]ProofPathStep, error) {
	var payload []json.RawMessage
	if err := json.Unmarshal([]byte(witness), &payload); err != nil || len(payload) != 2 {
		return nil, fmt.Errorf("invalid mapped proof path")
	}
	var route string
	var nodes []*string
	if json.Unmarshal(payload[0], &route) != nil || json.Unmarshal(payload[1], &nodes) != nil || len(nodes) == 0 {
		return nil, fmt.Errorf("invalid mapped proof path")
	}
	terminal, ok := p.terminals[route]
	actor := request.Query.Terms[0].(values.GroundTerm)
	resource := request.Query.Terms[len(request.Query.Terms)-1].(values.GroundTerm)
	if !ok || nodes[0] == nil || *nodes[0] != resource.Text() {
		return nil, fmt.Errorf("invalid mapped proof route")
	}
	seen := make(map[string]bool, len(nodes))
	path := make([]values.GroundTerm, len(nodes))
	for i, raw := range nodes {
		if raw == nil {
			return nil, fmt.Errorf("invalid mapped proof node")
		}
		node := *raw
		if seen[node] {
			return nil, fmt.Errorf("cyclic mapped proof path")
		}
		term, err := values.Decode(resource.Tag(), node)
		if err != nil {
			return nil, err
		}
		seen[node], path[i] = true, term
	}
	edgeFirst := !p.recursive.Joins[0].Self
	edgeStep := func(i int) ProofPathStep {
		return pathFact(p.edge, path[i], path[i+1])
	}
	steps := make([]ProofPathStep, 0, len(path)*2+1)
	if edgeFirst {
		for i := 0; i+1 < len(path); i++ {
			steps = append(steps, edgeStep(i))
		}
	}
	end := path[len(path)-1]
	steps = append(steps, pathFact(route, actor, end), pathRule(terminal, []values.GroundTerm{actor, end}, "", values.GroundTerm{}))
	edgeJoin := p.recursive.Joins[0]
	if !edgeFirst {
		edgeJoin = p.recursive.Joins[1]
	}
	parent := edgeJoin.Terms[1].(values.Variable).Name
	for i := len(path) - 2; i >= 0; i-- {
		if !edgeFirst {
			steps = append(steps, edgeStep(i))
		}
		steps = append(steps, pathRule(p.recursive, []values.GroundTerm{actor, path[i]}, parent, path[i+1]))
	}
	if p.forwarding != nil {
		action := request.Query.Terms[1].(values.GroundTerm)
		steps = append(steps, pathRule(*p.forwarding, []values.GroundTerm{actor, action, resource}, "", values.GroundTerm{}))
	}
	return steps, nil
}

func pathFact(name string, terms ...values.GroundTerm) ProofPathStep {
	return ProofPathStep{Fact: values.Fact{Name: name, Terms: terms}, RuleIndex: -1}
}

func pathRule(clause engine.Clause, terms []values.GroundTerm, parent string, parentValue values.GroundTerm) ProofPathStep {
	bindings := make(map[string]values.GroundTerm)
	for i, term := range clause.Head.Terms {
		if variable, ok := term.(values.Variable); ok {
			bindings[variable.Name] = terms[i]
		}
	}
	if parent != "" {
		bindings[parent] = parentValue
	}
	return ProofPathStep{Fact: values.Fact{Name: clause.Head.Name, Terms: terms}, RuleIndex: clause.Index, Supports: len(clause.Joins), Bindings: bindings}
}
