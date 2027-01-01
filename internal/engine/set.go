package engine

import (
	"maps"
	"reflect"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/values"
)

// SetDemands resolves logical variants before specializing known strings.
// Each state is registered before visiting its children, so recursion is
// determined by the resulting graph, including calls with different actions.
func (p *Plan) SetDemands(defs []*Definition, root Relation, input []Demand, runtime map[string]values.GroundTerm) ([]*Definition, error) {
	original := make(map[Relation]*Definition, len(defs))
	for i, def := range defs {
		view := *def
		view.Clauses = def.unfolded
		original[def.Relation] = &view
		defs[i] = &view
	}
	runtimeValues := runtime
	runtime = maps.Clone(runtime)
	if runtime == nil {
		runtime = map[string]values.GroundTerm{}
	}
	for name, typ := range p.runtimeTypes {
		if _, ok := runtime[name]; !ok {
			runtime[name] = values.Sample(typ)
		}
	}
	signatures := Signatures(defs, runtime)
	graph := &Plan{definitions: make(map[Relation]*Definition)}
	type state struct {
		id    Relation
		sig   Signature
		known []values.GroundTerm
	}
	states := make(map[Relation][]state)
	var declared []*Definition
	var visit func(Relation, Signature, []values.GroundTerm) Relation
	visit = func(id Relation, sig Signature, known []values.GroundTerm) Relation {
		// The moving endpoint belongs to the walk seed, not the demand key.
		if def := original[id]; def != nil && def.Recursive {
			for _, clause := range def.Clauses {
				for _, join := range clause.Joins {
					if join.Relation != id {
						continue
					}
					for i, t := range join.Terms {
						head, ok := clause.Head.Terms[i].(values.Variable)
						prior, variable := t.(values.Variable)
						if ok && variable && head.Name != prior.Name {
							known[i] = values.GroundTerm{}
						}
					}
				}
			}
		}
		for _, prior := range states[id] {
			if slices.Equal(sig, prior.sig) && slices.Equal(known, prior.known) {
				return prior.id
			}
		}
		key := id
		key.variant = len(states[id]) + 1
		states[id] = append(states[id], state{key, sig, known})
		view := &Definition{Relation: key, Logical: sig}
		declared = append(declared, view)
		graph.definitions[key] = view
		def := original[id]
		if def == nil {
			return key
		}
		for _, source := range def.Sources {
			if slicesEqualTags(sig, func(i int) string { return source.Columns[i].Tag }) {
				view.Sources = append(view.Sources, source)
			}
		}
		for _, context := range def.Context {
			if slicesEqualTags(sig, func(i int) string { return context.Terms[i].Tag }) {
				view.Context = append(view.Context, context)
			}
		}
		for _, fact := range def.Facts {
			if slicesEqualTags(sig, func(i int) string { return fact.Terms[i].Tag() }) {
				compatible := true
				for i, t := range known {
					if t.Kind() == "string" && t != fact.Terms[i] {
						compatible = false
					}
				}
				if compatible {
					view.Facts = append(view.Facts, fact)
				}
			}
		}
		for _, clause := range def.Clauses {
			bound := make(map[string]values.GroundTerm)
			compatible := true
			for i, term := range clause.Head.Terms {
				if known[i].Kind() != "string" {
					continue
				}
				switch t := term.(type) {
				case values.GroundTerm:
					compatible = compatible && t == known[i]
				case values.Variable:
					bound[t.Name] = known[i]
				}
			}
			if !compatible {
				continue
			}
			if id.Name == "allow" && root.Name == "authorize" && slices.ContainsFunc(def.Clauses, func(c Clause) bool {
				return slices.ContainsFunc(c.Joins, func(j Join) bool {
					return slices.ContainsFunc(j.Terms, func(t values.Term) bool {
						v, ok := t.(values.Runtime)
						if !ok {
							return false
						}
						_, found := runtimeValues[string(v)]
						return !found
					})
				})
			}) {
				for i, t := range clause.Head.Terms {
					if v, ok := t.(values.GroundTerm); ok && !input[i].accepts(v) {
						compatible = false
					}
				}
			}
			if id == root && slices.ContainsFunc(clause.Head.Terms, func(t values.Term) bool { _, ok := t.(values.Runtime); return ok }) {
				for i, t := range clause.Head.Terms {
					if v, ok := t.(values.Runtime); ok && runtime[string(v)].Tag() != input[i].Tag {
						compatible = false
					}
				}
			}
			if !compatible {
				continue
			}
			for _, alt := range typedAlternatives(clause, signatures, runtime) {
				if !slices.Equal(alt.head, sig) {
					continue
				}
				c := alt.clause
				for i, join := range c.Joins {
					c.Joins[i].Relation = visit(join.Relation, alt.types[i], knownStrings(join.Terms, bound))
				}
				c.Tests = nil
				for _, test := range alt.clause.Tests {
					if test.Goal.Comparison != "" {
						c.Tests = append(c.Tests, test)
						continue
					}
					before := len(c.Tests)
					for _, sig := range signatures[test.Relation] {
						if sig.Match(test.Goal.Atom.Terms, maps.Clone(alt.vars), runtime) {
							copy := test
							copy.Relation = visit(test.Relation, sig, knownStrings(test.Goal.Atom.Terms, bound))
							c.Tests = append(c.Tests, copy)
						}
					}
					// The synthetic authorize rule always has a deny operand,
					// even when its typed relation has no matching producers.
					if c.Index == -1 && len(c.Tests) == before {
						test.Relation = visit(test.Relation, sig, knownStrings(test.Goal.Atom.Terms, bound))
						c.Tests = append(c.Tests, test)
					}
				}
				if !slices.ContainsFunc(view.Clauses, func(other Clause) bool {
					return slices.Equal(other.Head.Terms, c.Head.Terms) && reflect.DeepEqual(other.Joins, c.Joins) && sameTests(other.Tests, c.Tests) && reflect.DeepEqual(other.Equalities, c.Equalities) && reflect.DeepEqual(other.LiteralFilters, c.LiteralFilters)
				}) {
					view.Clauses = append(view.Clauses, c)
				}
			}
		}
		return key
	}
	known := make([]values.GroundTerm, root.Arity)
	for i, arg := range input {
		if len(arg.Literals) == 1 && arg.Literals[0].Kind() == "string" && arg.Literals[0].Text() != "" {
			known[i] = arg.Literals[0]
		}
	}
	result := &Definition{Relation: root}
	for _, sig := range signatures[root] {
		if !slicesEqualTags(sig, func(i int) string { return input[i].Tag }) {
			continue
		}
		id := visit(root, sig, known)
		terms := make([]values.Term, root.Arity)
		for i := range terms {
			terms[i] = values.Variable{Name: string(rune('a' + i))}
		}
		result.Clauses = append(result.Clauses, Clause{Head: values.Atom{Name: root.Name, Terms: terms}, Joins: []Join{{Relation: id, Terms: terms}}})
	}
	if len(result.Clauses) == 1 {
		id := result.Clauses[0].Joins[0].Relation
		result = graph.definitions[id]
		result.Relation = root
		delete(graph.definitions, id)
		for _, def := range declared {
			for target := range def.inputs() {
				if *target == id {
					*target = root
				}
			}
		}
	} else {
		declared = append(declared, result)
	}
	graph.definitions[root] = result
	for _, group := range orderedComponents(declared, graph.definitions, true, true) {
		if err := graph.addComponent(group); err != nil {
			return nil, err
		}
	}
	return graph.order, nil
}

// knownStrings propagates action and role literals into a child call.
func knownStrings(terms []values.Term, bound map[string]values.GroundTerm) []values.GroundTerm {
	args := make([]values.GroundTerm, len(terms))
	for i, term := range terms {
		switch t := term.(type) {
		case values.GroundTerm:
			if t.Kind() == "string" && t.Text() != "" {
				args[i] = t
			}
		case values.Variable:
			args[i] = bound[t.Name]
		}
	}
	return args
}

func slicesEqualTags(sig Signature, tag func(int) string) bool {
	for i, t := range sig {
		if other := concreteTag(tag(i)); t != "" && other != "" && other != t {
			return false
		}
	}
	return true
}

type alternative struct {
	clause Clause
	vars   map[string]string
	types  []Signature
	head   Signature
}

// typedAlternatives carries each join's signature through shared variables.
func typedAlternatives(c Clause, signatures map[Relation][]Signature, runtime map[string]values.GroundTerm) []alternative {
	c.Recursive = false
	c.cloneCalls()
	initial := alternative{clause: c, vars: map[string]string{}}
	for _, term := range c.Head.Terms {
		if v, ok := term.(values.Variable); ok {
			initial.vars[v.Name] = logicalTag(v, nil, runtime)
		}
	}
	arms := []alternative{initial}
	for _, j := range c.Joins {
		var next []alternative
		for _, arm := range arms {
			for _, sig := range signatures[j.Relation] {
				item := arm
				item.vars = maps.Clone(arm.vars)
				if !sig.Match(j.Terms, item.vars, runtime) {
					continue
				}
				item.types = append(slices.Clone(arm.types), sig)
				next = append(next, item)
			}
		}
		arms = next
	}
	for i := range arms {
		arm := &arms[i]
		arm.clause.cloneCalls()
		for _, a := range c.Equalities {
			arm.vars[a.Name] = logicalTag(a.Term, arm.vars, runtime)
		}
		arm.head = make(Signature, len(c.Head.Terms))
		for j, t := range c.Head.Terms {
			arm.head[j] = logicalTag(t, arm.vars, runtime)
		}
	}
	return arms
}

// Anonymous arguments have distinct parser IDs but no shared binding.
func sameTests(a, b []Test) bool {
	return slices.EqualFunc(a, b, func(x, y Test) bool {
		if x.Relation != y.Relation || x.Goal.Negated != y.Goal.Negated || x.Goal.Comparison != y.Goal.Comparison || x.Goal.Left != y.Goal.Left || x.Goal.Right != y.Goal.Right {
			return false
		}
		return slices.EqualFunc(x.Goal.Atom.Terms, y.Goal.Atom.Terms, func(t, u values.Term) bool {
			v, ok := t.(values.Variable)
			w, other := u.(values.Variable)
			return t == u || ok && other && strings.HasPrefix(v.Name, "#") && strings.HasPrefix(w.Name, "#") && v.Type == w.Type
		})
	})
}
