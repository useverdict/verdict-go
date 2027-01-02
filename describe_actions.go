package verdict

import (
	"maps"
	"slices"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type actionPosition struct {
	relation engine.Relation
	column   int
}

type actionDomain struct {
	open   bool
	values map[string]bool
}

func (domain actionDomain) intersect(other actionDomain) actionDomain {
	if domain.open {
		return other
	}
	if other.open {
		return domain
	}
	result := actionDomain{values: map[string]bool{}}
	for value := range domain.values {
		if other.values[value] {
			result.values[value] = true
		}
	}
	return result
}

func literalDomain(term values.Term) actionDomain {
	if literal, ok := term.(values.GroundTerm); ok && literal.Kind() == "string" {
		return actionDomain{values: map[string]bool{literal.Text(): true}}
	}
	return actionDomain{open: true}
}

// describeActions keeps the action domain of each allow rule paired with its
// own actor and resource signatures, including overloaded input predicates.
func (d *Description) describeActions(program language.Program, defs []*engine.Definition, runtime map[string]values.GroundTerm) {
	actions := map[string]bool{}
	groups := map[string]*AuthorizationDescription{}
	record := func(name string, action values.Term, domain actionDomain, sig engine.Signature) {
		if literal, ok := action.(values.GroundTerm); ok && literal.Kind() == "string" {
			actions[literal.Text()] = true
		}
		if name != "allow" || !domain.open && len(domain.values) == 0 {
			return
		}
		actor, resource := publicType(sig[0]), publicType(sig[2])
		id := actor + "/" + resource
		if groups[id] == nil {
			groups[id] = &AuthorizationDescription{ActorType: actor, ResourceType: resource, Actions: []string{}}
		}
		group := groups[id]
		group.OpenAction = group.OpenAction || domain.open
		group.Actions = append(group.Actions, slices.Sorted(maps.Keys(domain.values))...)
	}
	for _, fact := range program.Facts {
		if len(fact.Terms) != 3 || fact.Name != "allow" && fact.Name != "deny" {
			continue
		}
		record(fact.Name, fact.Terms[1], literalDomain(fact.Terms[1]), engine.Signature{fact.Terms[0].Tag(), fact.Terms[1].Tag(), fact.Terms[2].Tag()})
	}
	domains := actionDomains(program)
	for _, def := range defs {
		if def.Arity != 3 || def.Name != "allow" && def.Name != "deny" {
			continue
		}
		for _, rule := range def.Rules {
			action := rule.Head.Terms[1]
			domain := ruleDomain(rule, action, domains)
			// Restrict the producer to the current rule while retaining its dependencies.
			producer := &engine.Definition{Relation: def.Relation}
			for _, clause := range def.Clauses {
				if clause.Index == rule.Index && slices.Equal(clause.Head.Terms, rule.Head.Terms) {
					producer.Clauses = append(producer.Clauses, clause)
				}
			}
			inputs := append(slices.DeleteFunc(slices.Clone(defs), func(other *engine.Definition) bool { return other == def }), producer)
			for _, sig := range engine.Signatures(inputs, runtime)[def.Relation] {
				record(def.Name, action, domain, sig)
			}
		}
	}
	d.Actions = append([]string{}, slices.Sorted(maps.Keys(actions))...)
	for _, id := range slices.Sorted(maps.Keys(groups)) {
		group := groups[id]
		slices.Sort(group.Actions)
		group.Actions = slices.Compact(group.Actions)
		d.Authorizations = append(d.Authorizations, *group)
	}
}

// actionDomains propagates finite string values through recursive helpers.
func actionDomains(program language.Program) map[actionPosition]actionDomain {
	domains := map[actionPosition]actionDomain{}
	for _, decl := range program.Declarations {
		for i, term := range decl.Terms {
			if term.Tag == "string" || term.Tag == "" {
				domains[actionPosition{engine.Relation{Name: decl.Predicate, Arity: len(decl.Terms)}, i}] = actionDomain{open: true}
			}
		}
	}
	add := func(pos actionPosition, next actionDomain) bool {
		prior := domains[pos]
		if prior.open {
			return false
		}
		if prior.values == nil {
			prior.values = map[string]bool{}
		}
		count := len(prior.values)
		maps.Copy(prior.values, next.values)
		prior.open = next.open
		domains[pos] = prior
		return prior.open || len(prior.values) != count
	}
	for _, fact := range program.Facts {
		for i, term := range fact.Terms {
			if term.Kind() == "string" {
				add(actionPosition{engine.Relation{Name: fact.Name, Arity: len(fact.Terms)}, i}, literalDomain(term))
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, rule := range program.Rules {
			for i, term := range rule.Head.Terms {
				if add(actionPosition{engine.Of(rule.Head), i}, ruleDomain(rule, term, domains)) {
					changed = true
				}
			}
		}
	}
	return domains
}

// ruleDomain intersects positive inputs and literal equalities across aliases.
func ruleDomain(rule language.Rule, term values.Term, domains map[actionPosition]actionDomain) actionDomain {
	variable, ok := term.(values.Variable)
	if !ok {
		return literalDomain(term)
	}
	aliases := map[string]bool{variable.Name: true}
	for changed := true; changed; {
		changed = false
		for _, goal := range rule.Body {
			if goal.Comparison != "=" || goal.Negated {
				continue
			}
			left, l := goal.Left.(values.Variable)
			right, r := goal.Right.(values.Variable)
			if l && r && aliases[left.Name] != aliases[right.Name] {
				aliases[left.Name] = true
				aliases[right.Name] = true
				changed = true
			}
		}
	}
	result := actionDomain{open: true}
	for _, goal := range rule.Body {
		if goal.Negated {
			continue
		}
		for i, arg := range goal.Atom.Terms {
			if v, ok := arg.(values.Variable); ok && aliases[v.Name] {
				result = result.intersect(domains[actionPosition{engine.Of(goal.Atom), i}])
			}
		}
		if goal.Comparison == "=" {
			for _, pair := range [][2]values.Term{{goal.Left, goal.Right}, {goal.Right, goal.Left}} {
				if v, ok := pair[0].(values.Variable); ok && aliases[v.Name] {
					result = result.intersect(literalDomain(pair[1]))
				}
			}
		}
		if v, ok := goal.Left.(values.Variable); ok && aliases[v.Name] && len(goal.Literals) > 0 {
			choices := actionDomain{values: map[string]bool{}}
			for _, lit := range goal.Literals {
				choices.values[lit.Text()] = true
			}
			result = result.intersect(choices)
		}
	}
	return result
}
