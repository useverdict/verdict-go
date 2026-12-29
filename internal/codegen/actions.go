package codegen

import (
	"maps"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type actionSet struct {
	Literals map[string]bool
	Open     bool
}

type actionPosition struct {
	Relation engine.Relation
	Column   int
}

func literalAction(term values.GroundTerm) actionSet {
	if term.Tag() != "string" {
		return actionSet{}
	}
	return actionSet{Literals: map[string]bool{term.Text(): true}}
}

func mappedAction(term *values.GroundTerm) actionSet {
	if term != nil {
		return literalAction(*term)
	}
	return actionSet{Open: true}
}

// actionDomain follows positive predicates and equalities that constrain an action.
func (b *builder) actionDomain(term values.Term, rules []language.Rule, index int, seen map[actionPosition]bool) actionSet {
	if literal, ok := term.(values.GroundTerm); ok {
		return literalAction(literal)
	}
	variable, ok := term.(values.Variable)
	if !ok {
		return actionSet{Open: true}
	}
	var combined actionSet
	combined.Literals = make(map[string]bool)
	matched := false
	for _, rule := range rules {
		if rule.Index != index {
			continue
		}
		matched = true
		domain := actionSet{Open: true}
		for _, goal := range rule.Body {
			if goal.Negated {
				continue
			}
			if len(goal.Literals) != 0 {
				if v, ok := goal.Left.(values.Variable); ok && v.Name == variable.Name {
					allowed := actionSet{Literals: make(map[string]bool)}
					for _, literal := range goal.Literals {
						if literal.Tag() == "string" {
							allowed.Literals[literal.Text()] = true
						}
					}
					domain = intersectActions(domain, allowed)
				}
				continue
			}
			if goal.Comparison != "" {
				if goal.Comparison == "=" {
					for _, terms := range [][2]values.Term{{goal.Left, goal.Right}, {goal.Right, goal.Left}} {
						if v, ok := terms[0].(values.Variable); ok && v.Name == variable.Name {
							if literal, ok := terms[1].(values.GroundTerm); ok {
								domain = intersectActions(domain, literalAction(literal))
							}
						}
					}
				}
				continue
			}
			for i, argument := range goal.Atom.Terms {
				if v, ok := argument.(values.Variable); ok && v.Name == variable.Name {
					domain = intersectActions(domain, b.relationActions(actionPosition{engine.Of(goal.Atom), i}, seen))
				}
			}
		}
		maps.Copy(combined.Literals, domain.Literals)
		combined.Open = combined.Open || domain.Open
	}
	if !matched {
		combined.Open = true
	}
	return combined
}

func intersectActions(a, b actionSet) actionSet {
	if a.Open {
		return b
	}
	if b.Open {
		return a
	}
	result := actionSet{Literals: make(map[string]bool)}
	for action := range a.Literals {
		if b.Literals[action] {
			result.Literals[action] = true
		}
	}
	return result
}

func (b *builder) relationActions(pos actionPosition, seen map[actionPosition]bool) actionSet {
	if seen[pos] {
		return actionSet{Open: true}
	}
	seen[pos] = true
	defer delete(seen, pos)
	result := actionSet{Literals: make(map[string]bool)}
	add := func(domain actionSet) {
		maps.Copy(result.Literals, domain.Literals)
		result.Open = result.Open || domain.Open
	}
	for _, def := range b.plan.Reachable(pos.Relation) {
		if def.Relation != pos.Relation {
			continue
		}
		for _, rule := range def.Rules {
			add(b.actionDomain(rule.Head.Terms[pos.Column], []language.Rule{rule}, rule.Index, seen))
		}
		for _, fact := range def.Facts {
			add(literalAction(fact.Terms[pos.Column]))
		}
		for _, source := range def.Sources {
			add(mappedAction(source.Columns[pos.Column].Literal))
		}
		for _, signature := range def.Context {
			add(mappedAction(signature.Terms[pos.Column].Literal))
		}
		return result
	}
	return actionSet{Open: true}
}

func (b *builder) authorizationDomain(tag string, selected []string, allOnlyAllow bool) (map[string]bool, bool, map[string]bool) {
	finite, actors := map[string]bool{}, map[string]bool{}
	open := false
	for _, predicate := range []string{"allow", "deny"} {
		id := engine.Relation{Name: predicate, Arity: 3}
		for _, def := range b.plan.Reachable(id) {
			if def.Relation != id {
				continue
			}
			record := func(resourceTags, actorTags []string, domain actionSet) {
				if len(resourceTags) != 0 && !slices.Contains(resourceTags, tag) && !slices.Contains(resourceTags, "any") {
					return
				}
				if predicate == "allow" || !allOnlyAllow {
					maps.Copy(finite, domain.Literals)
					open = open || domain.Open
				}
				if allOnlyAllow || domain.Open || slices.ContainsFunc(selected, func(a string) bool { return domain.Literals[a] }) {
					for _, tag := range actorTags {
						if strings.HasPrefix(tag, "identity:") {
							actors[tag] = true
						}
					}
				}
			}
			for _, clause := range def.Clauses {
				domain := b.actionDomain(clause.Head.Terms[1], def.Rules, clause.Index, make(map[actionPosition]bool))
				record(b.plan.ClauseTags(clause, 2), b.plan.ClauseTags(clause, 0), domain)
			}
			for _, fact := range def.Facts {
				record([]string{fact.Terms[2].Tag()}, []string{fact.Terms[0].Tag()}, literalAction(fact.Terms[1]))
			}
			for _, source := range def.Sources {
				record([]string{source.Columns[2].Tag}, []string{source.Columns[0].Tag}, mappedAction(source.Columns[1].Literal))
			}
			for _, context := range def.Context {
				record([]string{context.Terms[2].Tag}, []string{context.Terms[0].Tag}, mappedAction(context.Terms[1].Literal))
			}
		}
	}
	return finite, open, actors
}

// SelectTestableActions returns the sorted authorization actions that verdict-gen
// accepts in explicit authorize.<resource>.actions config for resourceName on the
// given policy source, combining statically discovered action literals with
// candidateActions only when the resource has an open action domain. It returns
// nil when no actions are reachable or no identity actor tag applies.
func SelectTestableActions(source, resourceName string, candidateActions []string) ([]string, error) {
	program, err := language.Parse(source)
	if err != nil {
		return nil, err
	}
	plan, err := engine.Build(program, true, 64)
	if err != nil {
		return nil, err
	}
	b := &builder{plan: plan}
	tag := "identity:" + resourceName
	finite, open, _ := b.authorizationDomain(tag, nil, false)
	if open {
		for _, action := range candidateActions {
			if action != "" {
				finite[action] = true
			}
		}
	}
	selected := sortedKeys(finite)
	if len(selected) == 0 {
		return nil, nil
	}
	_, _, actors := b.authorizationDomain(tag, selected, false)
	if len(actors) == 0 {
		return nil, nil
	}
	var identifiers []string
	for _, action := range selected {
		identifiers = append(identifiers, goName(action))
	}
	if err := unique(identifiers, resourceName+" action name"); err != nil {
		return nil, err
	}
	return selected, nil
}
