package codegen

import (
	"maps"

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
			if goal.Comparison != "" {
				if goal.Comparison == "==" {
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
