package engine

import (
	"slices"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Limit expansion across the whole clause. Larger products keep their SQL joins.
const maxFoldRows = 8

func (p *Plan) foldFacts(clause Clause, demand []Demand) []Clause {
	// The generated authorization rule supplies unbound deny arguments from
	// the allow row, even when the grant itself is a fact.
	if p.authorization && clause.Head.Name == "authorize" {
		return []Clause{clause}
	}
	arms := []Clause{clause}
	for _, join := range clause.Joins {
		def := p.definitions[join.Relation]
		if def.Recursive || len(def.Facts) == 0 || len(def.Sources)+len(def.Clauses)+len(def.Context) != 0 {
			continue
		}
		var next []Clause
		for _, arm := range arms {
			index := slices.IndexFunc(arm.Joins, func(j Join) bool { return j.Index == join.Index })
			terms := arm.Joins[index].Terms
			bound := clauseDemands(arm, demand)
			var matches []values.Fact
			for _, fact := range def.Facts {
				if !matchesFact(terms, fact, bound) {
					continue
				}
				// A fact relation has set semantics even when projected as a bag.
				if slices.ContainsFunc(matches, func(other values.Fact) bool { return slices.Equal(other.Terms, fact.Terms) }) {
					continue
				}
				matches = append(matches, fact)
				if len(next)+len(matches) > maxFoldRows {
					return arms
				}
			}
			if folded, ok := foldLiteralSet(arm, index, matches); ok {
				next = append(next, folded)
				continue
			}
			for _, fact := range matches {
				folded, ok := substituteFact(arm, index, fact, "")
				if !ok {
					return arms
				}
				next = append(next, folded)
			}
		}
		arms = next
	}
	return arms
}

// A single varying variable can use the values from another positive join.
// Keep tuple expansion when several variables vary or the fact supplies the value.
func foldLiteralSet(arm Clause, index int, matches []values.Fact) (Clause, bool) {
	if len(matches) < 2 {
		return arm, false
	}
	terms := arm.Joins[index].Terms
	var variable values.Variable
	position := -1
	for i, term := range terms {
		if _, runtime := term.(values.Runtime); runtime {
			return arm, false
		}
		if !slices.ContainsFunc(matches[1:], func(fact values.Fact) bool {
			return fact.Terms[i] != matches[0].Terms[i]
		}) {
			continue
		}
		v, ok := term.(values.Variable)
		if !ok || position >= 0 && variable.Name != v.Name {
			return arm, false
		}
		variable, position = v, i
	}
	if position < 0 || !slices.ContainsFunc(arm.Joins, func(join Join) bool {
		return join.Index != arm.Joins[index].Index && slices.ContainsFunc(join.Terms, func(term values.Term) bool {
			v, ok := term.(values.Variable)
			return ok && v.Name == variable.Name
		})
	}) {
		return arm, false
	}
	folded, ok := substituteFact(arm, index, matches[0], variable.Name)
	if !ok {
		return arm, false
	}
	filter := LiteralFilter{Term: variable, Values: make([]values.GroundTerm, len(matches))}
	for i, fact := range matches {
		filter.Values[i] = fact.Terms[position]
	}
	folded.LiteralFilters = append(folded.LiteralFilters, filter)
	return folded, true
}

func matchesFact(terms []values.Term, fact values.Fact, bound map[string]Demand) bool {
	for i, t := range terms {
		v := fact.Terms[i]
		switch t := t.(type) {
		case values.GroundTerm:
			if t != v {
				return false
			}
		case values.Variable:
			if !bound[t.Name].accepts(v) || t.Type != "" && language.Tag(t.Type) != v.Tag() {
				return false
			}
			for j, prior := range terms[:i] {
				if variable, ok := prior.(values.Variable); ok && variable.Name == t.Name && fact.Terms[j] != v {
					return false
				}
			}
		}
	}
	return true
}

// Substitute a whole tuple at once to preserve correlations between its columns.
// Keep the join when it must check a runtime value or a distinct type qualifier.
func substituteFact(c Clause, index int, fact values.Fact, preserve string) (Clause, bool) {
	bindings := make(map[string]values.GroundTerm)
	for i, term := range c.Joins[index].Terms {
		switch t := term.(type) {
		case values.Variable:
			if t.Name != preserve {
				bindings[t.Name] = fact.Terms[i]
			}
		case values.Runtime:
			return c, false
		}
	}
	ok := true
	replace := func(term values.Term) values.Term {
		if variable, isVar := term.(values.Variable); isVar {
			if v, found := bindings[variable.Name]; found {
				if variable.Type != "" && language.Tag(variable.Type) != v.Tag() {
					ok = false
				}
				return v
			}
		}
		return term
	}
	rewrite := func(terms []values.Term) []values.Term {
		result := slices.Clone(terms)
		for i, term := range terms {
			result[i] = replace(term)
		}
		return result
	}
	c.Head.Terms = rewrite(c.Head.Terms)
	c.Joins = slices.Delete(slices.Clone(c.Joins), index, index+1)
	for i, j := range c.Joins {
		c.Joins[i].Terms = rewrite(j.Terms)
	}
	c.Equalities = slices.Clone(c.Equalities)
	for i, a := range c.Equalities {
		c.Equalities[i].Term = replace(a.Term)
	}
	c.LiteralFilters = slices.Clone(c.LiteralFilters)
	for i, filter := range c.LiteralFilters {
		c.LiteralFilters[i].Term = replace(filter.Term)
	}
	c.Tests = slices.Clone(c.Tests)
	for i := range c.Tests {
		g := &c.Tests[i].Goal
		g.Atom.Terms = rewrite(g.Atom.Terms)
		g.Left, g.Right = replace(g.Left), replace(g.Right)
	}
	return c, ok
}
