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
			for _, fact := range matches {
				folded, ok := substituteFact(arm, index, fact)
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
func substituteFact(c Clause, index int, fact values.Fact) (Clause, bool) {
	bindings := make(map[string]values.GroundTerm)
	for i, term := range c.Joins[index].Terms {
		switch t := term.(type) {
		case values.Variable:
			bindings[t.Name] = fact.Terms[i]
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
	c.Tests = slices.Clone(c.Tests)
	for i := range c.Tests {
		g := &c.Tests[i].Goal
		g.Atom.Terms = rewrite(g.Atom.Terms)
		g.Left, g.Right = replace(g.Left), replace(g.Right)
	}
	return c, ok
}
