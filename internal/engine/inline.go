package engine

import (
	"slices"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type inlineSite struct {
	test     int
	join     int
	position int
	variable values.Variable
}

// Compare each sibling with the original arm so a second varying position
// cannot turn correlated alternatives into a Cartesian product.
func foldInlineLiterals(clauses []Clause) []Clause {
	result := make([]Clause, 0, len(clauses))
	consumed := make([]bool, len(clauses))
	for i, first := range clauses {
		if consumed[i] {
			continue
		}
		var site inlineSite
		var literals []values.GroundTerm
		var duplicates []int
		for j := i + 1; j < len(clauses) && clauses[j].Index == first.Index; j++ {
			if consumed[j] {
				continue
			}
			at, a, b, ok := inlineDifference(first, clauses[j])
			if !ok {
				continue
			}
			if at.variable.Name == "" {
				duplicates = append(duplicates, j)
				continue
			}
			if len(literals) > 0 && site != at {
				continue
			}
			if len(literals) == 0 {
				site = at
				literals = append(literals, a)
			}
			if !slices.Contains(literals, b) {
				literals = append(literals, b)
			}
			consumed[j] = true
		}
		if len(literals) > 1 {
			for _, j := range duplicates {
				consumed[j] = true
			}
			first = site.fold(first, literals)
		}
		result = append(result, first)
	}
	return result
}

func inlineDifference(a, b Clause) (inlineSite, values.GroundTerm, values.GroundTerm, bool) {
	var site inlineSite
	var left, right values.GroundTerm
	if !slices.EqualFunc(a.LiteralFilters, b.LiteralFilters, func(x, y LiteralFilter) bool {
		return x.Term == y.Term && slices.Equal(x.Values, y.Values)
	}) || !slices.Equal(a.Head.Terms, b.Head.Terms) || !slices.Equal(a.Equalities, b.Equalities) ||
		len(a.Joins) != len(b.Joins) || len(a.Tests) != len(b.Tests) {
		return site, left, right, false
	}
	for i, x := range a.Joins {
		y := b.Joins[i]
		if x.Relation != y.Relation || x.Index != y.Index || len(x.Terms) != len(y.Terms) {
			return site, left, right, false
		}
		for pos, term := range x.Terms {
			if term == y.Terms[pos] {
				continue
			}
			if site.variable.Name != "" {
				return site, left, right, false
			}
			var ok bool
			left, ok = term.(values.GroundTerm)
			if !ok {
				return site, left, right, false
			}
			right, ok = y.Terms[pos].(values.GroundTerm)
			if !ok || left.Tag() != right.Tag() {
				return site, left, right, false
			}
			site = inlineSite{join: i, position: pos, test: -1, variable: values.Variable{Name: "#literal"}}
		}
	}
	for i, x := range a.Tests {
		y := b.Tests[i]
		g, h := x.Goal, y.Goal
		if x.Index != y.Index || x.Relation != y.Relation || g.Negated != h.Negated ||
			g.Comparison != h.Comparison || !slices.Equal(g.Atom.Terms, h.Atom.Terms) {
			return site, left, right, false
		}
		if g.Left == h.Left && g.Right == h.Right {
			continue
		}
		if site.variable.Name != "" || g.Negated || g.Comparison != "=" {
			return site, left, right, false
		}
		v, l, ok := literalEquality(g)
		w, r, other := literalEquality(h)
		if !ok || !other || v != w || l.Tag() != r.Tag() || !joinedVariable(a, v.Name) {
			return site, left, right, false
		}
		if l == r {
			continue
		}
		site = inlineSite{test: i, variable: v}
		left, right = l, r
	}
	return site, left, right, true
}

func literalEquality(g language.Goal) (values.Variable, values.GroundTerm, bool) {
	if _, ok := g.Left.(values.GroundTerm); ok {
		g.Left, g.Right = g.Right, g.Left
	}
	v, variable := g.Left.(values.Variable)
	l, ground := g.Right.(values.GroundTerm)
	return v, l, variable && ground
}

func joinedVariable(c Clause, name string) bool {
	for _, join := range c.Joins {
		for _, term := range join.Terms {
			if v, ok := term.(values.Variable); ok && v.Name == name {
				return true
			}
		}
	}
	return false
}

func (site inlineSite) fold(c Clause, literals []values.GroundTerm) Clause {
	removed := -1
	if site.test >= 0 {
		removed = c.Tests[site.test].Index
		c.Tests = slices.Delete(slices.Clone(c.Tests), site.test, site.test+1)
	} else {
		c.Joins = slices.Clone(c.Joins)
		join := &c.Joins[site.join]
		join.Terms = slices.Clone(join.Terms)
		join.Terms[site.position] = site.variable
	}
	c.LiteralFilters = append(slices.Clone(c.LiteralFilters), LiteralFilter{Term: site.variable, Values: literals})
	if c.Provenance != nil {
		body := make([]language.Goal, len(c.Joins)+len(c.Tests))
		position := func(index int) int {
			if removed >= 0 && index > removed {
				return index - 1
			}
			return index
		}
		for _, join := range c.Joins {
			body[position(join.Index)] = language.Goal{Atom: values.Atom{Name: join.Relation.Name, Terms: join.Terms}}
		}
		for _, test := range c.Tests {
			body[position(test.Index)] = test.Goal
		}
		c.Provenance = c.Provenance.WithBody(body)
	}
	return c
}
