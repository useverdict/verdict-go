package engine

import (
	"reflect"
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
	return foldLiterals(clauses, false)
}

// A trailing equality choice is a single predicate on the projected value.
// Other alternatives retain separate joins when planning set results.
func foldChoices(clauses []Clause) []Clause {
	return foldLiterals(clauses, true)
}

func foldLiterals(clauses []Clause, trailingOnly bool) []Clause {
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
			if trailingOnly && (at.test < 0 || first.Tests[at.test].Index != len(first.Tests)+len(first.Joins)-1 && !repeatedChoice(clauses[i:], first)) {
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
		v, l, ok := g.LiteralEquality()
		w, r, other := h.LiteralEquality()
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

func joinedVariable(c Clause, name string) bool {
	for _, join := range c.Joins {
		if variablePosition(join.Terms, name) >= 0 {
			return true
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

// FoldRecursiveSteps combines sibling literal alternatives after recursive
// dependencies have been validated. It leaves seed multiplicity intact.
func FoldRecursiveSteps(def *Definition) *Definition {
	if !def.Recursive {
		return def
	}
	result := *def
	result.Clauses = nil
	for i := 0; i < len(def.Clauses); {
		j := i + 1
		for j < len(def.Clauses) && def.Clauses[j].Recursive == def.Clauses[i].Recursive {
			j++
		}
		arms := def.Clauses[i:j]
		if arms[0].Recursive {
			arms = foldInlineLiterals(arms)
		}
		result.Clauses = append(result.Clauses, arms...)
		i = j
	}
	return &result
}

// PruneSubsumed removes redundant grants for set consumers. A helper with
// one consumer can drop individual branches already covered by a sibling.
func PruneSubsumed(defs []*Definition) []*Definition {
	result := slices.Clone(defs)
	uses := RelationUses(defs)
	for i, def := range result {
		if def.Recursive || len(def.Clauses) < 2 && def.Name != "allow" {
			continue
		}
		view := *def
		view.Clauses = nil
		var deny *Definition
		if uses[def.Relation] == 1 && def.Name == "allow" && def.Arity == 3 && slices.ContainsFunc(defs, func(d *Definition) bool {
			return d.Name == "authorize" && len(d.Clauses) == 1 && d.Clauses[0].Index == -1
		}) {
			for _, d := range defs {
				if d.Name == "deny" && d.Arity == 3 {
					deny = d
				}
			}
		}
		if len(def.Clauses) < 2 && deny == nil {
			continue
		}
		for j, c := range def.Clauses {
			if deny != nil && slices.ContainsFunc(deny.Clauses, func(other Clause) bool { return coversClause(other, c) }) {
				continue
			}
			if !slices.ContainsFunc(def.Clauses[:j], func(other Clause) bool { return coversClause(other, c) }) &&
				!slices.ContainsFunc(def.Clauses[j+1:], func(other Clause) bool { return coversClause(other, c) && !coversClause(c, other) }) {
				view.Clauses = append(view.Clauses, c)
			}
		}
		result[i] = &view
		for _, c := range view.Clauses {
			if len(c.Joins) != 1 || len(c.Equalities)+len(c.Unbound) != 0 {
				continue
			}
			call := c.Joins[0]
			if uses[call.Relation] != 1 || !plainVariables(call.Terms) {
				continue
			}
			k := slices.IndexFunc(result, func(d *Definition) bool { return d.Relation == call.Relation })
			if k < 0 || result[k].Recursive || len(result[k].Sources)+len(result[k].Context)+len(result[k].Facts) != 0 {
				continue
			}
			input := *result[k]
			input.Clauses = slices.DeleteFunc(slices.Clone(input.Clauses), func(branch Clause) bool {
				if !plainVariables(branch.Head.Terms) || len(branch.Equalities)+len(branch.Unbound) != 0 {
					return false
				}
				for _, other := range view.Clauses {
					if len(other.Tests)+len(other.LiteralFilters)+len(other.Equalities)+len(other.Unbound) != 0 || !slices.Equal(other.Head.Terms, c.Head.Terms) {
						continue
					}
					if coversBranch(other, branch, call) {
						return true
					}
				}
				return false
			})
			if len(input.Clauses) > 0 {
				result[k] = &input
			} else if len(input.Clauses) == 0 && !slices.ContainsFunc(result[k].Clauses, func(branch Clause) bool {
				return slices.ContainsFunc(branch.Joins, func(j Join) bool {
					return slices.ContainsFunc(defs, func(d *Definition) bool { return d.Relation == j.Relation && d.Recursive })
				})
			}) {
				view.Clauses = slices.DeleteFunc(slices.Clone(view.Clauses), func(rule Clause) bool { return len(rule.Joins) == 1 && rule.Joins[0].Relation == call.Relation })
			}
		}
	}
	return result
}

func coversClause(other, c Clause) bool {
	if !slices.Equal(c.Head.Terms, other.Head.Terms) || len(other.Unbound) != 0 {
		return false
	}
	if len(other.Tests)+len(other.Equalities)+len(other.LiteralFilters) != 0 &&
		(!reflect.DeepEqual(c.Tests, other.Tests) || !reflect.DeepEqual(c.Equalities, other.Equalities) || !reflect.DeepEqual(c.LiteralFilters, other.LiteralFilters)) {
		return false
	}
	return !slices.ContainsFunc(other.Joins, func(a Join) bool {
		return !slices.ContainsFunc(c.Joins, func(b Join) bool { return a.Relation == b.Relation && slices.Equal(a.Terms, b.Terms) })
	})
}

// A call to a helper is redundant when every producer requires a sibling
// grant with the same projected variables. Local variables can be renamed.
func coversBranch(other, branch Clause, call Join) bool {
	if len(other.Joins) > len(branch.Joins) || !plainVariables(call.Terms) || !plainVariables(branch.Head.Terms) || len(branch.Equalities)+len(branch.Unbound) != 0 {
		return false
	}
	bound := map[values.Term]values.Term{}
	for i, t := range branch.Head.Terms {
		bound[call.Terms[i]] = t
	}
	for _, a := range other.Joins {
		found := false
		for _, b := range branch.Joins {
			if a.Relation != b.Relation {
				continue
			}
			same := true
			for i, t := range a.Terms {
				if target, ok := bound[t]; ok {
					same = same && target == b.Terms[i]
				} else {
					same = same && t == b.Terms[i]
				}
			}
			if same {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Repeated equality alternatives are one membership test, even when the
// disjunction precedes another join in the original rule.
func repeatedChoice(clauses []Clause, first Clause) bool {
	for _, other := range clauses[1:] {
		if other.Index != first.Index {
			break
		}
		if at, _, _, ok := inlineDifference(first, other); ok && at.variable.Name == "" {
			return true
		}
	}
	return false
}
