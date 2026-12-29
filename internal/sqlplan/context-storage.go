package sqlplan

import (
	"slices"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

// contextTableRequirements follows each context column to its consumers. A
// noncanonical row can be dropped if every consumer requires the value to
// match a native table column, including through a forwarded head argument.
func (r *planner) contextTableRequirements(definitions []*engine.Definition, root engine.Relation) map[engine.Relation][]bool {
	unrestricted := make(map[engine.Relation][]bool, len(definitions))
	for _, def := range definitions {
		unrestricted[def.Relation] = make([]bool, def.Arity)
	}
	for i := range unrestricted[root] {
		unrestricted[root][i] = true
	}
	for _, def := range slices.Backward(definitions) {
		for _, clause := range def.Clauses {
			tableTerms := make(map[values.Term]bool)
			for _, join := range clause.Joins {
				for i, term := range join.Terms {
					if r.storage(join.Relation, i).physical == "uuid" {
						tableTerms[contextTerm(term)] = true
					}
				}
			}
			if !def.Recursive {
				for i, term := range clause.Head.Terms {
					if !unrestricted[def.Relation][i] {
						tableTerms[contextTerm(term)] = true
					}
				}
			}
			for _, join := range clause.Joins {
				for i, term := range join.Terms {
					if !tableTerms[contextTerm(term)] {
						unrestricted[join.Relation][i] = true
					}
				}
			}
			for _, test := range clause.Tests {
				if test.Goal.Comparison == "" {
					for i := range unrestricted[test.Relation] {
						unrestricted[test.Relation][i] = true
					}
				}
			}
		}
	}
	for _, def := range definitions {
		for i, free := range unrestricted[def.Relation] {
			unrestricted[def.Relation][i] = !free
		}
	}
	return unrestricted
}

func contextTerm(term values.Term) values.Term {
	if variable, ok := term.(values.Variable); ok {
		variable.Type = ""
		return variable
	}
	return term
}
