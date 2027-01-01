package engine

import (
	"maps"
	"slices"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Signature is a joint logical type for a producer. A blank entry denotes
// a position whose type is supplied by the caller.
type Signature []string

// Signatures computes producer types to a fixed point, including recursive
// heads. Keeping whole tuples preserves correlations between positions.
func Signatures(defs []*Definition, runtime map[string]values.GroundTerm) map[Relation][]Signature {
	out := make(map[Relation][]Signature)
	add := func(id Relation, sig Signature) bool {
		if slices.ContainsFunc(out[id], func(other Signature) bool { return slices.Equal(sig, other) }) {
			return false
		}
		out[id] = append(out[id], sig)
		return true
	}
	for _, def := range defs {
		for _, src := range def.Sources {
			sig := make(Signature, def.Arity)
			for i, c := range src.Columns {
				sig[i] = concreteTag(c.Tag)
			}
			add(def.Relation, sig)
		}
		for _, ctx := range def.Context {
			sig := make(Signature, def.Arity)
			for i, t := range ctx.Terms {
				sig[i] = concreteTag(t.Tag)
			}
			add(def.Relation, sig)
		}
		for _, fact := range def.Facts {
			sig := make(Signature, def.Arity)
			for i, t := range fact.Terms {
				sig[i] = t.Tag()
			}
			add(def.Relation, sig)
		}
	}
	for changed := true; changed; {
		changed = false
		for _, def := range defs {
			for _, clause := range def.Clauses {
				branches := []map[string]string{{}}
				for _, join := range clause.Joins {
					var next []map[string]string
					for _, vars := range branches {
						for _, sig := range out[join.Relation] {
							item := maps.Clone(vars)
							if sig.Match(join.Terms, item, runtime) && !slices.ContainsFunc(next, func(prior map[string]string) bool {
								return maps.Equal(prior, item)
							}) {
								next = append(next, item)
							}
						}
					}
					branches = next
				}
				for _, vars := range branches {
					for _, a := range clause.Equalities {
						vars[a.Name] = logicalTag(a.Term, vars, runtime)
					}
					sig := make(Signature, def.Arity)
					for i, t := range clause.Head.Terms {
						sig[i] = logicalTag(t, vars, runtime)
					}
					if add(def.Relation, sig) {
						changed = true
					}
				}
			}
		}
	}
	return out
}

// Match unifies a call with one signature, carrying variable types forward.
func (sig Signature) Match(terms []values.Term, vars map[string]string, runtime map[string]values.GroundTerm) bool {
	for i, t := range terms {
		tag := logicalTag(t, vars, runtime)
		if tag != "" && sig[i] != "" && tag != sig[i] {
			return false
		}
		if v, ok := t.(values.Variable); ok && sig[i] != "" {
			vars[v.Name] = sig[i]
		}
	}
	return true
}

func logicalTag(t values.Term, vars map[string]string, runtime map[string]values.GroundTerm) string {
	switch v := t.(type) {
	case values.GroundTerm:
		return v.Tag()
	case values.Runtime:
		return runtime[string(v)].Tag()
	case values.Variable:
		if v.Type != "" && v.Type != "any" && v.Type != "primitive" {
			return language.Tag(v.Type)
		}
		return vars[v.Name]
	}
	return ""
}
