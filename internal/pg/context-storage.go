package pg

import (
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func policyUUIDTags(plan *engine.Plan) map[string]bool {
	mapped := make(map[string]bool)
	mixed := make(map[string]bool)
	for _, source := range plan.Sources() {
		for _, column := range source.Columns {
			if !strings.HasPrefix(column.Tag, "identity:") {
				continue
			}
			mapped[column.Tag] = true
			if language.PhysicalType(column.Physical) != "uuid" {
				mixed[column.Tag] = true
			}
		}
	}
	for value := range plan.Literals() {
		if mapped[value.Tag()] && !db.ValidUUID(value.Text()) {
			mixed[value.Tag()] = true
		}
	}
	for tag := range mixed {
		delete(mapped, tag)
	}
	return mapped
}

func (c *Compiler) contextUUIDShape(request Request) (native, filter map[string]bool) {
	if len(c.contextUUIDTags) == 0 || request.ContextIDs == TextContextIDs {
		return nil, nil
	}
	for _, def := range c.plan.Reachable(engine.Of(request.Query)) {
		if len(def.Context) == 0 {
			continue
		}
		for _, column := range def.Context[0].Terms {
			if c.contextUUIDTags[column.Tag] {
				if native == nil {
					native = make(map[string]bool)
				}
				native[column.Tag] = true
			}
		}
	}
	if len(native) == 0 || request.ContextIDs == TypedContextIDs {
		return native, nil
	}
	reject := func(value values.GroundTerm) {
		if native[value.Tag()] && !db.ValidUUID(value.Text()) {
			delete(native, value.Tag())
			if filter == nil {
				filter = make(map[string]bool)
			}
			filter[value.Tag()] = true
		}
	}
	for _, term := range request.Query.Terms {
		if value, ok := term.(values.GroundTerm); ok {
			reject(value)
		}
	}
	for _, value := range request.Runtime {
		reject(value)
	}
	for _, fact := range request.Context {
		for _, value := range fact.Terms {
			reject(value)
		}
	}
	for _, value := range request.Candidates {
		reject(value)
	}
	return native, filter
}

// contextTableRequirements follows each context column to its consumers. A
// noncanonical row can be dropped if every consumer requires the value to
// match a native table column, including through a forwarded head argument.
func (r *renderer) contextTableRequirements(definitions []*engine.Definition, root engine.Relation) map[engine.Relation][]bool {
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
