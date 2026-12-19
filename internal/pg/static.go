package pg

import (
	"slices"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// StaticInput is a validated SQL expression supplied by a template caller.
type StaticInput struct {
	SQL, Physical, Qualifier string
}

// StaticInputs identifies SQL expressions by compiler bind origin.
type StaticInputs map[string]StaticInput

func (r *renderer) staticInput(origin string, value values.GroundTerm) (termSQL, bool) {
	input, ok := r.request.StaticInputs[origin]
	if !ok {
		return termSQL{}, false
	}
	term := physicalTerm(literal(value.Tag()), input.SQL, input.Physical)
	term.staticOrigin = origin
	return term, true
}

// checkDependencies validates the specialized plan before rendering can
// discard unused inputs or interpret missing context as an empty relation.
func (c *StaticCompiler) checkDependencies(request Request) error {
	root := engine.Of(request.Query)
	defs := c.plan.Reachable(root)
	if action, ok := c.plan.BoundAction(request.Query); ok {
		defs = c.plan.SelectAction(defs, root, action)
	}
	defs, _, _ = c.plan.SpecializeDemands(defs, root, queryDemands(request))
	for _, def := range defs {
		if len(def.Context) > 0 {
			return engine.Invalid("unsupported-context", "SQL generation requires @context relation %s/%d to be supplied by a table", def.Name, def.Arity)
		}
		for _, clause := range def.Clauses {
			if name := missingStaticRuntime(clause, request.Runtime); name != "" {
				return engine.Invalid("missing-runtime-bindings", "missing runtime binding $%s", name)
			}
		}
	}
	return nil
}

func missingStaticRuntime(clause engine.Clause, runtime map[string]values.GroundTerm) string {
	check := func(terms ...values.Term) string {
		for _, term := range terms {
			if name, ok := term.(values.Runtime); ok {
				if _, bound := runtime[string(name)]; !bound {
					return string(name)
				}
			}
		}
		return ""
	}
	if name := check(clause.Head.Terms...); name != "" {
		return name
	}
	for _, join := range clause.Joins {
		if name := check(join.Terms...); name != "" {
			return name
		}
	}
	for _, test := range clause.Tests {
		if name := check(test.Goal.Left, test.Goal.Right); name != "" {
			return name
		}
		if name := check(test.Goal.Atom.Terms...); name != "" {
			return name
		}
	}
	return ""
}

func (inputs StaticInputs) qualifiers() map[string]bool {
	result := make(map[string]bool, len(inputs)+2)
	for _, input := range inputs {
		if input.Qualifier != "" {
			result[input.Qualifier] = true
		}
	}
	return result
}

// StaticCompiler prepares SQL for build-time callers using the same policy
// planner as the runtime compiler.
type StaticCompiler struct {
	plan      *engine.Plan
	collation bool
}

func NewStaticCompiler(policy language.Program, useSearchPath, defensiveCollation bool) (*StaticCompiler, error) {
	if policy.Profile != "" && policy.Profile != "authorization" {
		return nil, engine.Invalid("profile-mismatch", "SQL generation requires the authorization profile")
	}
	if !useSearchPath {
		policy.Sources = slices.Clone(policy.Sources)
		for i := range policy.Sources {
			if policy.Sources[i].Schema == "" {
				policy.Sources[i].Schema = "public"
			}
		}
	}
	plan, err := engine.Build(policy, true, 64)
	if err != nil {
		return nil, err
	}
	return &StaticCompiler{plan: plan, collation: defensiveCollation}, nil
}

func (c *StaticCompiler) PhysicalTypes(request Request) map[string]map[string]bool {
	return ReachablePhysicalTypes(c.plan, request)
}

func (c *StaticCompiler) Compile(request Request) (string, error) {
	request.DefensiveCollation = c.collation
	if err := c.checkDependencies(request); err != nil {
		return "", err
	}
	if action, ok := c.plan.BoundAction(request.Query); ok && !c.plan.AllowsAction(action.StringValue()) {
		return emptyStaticSQL(request), nil
	}
	// Static expressions are call-site SQL, so there are no request values or
	// templates to bind from the runtime statement cache.
	statement, err := render(c.plan, request, 65535, 32*1024*1024)
	if err != nil {
		return "", err
	}
	if len(statement.Parameters) != 0 {
		return "", engine.Invalid("invalid-parameter", "static SQL contains unresolved parameters")
	}
	if statement.StaticFalse {
		return emptyStaticSQL(request), nil
	}
	switch {
	case request.Projection != nil:
		return Projection(statement, request.Projection.Physical, Quote("value")), nil
	case statement.Predicate:
		return statement.SQL, nil
	case request.Outer != nil:
		return "EXISTS (" + statement.SQL + ")", nil
	default:
		return "(" + statement.SQL + ")", nil
	}
}

func emptyStaticSQL(request Request) string {
	if request.Projection != nil {
		return "SELECT NULL::" + SQLType(request.Projection.Physical) + " AS " + Quote("value") + " WHERE FALSE"
	}
	return "FALSE"
}
