// Package sqlgen expands Verdict authorization calls into PostgreSQL at build time.
// Use New and Generator.InlineSQL to expand SQL templates before running sqlc
// or embedding the resulting queries in an application.
package sqlgen

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/pg"
	"useverdict.dev/go/verdict/internal/values"
)

// Config supplies the authorization policy and SQL generation settings.
type Config struct {
	Policy             string
	UseSearchPath      bool
	DefensiveCollation bool
	SQLComments        bool
	// Lint overrides the default composition diagnostic severities.
	Lint map[string]LintSeverity
	// AllowWarnings permits generation with warning diagnostics.
	AllowWarnings bool
	// OnWarning receives source-located warnings when AllowWarnings is enabled.
	OnWarning func(error)
}

// Generator generates SQL for a prepared authorization policy without connecting to a database.
type Generator struct {
	declaredPhysical map[string]map[string]bool
	compiler         *pg.StaticCompiler
	sources          []language.Source
	useSearchPath    bool
	types            map[string]bool
	globals          map[string]string
	lint             map[string]LintSeverity
	allowWarnings    bool
	onWarning        func(error)
}

// New prepares the policy for static SQL generation.
func New(cfg Config) (*Generator, error) {
	if err := validateLint(cfg.Lint); err != nil {
		return nil, err
	}
	parse := language.Parse
	if cfg.SQLComments {
		parse = language.ParseWithRuleDocs
	}
	policy, err := parse(cfg.Policy)
	if err != nil {
		return nil, err
	}
	if policy.Database != "postgres" {
		return nil, fmt.Errorf("SQL generation requires @database(\"postgres\")")
	}
	compiler, err := pg.NewStaticCompiler(policy, cfg.UseSearchPath, cfg.DefensiveCollation)
	if err != nil {
		return nil, err
	}
	g := &Generator{declaredPhysical: make(map[string]map[string]bool), compiler: compiler, sources: policy.Sources, useSearchPath: cfg.UseSearchPath, types: make(map[string]bool), globals: policy.RuntimeTypes, lint: maps.Clone(cfg.Lint), allowWarnings: cfg.AllowWarnings, onWarning: cfg.OnWarning}
	remember := func(tag string) {
		if tag != "" {
			g.types[tag] = true
		}
	}
	for _, tag := range policy.RuntimeTypes {
		remember(tag)
	}
	for _, sig := range append(slices.Clone(policy.Context), policy.Declarations...) {
		for _, term := range sig.Terms {
			remember(term.Tag)
		}
	}
	for _, source := range policy.Sources {
		for _, col := range source.Columns {
			remember(col.Tag)
			if g.declaredPhysical[col.Tag] == nil {
				g.declaredPhysical[col.Tag] = make(map[string]bool)
			}
			g.declaredPhysical[col.Tag][language.PhysicalType(col.Physical)] = true
		}
	}
	rememberTerm := func(term values.Term) {
		switch term := term.(type) {
		case values.GroundTerm:
			remember(term.Tag())
		case values.Variable:
			if term.Type != "" {
				remember(language.Tag(term.Type))
			}
		}
	}
	for _, value := range policy.Constants {
		rememberTerm(value)
	}
	for _, fact := range policy.Facts {
		for _, term := range fact.Terms {
			rememberTerm(term)
		}
	}
	for _, rule := range policy.Rules {
		for _, term := range rule.Head.Terms {
			rememberTerm(term)
		}
		for _, goal := range rule.Body {
			for _, term := range goal.Atom.Terms {
				rememberTerm(term)
			}
			rememberTerm(goal.Left)
			rememberTerm(goal.Right)
		}
	}
	return g, nil
}

// Input identifies the logical type and SQL expression for an authorization argument.
// Leave Expr empty for the type projected by AuthorizedIDs.
type Input struct {
	Type string
	Expr string
}

// Options supplies SQL expressions for declared globals and controls predicate planning.
type Options struct {
	Globals    map[string]string
	Correlated bool
}

// IsAuthorized returns a SQL boolean expression for the actor, action, and resource.
func (g *Generator) IsAuthorized(actor Input, action string, resource Input, opts Options) (string, error) {
	return g.generate("is_authorized", actor, action, resource, opts)
}

// AuthorizedIDs returns a SELECT with one column of distinct authorized IDs.
// Exactly one of actor and resource must have an empty expression.
func (g *Generator) AuthorizedIDs(actor Input, action string, resource Input, opts Options) (string, error) {
	return g.generate("authorized_ids", actor, action, resource, opts)
}

// FilterIDs returns a SELECT with one column of distinct authorized candidate IDs.
// The candidate expression supplies an array of IDs of its logical type.
func (g *Generator) FilterIDs(actor Input, action string, candidates Input, opts Options) (string, error) {
	return g.generate("filter_ids", actor, action, candidates, opts)
}

func (g *Generator) generate(operation string, actor Input, action string, resource Input, opts Options) (string, error) {
	var call templateCall
	call.operation, call.action = operation, action
	if opts.Correlated {
		call.named = append(call.named, templateNamed{name: "correlated", value: templateEntity{expr: "true"}})
	}
	for _, label := range []string{"actor", "resource"} {
		input, entity := actor, &call.actor
		if label == "resource" {
			input, entity = resource, &call.resource
		}
		if input.Expr != "" {
			var err error
			*entity, err = parseTemplateExpr(input.Expr)
			if err != nil {
				return "", fmt.Errorf("%s: %w", label, err)
			}
			if operation == "filter_ids" && label == "resource" && entity.physical != "" {
				scalar, ok := strings.CutSuffix(entity.physical, "[]")
				if !ok {
					return "", fmt.Errorf("candidate cast must be a PostgreSQL array type")
				}
				entity.physical = scalar
			}
		}
		entity.typ = input.Type
	}
	names := make([]string, 0, len(opts.Globals))
	for name := range opts.Globals {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		value, err := parseTemplateExpr(opts.Globals[name])
		if err != nil {
			return "", fmt.Errorf("runtime binding $%s: %w", name, err)
		}
		call.named = append(call.named, templateNamed{name: name, explicitGlobal: true, value: value})
	}
	sql, err := g.inlineCall(call)
	if err != nil {
		return "", err
	}
	return sql, nil
}

func (g *Generator) inlineCall(call templateCall) (string, error) {
	action := values.String(call.action)
	if err := action.Validate(); err != nil {
		return "", err
	}
	request := pg.Request{
		Query: values.Atom{Name: "authorize", Terms: []values.Term{nil, action, nil}},
		Mode:  pg.Bindings, Fragment: true, PolicyLiterals: []int{1},
		StaticInputs: make(pg.StaticInputs), Runtime: make(map[string]values.GroundTerm),
	}
	actorFree, resourceFree := call.actor.expr == "", call.resource.expr == ""
	if call.operation == "authorized_ids" {
		if actorFree == resourceFree {
			return "", fmt.Errorf("verdict.authorized_ids requires one bare type and one bound entity")
		}
	} else if actorFree || resourceFree {
		return "", fmt.Errorf("verdict.%s requires two bound entities", call.operation)
	}

	type argument struct {
		label, origin, tag string
		position           int
		entity             templateEntity
		outer, array       bool
	}
	actor := argument{label: "actor", origin: "query:0", position: 0, entity: call.actor}
	resource := argument{label: "resource", origin: "query:2", position: 2, entity: call.resource}
	if call.operation == "is_authorized" {
		actor.outer, resource.outer = call.actor.column, call.resource.column
	}
	if call.operation == "filter_ids" {
		resource.array, resource.origin = true, "candidate-array:value"
	}
	for _, arg := range []*argument{&actor, &resource} {
		arg.tag = language.Tag(arg.entity.typ)
		if !g.types[arg.tag] || arg.tag == "any" || arg.tag == "primitive" {
			return "", fmt.Errorf("%s: unknown concrete policy type %q", arg.label, typeName(arg.tag))
		}
		switch {
		case arg.array:
			request.Query.Terms[arg.position] = values.Variable{Name: "candidate", Type: arg.entity.typ}
			request.Candidates = []values.GroundTerm{values.Sample(arg.tag)}
			request.NativeArrayBinds = true
		case arg.outer || arg.entity.expr == "":
			name := "value"
			if arg.position == 0 && actor.outer && resource.outer {
				name = "actor"
			}
			request.Query.Terms[arg.position] = values.Variable{Name: name, Type: arg.entity.typ}
		default:
			// The sample provides a concrete logical type. The caller's
			// value is unknown and must never select a literal policy branch.
			request.Query.Terms[arg.position] = values.Sample(arg.tag)
			request.Parameterized = append(request.Parameterized, arg.position)
		}
	}
	if call.operation == "is_authorized" && !actor.outer && !resource.outer {
		request.Mode = pg.Check
	}

	physicalTypes := g.compiler.PhysicalTypes(request)
	for tag, declared := range g.declaredPhysical {
		if len(physicalTypes[tag]) == 0 && len(declared) == 1 {
			physicalTypes[tag] = declared
		}
	}
	var correlatedSet bool
	var bypass string
	for _, named := range call.named {
		if named.name == "bypass_when" && !named.explicitGlobal {
			bypass = named.value.expr
			continue
		}
		if named.name == "correlated" && !named.explicitGlobal && named.value.typ == "" &&
			(named.value.expr == "true" || named.value.expr == "false") {
			if call.operation != "is_authorized" {
				return "", fmt.Errorf("correlated applies only to verdict.is_authorized")
			}
			if correlatedSet {
				return "", fmt.Errorf("duplicate correlated option")
			}
			correlatedSet = true
			request.Correlated = named.value.expr == "true"
			continue
		}
		tag, declared := g.globals[named.name]
		if !declared {
			return "", fmt.Errorf("undeclared runtime binding $%s", named.name)
		}
		if _, duplicate := request.Runtime[named.name]; duplicate {
			return "", fmt.Errorf("duplicate runtime binding $%s", named.name)
		}
		if named.value.typ != "" && language.Tag(named.value.typ) != tag {
			return "", fmt.Errorf("runtime binding $%s requires %s", named.name, typeName(tag))
		}
		if named.value.expr == "true" || named.value.expr == "false" {
			return "", fmt.Errorf("runtime binding $%s requires a SQL bind or qualified column", named.name)
		}
		physical, err := physicalType(tag, named.value.physical, physicalTypes[tag])
		if err != nil {
			return "", fmt.Errorf("runtime binding $%s: %w", named.name, err)
		}
		request.Runtime[named.name] = values.Sample(tag)
		request.StaticInputs["runtime:"+named.name] = named.value.bind(physical, false)
	}

	if call.rootTable != nil {
		request.Correlated = true
	}
	bothOuter := actor.outer && resource.outer
	if bothOuter && (call.actor.qualifier == "" || call.resource.qualifier == "") {
		return "", fmt.Errorf("qualify actor and resource columns when both arguments reference columns")
	}
	request.Correlated = request.Correlated || bothOuter
	for _, arg := range []*argument{&actor, &resource} {
		physical, err := physicalType(arg.tag, arg.entity.physical, physicalTypes[arg.tag])
		if err != nil {
			return "", fmt.Errorf("%s: %w", arg.label, err)
		}
		column := pg.TypedColumn{Position: arg.position, Tag: arg.tag, Physical: physical}
		if arg.outer {
			// The annotation declares the caller's column type so the
			// predicate can compare the column directly using its index.
			request.StaticInputs[arg.origin] = pg.StaticInput{
				Qualifier: arg.entity.qualifier,
			}
		} else if arg.entity.expr != "" {
			request.StaticInputs[arg.origin] = arg.entity.bind(physical, arg.array)
		}
		switch {
		case arg.outer:
			outer := &pg.OuterColumn{
				Reference: arg.entity.expr, Direct: request.Correlated && arg.entity.qualifier != "", TypedColumn: column,
			}
			if bothOuter && arg.position == 0 {
				request.OuterActor = outer
			} else {
				if arg.position == 2 {
					outer.RootTable = call.rootTable
				}
				request.Outer = outer
			}
		case arg.array || arg.entity.expr == "":
			request.Projection = &column
			request.Distinct = true
		}
	}
	fragment, err := g.compiler.Compile(request)
	if err != nil || bypass == "" {
		return fragment, err
	}
	return "CASE WHEN (" + bypass + ") THEN TRUE ELSE (" + fragment + ") END", nil
}

func physicalType(tag, cast string, mapped map[string]bool) (string, error) {
	if cast != "" {
		physical := language.PhysicalType(cast)
		switch {
		case tag == "integer" && (physical == "integer" || physical == "bigint" || physical == "timestamptz:s" || physical == "timestamptz:ms"),
			tag == "boolean" && physical == "boolean",
			tag == "string" && physical == "text",
			strings.HasPrefix(tag, "identity:") && (physical == "text" || physical == "uuid"):
			return physical, nil
		default:
			return "", fmt.Errorf("PostgreSQL cast %q does not match policy type %s", cast, typeName(tag))
		}
	}
	switch len(mapped) {
	case 0:
		switch tag {
		case "integer":
			return "bigint", nil
		case "boolean":
			return "boolean", nil
		default:
			return "text", nil
		}
	case 1:
		for physical := range mapped {
			return physical, nil
		}
	}
	return "", fmt.Errorf("policy type %s has mixed PostgreSQL storage (%s); specify an explicit ::<pg_type> cast",
		typeName(tag), strings.Join(slices.Sorted(maps.Keys(mapped)), ", "))
}

func typeName(tag string) string { return strings.TrimPrefix(tag, "identity:") }

func (entity templateEntity) bind(physical string, array bool) pg.StaticInput {
	sql := entity.expr
	if !entity.column && (physical == "timestamptz:s" || physical == "timestamptz:ms") {
		physical = "bigint"
		entity.physical = "bigint"
	}
	if !entity.column || entity.physical != "" || array {
		cast := entity.physical
		if cast == "" {
			cast = physical
		}
		sql += "::" + pg.SQLType(cast)
		if array {
			sql += "[]"
		}
	}
	return pg.StaticInput{SQL: sql, Physical: physical, Qualifier: entity.qualifier}
}
