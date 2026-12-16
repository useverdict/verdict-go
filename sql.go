package verdict

import (
	"fmt"
	"slices"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/pg"
)

// SQLColumn is a validated reference to a caller-owned outer query column.
type SQLColumn struct {
	reference string
	qualifier string
}

// Column identifies an outer query column for SQLComposer.Exists.
func Column(reference, qualifier string) (SQLColumn, error) {
	quoted, err := pg.FragmentIdentifier(reference, 3)
	return SQLColumn{quoted, qualifier}, err
}

// TraversalDirection controls how SQLComposer.Exists seeds recursive hierarchies.
type TraversalDirection string

const (
	// TraversalAuto starts from each resource in the outer query.
	TraversalAuto TraversalDirection = ""
	// TraversalFromResource walks up from each resource in the outer query.
	TraversalFromResource TraversalDirection = "resource"
	// TraversalFromActor uses one independent query for the actor's descendants.
	TraversalFromActor TraversalDirection = "actor"
)

// SQLOptions supplies the caller's bind offset and captured inputs for a fragment.
type SQLOptions struct {
	StartParameter  int
	PhysicalType    string
	Column          string
	ContextFacts    []Fact
	RuntimeBindings map[string]GroundTerm
	// Correlated forces Exists to use a correlated subquery. Use it when
	// PostgreSQL chooses a slower plan for the default membership predicate.
	Correlated bool
	// DirectOuterColumn keeps a qualified reference in the EXISTS scope when Correlated is set.
	DirectOuterColumn bool
	// Traversal selects a direction for recursive resource checks. Use
	// TraversalFromActor when scanning many rows for an actor with few grants.
	// For these checks, TraversalFromActor takes precedence over Correlated.
	Traversal TraversalDirection
}

// SQLFragment contains PostgreSQL SQL and ordered bind values for composition.
type SQLFragment = aot.SQLFragment

// SQLCompilerConfig supplies a program and mappings for connection-free compilation.
type SQLCompilerConfig struct {
	Program       string
	Sources       []Source
	SourcesJSON   []byte
	Authorization bool
	UseSearchPath bool
	// DefensiveCollation applies binary equality to text from nondeterministic collations.
	DefensiveCollation bool
	RuntimeOptions     *RuntimeOptions
}

// SQLCompiler prepares parameterized PostgreSQL statements for one program.
type SQLCompiler struct{ program *preparedProgram }

// NewSQLCompiler prepares a program for PostgreSQL without opening a connection.
func NewSQLCompiler(cfg SQLCompilerConfig) (*SQLCompiler, error) {
	schema := "public"
	if cfg.UseSearchPath {
		schema = ""
	}
	sources, err := ResolveSources(cfg.Sources, cfg.SourcesJSON)
	if err != nil {
		return nil, err
	}
	program, err := prepareProgram(cfg.Program, sources, schema, cfg.RuntimeOptions, "", cfg.Authorization, cfg.DefensiveCollation)
	if err != nil {
		return nil, err
	}
	return &SQLCompiler{program}, nil
}

// Tables returns the table metadata a generated client can pass to aot.VerifyTables.
func (c *SQLCompiler) Tables() []aot.Table {
	sources := c.program.plan.Sources()
	tables := make([]aot.Table, 0, len(sources))
	for _, source := range sources {
		columns := make([]aot.Column, len(source.Columns))
		for i, column := range source.Columns {
			columns[i] = aot.Column{Column: column.Name, PhysicalType: language.PhysicalType(column.Physical)}
		}
		tables = append(tables, aot.Table{
			Schema: source.Schema, Table: source.Table, Columns: columns,
			WhereColumns: pg.WhereColumns(source.Where), WhereSQL: pg.RenderWhere(source.Where, "", c.program.defensiveCollation),
		})
	}
	return tables
}

// CompileMode selects the result returned by a compiled query.
type CompileMode string

const (
	CompileCheck    CompileMode = "check"
	CompileBindings CompileMode = "bindings"
	CompileProof    CompileMode = "proof"
)

// SQLStatement contains a query and the positional values it binds.
type SQLStatement struct {
	SQL              string   `json:"sql"`
	Parameters       []any    `json:"parameters"`
	ParameterOrigins []string `json:"parameterOrigins,omitempty"`
}

// Compile prepares the statement a client would use to evaluate the query.
func (c *SQLCompiler) Compile(q Query, mode CompileMode, opts ...CallOption) (SQLStatement, error) {
	o := collect(opts)
	var result pg.Mode
	switch mode {
	case CompileCheck:
		result = pg.Check
	case CompileBindings:
		result = pg.Bindings
	case CompileProof:
		result = pg.Proof
		if !c.program.plan.PositiveProof(engine.Of(q)) {
			result = pg.Check
		}
	default:
		return SQLStatement{}, engine.Invalid("invalid-argument", "unknown compilation mode %q", mode)
	}
	request := evaluationRequest(q, o, result)
	if result == pg.Bindings {
		limit, err := requestLimit(o)
		if err != nil {
			return SQLStatement{}, err
		}
		request.Limit = limit
	}
	statement, err := c.program.prepare(request)
	if err != nil {
		return SQLStatement{}, err
	}
	return SQLStatement{statement.SQL, append([]any{}, statement.Parameters...), slices.Clone(statement.Origins)}, nil
}

// SQL returns the authorization fragment composer.
func (c *SQLCompiler) SQL() SQLComposer { return SQLComposer{c.program} }

// SQLComposer compiles fragments without acquiring a database connection.
type SQLComposer struct{ program *preparedProgram }

// SQL returns the PostgreSQL fragment compiler for this authorization policy.
func (c *AuthorizationClient) SQL() SQLComposer { return SQLComposer{c.preparedProgram} }

// Enumerate returns a distinct one-column SELECT for one typed placeholder.
func (c SQLComposer) Enumerate(actor, action, resource EnumArg, opts SQLOptions) (SQLFragment, error) {
	return c.compile([]EnumArg{actor, action, resource}, SQLColumn{}, opts)
}

// Exists returns an authorization predicate for an actor or resource column.
func (c SQLComposer) Exists(actor, action, resource EnumArg, opts SQLOptions) (SQLFragment, error) {
	args := []EnumArg{actor, action, resource}
	var column SQLColumn
	for i, arg := range args {
		if reference, ok := arg.(SQLColumn); ok {
			if i == 1 || reference.reference == "" || column.reference != "" {
				return SQLFragment{}, engine.Invalid("invalid-column", "exists requires one actor or resource column")
			}
			column = reference
			args[i] = Typed(reference.qualifier)
		}
	}
	if column.reference == "" {
		return SQLFragment{}, engine.Invalid("invalid-column", "exists requires one actor or resource column")
	}
	return c.compile(args, column, opts)
}

func (c SQLComposer) compile(args []EnumArg, reference SQLColumn, opts SQLOptions) (SQLFragment, error) {
	switch opts.Traversal {
	case TraversalAuto, TraversalFromResource, TraversalFromActor:
	default:
		return SQLFragment{}, engine.Invalid("invalid-argument", "unknown traversal direction %q", opts.Traversal)
	}
	if !c.program.authorization {
		return SQLFragment{}, engine.Invalid("invalid-argument", "SQL fragments require the authorization profile")
	}
	terms, qualifier, position, err := fragmentQuery(args)
	if err != nil {
		return SQLFragment{}, err
	}
	if qualifier == "" && reference.reference != "" {
		qualifier = c.program.plan.InferQualifier(engine.Relation{Name: "authorize", Arity: 3}, position)
		terms[position] = TypedVar(qualifier, "value")
	}
	if qualifier == "" {
		return SQLFragment{}, engine.Invalid("invalid-column", "SQL fragments require a logical type qualifier")
	}
	request := evaluationRequest(authorizationQuery(terms[0], terms[1], terms[2]), options{
		context: opts.ContextFacts, runtime: opts.RuntimeBindings,
	}, pg.Bindings)
	if err := c.program.validateRequest(request); err != nil {
		return SQLFragment{}, err
	}
	physical, err := c.physicalType(language.Tag(qualifier), opts.PhysicalType)
	if err != nil {
		return SQLFragment{}, err
	}
	start := opts.StartParameter
	if start == 0 {
		start = 1
	}
	if start < 1 || start > 65535 {
		return SQLFragment{}, engine.Invalid("parameter-limit-exceeded", "invalid first PostgreSQL bind index %d", start)
	}
	if opts.Column == "" {
		opts.Column = "value"
	}
	column, err := pg.FragmentIdentifier(opts.Column, 1)
	if err != nil {
		return SQLFragment{}, err
	}
	result := SQLFragment{
		Parameters: []any{}, ParameterOrigins: []string{}, StartParameter: start,
		NextParameter: start, PhysicalType: physical, Dialect: "postgres",
	}
	exists := reference.reference != ""
	if !exists {
		result.Column = opts.Column
	}
	action, actionBound := terms[1].(GroundTerm)
	if actionBound && !c.program.plan.AllowsAction(action.StringValue()) {
		return c.empty(result, column, exists)
	}
	request.DefensiveCollation = c.program.defensiveCollation
	request.Distinct, request.Fragment, request.Start = !exists, true, start
	typed := pg.TypedColumn{Position: position, Tag: language.Tag(qualifier), Physical: physical}
	if exists {
		request.Correlated = opts.Correlated
		request.Traversal = string(opts.Traversal)
		request.Outer = &pg.OuterColumn{Reference: reference.reference, Direct: opts.DirectOuterColumn && opts.Correlated, TypedColumn: typed}
	} else {
		request.Projection = &typed
	}
	statement, err := c.program.compiler.Prepare(request)
	if err != nil {
		return SQLFragment{}, err
	}
	if statement.StaticFalse {
		return c.empty(result, column, exists)
	}
	result.Parameters = append(result.Parameters, statement.Parameters...)
	result.ParameterOrigins = append(result.ParameterOrigins, statement.Origins...)
	result.NextParameter += len(statement.Parameters)
	if statement.Predicate {
		result.SQL = statement.SQL
	} else if exists {
		result.SQL = "EXISTS (" + statement.SQL + ")"
	} else {
		result.SQL = pg.Projection(statement, physical, column)
	}
	return c.verify(result)
}

func (c SQLComposer) empty(fragment SQLFragment, column string, exists bool) (SQLFragment, error) {
	fragment.SQL = "FALSE"
	if !exists {
		fragment.SQL = "SELECT NULL::" + fragment.PhysicalType + " AS " + column + " WHERE FALSE"
	}
	return c.verify(fragment)
}

func (c SQLComposer) verify(fragment SQLFragment) (SQLFragment, error) {
	if err := c.program.compiler.VerifyFragment(fragment.SQL, fragment.StartParameter, len(fragment.Parameters)); err != nil {
		return SQLFragment{}, err
	}
	return fragment, nil
}

func fragmentQuery(args []EnumArg) ([]Term, string, int, error) {
	terms := make([]Term, len(args))
	qualifier, position := "", -1
	for i, argument := range args {
		switch term := argument.(type) {
		case placeholder:
			if position >= 0 {
				return nil, "", 0, engine.Invalid("invalid-argument", "SQL fragment requires exactly one placeholder")
			}
			qualifier, position = string(term), i
			terms[i] = TypedVar(qualifier, "value")
		case GroundTerm:
			if i == 1 && term.Kind() != "string" {
				return nil, "", 0, engine.Invalid("invalid-argument", "action must be a string")
			}
			terms[i] = term
		case string:
			if i != 1 {
				return nil, "", 0, engine.Invalid("invalid-argument", "string shorthand is available only for action")
			}
			terms[i] = String(term)
		default:
			return nil, "", 0, engine.Invalid("invalid-argument", "invalid SQL argument at position %d", i)
		}
	}
	if position < 0 {
		return nil, "", 0, engine.Invalid("invalid-argument", "SQL fragment requires a placeholder")
	}
	return terms, qualifier, position, nil
}

func (c SQLComposer) physicalType(tag, requested string) (string, error) {
	var available []string
	for _, source := range c.program.sources {
		for _, term := range source.Terms {
			termTag, err := term.Type.tag()
			if err != nil || termTag != tag {
				continue
			}
			physical := language.PhysicalType(term.PhysicalType)
			if !slices.Contains(available, physical) {
				available = append(available, physical)
			}
		}
	}
	if len(available) == 0 && requested != "" {
		switch tag {
		case "integer":
			available = []string{"integer", "bigint"}
		case "boolean":
			available = []string{"boolean"}
		default:
			available = []string{"text", "uuid"}
		}
	}
	if requested == "" && len(available) == 1 {
		return available[0], nil
	}
	if requested != "" {
		normalized := language.PhysicalType(requested)
		if slices.Contains(available, normalized) {
			return normalized, nil
		}
	}
	return "", engine.Invalid("invalid-physical-type", "SQL type %q does not match %s (%s)",
		requested, tag, fmt.Sprint(available))
}
