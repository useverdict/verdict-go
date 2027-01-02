package verdict

import (
	"fmt"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/pg"
	"useverdict.dev/go/verdict/internal/values"
	"useverdict.dev/go/verdict/types"
)

// SQLColumn is a validated reference to a caller-owned outer query column.
type SQLColumn struct {
	table        string
	reference    string
	qualifier    string
	physicalType string
}

// Column identifies an outer query column for SQLComposer.IsAuthorized.
func Column(reference, qualifier string) (SQLColumn, error) {
	quoted, err := pg.FragmentIdentifier(reference, 3)
	return SQLColumn{reference: quoted, qualifier: qualifier}, err
}

// WithPhysicalType supplies the database column type of this column.
func (c SQLColumn) WithPhysicalType(physicalType string) SQLColumn {
	c.physicalType = physicalType
	return c
}

// WithTable asserts that this qualified outer resource column belongs directly to the
// named physical table (with unmodified column names) so IsAuthorized can
// read @primary_key-annotated root table columns directly from the outer row.
// The qualifier must bind to the table itself, without a CTE, subquery, or column alias list.
// Use a table or schema.table name. PostgreSQL defaults to public unless
// UseSearchPath is enabled. For SQLite, match the schema in the policy.
// An empty table clears the assertion.
func (c SQLColumn) WithTable(table string) SQLColumn {
	c.table = table
	return c
}

// TraversalDirection controls how SQLComposer.IsAuthorized seeds recursive hierarchies.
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
	ContextModes   ContextModes
	TemplateOnly   bool
	StartParameter int
	// PhysicalType sets the output type or the type of a single outer column.
	// SQLColumn.WithPhysicalType takes precedence for an outer column.
	PhysicalType    string
	Column          string
	ContextFacts    []Fact
	RuntimeBindings map[string]GroundTerm
	// RuntimeParameters supplies symbolic bindings by their declared policy names.
	RuntimeParameters map[string]string
	// DirectOuterColumn keeps a qualified reference in the EXISTS scope when Correlated is set.
	DirectOuterColumn bool
	// Correlated forces IsAuthorized to use a correlated subquery. Use it when
	// the database chooses a slower plan for the default membership predicate.
	Correlated bool
	// Traversal selects a direction for recursive resource checks. Use
	// TraversalFromActor when scanning many rows for an actor with few grants.
	// For these checks, TraversalFromActor takes precedence over Correlated.
	Traversal TraversalDirection
}

// SQLFragment contains SQL and ordered bind values for composition.
type SQLFragment = types.SQLFragment

// SQLCompilerConfig supplies a program and mappings for connection-free compilation.
type SQLCompilerConfig struct {
	// Database selects the SQL dialect. The default is postgres.
	Database      string
	Program       string
	Sources       []Source
	SourcesJSON   []byte
	Authorization bool
	UseSearchPath bool
	// DefensiveCollation applies binary equality to text from nondeterministic collations.
	DefensiveCollation bool
	RuntimeOptions     *RuntimeOptions
}

// SQLCompiler prepares parameterized SQL statements for one program.
type SQLCompiler struct{ program *preparedProgram }

// NewSQLCompiler prepares a program without opening a connection.
func NewSQLCompiler(cfg SQLCompilerConfig) (*SQLCompiler, error) {
	database := cfg.Database
	if database == "" {
		database = "postgres"
	}
	schema := "public"
	if cfg.UseSearchPath || database == "sqlite" {
		schema = ""
	}
	sources, err := ResolveSources(cfg.Sources, cfg.SourcesJSON)
	if err != nil {
		return nil, err
	}
	program, err := prepareProgram(cfg.Program, sources, database, schema, cfg.RuntimeOptions, "", cfg.Authorization, cfg.DefensiveCollation)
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
			WhereColumns: pg.WhereColumns(source.Where), WhereSQL: c.program.compiler.RenderWhere(source.Where, "", c.program.defensiveCollation),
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
	Optimizations         []Optimization `json:"optimizations,omitempty"`
	SQL                   string         `json:"sql"`
	Parameters            []any          `json:"parameters"`
	ParameterOrigins      []string       `json:"parameterOrigins,omitempty"`
	ParameterPlaceholders []string       `json:"parameterPlaceholders,omitempty"`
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
		if !c.program.plan.HasPositiveProducer(engine.Of(q)) {
			result = pg.Check
		}
	default:
		return SQLStatement{}, engine.Invalid("invalid-argument", "unknown compilation mode %q", mode)
	}
	request := evaluationRequest(q, o, result)
	mapping, err := c.program.parameterize(&request, o.sqlRuntime)
	if err != nil {
		return SQLStatement{}, err
	}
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
	compiled := SQLStatement{Optimizations: statement.Optimizations,
		SQL: statement.SQL, Parameters: append([]any{}, statement.Parameters...),
		ParameterOrigins: slices.Clone(statement.Origins),
	}
	if len(mapping) != 0 {
		compiled.SQL, compiled.ParameterPlaceholders, _, err = c.program.applySQLParameters(
			compiled.SQL, compiled.Parameters, compiled.ParameterOrigins, 1, mapping)
		if err != nil {
			return SQLStatement{}, err
		}
		if err := c.program.compiler.VerifyFragment(compiled.SQL, 1, 0); err != nil {
			return SQLStatement{}, err
		}
	}
	return compiled, nil
}

// SQL returns the authorization fragment composer.
func (c *SQLCompiler) SQL() SQLComposer { return SQLComposer{c.program} }

// SQLComposer compiles fragments without acquiring a database connection.
type SQLComposer struct{ program *preparedProgram }

// SQL returns the SQL fragment compiler for this authorization policy.
func (c *AuthorizationClient) SQL() SQLComposer { return SQLComposer{c.preparedProgram} }

// AuthorizedIDs returns a distinct one-column SELECT for one typed placeholder.
func (c SQLComposer) AuthorizedIDs(actor, action, resource EnumArg, opts SQLOptions) (SQLFragment, error) {
	return c.compile([]EnumArg{actor, action, resource}, [3]SQLColumn{}, nil, opts)
}

// IsAuthorized returns an authorization predicate for outer actor and resource columns.
// At least one argument must be an outer column. Two outer columns are correlated directly.
// WithTable on the resource column requires a matching @table and @primary_key mapping
// and enables direct correlation even when Correlated is false.
func (c SQLComposer) IsAuthorized(actor, action, resource EnumArg, opts SQLOptions) (SQLFragment, error) {
	args := []EnumArg{actor, action, resource}
	var columns [3]SQLColumn
	for i, arg := range args {
		if reference, ok := arg.(SQLColumn); ok {
			if i == 1 || reference.reference == "" {
				return SQLFragment{}, engine.Invalid("invalid-column", "IsAuthorized requires a valid actor or resource column")
			}
			if reference.table != "" && i != 2 {
				return SQLFragment{}, engine.Invalid("invalid-column", "WithTable is only valid on the resource column")
			}
			columns[i] = reference
			args[i] = Typed(reference.qualifier)
		}
	}
	if columns[0].reference == "" && columns[2].reference == "" {
		return SQLFragment{}, engine.Invalid("invalid-column", "IsAuthorized requires an actor or resource column")
	}
	if columns[0].reference != "" && columns[2].reference != "" {
		if opts.PhysicalType != "" {
			return SQLFragment{}, engine.Invalid("invalid-physical-type", "specify physical types on each SQLColumn when correlating two columns")
		}
		if !strings.Contains(columns[0].reference, ".") || !strings.Contains(columns[2].reference, ".") {
			return SQLFragment{}, engine.Invalid("invalid-column", "direct correlated SQL requires qualified outer columns")
		}
	}
	return c.compile(args, columns, nil, opts)
}

// Filter returns a one-column SELECT for the candidate IDs that pass authorization.
// The candidate parameter holds an array of IDs with the given logical type.
func (c SQLComposer) Filter(actor, action EnumArg, candidates SQLParameter, opts SQLOptions) (SQLFragment, error) {
	if candidates.Qualifier() == "" {
		return SQLFragment{}, engine.Invalid("invalid-parameter", "uninitialized candidate parameter")
	}
	return c.compile([]EnumArg{actor, action, Typed(candidates.Qualifier())}, [3]SQLColumn{}, &candidates, opts)
}

func (c SQLComposer) compile(args []EnumArg, references [3]SQLColumn, candidates *SQLParameter, opts SQLOptions) (SQLFragment, error) {
	switch opts.Traversal {
	case TraversalAuto, TraversalFromResource, TraversalFromActor:
	default:
		return SQLFragment{}, engine.Invalid("invalid-argument", "unknown traversal direction %q", opts.Traversal)
	}
	if !c.program.authorization {
		return SQLFragment{}, engine.Invalid("invalid-argument", "SQL fragments require the authorization profile")
	}
	both := references[0].reference != "" && references[2].reference != ""
	terms, qualifier, position, err := fragmentQuery(args, both)
	if err != nil {
		return SQLFragment{}, err
	}
	reference := references[position]
	relation := engine.Relation{Name: "authorize", Arity: 3}
	if qualifier == "" && reference.reference != "" {
		qualifier = c.program.plan.InferQualifier(relation, position)
		terms[position] = TypedVar(qualifier, "value")
	}
	actorQualifier := references[0].qualifier
	if both && actorQualifier == "" {
		actorQualifier = c.program.plan.InferQualifier(relation, 0)
		if actorQualifier == "" {
			return SQLFragment{}, engine.Invalid("invalid-column", "SQL fragments require a logical type qualifier for the actor column")
		}
		terms[0] = TypedVar(actorQualifier, "actor")
	}
	if qualifier == "" {
		return SQLFragment{}, engine.Invalid("invalid-column", "SQL fragments require a logical type qualifier")
	}
	request := evaluationRequest(authorizationQuery(terms[0], terms[1], terms[2]), options{
		context: opts.ContextFacts, contextModes: opts.ContextModes, templateOnly: opts.TemplateOnly, runtime: opts.RuntimeBindings,
	}, pg.Bindings)
	mapping, err := c.program.parameterize(&request, opts.RuntimeParameters)
	if err != nil {
		return SQLFragment{}, err
	}
	if err := c.program.validateRequest(request); err != nil {
		return SQLFragment{}, err
	}
	requestedPhysical := reference.physicalType
	if requestedPhysical == "" {
		requestedPhysical = opts.PhysicalType
	}
	physical, err := c.physicalType(request, language.Tag(qualifier), requestedPhysical)
	if err != nil {
		return SQLFragment{}, err
	}
	if both {
		actor := references[0]
		tag := language.Tag(actorQualifier)
		actorPhysical, err := c.physicalType(request, tag, actor.physicalType)
		if err != nil {
			return SQLFragment{}, err
		}
		request.OuterActor = &pg.OuterColumn{Reference: actor.reference, Direct: true,
			TypedColumn: pg.TypedColumn{Position: 0, Tag: tag, Physical: actorPhysical}}
	}
	typed := pg.TypedColumn{Position: position, Tag: language.Tag(qualifier), Physical: physical}
	var root *pg.RootTable
	if reference.table != "" {
		root, err = pg.ResolveRootTable(c.program.plan, c.program.defaultSchema, reference.table, reference.reference, typed.Tag, typed.Physical)
		if err != nil {
			return SQLFragment{}, err
		}
	}
	start := opts.StartParameter
	if start == 0 {
		start = 1
	}
	if start < 1 || start > 65535 {
		return SQLFragment{}, engine.Invalid("parameter-limit-exceeded", "invalid first bind index %d", start)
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
		NextParameter: start, PhysicalType: physical, Dialect: c.program.database,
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
	if exists {
		request.Correlated = opts.Correlated || both || root != nil
		request.Traversal = string(opts.Traversal)
		direct := root != nil || both || opts.DirectOuterColumn || len(mapping) != 0 && opts.Correlated && strings.Contains(reference.reference, ".")
		request.Outer = &pg.OuterColumn{Reference: reference.reference, RootTable: root, Direct: direct && request.Correlated, TypedColumn: typed}
	} else {
		request.Projection = &typed
		if candidates != nil {
			request.Query.Terms[position] = TypedVar(qualifier, "candidate")
			request.Candidates = []GroundTerm{values.Sample(typed.Tag)}
			request.NativeArrayBinds = true
			mapping["candidate-array:value"] = candidates.Placeholder()
		}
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
		result.SQL = c.program.compiler.Projection(statement, physical, column)
	}
	if len(mapping) != 0 {
		result.SQL, result.ParameterPlaceholders, result.NextParameter, err = c.program.applySQLParameters(
			result.SQL, result.Parameters, result.ParameterOrigins, start, mapping)
		if err != nil {
			return SQLFragment{}, err
		}
	}
	return c.verify(result)
}

func (c SQLComposer) empty(fragment SQLFragment, column string, exists bool) (SQLFragment, error) {
	fragment.SQL = "FALSE"
	if !exists {
		if fragment.Dialect == "sqlite" {
			fragment.SQL = "SELECT NULL AS " + column + " WHERE FALSE"
		} else {
			fragment.SQL = "SELECT NULL::" + pg.SQLType(fragment.PhysicalType) + " AS " + column + " WHERE FALSE"
		}
	}
	return c.verify(fragment)
}

func (c SQLComposer) verify(fragment SQLFragment) (SQLFragment, error) {
	count := len(fragment.Parameters)
	if fragment.ParameterPlaceholders != nil {
		count = fragment.NextParameter - fragment.StartParameter
	}
	if err := c.program.compiler.VerifyFragment(fragment.SQL, fragment.StartParameter, count); err != nil {
		return SQLFragment{}, err
	}
	return fragment, nil
}

func fragmentQuery(args []EnumArg, bothColumns bool) ([]Term, string, int, error) {
	terms := make([]Term, len(args))
	qualifier, position := "", -1
	for i, argument := range args {
		switch term := argument.(type) {
		case placeholder:
			if bothColumns && i == 0 {
				terms[i] = TypedVar(string(term), "actor")
				continue
			}
			if position >= 0 {
				return nil, "", 0, engine.Invalid("invalid-argument", "SQL fragment requires exactly one placeholder")
			}
			qualifier, position = string(term), i
			terms[i] = TypedVar(qualifier, "value")
		case SQLParameter:
			if i == 1 && term.Qualifier() != "string" {
				return nil, "", 0, engine.Invalid("invalid-argument", "action parameter must be a string")
			}
			terms[i] = term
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

func (c SQLComposer) physicalType(request pg.Request, tag, requested string) (string, error) {
	if c.program.database == "sqlite" && requested != "" && requested != "text" && requested != "integer" && requested != "boolean" {
		return "", engine.Invalid("invalid-physical-type", "unsupported SQLite type %q", requested)
	}
	if requested == "" {
		physicalTypes := pg.ReachablePhysicalTypes(c.program.plan, request)[tag]
		if len(physicalTypes) == 1 {
			for physical := range physicalTypes {
				return physical, nil
			}
		}
	}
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
	if len(available) == 0 && c.program.database == "sqlite" {
		switch tag {
		case "integer", "boolean":
			available = []string{tag}
		default:
			available = []string{"text"}
		}
	} else if len(available) == 0 && requested != "" {
		switch tag {
		case "integer":
			available = []string{"integer", "bigint", "timestamptz:s", "timestamptz:ms"}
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

// Optimization describes a rewrite justified by a declared data invariant.
type Optimization = engine.Optimization

// AuditInvariant compiles a query returning one row if the named assumption
// is violated. It reads the original mappings without assuming any invariants.
func (c *SQLCompiler) AuditInvariant(id string, opts ...CallOption) (SQLStatement, error) {
	if id == "" {
		return SQLStatement{}, engine.Invalid("invalid-audit", "empty invariant ID")
	}
	o := collect(opts)
	request := evaluationRequest(Query{Name: engine.AuditPredicate}, o, pg.Check)
	request.AuditID = id
	request.DefensiveCollation = c.program.defensiveCollation
	stmt, err := c.program.compiler.Prepare(request)
	if err != nil {
		return SQLStatement{}, err
	}
	return SQLStatement{SQL: stmt.SQL, Parameters: stmt.Parameters, ParameterOrigins: stmt.Origins}, nil
}
