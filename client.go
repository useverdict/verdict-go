package verdict

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/dbstdsql"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/pg"
	"useverdict.dev/go/verdict/internal/values"
)

// Config supplies program input, the database backend, and request defaults.
type Config struct {
	Program      string
	Backend      Backend
	Key          string
	DefaultError func(actor GroundTerm, action string, resource GroundTerm) error
	// DecisionHooks observe authorization operations on clients created from this config.
	DecisionHooks []DecisionHook
	// DecisionGuards can deny authorization operations before SQL runs.
	DecisionGuards []DecisionGuard
	RuntimeOptions *RuntimeOptions
	// DefensiveCollation applies binary equality to text from nondeterministic collations.
	DefensiveCollation bool
}

// RuntimeOptions configures program-scoped compiler template retention.
// Zero fields use the default cache sizes. Negative sizes disable the affected cache.
type RuntimeOptions struct {
	SemanticEntries int
	SQLEntries      int
	SQLBytes        int
	MaxParameters   int
	MaxSQLBytes     int
}

// GeneralClient evaluates predicates directly.
type GeneralClient struct {
	*preparedProgram
	backend Backend
}

type preparedProgram struct {
	defaultSchema      string
	database           string
	plan               *engine.Plan
	compiler           *pg.Compiler
	sources            []Source
	constants          map[string]GroundTerm
	runtimeTypes       map[string]string
	key                string
	authorization      bool
	defensiveCollation bool
}

// AuthorizationClient provides authorization operations over allow and deny rules.
type AuthorizationClient struct {
	*evaluationClient
	defaultError func(GroundTerm, string, GroundTerm) error
	hooks        []DecisionHook
	guards       []DecisionGuard
}

type evaluationClient = GeneralClient

// NewGeneralClient captures a program for general predicate evaluation.
func NewGeneralClient(cfg Config) (*GeneralClient, error) { return newClient(cfg, false) }

// NewAuthorizationClient captures and validates an authorization policy.
func NewAuthorizationClient(cfg Config) (*AuthorizationClient, error) {
	client, err := newClient(cfg, true)
	if err != nil {
		return nil, err
	}
	return (&AuthorizationClient{evaluationClient: client, defaultError: cfg.DefaultError}).WithDecisionHooks(cfg.DecisionHooks...).WithDecisionGuards(cfg.DecisionGuards...), nil
}

func newClient(cfg Config, authorization bool) (*GeneralClient, error) {
	if cfg.Backend == nil {
		return nil, engine.Invalid("missing-backend", "a database backend is required")
	}
	database := "postgres"
	if configured, ok := cfg.Backend.(interface{ Database() string }); ok {
		database = configured.Database()
	}
	defaultSchema := "public"
	if configured, ok := cfg.Backend.(interface{ DefaultSchema() string }); ok {
		defaultSchema = configured.DefaultSchema()
	}
	program, err := prepareProgram(cfg.Program, cfg.Backend.Sources(), database, defaultSchema, cfg.RuntimeOptions, cfg.Key, authorization, cfg.DefensiveCollation)
	if err != nil {
		return nil, err
	}
	return &GeneralClient{preparedProgram: program, backend: cfg.Backend}, nil
}

func prepareProgram(text string, input []Source, database, defaultSchema string, runtime *RuntimeOptions, key string, authorization, defensiveCollation bool) (*preparedProgram, error) {
	program, err := language.Parse(text)
	if err != nil {
		var arity *language.ArityError
		if errors.As(err, &arity) {
			return nil, engine.Invalid("invalid-arity", "%v", err)
		}
		var undeclared *language.UndeclaredRuntimeVariable
		if errors.As(err, &undeclared) {
			return nil, engine.Invalid("undeclared-runtime-variable", "%v", err)
		}
		var unsupported *language.UnsupportedWhereRuntime
		if errors.As(err, &unsupported) {
			return nil, engine.Invalid("unsupported-where-runtime", "%v", err)
		}
		return nil, engine.Invalid("invalid-program", "%v", err)
	}
	if program.Database != database {
		return nil, engine.Invalid("database-mismatch", "File declares @database(%q), which conflicts with the %q backend", program.Database, database)
	}
	requestedProfile := "general"
	if authorization {
		requestedProfile = "authorization"
	}
	if program.Profile != "" && program.Profile != requestedProfile {
		return nil, engine.Invalid("profile-mismatch", "File declares @profile(%q), which conflicts with the requested '%s' profile", program.Profile, requestedProfile)
	}
	sources, err := CaptureSources(input)
	if err != nil {
		return nil, err
	}
	inline := slices.Clone(program.Sources)
	program.Sources = nil
	for i := range sources {
		if sources[i].Schema == "" {
			sources[i].Schema = defaultSchema
		}
		mapping, err := sources[i].mapping()
		if err != nil {
			return nil, err
		}
		program.Sources = append(program.Sources, mapping)
	}
	for _, source := range inline {
		if err := engine.ValidateSource(source); err != nil {
			return nil, err
		}
		if source.Schema == "" {
			source.Schema = defaultSchema
		}
		if !slices.ContainsFunc(program.Sources, func(existing language.Source) bool {
			return source.Predicate == existing.Predicate && source.Table == existing.Table &&
				source.Schema == existing.Schema && slices.EqualFunc(source.Columns, existing.Columns, equalColumn) &&
				reflect.DeepEqual(source.Where, existing.Where)
		}) {
			program.Sources = append(program.Sources, source)
			sources = append(sources, sourceFromMapping(source))
		}
	}
	if len(program.Sources) == 0 && len(program.Context) == 0 {
		return nil, engine.Invalid("missing-sources", "programs require at least one table source or context declaration")
	}
	cache := RuntimeOptions{}
	if runtime != nil {
		cache = *runtime
	}
	if cache.SemanticEntries == 0 {
		cache.SemanticEntries = 64
	}
	if cache.SQLEntries == 0 {
		cache.SQLEntries = 64
	}
	if cache.SQLBytes == 0 {
		cache.SQLBytes = 4 * 1024 * 1024
	}
	if cache.SQLBytes < 0 {
		cache.SQLEntries = 0
	}
	if cache.MaxParameters <= 0 || cache.MaxParameters > 65535 {
		cache.MaxParameters = 65535
	}
	if cache.MaxSQLBytes <= 0 {
		cache.MaxSQLBytes = 32 * 1024 * 1024
	}
	plan, err := engine.Build(program, authorization, cache.SemanticEntries)
	if err != nil {
		return nil, err
	}
	if key == "" {
		digest := sha256.Sum256([]byte(text))
		key = hex.EncodeToString(digest[:])
	}
	newCompiler := pg.NewCompiler
	if database == "sqlite" {
		newCompiler = pg.NewSQLiteCompiler
	}
	return &preparedProgram{
		defaultSchema:      defaultSchema,
		database:           database,
		plan:               plan,
		defensiveCollation: defensiveCollation,
		compiler:           newCompiler(plan, cache.SQLEntries, cache.SQLBytes, cache.MaxParameters, cache.MaxSQLBytes),
		sources:            sources,
		constants:          program.Constants,
		runtimeTypes:       program.RuntimeTypes,
		key:                key,
		authorization:      authorization,
	}, nil
}

func equalColumn(a, b language.Column) bool {
	if a.Name != b.Name || a.Physical != b.Physical || a.Tag != b.Tag {
		return false
	}
	if a.Literal == nil || b.Literal == nil {
		return a.Literal == b.Literal
	}
	return *a.Literal == *b.Literal
}

// Check evaluates a fully bound query.
func (c *GeneralClient) Check(ctx context.Context, q Query, opts ...CallOption) (bool, error) {
	o := collect(opts)
	return c.check(ctx, evaluationRequest(q, o, pg.Check), o)
}

func (c *GeneralClient) check(ctx context.Context, request pg.Request, o options) (bool, error) {
	statement, err := c.prepare(request)
	if err != nil {
		return false, err
	}
	session, err := c.bind(o)
	if err != nil {
		return false, err
	}
	var result bool
	err = eachRow(ctx, session, statement, func(rows Rows) error { return rows.Scan(&result) })
	return result, err
}

// QueryResult holds binding rows and whether a positive limit excluded matches.
type QueryResult struct {
	Bindings  []map[string]GroundTerm
	Truncated bool
}

// Query evaluates a predicate and projects named variables.
func (c *GeneralClient) Query(ctx context.Context, q Query, opts ...QueryOption) (QueryResult, error) {
	o := collect(opts)
	limit, err := requestLimit(o)
	if err != nil {
		return QueryResult{}, err
	}
	request := evaluationRequest(q, o, pg.Bindings)
	request.Limit = limit
	statement, err := c.prepare(request)
	if err != nil {
		return QueryResult{}, err
	}
	session, err := c.bind(o)
	if err != nil {
		return QueryResult{}, err
	}
	bindings, err := bindingRows(ctx, session, statement)
	if err != nil {
		return QueryResult{}, err
	}
	if o.limit > 0 && len(bindings) > o.limit {
		if o.overflow == OverflowThrow {
			return QueryResult{}, &QueryLimitExceededError{Limit: o.limit}
		}
		return QueryResult{bindings[:o.limit], o.overflow == OverflowTruncate}, nil
	}
	return QueryResult{Bindings: bindings}, nil
}

// ProofStep is one grounded fact or derived claim in a successful witness.
type ProofStep struct {
	Fact      Fact
	RuleIndex int
	Supports  int
	Bindings  map[string]GroundTerm
}

// ProofEvidence is a finite witness for a successful bound query.
type ProofEvidence struct{ Steps []ProofStep }

// ProofContext records the inputs evaluated for a proof.
type ProofContext struct {
	ProgramID       string
	Query           Query
	RuntimeBindings map[string]GroundTerm
	ExecutionScope  string
}

// ProofResult records the decision and, when available, its witness.
type ProofResult struct {
	Result   bool
	Evidence *ProofEvidence
	Reason   string
	Context  ProofContext
}

// Prove evaluates a bound query and returns a finite successful witness when available.
func (c *GeneralClient) Prove(ctx context.Context, q Query, opts ...CallOption) (ProofResult, error) {
	o := collect(opts)
	request := evaluationRequest(q, o, pg.Proof)
	if !c.plan.PositiveProof(engine.Of(q)) {
		decision := request
		decision.Mode = pg.Check
		allowed, err := c.check(ctx, decision, o)
		if err != nil {
			return ProofResult{}, err
		}
		reason := "query did not match"
		if allowed {
			reason = "proof evidence is unavailable for negation or comparison"
		}
		return ProofResult{Result: allowed, Reason: reason, Context: c.proofContext(q, request, o)}, nil
	}
	statement, err := c.prepare(request)
	if err != nil {
		return ProofResult{}, err
	}
	session, err := c.bind(o)
	if err != nil {
		return ProofResult{}, err
	}
	result := ProofResult{
		Reason:  "query did not match",
		Context: c.proofContext(q, request, o),
	}
	err = eachRow(ctx, session, statement, func(rows Rows) error {
		var witness string
		if err := rows.Scan(&witness); err != nil {
			return err
		}
		if statement.ProofPath != nil {
			result.Result = true
			witnessSteps, err := statement.ProofPath.Decode(witness, request)
			if err != nil {
				result.Reason = "proof evidence is incomplete"
				return nil
			}
			steps := make([]ProofStep, len(witnessSteps))
			for i, step := range witnessSteps {
				steps[i] = ProofStep(step)
			}
			result.Evidence, result.Reason = &ProofEvidence{steps}, ""
			return nil
		}
		steps, err := decodeProof(witness)
		if err != nil {
			return err
		}
		result.Result, result.Evidence, result.Reason = true, &ProofEvidence{steps}, ""
		return nil
	})
	return result, err
}

func (c *GeneralClient) proofContext(q Query, request pg.Request, o options) ProofContext {
	scope := "statement"
	if session, err := c.bind(o); err == nil {
		if scoped, ok := session.(interface{ ProofScope() string }); ok {
			scope = scoped.ProofScope()
		}
	}
	return ProofContext{c.key, Query{Name: q.Name, Terms: slices.Clone(q.Terms)}, request.Runtime, scope}
}

// VerifyTables verifies the application tables and views referenced by the program's sources.
func (c *GeneralClient) VerifyTables(ctx context.Context, opts ...CallOption) error {
	o := collect(opts)
	if err := c.rejectConstantOverrides(o.runtime); err != nil {
		return err
	}
	if err := c.plan.ValidateContext(o.context, c.authorization); err != nil {
		return err
	}
	session, err := c.bind(o)
	if err != nil {
		return err
	}
	return c.backend.VerifyTables(ctx, session, c.sources)
}

// bind selects the session for one call. Per-call adapter overrides are
// rejected on clients bound to a transaction so authorization decisions cannot
// silently escape the caller's transaction.
func (c *GeneralClient) bind(o options) (db.Session, error) {
	if len(o.adapters) > 0 && aot.IsTransaction(c.backend.Adapter()) {
		return nil, &PostgresBackendError{Code: "invalid-connection", Err: errors.New("cannot override adapter on a transaction-bound client")}
	}
	switch len(o.adapters) {
	case 0:
		return c.backend.Adapter(), nil
	case 1:
		if !db.IsNil(o.adapters[0]) {
			if c.database == "sqlite" {
				return dbstdsql.ForSQLite(o.adapters[0]), nil
			}
			return o.adapters[0], nil
		}
		return nil, &PostgresBackendError{Code: "invalid-connection", Err: errors.New("nil per-call adapter")}
	default:
		return nil, &PostgresBackendError{Code: "invalid-connection", Err: errors.New("multiple per-call adapters")}
	}
}

// evaluationRequest captures explicit runtime bindings for compilation and execution.
func evaluationRequest(q Query, o options, mode pg.Mode) pg.Request {
	return pg.Request{Query: q, Context: o.context, Runtime: maps.Clone(o.runtime), Mode: mode}
}

func (c *preparedProgram) prepare(request pg.Request) (pg.Statement, error) {
	if err := c.validateRequest(request); err != nil {
		return pg.Statement{}, err
	}
	request.DefensiveCollation = c.defensiveCollation
	return c.compiler.Prepare(request)
}

// rejectConstantOverrides checks explicit bindings before any evaluation can fold away their use.
func (c *preparedProgram) rejectConstantOverrides(bindings map[string]GroundTerm) error {
	for name := range bindings {
		if _, exists := c.constants[name]; exists {
			return engine.Invalid("constant-runtime-binding", "runtime binding %q cannot override a policy constant", name)
		}
	}
	return nil
}

func (c *preparedProgram) validateRequest(request pg.Request) error {
	return c.validateRequestInputs(request, false)
}

func (c *preparedProgram) validateRequestInputs(request pg.Request, allowAbsentIDs bool) error {
	if err := c.rejectConstantOverrides(request.Runtime); err != nil {
		return err
	}
	if err := c.plan.ValidateContext(request.Context, c.authorization); err != nil {
		return err
	}
	if err := values.Identifier(request.Query.Name); err != nil {
		return engine.Invalid("invalid-query", "%v", err)
	}
	if err := engine.ValidateArity(request.Query.Name, len(request.Query.Terms)); err != nil {
		return err
	}
	for _, term := range request.Query.Terms {
		switch t := term.(type) {
		case values.Parameter:
			return engine.Invalid("invalid-parameter", "SQL parameters require the SQL compiler")
		case values.GroundTerm:
			if allowAbsentIDs && t.Tag() == "" {
				continue
			}
			if err := t.Validate(); err != nil {
				return engine.Invalid("invalid-term", "%v", err)
			}
		case values.Variable:
			if t.Name == "" || (t.Type != "" && values.Identifier(t.Type) != nil) {
				return engine.Invalid("invalid-term", "invalid variable or qualifier")
			}
		}
	}
	for key, term := range request.Runtime {
		if err := term.Validate(); err != nil {
			return engine.Invalid("invalid-term", "runtime binding %q: %v", key, err)
		}
		if tag := c.runtimeTypes[key]; tag != "" && tag != term.Tag() {
			return engine.Invalid("runtime-binding-type-mismatch", "runtime binding %q requires %s, got %s", key, tag, term.Tag())
		}
	}
	return nil
}

func bindingRows(ctx context.Context, session db.Session, statement pg.Statement) ([]map[string]GroundTerm, error) {
	bindings := make([]map[string]GroundTerm, 0)
	err := eachRow(ctx, session, statement, func(rows Rows) error {
		if len(statement.Bindings) == 0 {
			var unit int
			if err := rows.Scan(&unit); err != nil {
				return err
			}
			bindings = append(bindings, map[string]GroundTerm{})
			return nil
		}
		encoded := make([]string, 2*len(statement.Bindings))
		dest := make([]any, len(encoded))
		for i := range encoded {
			dest[i] = &encoded[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		binding := make(map[string]GroundTerm, len(statement.Bindings))
		for i, name := range statement.Bindings {
			term, err := values.Decode(encoded[2*i], encoded[2*i+1])
			if err != nil {
				return err
			}
			binding[name] = term
		}
		bindings = append(bindings, binding)
		return nil
	})
	return bindings, err
}

func eachRow(ctx context.Context, session db.Session, statement pg.Statement, visit func(Rows) error) (err error) {
	if pg.Capture(ctx, statement) || statement.StaticFalse {
		return nil
	}
	pg.Observe(ctx, statement)
	rows, err := session.Query(ctx, statement.SQL, statement.Parameters...)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); err == nil {
			err = closeErr
		}
	}()
	var current Rows = rows
	if statement.ComparisonValidation {
		current = guardedRows{rows}
	}
	for rows.Next() {
		if err := visit(current); err != nil && !errors.Is(err, noDataRow) {
			return err
		}
	}
	return rows.Err()
}

var noDataRow = errors.New("no data row after comparison validation")

type guardedRows struct{ Rows }

func (r guardedRows) Scan(dest ...any) error {
	var invalid, found bool
	if err := r.Rows.Scan(append([]any{&invalid, &found}, dest...)...); err != nil {
		return err
	}
	if invalid {
		return engine.Invalid("invalid-identity-operand", "ordering comparisons cannot use an identity operand")
	}
	if !found {
		return noDataRow
	}
	return nil
}

func requestLimit(o options) (int, error) {
	if o.overflow > OverflowThrow || o.overflow != overflowDefault && o.limit < 1 {
		return 0, engine.Invalid("invalid-limit", "overflow requires an enabled limit and a supported overflow mode")
	}
	if o.limit < 1 {
		return 0, nil
	}
	if o.limit == math.MaxInt {
		return o.limit, nil
	}
	return o.limit + 1, nil
}

func decodeProof(witness string) ([]ProofStep, error) {
	var encoded [][]json.RawMessage
	if err := json.Unmarshal([]byte(witness), &encoded); err != nil {
		return nil, err
	}
	steps := make([]ProofStep, 0, len(encoded))
	for _, raw := range encoded {
		if len(raw) != 5 {
			return nil, fmt.Errorf("invalid proof step")
		}
		var step ProofStep
		var terms [][2]string
		if err := json.Unmarshal(raw[0], &step.Fact.Name); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw[1], &terms); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw[2], &step.RuleIndex); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw[3], &step.Supports); err != nil {
			return nil, err
		}
		var bindings map[string][1][2]string
		if err := json.Unmarshal(raw[4], &bindings); err != nil {
			return nil, err
		}
		step.Bindings = make(map[string]GroundTerm, len(bindings))
		for name, pair := range bindings {
			term, err := values.Decode(pair[0][0], pair[0][1])
			if err != nil {
				return nil, err
			}
			step.Bindings[name] = term
		}
		for _, pair := range terms {
			term, err := values.Decode(pair[0], pair[1])
			if err != nil {
				return nil, err
			}
			step.Fact.Terms = append(step.Fact.Terms, term)
		}
		steps = append(steps, step)
	}
	return steps, nil
}
