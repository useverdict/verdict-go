package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	verdictpgx "useverdict.dev/go/verdict/pgx"
	"useverdict.dev/go/verdict/sqlgen"
	verdictsql "useverdict.dev/go/verdict/stdsql"
)

const defaultPostgresDSN = "postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable"

const (
	AdapterSQLite = "sqlite"
	AdapterPGX    = "pgx"
	AdapterStdSQL = "stdsql"
)

var (
	ruleIDPattern            = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*$`)
	uuidPattern              = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	logicalGlobalTSPattern   = regexp.MustCompile(`declare\s+\$[A-Za-z_][A-Za-z0-9_]*\s*:\s*timestamptz\b`)
	logicalPredTSDeclPattern = regexp.MustCompile(`declare\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\btimestamptz\b`)
)

var ruleCompOps = map[string]string{
	"eq":  "=",
	"neq": "!=",
	"lt":  "<",
	"lte": "<=",
	"gt":  ">",
	"gte": ">=",
}

var kindRank = map[string]int{
	"bool":        0,
	"int":         1,
	"timestamptz": 2,
	"string":      3,
	"identity":    4,
}

type GroundValue struct {
	Kind        string `json:"kind"`
	EntityType  string `json:"entityType,omitempty"`
	ID          string `json:"id,omitempty"`
	Value       any    `json:"value,omitempty"`
	EpochMicros string `json:"epochMicros,omitempty"`
	ISO         string `json:"iso,omitempty"`
}

// MarshalJSON encodes GroundValue without dropping false booleans or empty strings.
func (g GroundValue) MarshalJSON() ([]byte, error) {
	switch g.Kind {
	case "bool":
		b, _ := g.BoolValue()
		return json.Marshal(struct {
			Kind  string `json:"kind"`
			Value bool   `json:"value"`
		}{Kind: "bool", Value: b})
	case "int":
		s, _ := g.StringValue()
		return json.Marshal(struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		}{Kind: "int", Value: s})
	case "string":
		s, _ := g.StringValue()
		return json.Marshal(struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		}{Kind: "string", Value: s})
	case "identity":
		return json.Marshal(struct {
			Kind       string `json:"kind"`
			EntityType string `json:"entityType"`
			ID         string `json:"id"`
		}{Kind: "identity", EntityType: g.EntityType, ID: g.ID})
	case "timestamptz":
		return json.Marshal(struct {
			Kind        string `json:"kind"`
			EpochMicros string `json:"epochMicros"`
			ISO         string `json:"iso"`
		}{Kind: "timestamptz", EpochMicros: g.EpochMicros, ISO: g.ISO})
	default:
		return nil, fmt.Errorf("unknown GroundValue kind %q", g.Kind)
	}
}

func (g GroundValue) BoolValue() (bool, error) {
	b, ok := g.Value.(bool)
	if !ok {
		return false, fmt.Errorf("expected bool value, got %T", g.Value)
	}
	return b, nil
}

func (g GroundValue) StringValue() (string, error) {
	s, ok := g.Value.(string)
	if !ok {
		return "", fmt.Errorf("expected string value, got %T", g.Value)
	}
	return s, nil
}

func (g GroundValue) Int64Value() (int64, error) {
	s, err := g.StringValue()
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(s, 10, 64)
}

func (g GroundValue) LogicalType() string {
	if g.Kind == "identity" {
		return g.EntityType
	}
	return g.Kind
}

type RuleTerm struct {
	Kind     string       `json:"kind"`
	Name     string       `json:"name,omitempty"`
	TypeName string       `json:"typeName,omitempty"`
	Value    *GroundValue `json:"value,omitempty"`
}

type ConditionAst struct {
	Kind      string         `json:"kind"`
	Predicate string         `json:"predicate,omitempty"`
	Terms     []RuleTerm     `json:"terms,omitempty"`
	Op        string         `json:"op,omitempty"`
	Left      *RuleTerm      `json:"left,omitempty"`
	Right     *RuleTerm      `json:"right,omitempty"`
	Items     []ConditionAst `json:"items,omitempty"`
}

type RuleHead struct {
	Predicate string     `json:"predicate"`
	Terms     []RuleTerm `json:"terms"`
}

type RuleAst struct {
	ID   string        `json:"id"`
	Head RuleHead      `json:"head"`
	Body *ConditionAst `json:"body,omitempty"`
}

type WhereAst struct {
	Kind   string       `json:"kind"`
	Column string       `json:"column,omitempty"`
	Op     string       `json:"op,omitempty"`
	Value  *GroundValue `json:"value,omitempty"`
	Items  []WhereAst   `json:"items,omitempty"`
}

type TableMappingColumn struct {
	Column   string `json:"column"`
	TermType string `json:"termType"`
}

type TableMappingDecl struct {
	Predicate string               `json:"predicate"`
	TableName string               `json:"tableName"`
	Columns   []TableMappingColumn `json:"columns"`
	Where     *WhereAst            `json:"where,omitempty"`
}

type PhysicalColumn struct {
	Name     string `json:"name"`
	SQLType  string `json:"sqlType"`
	Nullable bool   `json:"nullable"`
}

type PhysicalTable struct {
	Indexes []struct {
		Name    string   `json:"name"`
		Method  string   `json:"method"`
		Columns []string `json:"columns"`
	} `json:"indexes,omitempty"`
	TableName string                    `json:"tableName"`
	Columns   []PhysicalColumn          `json:"columns"`
	Rows      []map[string]*GroundValue `json:"rows"`
}

type PredicateDecl struct {
	SourceName    string   `json:"sourceName,omitempty"`
	Name          string   `json:"name"`
	ArgTypes      []string `json:"argTypes"`
	Kind          string   `json:"kind"`
	AcceptContext bool     `json:"acceptContext,omitempty"`
}

type GlobalDecl struct {
	Name     string `json:"name"`
	TypeName string `json:"typeName"`
}

type Declarations struct {
	Entities   []string           `json:"entities"`
	Predicates []PredicateDecl    `json:"predicates"`
	Globals    []GlobalDecl       `json:"globals"`
	Tables     []TableMappingDecl `json:"tables,omitempty"`
}

type Rules struct {
	Helpers []RuleAst `json:"helpers"`
	Allows  []RuleAst `json:"allows"`
	Denies  []RuleAst `json:"denies"`
}

type GroundFact struct {
	Predicate string        `json:"predicate"`
	Terms     []GroundValue `json:"terms"`
}

type QueryArg struct {
	Bound    *GroundValue `json:"bound,omitempty"`
	Free     string       `json:"free,omitempty"`
	TypeName string       `json:"typeName,omitempty"`
}

type BundleOperation struct {
	Terms          []GroundValue    `json:"terms,omitempty"`
	Mode           string           `json:"mode,omitempty"`
	Traversal      string           `json:"traversal,omitempty"`
	ActorColumn    string           `json:"actorColumn,omitempty"`
	ResourceColumn string           `json:"resourceColumn,omitempty"`
	Pairs          [][2]GroundValue `json:"pairs,omitempty"`
	Fragments      []struct {
		Action string `json:"action"`
	} `json:"fragments,omitempty"`
	ID              string        `json:"id"`
	Kind            string        `json:"kind"`
	Actor           *GroundValue  `json:"actor,omitempty"`
	Action          string        `json:"action,omitempty"`
	Resource        *GroundValue  `json:"resource,omitempty"`
	ResourceType    string        `json:"resourceType,omitempty"`
	Candidates      []GroundValue `json:"candidates,omitempty"`
	Correlated      bool          `json:"correlated,omitempty"`
	CandidateDomain []GroundValue `json:"candidateDomain,omitempty"`
	Predicate       string        `json:"predicate,omitempty"`
	Args            []QueryArg    `json:"args,omitempty"`
}

// MarshalJSON ensures sql.exists always emits the correlated boolean even when false.
func (op BundleOperation) MarshalJSON() ([]byte, error) {
	type alias BundleOperation
	if op.Kind != "sql.exists" {
		return json.Marshal(alias(op))
	}
	return json.Marshal(struct {
		alias
		Correlated bool `json:"correlated"`
	}{
		alias:      alias(op),
		Correlated: op.Correlated,
	})
}

type BundleRequest struct {
	ID              string                 `json:"id"`
	RuntimeBindings map[string]GroundValue `json:"runtimeBindings"`
	ContextFacts    []GroundFact           `json:"contextFacts"`
	Operations      []BundleOperation      `json:"operations"`
}

type SemanticBundle struct {
	Version          int             `json:"version"`
	Seed             string          `json:"seed"`
	Level            string          `json:"level"`
	Capabilities     []string        `json:"capabilities"`
	Declarations     Declarations    `json:"declarations"`
	Rules            Rules           `json:"rules"`
	RenderedPolicyVd string          `json:"renderedPolicyVd"`
	GroundFacts      []GroundFact    `json:"groundFacts"`
	PhysicalTables   []PhysicalTable `json:"physicalTables,omitempty"`
	Requests         []BundleRequest `json:"requests"`
}

type OperationResult struct {
	Steps  []GroundFact    `json:"steps,omitempty"`
	Kind   string          `json:"kind"`
	Reason string          `json:"reason,omitempty"`
	Value  *bool           `json:"value,omitempty"`
	Values []GroundValue   `json:"values,omitempty"`
	Tuples [][]GroundValue `json:"tuples,omitempty"`
}

// MarshalJSON ensures empty slices encode as [] rather than omitted or null.
func (r OperationResult) MarshalJSON() ([]byte, error) {
	switch r.Kind {
	case "proof":
		return json.Marshal(struct {
			Kind  string       `json:"kind"`
			Value *bool        `json:"value"`
			Steps []GroundFact `json:"steps"`
		}{r.Kind, r.Value, r.Steps})
	case "unsupported":
		if r.Reason == "" {
			return nil, errors.New("unsupported operation requires a reason")
		}
		return json.Marshal(struct {
			Kind   string `json:"kind"`
			Reason string `json:"reason"`
		}{Kind: r.Kind, Reason: r.Reason})
	case "boolean":
		v := false
		if r.Value != nil {
			v = *r.Value
		}
		return json.Marshal(struct {
			Kind  string `json:"kind"`
			Value bool   `json:"value"`
		}{Kind: "boolean", Value: v})
	case "values":
		vals := r.Values
		if vals == nil {
			vals = []GroundValue{}
		}
		return json.Marshal(struct {
			Kind   string        `json:"kind"`
			Values []GroundValue `json:"values"`
		}{Kind: "values", Values: vals})
	case "tuples":
		tuples := r.Tuples
		if tuples == nil {
			tuples = [][]GroundValue{}
		} else {
			normalized := make([][]GroundValue, len(tuples))
			for i, row := range tuples {
				if row == nil {
					normalized[i] = []GroundValue{}
				} else {
					normalized[i] = row
				}
			}
			tuples = normalized
		}
		return json.Marshal(struct {
			Kind   string          `json:"kind"`
			Tuples [][]GroundValue `json:"tuples"`
		}{Kind: "tuples", Tuples: tuples})
	default:
		return nil, fmt.Errorf("unknown OperationResult kind %q", r.Kind)
	}
}

func boolResult(v bool) OperationResult {
	return OperationResult{Kind: "boolean", Value: &v}
}

func valuesResult(vals []GroundValue) OperationResult {
	if vals == nil {
		vals = []GroundValue{}
	}
	return OperationResult{Kind: "values", Values: vals}
}

func tuplesResult(tuples [][]GroundValue) OperationResult {
	if tuples == nil {
		tuples = [][]GroundValue{}
	}
	return OperationResult{Kind: "tuples", Tuples: tuples}
}

type OperationOutput struct {
	Telemetry *telemetry      `json:"telemetry,omitempty"`
	ID        string          `json:"id"`
	Result    OperationResult `json:"result"`
}

type RequestResult struct {
	ID         string            `json:"id"`
	Operations []OperationOutput `json:"operations"`
}

type WorkerRequest struct {
	ID     string         `json:"id"`
	Bundle SemanticBundle `json:"bundle"`
}

type WorkerError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type WorkerResponse struct {
	ID       string          `json:"id"`
	OK       bool            `json:"ok"`
	Requests []RequestResult `json:"requests,omitempty"`
	Error    *WorkerError    `json:"error,omitempty"`
}

type Level1TableSpec struct {
	Predicate string
	TableName string
	ArgTypes  []string
	Nullary   bool
}

type SynthesizedLevel1 struct {
	PolicyVd string
	DDL      []string
	Tables   map[string]Level1TableSpec
}

type PreparedLevel2 struct {
	PolicyVd string
	DDL      []string
}

// WorkerOptions configures the database adapter and execution modes of a Worker.
type WorkerOptions struct {
	DSN          string
	Adapter      string // "pgx" (default), "stdsql", or "sqlite"
	SQLGenInline bool   // execute sql.exists & sql.enumerate via sqlgen.InlineSQL
}

type rowScanner interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

type sqlExecutor interface {
	Exec(ctx context.Context, sqlText string, args ...any) error
	QueryRows(ctx context.Context, sqlText string, args ...any) (rowScanner, error)
	FirstColumnTypeName(ctx context.Context, sqlText string, args ...any) (string, error)
	Close(ctx context.Context) error
}

type pgxPoolExecutor struct {
	pool *pgxpool.Pool
}

func (e *pgxPoolExecutor) Exec(ctx context.Context, sqlText string, args ...any) error {
	_, err := e.pool.Exec(ctx, sqlText, args...)
	return err
}

func (e *pgxPoolExecutor) QueryRows(ctx context.Context, sqlText string, args ...any) (rowScanner, error) {
	rows, err := e.pool.Query(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func (e *pgxPoolExecutor) FirstColumnTypeName(ctx context.Context, sqlText string, args ...any) (string, error) {
	rows, err := e.pool.Query(ctx, sqlText, args...)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	fds := rows.FieldDescriptions()
	if len(fds) == 0 {
		return "", nil
	}
	switch fds[0].DataTypeOID {
	case 2950: // uuid
		return "uuid", nil
	case 25, 1043: // text, varchar
		return "text", nil
	case 20, 23: // int8, int4
		return "bigint", nil
	case 16: // bool
		return "boolean", nil
	case 1184: // timestamptz
		return "timestamptz", nil
	default:
		return "", nil
	}
}

func (e *pgxPoolExecutor) Close(context.Context) error {
	e.pool.Close()
	return nil
}

type stdsqlRows struct {
	rows *sql.Rows
}

func (r stdsqlRows) Next() bool             { return r.rows.Next() }
func (r stdsqlRows) Scan(dest ...any) error { return r.rows.Scan(dest...) }
func (r stdsqlRows) Err() error             { return r.rows.Err() }
func (r stdsqlRows) Close()                 { _ = r.rows.Close() }

type stdsqlExecutor struct {
	db *sql.DB
}

func (e *stdsqlExecutor) Exec(ctx context.Context, sqlText string, args ...any) error {
	_, err := e.db.ExecContext(ctx, sqlText, args...)
	return err
}

func (e *stdsqlExecutor) QueryRows(ctx context.Context, sqlText string, args ...any) (rowScanner, error) {
	rows, err := e.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	return stdsqlRows{rows: rows}, nil
}

func (e *stdsqlExecutor) FirstColumnTypeName(ctx context.Context, sqlText string, args ...any) (string, error) {
	rows, err := e.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	cts, err := rows.ColumnTypes()
	if err != nil || len(cts) == 0 {
		return "", err
	}
	switch strings.ToLower(cts[0].DatabaseTypeName()) {
	case "uuid":
		return "uuid", nil
	case "text", "varchar":
		return "text", nil
	case "int8", "int4", "bigint", "integer":
		return "bigint", nil
	case "bool", "boolean":
		return "boolean", nil
	case "timestamptz":
		return "timestamptz", nil
	default:
		return "", nil
	}
}

func (e *stdsqlExecutor) Close(context.Context) error {
	return e.db.Close()
}

// Worker executes Level 1 and Level 2 SemanticBundles against an isolated database.
type Worker struct {
	adapter      string
	sqlgenInline bool
	pool         *pgxpool.Pool
	db           *sql.DB
	exec         sqlExecutor
	schema       string
}

func defaultPostgresURL() string {
	if u := os.Getenv("VERDICT_TEST_POSTGRES_URL"); u != "" {
		return u
	}
	return defaultPostgresDSN
}

func allocateSchemaName() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("fuzz_go_%d_%s", os.Getpid(), hex.EncodeToString(raw[:])), nil
}

func dsnWithSearchPath(dsn, schema string) (string, error) {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", fmt.Errorf("parse postgres URL: %w", err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		q.Set("default_query_exec_mode", "exec")
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	return fmt.Sprintf("%s search_path=%s default_query_exec_mode=exec", dsn, schema), nil
}

// NewWorker connects to PostgreSQL via pgxpool and provisions a dedicated scratch schema.
func NewWorker(ctx context.Context, dsn string) (*Worker, error) {
	return NewWorkerWithOptions(ctx, WorkerOptions{DSN: dsn, Adapter: AdapterPGX})
}

// NewWorkerWithOptions uses a PostgreSQL scratch schema or an in-memory SQLite database.
func NewWorkerWithOptions(ctx context.Context, opts WorkerOptions) (*Worker, error) {
	if opts.Adapter == AdapterSQLite {
		if opts.SQLGenInline {
			return nil, errors.New("sqlgen-inline requires PostgreSQL")
		}
		return &Worker{adapter: AdapterSQLite}, nil
	}
	dsn := opts.DSN
	if dsn == "" {
		dsn = defaultPostgresURL()
	}
	adapter := opts.Adapter
	if adapter == "" {
		adapter = AdapterPGX
	}
	if adapter != AdapterPGX && adapter != AdapterStdSQL {
		return nil, fmt.Errorf("unsupported adapter %q: expected pgx, stdsql, or sqlite", adapter)
	}

	schema, err := allocateSchemaName()
	if err != nil {
		return nil, fmt.Errorf("allocate scratch schema: %w", err)
	}
	schemaDSN, err := dsnWithSearchPath(dsn, schema)
	if err != nil {
		return nil, err
	}

	w := &Worker{
		adapter:      adapter,
		sqlgenInline: opts.SQLGenInline,
		schema:       schema,
	}

	switch adapter {
	case AdapterPGX:
		cfg, err := pgxpool.ParseConfig(schemaDSN)
		if err != nil {
			return nil, fmt.Errorf("parse pgxpool URL: %w", err)
		}
		if cfg.ConnConfig.RuntimeParams == nil {
			cfg.ConnConfig.RuntimeParams = make(map[string]string)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		// Avoid cross-bundle prepared statement plan collisions when table column types change across seeds.
		cfg.ConnConfig.Tracer = queryTracer{}
		cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("connect pgxpool: %w", err)
		}
		w.pool = pool
		w.exec = &pgxPoolExecutor{pool: pool}
	case AdapterStdSQL:
		cfg, err := pgx.ParseConfig(schemaDSN)
		if err != nil {
			return nil, err
		}
		cfg.Tracer = queryTracer{}
		db := stdlib.OpenDB(*cfg)
		if err != nil {
			return nil, fmt.Errorf("open database/sql pgx: %w", err)
		}
		if err := db.PingContext(ctx); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ping database/sql pgx: %w", err)
		}
		w.db = db
		w.exec = &stdsqlExecutor{db: db}
	}

	if err := w.resetSchema(ctx); err != nil {
		_ = w.exec.Close(ctx)
		w.exec = nil
		w.pool = nil
		w.db = nil
		return nil, err
	}
	return w, nil
}

func (w *Worker) Schema() string  { return w.schema }
func (w *Worker) Adapter() string { return w.adapter }

func (w *Worker) Close(ctx context.Context) error {
	if w == nil || w.exec == nil {
		return nil
	}
	var dropErr error
	if w.adapter != AdapterSQLite {
		dropErr = w.exec.Exec(ctx, fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", quotePGIdent(w.schema)))
	}
	closeErr := w.exec.Close(ctx)
	w.exec = nil
	w.pool = nil
	w.db = nil
	return errors.Join(dropErr, closeErr)
}

func (w *Worker) resetSchema(ctx context.Context) error {
	qSchema := quotePGIdent(w.schema)
	if err := w.exec.Exec(ctx, "DROP SCHEMA IF EXISTS "+qSchema+" CASCADE"); err != nil {
		return fmt.Errorf("drop scratch schema %s: %w", w.schema, err)
	}
	if err := w.exec.Exec(ctx, "CREATE SCHEMA "+qSchema); err != nil {
		return fmt.Errorf("create scratch schema %s: %w", w.schema, err)
	}
	return nil
}

func (w *Worker) newBackend() (verdict.Backend, error) {
	switch w.adapter {
	case AdapterSQLite:
		return sqliteBackend(w.db)
	case AdapterPGX:
		return verdictpgx.NewBackend(verdictpgx.Config{
			Pool:          w.pool,
			UseSearchPath: true,
		})
	case AdapterStdSQL:
		return verdictsql.NewBackend(verdictsql.Config{
			DB:            w.db,
			UseSearchPath: true,
		})
	default:
		return nil, fmt.Errorf("unknown adapter %q", w.adapter)
	}
}

// ServeStdio processes NDJSON WorkerRequest lines and writes WorkerResponse lines.
func ServeStdio(ctx context.Context, w *Worker, in io.Reader, out io.Writer) error {
	reader := bufio.NewReader(in)
	writer := bufio.NewWriter(out)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				resp := handleWorkerLine(ctx, w, []byte(trimmed))
				encoded, marshalErr := json.Marshal(resp)
				if marshalErr != nil {
					return fmt.Errorf("marshal worker response: %w", marshalErr)
				}
				if _, writeErr := writer.Write(encoded); writeErr != nil {
					return writeErr
				}
				if writeErr := writer.WriteByte('\n'); writeErr != nil {
					return writeErr
				}
				if flushErr := writer.Flush(); flushErr != nil {
					return flushErr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func handleWorkerLine(ctx context.Context, w *Worker, raw []byte) WorkerResponse {
	var req WorkerRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return WorkerResponse{
			ID: "",
			OK: false,
			Error: &WorkerError{
				Code:    "INVALID_JSON",
				Message: fmt.Sprintf("failed to decode worker request: %v", err),
			},
		}
	}
	results, wErr := w.EvaluateBundle(ctx, req.Bundle)
	if wErr != nil {
		return WorkerResponse{
			ID:    req.ID,
			OK:    false,
			Error: wErr,
		}
	}
	return WorkerResponse{
		ID:       req.ID,
		OK:       true,
		Requests: results,
	}
}

// EvaluateBundle provisions either Level 1 ground facts or Level 2 physical tables into the
// isolated scratch schema, constructs one client, verifies Level 2 tables, and
// executes all requests sequentially on that client.
func (w *Worker) EvaluateBundle(ctx context.Context, bundle SemanticBundle) ([]RequestResult, *WorkerError) {
	if w.adapter == AdapterSQLite {
		if err := w.openSQLite(ctx); err != nil {
			return nil, &WorkerError{Code: "PROVISION_ERROR", Message: err.Error()}
		}
	}
	var policyVd string
	isLevel2 := false

	switch bundle.Level {
	case "deductive":

		synth, wErr := synthesizeLevel1(bundle, w.adapter == AdapterSQLite)
		if wErr != nil {
			return nil, wErr
		}
		if err := provisionLevel1Tables(ctx, w.exec, w.schema, synth, bundle.GroundFacts); err != nil {
			return nil, &WorkerError{Code: "PROVISION_ERROR", Message: err.Error()}
		}
		policyVd = synth.PolicyVd
		if w.adapter == AdapterSQLite {
			bundle.RenderedPolicyVd = policyVd
		}
	case "physical-sql":
		isLevel2 = true
		if sqlitePolicy(bundle) != (w.adapter == AdapterSQLite) {
			return nil, &WorkerError{Code: "UNSUPPORTED_CAPABILITY", Message: "policy database does not match worker adapter"}
		}
		plan, wErr := PrepareLevel2(bundle)
		if wErr != nil {
			return nil, wErr
		}
		if err := provisionLevel2Tables(ctx, w.exec, w.schema, plan.DDL, bundle.PhysicalTables); err != nil {
			return nil, &WorkerError{Code: "PROVISION_ERROR", Message: err.Error()}
		}
		policyVd = plan.PolicyVd
	default:
		return nil, &WorkerError{
			Code:    "UNSUPPORTED_LEVEL",
			Message: fmt.Sprintf("Go worker supports levels \"deductive\" and \"physical-sql\", got %q", bundle.Level),
		}
	}

	backend, err := w.newBackend()
	if err != nil {
		return nil, &WorkerError{Code: "BACKEND_ERROR", Message: err.Error()}
	}

	program, err := language.Parse(policyVd)
	if err != nil {
		return nil, &WorkerError{Code: "COMPILE_ERROR", Message: err.Error()}
	}
	authorization := usesAuthorization(bundle, program)
	config := verdict.Config{Program: policyVd, Backend: backend}
	var client *verdict.AuthorizationClient
	var queries queryClient
	if authorization {
		client, err = verdict.NewAuthorizationClient(config)
		queries = client
	} else {
		if w.sqlgenInline {
			return nil, &WorkerError{Code: "UNSUPPORTED_CAPABILITY", Message: "sqlgen requires the authorization profile"}
		}
		queries, err = verdict.NewGeneralClient(config)
	}
	if err != nil {
		var engineErr *verdict.EngineError
		if errors.As(err, &engineErr) && engineErr.Code == "unsupported" {
			return nil, &WorkerError{
				Code:    "UNSUPPORTED_CAPABILITY",
				Message: fmt.Sprintf("verdict-go %s: %s", engineErr.Code, engineErr.Message),
			}
		}
		return nil, &WorkerError{Code: "COMPILE_ERROR", Message: fmt.Sprintf("%v\n--- policy ---\n%s", err, policyVd)}
	}

	if isLevel2 {
		if err := queries.VerifyTables(ctx); err != nil {
			return nil, &WorkerError{
				Code:    "VERIFY_TABLES_ERROR",
				Message: fmt.Sprintf("VerifyTables failed: %v\n--- policy ---\n%s", err, policyVd),
			}
		}
	}

	var inlineGen *sqlgen.Generator
	if w.sqlgenInline {
		gen, err := sqlgen.New(sqlgen.Config{
			Policy:        policyVd,
			UseSearchPath: true,
		})
		if err != nil {
			var engineErr *verdict.EngineError
			if errors.As(err, &engineErr) && engineErr.Code == "unsupported" {
				return nil, &WorkerError{
					Code:    "UNSUPPORTED_CAPABILITY",
					Message: fmt.Sprintf("sqlgen %s: %s", engineErr.Code, engineErr.Message),
				}
			}
			return nil, &WorkerError{Code: "SQLGEN_ERROR", Message: fmt.Sprintf("sqlgen.New failed: %v", err)}
		}
		inlineGen = gen
	}

	var proofPlan *engine.Plan
	if inlineGen == nil {
		for _, req := range bundle.Requests {
			if !slices.ContainsFunc(req.Operations, func(op BundleOperation) bool { return op.Kind == "prove" }) {
				continue
			}
			proofPlan, err = engine.Build(program, authorization, 0)
			if err != nil {
				return nil, &WorkerError{Code: "COMPILE_ERROR", Message: err.Error()}
			}
			break
		}
	}
	results := make([]RequestResult, 0, len(bundle.Requests))
	for _, req := range bundle.Requests {
		reqResult, execErr := w.executeRequest(ctx, client, queries, inlineGen, bundle, req, proofPlan)
		if execErr != nil {
			return nil, &WorkerError{
				Code:    "EXECUTION_ERROR",
				Message: fmt.Sprintf("request %s: %v", req.ID, execErr),
			}
		}
		results = append(results, reqResult)
	}
	return results, nil
}

func provisionLevel1Tables(ctx context.Context, exec sqlExecutor, schema string, synth SynthesizedLevel1, facts []GroundFact) error {
	if schema != "" {
		qSchema := quotePGIdent(schema)
		if err := exec.Exec(ctx, "DROP SCHEMA IF EXISTS "+qSchema+" CASCADE"); err != nil {
			return fmt.Errorf("drop scratch schema: %w", err)
		}
		if err := exec.Exec(ctx, "CREATE SCHEMA "+qSchema); err != nil {
			return fmt.Errorf("create scratch schema: %w", err)
		}
	}
	for _, ddl := range synth.DDL {
		if err := exec.Exec(ctx, ddl); err != nil {
			return fmt.Errorf("exec ddl %q: %w", ddl, err)
		}
	}
	for _, fact := range facts {
		spec, ok := synth.Tables[fact.Predicate]
		if !ok {
			return fmt.Errorf("undeclared fact predicate %q", fact.Predicate)
		}
		if spec.Nullary {
			if len(fact.Terms) != 0 {
				return fmt.Errorf("nullary predicate %q received %d terms", fact.Predicate, len(fact.Terms))
			}
			if err := exec.Exec(ctx, fmt.Sprintf("INSERT INTO %s (\"present\") VALUES (TRUE)", quotePGIdent(spec.TableName))); err != nil {
				return fmt.Errorf("insert nullary fact %s: %w", fact.Predicate, err)
			}
			continue
		}
		if len(fact.Terms) != len(spec.ArgTypes) {
			return fmt.Errorf("fact %q arity mismatch: got %d, want %d", fact.Predicate, len(fact.Terms), len(spec.ArgTypes))
		}
		cols := make([]string, len(spec.ArgTypes))
		placeholders := make([]string, len(spec.ArgTypes))
		args := make([]any, len(spec.ArgTypes))
		for i, term := range fact.Terms {
			cols[i] = fmt.Sprintf(`"c%d"`, i)
			placeholders[i] = fmt.Sprintf("$%d", i+1)
			val, err := groundValueToSQLParam(term)
			if err != nil {
				return fmt.Errorf("fact %s arg %d: %w", fact.Predicate, i, err)
			}
			args[i] = val
		}
		sqlText := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
			quotePGIdent(spec.TableName), strings.Join(cols, ", "), strings.Join(placeholders, ", "))
		if err := exec.Exec(ctx, sqlText, args...); err != nil {
			return fmt.Errorf("insert fact %s: %w", fact.Predicate, err)
		}
	}
	return nil
}

func provisionLevel2Tables(ctx context.Context, exec sqlExecutor, schema string, ddls []string, tables []PhysicalTable) error {
	if schema != "" {
		qSchema := quotePGIdent(schema)
		if err := exec.Exec(ctx, "DROP SCHEMA IF EXISTS "+qSchema+" CASCADE"); err != nil {
			return fmt.Errorf("drop scratch schema: %w", err)
		}
		if err := exec.Exec(ctx, "CREATE SCHEMA "+qSchema); err != nil {
			return fmt.Errorf("create scratch schema: %w", err)
		}
	}
	for _, ddl := range ddls {
		if err := exec.Exec(ctx, ddl); err != nil {
			return fmt.Errorf("exec ddl %q: %w", ddl, err)
		}
	}
	for _, tbl := range tables {
		if len(tbl.Columns) == 0 {
			continue
		}
		cols := make([]string, len(tbl.Columns))
		placeholders := make([]string, len(tbl.Columns))
		for i, col := range tbl.Columns {
			cols[i] = quotePGIdent(col.Name)
			placeholders[i] = fmt.Sprintf("$%d", i+1)
		}
		insertSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
			quotePGIdent(tbl.TableName), strings.Join(cols, ", "), strings.Join(placeholders, ", "))
		for rowIdx, row := range tbl.Rows {
			args := make([]any, len(tbl.Columns))
			for i, col := range tbl.Columns {
				var cell *GroundValue
				if row != nil {
					cell = row[col.Name]
				}
				val, err := encodePhysicalCell(col, cell, schema == "")
				if err != nil {
					return fmt.Errorf("table %s row %d: %w", tbl.TableName, rowIdx, err)
				}
				args[i] = val
			}
			if err := exec.Exec(ctx, insertSQL, args...); err != nil {
				return fmt.Errorf("insert table %s row %d: %w", tbl.TableName, rowIdx, err)
			}
		}
	}
	return nil
}

type queryClient interface {
	VerifyTables(context.Context, ...verdict.CallOption) error
	Query(context.Context, verdict.Query, ...verdict.QueryOption) (verdict.QueryResult, error)
	Prove(context.Context, verdict.Query, ...verdict.CallOption) (verdict.ProofResult, error)
}

func usesAuthorization(bundle SemanticBundle, program language.Program) bool {
	if program.Profile != "" {
		return program.Profile == "authorization"
	}
	if slices.ContainsFunc(bundle.Declarations.Predicates, func(p PredicateDecl) bool {
		return (p.Name == "allow" || p.Name == "deny") && len(p.ArgTypes) != 3
	}) {
		return false
	}
	if len(bundle.Rules.Allows)+len(bundle.Rules.Denies) > 0 {
		return true
	}
	for _, req := range bundle.Requests {
		for _, op := range req.Operations {
			if op.Kind != "query" && op.Kind != "prove" {
				return true
			}
		}
	}
	return false
}

func (w *Worker) executeRequest(
	ctx context.Context,
	client *verdict.AuthorizationClient,
	queries queryClient,
	inlineGen *sqlgen.Generator,
	bundle SemanticBundle,
	req BundleRequest,
	proofPlan *engine.Plan,
) (RequestResult, error) {
	runtimeBindings, err := toVerdictRuntimeBindings(req.RuntimeBindings)
	if err != nil {
		return RequestResult{}, fmt.Errorf("runtime bindings: %w", err)
	}
	contextFacts, err := toVerdictContextFacts(req.ContextFacts)
	if err != nil {
		return RequestResult{}, fmt.Errorf("context facts: %w", err)
	}

	var callOpts []verdict.CallOption
	if len(runtimeBindings) > 0 {
		callOpts = append(callOpts, verdict.WithRuntimeBindings(runtimeBindings))
	}
	if len(contextFacts) > 0 {
		callOpts = append(callOpts, verdict.WithContextFacts(contextFacts))
	}

	var db any = w.pool
	if w.db != nil {
		db = w.db
		if w.adapter == AdapterSQLite {
			db = w.exec
		}
	}
	outputs := make([]OperationOutput, 0, len(req.Operations))
	for _, op := range req.Operations {
		ctx, trace := beginTrace(ctx, db)
		var res OperationResult
		var err error
		if op.Kind == "prove" {
			if inlineGen != nil {
				res = OperationResult{Kind: "unsupported", Reason: "prove-unsupported"}
			} else {
				res, err = executeProof(ctx, queries, proofPlan, bundle, op, callOpts)
			}
		} else if op.Kind == "query" {
			res, err = w.executeQuery(ctx, queries, op, callOpts)
		} else if client == nil {
			return RequestResult{}, fmt.Errorf("general profile requires a query or proof")
		} else if op.Kind == "sql.exists" && op.Pairs != nil {
			if inlineGen != nil || (op.Mode == "semi-join" && w.adapter != AdapterSQLite) {
				res = OperationResult{Kind: "unsupported", Reason: "paired-exists-unsupported"}
			} else {
				res, err = executePairs(ctx, w.exec, client, bundle, op, runtimeBindings, contextFacts)
			}
		} else if inlineGen != nil && (op.Kind == "sql.exists" || op.Kind == "sql.enumerate") {
			res, err = executeInlineSQLOperation(ctx, w.exec, inlineGen, bundle, req, op)
		} else {
			res, err = w.executeOperation(ctx, client, bundle, op, callOpts, runtimeBindings, contextFacts)
		}
		if err != nil {
			return RequestResult{}, fmt.Errorf("op %s (%s): %w", op.ID, op.Kind, err)
		}
		if res.Kind == "unsupported" {
			trace = nil
		} else {
			if err := explainPending(ctx); err != nil {
				return RequestResult{}, fmt.Errorf("op %s EXPLAIN: %w", op.ID, err)
			}
		}
		outputs = append(outputs, OperationOutput{ID: op.ID, Result: res, Telemetry: trace})
	}
	return RequestResult{ID: req.ID, Operations: outputs}, nil
}

func executeProof(ctx context.Context, client queryClient, plan *engine.Plan, bundle SemanticBundle, op BundleOperation, opts []verdict.CallOption) (OperationResult, error) {
	q := verdict.Query{Name: op.Predicate}
	for _, v := range op.Terms {
		term, err := toVerdictGroundTerm(v)
		if err != nil {
			return OperationResult{}, err
		}
		q.Terms = append(q.Terms, term)
	}
	if !plan.PositiveProof(engine.Of(q)) {
		return OperationResult{Kind: "unsupported", Reason: "prove-unsupported"}, nil
	}
	proof, err := client.Prove(ctx, q, opts...)
	if err != nil {
		return OperationResult{}, err
	}
	result := OperationResult{Kind: "proof", Value: &proof.Result, Steps: []GroundFact{}}
	if proof.Evidence != nil {
		for _, step := range proof.Evidence.Steps {
			if name, synthetic := strings.CutPrefix(step.Fact.Name, "vconf_nullary_"); synthetic && slices.ContainsFunc(bundle.Declarations.Predicates, func(p PredicateDecl) bool { return p.Name == name && p.Kind == "fact" && len(p.ArgTypes) == 0 }) {
				continue
			}
			fact := GroundFact{Predicate: step.Fact.Name, Terms: []GroundValue{}}
			for _, term := range step.Fact.Terms {
				value, err := fromVerdictGroundTerm(term)
				if err != nil {
					return OperationResult{}, err
				}
				fact.Terms = append(fact.Terms, value)
			}
			result.Steps = append(result.Steps, fact)
		}
	}
	return result, nil
}

func (w *Worker) executeOperation(
	ctx context.Context,
	client *verdict.AuthorizationClient,
	bundle SemanticBundle,
	op BundleOperation,
	callOpts []verdict.CallOption,
	runtimeBindings map[string]verdict.GroundTerm,
	contextFacts []verdict.Fact,
) (OperationResult, error) {
	switch op.Kind {
	case "authorize":
		if op.Actor == nil || op.Resource == nil {
			return OperationResult{}, errors.New("authorize requires actor and resource")
		}
		actor, err := toVerdictGroundTerm(*op.Actor)
		if err != nil {
			return OperationResult{}, err
		}
		resource, err := toVerdictGroundTerm(*op.Resource)
		if err != nil {
			return OperationResult{}, err
		}
		allowed, err := client.Authorize(ctx, actor, op.Action, resource, callOpts...)
		if err != nil {
			return OperationResult{}, err
		}
		return boolResult(allowed), nil

	case "enumerate":
		if op.Actor == nil {
			return OperationResult{}, errors.New("enumerate requires actor")
		}
		actor, err := toVerdictGroundTerm(*op.Actor)
		if err != nil {
			return OperationResult{}, err
		}
		enumOpts := make([]verdict.EnumerateOption, 0, len(callOpts))
		for _, opt := range callOpts {
			enumOpts = append(enumOpts, opt)
		}
		res, err := client.Enumerate(ctx, actor, op.Action, verdict.Typed(vdTypeName(op.ResourceType)), enumOpts...)
		if err != nil {
			return OperationResult{}, err
		}
		vals := make([]GroundValue, 0, len(res.Values))
		for _, term := range res.Values {
			gv, err := fromVerdictGroundTerm(term)
			if err != nil {
				return OperationResult{}, err
			}
			vals = append(vals, gv)
		}
		return valuesResult(UniqueSortedValues(vals)), nil

	case "filter":
		if op.Actor == nil {
			return OperationResult{}, errors.New("filter requires actor")
		}
		actor, err := toVerdictGroundTerm(*op.Actor)
		if err != nil {
			return OperationResult{}, err
		}
		candidates := make([]verdict.GroundTerm, len(op.Candidates))
		for i, cand := range op.Candidates {
			term, err := toVerdictGroundTerm(cand)
			if err != nil {
				return OperationResult{}, err
			}
			candidates[i] = term
		}
		filtered, err := verdict.Filter(
			ctx,
			client,
			actor,
			op.Action,
			candidates,
			verdict.WithFilterOptions[verdict.GroundTerm](callOpts...),
		)
		if err != nil {
			return OperationResult{}, err
		}
		vals := make([]GroundValue, 0, len(filtered))
		for _, term := range filtered {
			gv, err := fromVerdictGroundTerm(term)
			if err != nil {
				return OperationResult{}, err
			}
			vals = append(vals, gv)
		}
		// Filter preserves caller input order and duplicate multiplicity.
		return valuesResult(vals), nil

	case "sql.exists":
		return w.executeSQLExists(ctx, client, bundle, op, runtimeBindings, contextFacts)

	case "sql.enumerate":
		return w.executeSQLEnumerate(ctx, client, bundle, op, runtimeBindings, contextFacts)

	default:
		return OperationResult{}, fmt.Errorf("unknown operation kind %q", op.Kind)
	}
}

func (w *Worker) executeSQLExists(
	ctx context.Context,
	client *verdict.AuthorizationClient,
	bundle SemanticBundle,
	op BundleOperation,
	runtimeBindings map[string]verdict.GroundTerm,
	contextFacts []verdict.Fact,
) (OperationResult, error) {
	if op.Actor == nil {
		return OperationResult{}, errors.New("sql.exists requires actor")
	}
	actor, err := toVerdictGroundTerm(*op.Actor)
	if err != nil {
		return OperationResult{}, err
	}
	if len(op.CandidateDomain) == 0 {
		return valuesResult([]GroundValue{}), nil
	}

	// Group candidates by logical type so each typed SQLColumn probes candidates of matching type.
	var typeOrder []string
	groups := make(map[string][]GroundValue)
	for _, cand := range op.CandidateDomain {
		ty := cand.LogicalType()
		if _, exists := groups[ty]; !exists {
			typeOrder = append(typeOrder, ty)
		}
		groups[ty] = append(groups[ty], cand)
	}

	collected := make([]GroundValue, 0)
	for _, ty := range typeOrder {
		pgType, ddlType := candidateStorageForType(bundle, ty, groups[ty])
		if err := populateCandidateTable(ctx, w.exec, "vconf_cand_exists", ddlType, groups[ty]); err != nil {
			return OperationResult{}, err
		}
		col, err := verdict.Column("c.id", vdTypeName(ty))
		if err != nil {
			return OperationResult{}, err
		}
		col = col.WithPhysicalType(pgType)
		frag, err := client.SQL().IsAuthorized(actor, op.Action, col, verdict.SQLOptions{
			Correlated:      op.Correlated,
			ContextFacts:    contextFacts,
			RuntimeBindings: runtimeBindings,
		})
		if err != nil {
			return OperationResult{}, err
		}
		idExpr := `c."id"`
		if pgType == "uuid" {
			idExpr = `c."id"::text`
		}
		sqlText := fmt.Sprintf(`SELECT DISTINCT %s FROM "vconf_cand_exists" AS c WHERE (%s)`, idExpr, frag.SQL)
		matched, err := queryTypedColumnValues(ctx, w.exec, ty, sqlText, frag.Parameters...)
		if err != nil {
			return OperationResult{}, fmt.Errorf("sql.exists (%s, correlated=%t) query failed: %w\nsql=%s", ty, op.Correlated, err, sqlText)
		}
		collected = append(collected, matched...)
	}
	return valuesResult(UniqueSortedValues(collected)), nil
}

func (w *Worker) executeSQLEnumerate(
	ctx context.Context,
	client *verdict.AuthorizationClient,
	bundle SemanticBundle,
	op BundleOperation,
	runtimeBindings map[string]verdict.GroundTerm,
	contextFacts []verdict.Fact,
) (OperationResult, error) {
	if op.Actor == nil {
		return OperationResult{}, errors.New("sql.enumerate requires actor")
	}
	actor, err := toVerdictGroundTerm(*op.Actor)
	if err != nil {
		return OperationResult{}, err
	}
	filteredDomain := make([]GroundValue, 0, len(op.CandidateDomain))
	for _, cand := range op.CandidateDomain {
		if cand.LogicalType() == op.ResourceType {
			filteredDomain = append(filteredDomain, cand)
		}
	}
	pgType, ddlType := candidateStorageForType(bundle, op.ResourceType, filteredDomain)
	if err := populateCandidateTable(ctx, w.exec, "vconf_cand_enum", ddlType, filteredDomain); err != nil {
		return OperationResult{}, err
	}
	frag, err := client.SQL().AuthorizedIDs(actor, op.Action, verdict.Typed(vdTypeName(op.ResourceType)), verdict.SQLOptions{
		PhysicalType:    pgType,
		Column:          "id",
		ContextFacts:    contextFacts,
		RuntimeBindings: runtimeBindings,
	})
	if err != nil {
		return OperationResult{}, err
	}
	joinCond := `permitted."id" = c."id"`
	if pgType == "text" && w.adapter != AdapterSQLite {
		joinCond = `permitted."id" COLLATE "C" = c."id" COLLATE "C"`
	}
	idExpr := `c."id"`
	if pgType == "uuid" {
		idExpr = `c."id"::text`
	}
	sqlText := fmt.Sprintf(`SELECT DISTINCT %s FROM "vconf_cand_enum" AS c JOIN (%s) AS permitted ON %s`, idExpr, frag.SQL, joinCond)
	matched, err := queryTypedColumnValues(ctx, w.exec, op.ResourceType, sqlText, frag.Parameters...)
	if err != nil {
		return OperationResult{}, fmt.Errorf("sql.enumerate (%s) query failed: %w\nsql=%s", op.ResourceType, err, sqlText)
	}
	return valuesResult(UniqueSortedValues(matched)), nil
}

func (w *Worker) executeQuery(
	ctx context.Context,
	client queryClient,
	op BundleOperation,
	callOpts []verdict.CallOption,
) (OperationResult, error) {
	terms := make([]verdict.Term, len(op.Args))
	freeOrder := make([]string, 0)
	seenFree := make(map[string]bool)
	for i, arg := range op.Args {
		if arg.Bound != nil {
			term, err := toVerdictGroundTerm(*arg.Bound)
			if err != nil {
				return OperationResult{}, err
			}
			terms[i] = term
		} else {
			if arg.TypeName != "" {
				terms[i] = verdict.TypedVar(vdTypeName(arg.TypeName), arg.Free)
			} else {
				terms[i] = verdict.Var(arg.Free)
			}
			if !seenFree[arg.Free] {
				seenFree[arg.Free] = true
				freeOrder = append(freeOrder, arg.Free)
			}
		}
	}
	queryOpts := make([]verdict.QueryOption, 0, len(callOpts))
	for _, opt := range callOpts {
		queryOpts = append(queryOpts, opt)
	}
	res, err := client.Query(ctx, verdict.Query{Name: op.Predicate, Terms: terms}, queryOpts...)
	if err != nil {
		return OperationResult{}, err
	}
	tuples := make([][]GroundValue, 0, len(res.Bindings))
	for _, binding := range res.Bindings {
		row := make([]GroundValue, len(freeOrder))
		for i, name := range freeOrder {
			term, ok := binding[name]
			if !ok {
				return OperationResult{}, fmt.Errorf("missing query binding %q", name)
			}
			gv, err := fromVerdictGroundTerm(term)
			if err != nil {
				return OperationResult{}, err
			}
			row[i] = gv
		}
		tuples = append(tuples, row)
	}
	return tuplesResult(UniqueSortedTuples(tuples)), nil
}

func populateCandidateTable(ctx context.Context, exec sqlExecutor, tableName, ddlType string, values []GroundValue) error {
	if err := explainPending(ctx); err != nil {
		return err
	}
	qTable := quotePGIdent(tableName)
	if err := exec.Exec(ctx, "DROP TABLE IF EXISTS "+qTable); err != nil {
		return fmt.Errorf("drop candidate table %s: %w", tableName, err)
	}
	if err := exec.Exec(ctx, fmt.Sprintf(`CREATE TABLE %s ("id" %s NOT NULL)`, qTable, ddlType)); err != nil {
		return fmt.Errorf("create candidate table %s: %w", tableName, err)
	}
	for _, val := range values {
		param, err := groundValueToSQLParam(val)
		if err != nil {
			return err
		}
		if err := exec.Exec(ctx, fmt.Sprintf(`INSERT INTO %s ("id") VALUES ($1)`, qTable), param); err != nil {
			return fmt.Errorf("insert candidate into %s: %w", tableName, err)
		}
	}
	return nil
}

func populateOrderedCandidateTable(ctx context.Context, exec sqlExecutor, tableName, ddlType string, values []GroundValue) error {
	if err := explainPending(ctx); err != nil {
		return err
	}
	qTable := quotePGIdent(tableName)
	if err := exec.Exec(ctx, "DROP TABLE IF EXISTS "+qTable); err != nil {
		return fmt.Errorf("drop candidate table %s: %w", tableName, err)
	}
	if err := exec.Exec(ctx, fmt.Sprintf(`CREATE TABLE %s ("seq" integer NOT NULL, "id" %s NOT NULL)`, qTable, ddlType)); err != nil {
		return fmt.Errorf("create candidate table %s: %w", tableName, err)
	}
	for idx, val := range values {
		param, err := groundValueToSQLParam(val)
		if err != nil {
			return err
		}
		if err := exec.Exec(ctx, fmt.Sprintf(`INSERT INTO %s ("seq", "id") VALUES ($1, $2)`, qTable), idx, param); err != nil {
			return fmt.Errorf("insert candidate into %s: %w", tableName, err)
		}
	}
	return nil
}

func queryTypedColumnValues(ctx context.Context, exec sqlExecutor, logicalType, sqlText string, args ...any) ([]GroundValue, error) {
	rows, err := exec.QueryRows(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]GroundValue, 0)
	for rows.Next() {
		gv, err := scanTypedValue(rows, logicalType)
		if err != nil {
			return nil, err
		}
		out = append(out, gv)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func queryOrderedTypedColumnValues(ctx context.Context, exec sqlExecutor, logicalType, sqlText string, args ...any) ([]InlineSQLRow, error) {
	rows, err := exec.QueryRows(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]InlineSQLRow, 0)
	for rows.Next() {
		var seq int
		var gv GroundValue
		switch logicalType {
		case "int":
			var v int64
			if err := rows.Scan(&seq, &v); err != nil {
				return nil, err
			}
			gv = GroundValue{Kind: "int", Value: strconv.FormatInt(v, 10)}
		case "bool":
			var v bool
			if err := rows.Scan(&seq, &v); err != nil {
				return nil, err
			}
			gv = GroundValue{Kind: "bool", Value: v}
		case "string":
			var v string
			if err := rows.Scan(&seq, &v); err != nil {
				return nil, err
			}
			gv = GroundValue{Kind: "string", Value: v}
		default:
			var v string
			if err := rows.Scan(&seq, &v); err != nil {
				return nil, err
			}
			gv = GroundValue{Kind: "identity", EntityType: logicalType, ID: v}
		}
		out = append(out, InlineSQLRow{Seq: seq, Value: gv})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func scanTypedValue(rows rowScanner, logicalType string) (GroundValue, error) {
	switch logicalType {
	case "int":
		var v int64
		if err := rows.Scan(&v); err != nil {
			return GroundValue{}, err
		}
		return GroundValue{Kind: "int", Value: strconv.FormatInt(v, 10)}, nil
	case "bool":
		var v bool
		if err := rows.Scan(&v); err != nil {
			return GroundValue{}, err
		}
		return GroundValue{Kind: "bool", Value: v}, nil
	case "string":
		var v string
		if err := rows.Scan(&v); err != nil {
			return GroundValue{}, err
		}
		return GroundValue{Kind: "string", Value: v}, nil
	default:
		var v string
		if err := rows.Scan(&v); err != nil {
			return GroundValue{}, err
		}
		return GroundValue{Kind: "identity", EntityType: logicalType, ID: v}, nil
	}
}

func isEntityType(bundle SemanticBundle, logicalType string) bool {
	if slices.Contains(bundle.Declarations.Entities, logicalType) {
		return true
	}
	return logicalType != "int" && logicalType != "bool" && logicalType != "boolean" && logicalType != "string" && logicalType != "timestamptz"
}

func isValidUUID(s string) bool {
	return uuidPattern.MatchString(s)
}

func mappedPhysicalTypesForLogicalType(bundle SemanticBundle, logicalType string) []string {
	colTypes := make(map[string]map[string]string, len(bundle.PhysicalTables))
	for _, tbl := range bundle.PhysicalTables {
		m := make(map[string]string, len(tbl.Columns))
		for _, c := range tbl.Columns {
			m[c.Name] = c.SQLType
		}
		colTypes[tbl.TableName] = m
	}
	seen := make(map[string]bool)
	for _, mapping := range bundle.Declarations.Tables {
		tblCols := colTypes[mapping.TableName]
		for _, col := range mapping.Columns {
			if col.TermType != logicalType {
				continue
			}
			sqlTy := tblCols[col.Column]
			if sqlTy == "varchar" {
				sqlTy = "text"
			}
			if sqlTy != "" {
				seen[sqlTy] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func candidateStorageForType(bundle SemanticBundle, logicalType string, values []GroundValue) (pgType, ddlType string) {
	if sqlitePolicy(bundle) {
		return fixtureColumnType(logicalType, true)
	}
	switch logicalType {
	case "int":
		return "bigint", "bigint"
	case "bool", "boolean":
		return "boolean", "boolean"
	case "string":
		return "text", `text COLLATE "C"`
	default:
		mapped := mappedPhysicalTypesForLogicalType(bundle, logicalType)
		hasUUID := slices.Contains(mapped, "uuid")
		allUUID := true
		for _, v := range values {
			id := v.ID
			if v.Kind == "string" {
				id, _ = v.StringValue()
			}
			if !isValidUUID(id) {
				allUUID = false
				break
			}
		}
		if hasUUID && (len(values) > 0 && allUUID || len(values) == 0 && len(mapped) == 1) {
			return "uuid", "uuid"
		}
		return "text", `text COLLATE "C"`
	}
}

// PrepareLevel2 validates a Level 2 physical-sql SemanticBundle, builds dialect-specific DDL
// for all physical tables and any unmapped 0-rule derived predicates, and prepares the
// compiled .vd policy text.
func PrepareLevel2(bundle SemanticBundle) (PreparedLevel2, *WorkerError) {
	if bundle.Level != "physical-sql" {
		return PreparedLevel2{}, &WorkerError{
			Code:    "UNSUPPORTED_LEVEL",
			Message: fmt.Sprintf("PrepareLevel2 expects level \"physical-sql\", got %q", bundle.Level),
		}
	}
	isSQLite := sqlitePolicy(bundle)
	if usesLogicalTimestamptz(bundle) {
		return PreparedLevel2{}, &WorkerError{
			Code:    "UNSUPPORTED_CAPABILITY",
			Message: "logical timestamptz declarations are not supported by verdict-go (mapped timestamptz:s/timestamptz:ms on int are supported)",
		}
	}
	if strings.TrimSpace(bundle.RenderedPolicyVd) == "" {
		return PreparedLevel2{}, &WorkerError{
			Code:    "INVALID_BUNDLE",
			Message: "Level 2 bundle is missing renderedPolicyVd",
		}
	}

	ddls := make([]string, 0, len(bundle.PhysicalTables))
	for _, tbl := range bundle.PhysicalTables {
		if len(tbl.Columns) == 0 {
			continue
		}
		colDefs := make([]string, len(tbl.Columns))
		for i, col := range tbl.Columns {
			def, err := physicalColumnDDL(col, isSQLite)
			if err != nil {
				return PreparedLevel2{}, &WorkerError{
					Code:    "INVALID_BUNDLE",
					Message: fmt.Sprintf("table %s: %v", tbl.TableName, err),
				}
			}
			colDefs[i] = def
		}
		ddls = append(ddls, fmt.Sprintf("CREATE TABLE %s (%s)", quotePGIdent(tbl.TableName), strings.Join(colDefs, ", ")))
		for _, index := range tbl.Indexes {
			if index.Method != "btree" || len(index.Columns) == 0 {
				return PreparedLevel2{}, &WorkerError{Code: "INVALID_BUNDLE", Message: "invalid B-tree index"}
			}
			columns := make([]string, len(index.Columns))
			for i, col := range index.Columns {
				columns[i] = quotePGIdent(col)
			}
			method := " USING btree"
			if isSQLite {
				method = ""
			}
			ddls = append(ddls, fmt.Sprintf("CREATE INDEX %s ON %s%s (%s)", quotePGIdent(index.Name), quotePGIdent(tbl.TableName), method, strings.Join(columns, ", ")))
		}
	}

	allRules := make([]RuleAst, 0, len(bundle.Rules.Helpers)+len(bundle.Rules.Allows)+len(bundle.Rules.Denies))
	allRules = append(allRules, bundle.Rules.Helpers...)
	allRules = append(allRules, bundle.Rules.Allows...)
	allRules = append(allRules, bundle.Rules.Denies...)

	definedDerived := make(map[string]bool, len(allRules))
	for _, rule := range allRules {
		definedDerived[rule.Head.Predicate] = true
	}

	policyVd := strings.TrimRight(bundle.RenderedPolicyVd, "\n") + "\n"
	var extraLines []string
	for _, pred := range bundle.Declarations.Predicates {
		if pred.Kind != "derived" || definedDerived[pred.Name] {
			continue
		}
		if hasPredicateDeclaration(policyVd, pred.Name) {
			continue
		}
		tableName := "t_empty_" + pred.Name
		if len(pred.ArgTypes) == 0 {
			ddls = append(ddls, fmt.Sprintf(`CREATE TABLE %s ("present" boolean NOT NULL)`, quotePGIdent(tableName)))
			nullaryHelper := "vconf_nullary_" + pred.Name
			extraLines = append(extraLines,
				fmt.Sprintf(`@table(%s, present: "boolean")`, renderVdString(tableName)),
				fmt.Sprintf("declare %s(boolean);", nullaryHelper),
				fmt.Sprintf("%s() if %s(true);", pred.Name, nullaryHelper),
			)
			continue
		}
		ddlCols := make([]string, len(pred.ArgTypes))
		tableCols := make([]string, len(pred.ArgTypes))
		declTypes := make([]string, len(pred.ArgTypes))
		for i, ty := range pred.ArgTypes {
			physicalType, ddlType := fixtureColumnType(ty, isSQLite)
			colName := fmt.Sprintf("c%d", i)
			ddlCols[i] = fmt.Sprintf(`"%s" %s NOT NULL`, colName, ddlType)
			tableCols[i] = fmt.Sprintf(`%s: %s`, colName, renderVdString(physicalType))
			declTypes[i] = vdTypeName(ty)
		}
		ddls = append(ddls, fmt.Sprintf("CREATE TABLE %s (%s)", quotePGIdent(tableName), strings.Join(ddlCols, ", ")))
		extraLines = append(extraLines,
			fmt.Sprintf("@table(%s, %s)", renderVdString(tableName), strings.Join(tableCols, ", ")),
			fmt.Sprintf("declare %s(%s);", pred.Name, strings.Join(declTypes, ", ")),
		)
	}
	if len(extraLines) > 0 {
		policyVd += "\n" + strings.Join(extraLines, "\n") + "\n"
	}

	return PreparedLevel2{
		PolicyVd: policyVd,
		DDL:      ddls,
	}, nil
}

func hasPredicateDeclaration(policyVd, predName string) bool {
	pat := regexp.MustCompile(`\bdeclare\s+` + regexp.QuoteMeta(predName) + `\s*\(`)
	return pat.MatchString(policyVd)
}

func physicalColumnDDL(col PhysicalColumn, isSQLite bool) (string, error) {
	var base string
	if isSQLite && !slices.Contains([]string{"integer", "boolean", "text"}, col.SQLType) {
		return "", fmt.Errorf("unsupported SQLite type %q for column %q", col.SQLType, col.Name)
	}
	switch col.SQLType {
	case "text":
		base = "text"
		if !isSQLite {
			base = `text COLLATE "C"`
		}
	case "varchar":
		base = `varchar COLLATE "C"`
	case "uuid":
		base = "uuid"
	case "integer":
		base = "integer"
	case "bigint":
		base = "bigint"
	case "boolean":
		base = "boolean"
	case "timestamptz", "timestamptz:s", "timestamptz:ms":
		base = "timestamptz"
	default:
		return "", fmt.Errorf("unsupported physical SQL type %q for column %q", col.SQLType, col.Name)
	}
	if !col.Nullable {
		base += " NOT NULL"
	}
	return fmt.Sprintf("%s %s", quotePGIdent(col.Name), base), nil
}

func encodePhysicalCell(col PhysicalColumn, cell *GroundValue, isSQLite bool) (any, error) {
	if cell == nil {
		return nil, nil
	}
	switch col.SQLType {
	case "timestamptz:s":
		n, err := cell.Int64Value()
		if err != nil {
			return nil, fmt.Errorf("column %s (timestamptz:s): %w", col.Name, err)
		}
		return time.Unix(n, 0).UTC(), nil
	case "timestamptz:ms":
		n, err := cell.Int64Value()
		if err != nil {
			return nil, fmt.Errorf("column %s (timestamptz:ms): %w", col.Name, err)
		}
		return time.UnixMilli(n).UTC(), nil
	case "timestamptz":
		if cell.Kind != "timestamptz" {
			return nil, fmt.Errorf("column %s (timestamptz): unexpected value kind %q", col.Name, cell.Kind)
		}
		us, err := strconv.ParseInt(cell.EpochMicros, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("column %s (timestamptz): parse epochMicros %q: %w", col.Name, cell.EpochMicros, err)
		}
		return time.UnixMicro(us).UTC(), nil
	case "integer":
		n, err := cell.Int64Value()
		if err != nil {
			return nil, fmt.Errorf("column %s (integer): %w", col.Name, err)
		}
		if isSQLite {
			return n, nil
		}
		if n < math.MinInt32 || n > math.MaxInt32 {
			return nil, fmt.Errorf("column %s (integer): value %d exceeds int32 range", col.Name, n)
		}
		return int32(n), nil
	case "bigint":
		n, err := cell.Int64Value()
		if err != nil {
			return nil, fmt.Errorf("column %s (bigint): %w", col.Name, err)
		}
		return n, nil
	case "boolean":
		b, err := cell.BoolValue()
		if err != nil {
			return nil, fmt.Errorf("column %s (boolean): %w", col.Name, err)
		}
		return b, nil
	case "uuid", "text", "varchar":
		if cell.Kind == "identity" {
			return cell.ID, nil
		}
		s, err := cell.StringValue()
		if err != nil {
			return nil, fmt.Errorf("column %s (%s): %w", col.Name, col.SQLType, err)
		}
		return s, nil
	default:
		return nil, fmt.Errorf("unsupported physical SQL type %q for column %q", col.SQLType, col.Name)
	}
}

func usesLogicalTimestamptz(bundle SemanticBundle) bool {
	if logicalGlobalTSPattern.MatchString(bundle.RenderedPolicyVd) ||
		logicalPredTSDeclPattern.MatchString(bundle.RenderedPolicyVd) {
		return true
	}
	for _, g := range bundle.Declarations.Globals {
		if g.TypeName == "timestamptz" {
			return true
		}
	}
	for _, p := range bundle.Declarations.Predicates {
		if slices.Contains(p.ArgTypes, "timestamptz") {
			return true
		}
	}
	for _, tm := range bundle.Declarations.Tables {
		for _, c := range tm.Columns {
			if c.TermType == "timestamptz" {
				return true
			}
		}
		if whereUsesTimestamptz(tm.Where) {
			return true
		}
	}
	for _, req := range bundle.Requests {
		for _, v := range req.RuntimeBindings {
			if v.Kind == "timestamptz" {
				return true
			}
		}
		for _, f := range req.ContextFacts {
			for _, t := range f.Terms {
				if t.Kind == "timestamptz" {
					return true
				}
			}
		}
		for _, op := range req.Operations {
			if op.ResourceType == "timestamptz" {
				return true
			}
			if op.Actor != nil && op.Actor.Kind == "timestamptz" {
				return true
			}
			if op.Resource != nil && op.Resource.Kind == "timestamptz" {
				return true
			}
			for _, v := range op.Candidates {
				if v.Kind == "timestamptz" {
					return true
				}
			}
			for _, v := range op.CandidateDomain {
				if v.Kind == "timestamptz" {
					return true
				}
			}
			for _, arg := range op.Args {
				if arg.TypeName == "timestamptz" || (arg.Bound != nil && arg.Bound.Kind == "timestamptz") {
					return true
				}
			}
		}
	}
	return false
}

func whereUsesTimestamptz(w *WhereAst) bool {
	if w == nil {
		return false
	}
	if w.Value != nil && w.Value.Kind == "timestamptz" {
		return true
	}
	for i := range w.Items {
		if whereUsesTimestamptz(&w.Items[i]) {
			return true
		}
	}
	return false
}

// SynthesizeLevel1 projects a Level 1 deductive SemanticBundle onto canonical 1:1 NOT NULL
// tables and a corresponding @database policy string.
func SynthesizeLevel1(bundle SemanticBundle) (SynthesizedLevel1, *WorkerError) {
	return synthesizeLevel1(bundle, false)
}

func synthesizeLevel1(bundle SemanticBundle, isSQLite bool) (SynthesizedLevel1, *WorkerError) {
	if bundle.Level != "deductive" {
		return SynthesizedLevel1{}, &WorkerError{
			Code:    "UNSUPPORTED_LEVEL",
			Message: fmt.Sprintf("Go Level 1 synthesizer supports only level \"deductive\", got %q", bundle.Level),
		}
	}
	if usesTimestamptz(bundle) {
		return SynthesizedLevel1{}, &WorkerError{
			Code:    "UNSUPPORTED_CAPABILITY",
			Message: "timestamptz is not supported in Level 1 deductive mode",
		}
	}

	var lines []string
	var ddls []string
	tables := make(map[string]Level1TableSpec)

	dialect := "postgres"
	if isSQLite {
		dialect = "sqlite"
	}
	lines = append(lines, fmt.Sprintf(`@database("%s")`, dialect), "")

	for _, gl := range bundle.Declarations.Globals {
		lines = append(lines, fmt.Sprintf("declare $%s: %s;", gl.Name, vdTypeName(gl.TypeName)))
	}
	if len(bundle.Declarations.Globals) > 0 {
		lines = append(lines, "")
	}

	allRules := make([]RuleAst, 0, len(bundle.Rules.Helpers)+len(bundle.Rules.Allows)+len(bundle.Rules.Denies))
	allRules = append(allRules, bundle.Rules.Helpers...)
	allRules = append(allRules, bundle.Rules.Allows...)
	allRules = append(allRules, bundle.Rules.Denies...)

	definedDerived := make(map[string]bool, len(allRules))
	for _, rule := range allRules {
		definedDerived[rule.Head.Predicate] = true
	}

	hasDecls := false
	for _, pred := range bundle.Declarations.Predicates {
		isEmptyDerived := pred.Kind == "derived" && !definedDerived[pred.Name]
		if pred.Kind != "fact" && !isEmptyDerived {
			continue
		}
		hasDecls = true
		tableName := "t_" + pred.Name
		if isEmptyDerived {
			tableName = "t_empty_" + pred.Name
		}
		if len(pred.ArgTypes) == 0 {
			if pred.Kind == "fact" {
				tables[pred.Name] = Level1TableSpec{
					Predicate: pred.Name,
					TableName: tableName,
					ArgTypes:  nil,
					Nullary:   true,
				}
			}
			ddls = append(ddls, fmt.Sprintf(`CREATE TABLE %s ("present" boolean NOT NULL)`, quotePGIdent(tableName)))
			nullaryHelper := "vconf_nullary_" + pred.Name
			lines = append(lines,
				fmt.Sprintf(`@table(%s, present: "boolean")`, renderVdString(tableName)),
				fmt.Sprintf("declare %s(boolean);", nullaryHelper),
				fmt.Sprintf("%s() if %s(true);", pred.Name, nullaryHelper),
			)
			if pred.Kind == "fact" && pred.AcceptContext {
				lines = append(lines,
					"@context",
					fmt.Sprintf("declare %s();", pred.Name),
				)
			}
			continue
		}

		if pred.Kind == "fact" {
			tables[pred.Name] = Level1TableSpec{
				Predicate: pred.Name,
				TableName: tableName,
				ArgTypes:  slices.Clone(pred.ArgTypes),
			}
		}
		ddlCols := make([]string, len(pred.ArgTypes))
		tableCols := make([]string, len(pred.ArgTypes))
		declTypes := make([]string, len(pred.ArgTypes))
		for i, ty := range pred.ArgTypes {
			physicalType, ddlType := fixtureColumnType(ty, isSQLite)
			colName := fmt.Sprintf("c%d", i)
			ddlCols[i] = fmt.Sprintf(`"%s" %s NOT NULL`, colName, ddlType)
			tableCols[i] = fmt.Sprintf(`%s: %s`, colName, renderVdString(physicalType))
			declTypes[i] = vdTypeName(ty)
		}
		ddls = append(ddls, fmt.Sprintf("CREATE TABLE %s (%s)", quotePGIdent(tableName), strings.Join(ddlCols, ", ")))
		lines = append(lines,
			fmt.Sprintf("@table(%s, %s)", renderVdString(tableName), strings.Join(tableCols, ", ")),
			fmt.Sprintf("declare %s(%s);", pred.Name, strings.Join(declTypes, ", ")),
		)
		if pred.Kind == "fact" && pred.AcceptContext {
			lines = append(lines,
				"@context",
				fmt.Sprintf("declare %s(%s);", pred.Name, strings.Join(declTypes, ", ")),
			)
		}
	}
	if hasDecls {
		lines = append(lines, "")
	}

	for _, rule := range allRules {
		rendered, err := renderRuleVd(rule)
		if err != nil {
			return SynthesizedLevel1{}, &WorkerError{
				Code:    "INVALID_BUNDLE",
				Message: fmt.Sprintf("render rule %s: %v", rule.ID, err),
			}
		}
		lines = append(lines, rendered)
	}

	return SynthesizedLevel1{
		PolicyVd: strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n",
		DDL:      ddls,
		Tables:   tables,
	}, nil
}

func usesTimestamptz(bundle SemanticBundle) bool {
	if slices.Contains(bundle.Capabilities, "timestamptz") {
		return true
	}
	for _, g := range bundle.Declarations.Globals {
		if g.TypeName == "timestamptz" {
			return true
		}
	}
	for _, p := range bundle.Declarations.Predicates {
		if slices.Contains(p.ArgTypes, "timestamptz") {
			return true
		}
	}
	for _, f := range bundle.GroundFacts {
		for _, t := range f.Terms {
			if t.Kind == "timestamptz" {
				return true
			}
		}
	}
	for _, req := range bundle.Requests {
		for _, v := range req.RuntimeBindings {
			if v.Kind == "timestamptz" {
				return true
			}
		}
		for _, f := range req.ContextFacts {
			for _, t := range f.Terms {
				if t.Kind == "timestamptz" {
					return true
				}
			}
		}
	}
	return false
}

func vdTypeName(typeName string) string {
	if typeName == "bool" {
		return "boolean"
	}
	return typeName
}

func fixtureColumnType(typeName string, isSQLite bool) (string, string) {
	switch typeName {
	case "int":
		if isSQLite {
			return "integer", "integer"
		}
		return "bigint", "bigint"
	case "bool", "boolean":
		return "boolean", "boolean"
	default:
		if isSQLite {
			return "text", "text"
		}
		return "text", `text COLLATE "C"`
	}
}

func quotePGIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func renderVdString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, ch := range s {
		switch ch {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		default:
			b.WriteRune(ch)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func renderGroundValueVd(v GroundValue) (string, error) {
	switch v.Kind {
	case "bool":
		b, err := v.BoolValue()
		if err != nil {
			return "", err
		}
		if b {
			return "true", nil
		}
		return "false", nil
	case "int":
		s, err := v.StringValue()
		if err != nil {
			return "", err
		}
		return s, nil
	case "string":
		s, err := v.StringValue()
		if err != nil {
			return "", err
		}
		return renderVdString(s), nil
	case "identity":
		return v.EntityType + ":" + renderVdString(v.ID), nil
	default:
		return "", fmt.Errorf("unsupported ground value kind %q in Level 1", v.Kind)
	}
}

func renderRuleTermVd(term RuleTerm, allowWildcard bool) (string, error) {
	switch term.Kind {
	case "var":
		return term.Name, nil
	case "global":
		return "$" + term.Name, nil
	case "const":
		if term.Value == nil {
			return "", errors.New("const rule term has nil value")
		}
		return renderGroundValueVd(*term.Value)
	case "wildcard":
		if !allowWildcard {
			return "", errors.New("wildcard cannot appear outside predicate arguments")
		}
		if term.TypeName != "" {
			return "_:" + vdTypeName(term.TypeName), nil
		}
		return "_", nil
	default:
		return "", fmt.Errorf("unknown rule term kind %q", term.Kind)
	}
}

func renderAtomVd(predicate string, terms []RuleTerm) (string, error) {
	rendered := make([]string, len(terms))
	for i, term := range terms {
		s, err := renderRuleTermVd(term, true)
		if err != nil {
			return "", err
		}
		rendered[i] = s
	}
	return fmt.Sprintf("%s(%s)", predicate, strings.Join(rendered, ", ")), nil
}

func renderConditionVd(cond ConditionAst, parentKind string) (string, error) {
	switch cond.Kind {
	case "atom":
		return renderAtomVd(cond.Predicate, cond.Terms)
	case "not":
		a, err := renderAtomVd(cond.Predicate, cond.Terms)
		if err != nil {
			return "", err
		}
		return "not " + a, nil
	case "cmp":
		if cond.Left == nil || cond.Right == nil {
			return "", errors.New("comparison requires left and right terms")
		}
		op, ok := ruleCompOps[cond.Op]
		if !ok {
			return "", fmt.Errorf("unknown comparison op %q", cond.Op)
		}
		left, err := renderRuleTermVd(*cond.Left, false)
		if err != nil {
			return "", err
		}
		right, err := renderRuleTermVd(*cond.Right, false)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s %s %s", left, op, right), nil
	case "and":
		if len(cond.Items) == 0 {
			return "true = true", nil
		}
		parts := make([]string, len(cond.Items))
		for i, item := range cond.Items {
			s, err := renderConditionVd(item, "and")
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		return strings.Join(parts, " and "), nil
	case "or":
		if len(cond.Items) == 0 {
			return "true = false", nil
		}
		parts := make([]string, len(cond.Items))
		for i, item := range cond.Items {
			s, err := renderConditionVd(item, "or")
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		joined := strings.Join(parts, " or ")
		if parentKind == "and" && len(parts) > 1 {
			return "(" + joined + ")", nil
		}
		return joined, nil
	default:
		return "", fmt.Errorf("unknown condition kind %q", cond.Kind)
	}
}

func renderRuleVd(rule RuleAst) (string, error) {
	head, err := renderAtomVd(rule.Head.Predicate, rule.Head.Terms)
	if err != nil {
		return "", err
	}
	label := ""
	if ruleIDPattern.MatchString(rule.ID) {
		label = rule.ID + ": "
	}
	if rule.Body == nil {
		return label + head + ";", nil
	}
	body, err := renderConditionVd(*rule.Body, "")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%s if %s;", label, head, body), nil
}

func groundValueToSQLParam(v GroundValue) (any, error) {
	switch v.Kind {
	case "bool":
		return v.BoolValue()
	case "int":
		return v.Int64Value()
	case "string":
		return v.StringValue()
	case "identity":
		return v.ID, nil
	default:
		return nil, fmt.Errorf("unsupported SQL parameter kind %q", v.Kind)
	}
}

func toVerdictGroundTerm(v GroundValue) (verdict.GroundTerm, error) {
	switch v.Kind {
	case "bool":
		b, err := v.BoolValue()
		if err != nil {
			return verdict.GroundTerm{}, err
		}
		return verdict.Bool(b), nil
	case "int":
		n, err := v.Int64Value()
		if err != nil {
			return verdict.GroundTerm{}, err
		}
		return verdict.Int(n), nil
	case "string":
		s, err := v.StringValue()
		if err != nil {
			return verdict.GroundTerm{}, err
		}
		return verdict.String(s), nil
	case "identity":
		return verdict.Identity(v.EntityType, v.ID), nil
	default:
		return verdict.GroundTerm{}, fmt.Errorf("unsupported GroundValue kind %q", v.Kind)
	}
}

func fromVerdictGroundTerm(t verdict.GroundTerm) (GroundValue, error) {
	switch t.Kind() {
	case "boolean":
		return GroundValue{Kind: "bool", Value: t.BoolValue()}, nil
	case "integer":
		return GroundValue{Kind: "int", Value: strconv.FormatInt(t.IntValue(), 10)}, nil
	case "string":
		return GroundValue{Kind: "string", Value: t.StringValue()}, nil
	case "identity":
		return GroundValue{Kind: "identity", EntityType: t.IdentityType(), ID: t.IdentityID()}, nil
	default:
		return GroundValue{}, fmt.Errorf("unknown verdict GroundTerm kind %q", t.Kind())
	}
}

func toVerdictRuntimeBindings(raw map[string]GroundValue) (map[string]verdict.GroundTerm, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string]verdict.GroundTerm, len(raw))
	for name, val := range raw {
		term, err := toVerdictGroundTerm(val)
		if err != nil {
			return nil, fmt.Errorf("binding %s: %w", name, err)
		}
		out[name] = term
	}
	return out, nil
}

func toVerdictContextFacts(raw []GroundFact) ([]verdict.Fact, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]verdict.Fact, 0, len(raw))
	for _, fact := range raw {
		terms := make([]verdict.GroundTerm, len(fact.Terms))
		for i, term := range fact.Terms {
			gt, err := toVerdictGroundTerm(term)
			if err != nil {
				return nil, fmt.Errorf("context fact %s[%d]: %w", fact.Predicate, i, err)
			}
			terms[i] = gt
		}
		out = append(out, verdict.Fact{Name: fact.Predicate, Terms: terms})
	}
	return out, nil
}

// CompareGroundValues implements the canonical GroundValue ordering:
// bool < int < timestamptz < string (UTF-8 bytes) < identity (entityType, then id UTF-8 bytes).
func CompareGroundValues(a, b GroundValue) int {
	ra, rb := kindRank[a.Kind], kindRank[b.Kind]
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	switch a.Kind {
	case "bool":
		ab, _ := a.BoolValue()
		bb, _ := b.BoolValue()
		switch {
		case !ab && bb:
			return -1
		case ab && !bb:
			return 1
		default:
			return 0
		}
	case "int":
		as, _ := a.StringValue()
		bs, _ := b.StringValue()
		return compareSignedDecimal(as, bs)
	case "timestamptz":
		return compareSignedDecimal(a.EpochMicros, b.EpochMicros)
	case "string":
		as, _ := a.StringValue()
		bs, _ := b.StringValue()
		return strings.Compare(as, bs)
	case "identity":
		if c := strings.Compare(a.EntityType, b.EntityType); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	default:
		return strings.Compare(a.Kind, b.Kind)
	}
}

func compareSignedDecimal(a, b string) int {
	ai, aErr := strconv.ParseInt(a, 10, 64)
	bi, bErr := strconv.ParseInt(b, 10, 64)
	if aErr == nil && bErr == nil {
		switch {
		case ai < bi:
			return -1
		case ai > bi:
			return 1
		default:
			return 0
		}
	}
	var ab, bb big.Int
	ab.SetString(a, 10)
	bb.SetString(b, 10)
	return ab.Cmp(&bb)
}

func CompareTuples(a, b []GroundValue) int {
	n := min(len(a), len(b))
	for i := range n {
		if c := CompareGroundValues(a[i], b[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}

func UniqueSortedValues(in []GroundValue) []GroundValue {
	if len(in) == 0 {
		return []GroundValue{}
	}
	out := slices.Clone(in)
	slices.SortFunc(out, CompareGroundValues)
	dedup := out[:0]
	for i, val := range out {
		if i == 0 || CompareGroundValues(val, out[i-1]) != 0 {
			dedup = append(dedup, val)
		}
	}
	return dedup
}

func UniqueSortedTuples(in [][]GroundValue) [][]GroundValue {
	if len(in) == 0 {
		return [][]GroundValue{}
	}
	out := slices.Clone(in)
	slices.SortFunc(out, CompareTuples)
	dedup := out[:0]
	for i, row := range out {
		if i == 0 || CompareTuples(row, out[i-1]) != 0 {
			dedup = append(dedup, row)
		}
	}
	return dedup
}
