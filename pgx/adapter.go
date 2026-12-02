// Package pgx adapts caller-owned pgx/v5 connections to Verdict.
package pgx

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/postgres"
)

type queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type beginner interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

type adapter struct {
	queryer queryer
	begin   beginner
	tx      pgx.Tx
}

// Config selects source mappings and one caller-owned pgx connection handle.
type Config struct {
	SourcesJSON   []byte
	Sources       []postgres.Source
	Pool          *pgxpool.Pool
	Conn          *pgx.Conn
	Tx            pgx.Tx
	UseSearchPath bool
}

// NewBackend combines PostgreSQL mappings with a caller-owned pgx handle.
func NewBackend(cfg Config) (verdict.Backend, error) {
	connection, err := newAdapter(cfg.Pool, cfg.Conn, cfg.Tx)
	if err != nil {
		return nil, err
	}
	return postgres.NewBackend(postgres.Config{
		SourcesJSON: cfg.SourcesJSON, Sources: cfg.Sources, Adapter: connection, UseSearchPath: cfg.UseSearchPath,
	})
}

func newAdapter(pool *pgxpool.Pool, conn *pgx.Conn, tx pgx.Tx) (verdict.Adapter, error) {
	if tx != nil && db.IsNil(tx) {
		return nil, &verdict.PostgresBackendError{Code: "invalid-connection", Err: errors.New("transaction is nil")}
	}
	switch {
	case pool != nil && conn == nil && tx == nil:
		return &adapter{queryer: pool, begin: pool}, nil
	case conn != nil && pool == nil && tx == nil:
		return &adapter{queryer: conn, begin: conn}, nil
	case tx != nil && conn == nil && pool == nil:
		return &adapter{queryer: tx, tx: tx}, nil
	default:
		return nil, &verdict.PostgresBackendError{Code: "invalid-connection", Err: errors.New("provide exactly one non-nil pool, connection, or transaction")}
	}
}

// WithPool selects a caller-owned pool for one call.
func WithPool(pool *pgxpool.Pool) verdict.CallOption {
	connection, _ := newAdapter(pool, nil, nil)
	return verdict.WithAdapter(connection)
}

// WithConn selects a caller-owned connection for one call.
func WithConn(conn *pgx.Conn) verdict.CallOption {
	connection, _ := newAdapter(nil, conn, nil)
	return verdict.WithAdapter(connection)
}

// WithTx selects a caller-owned transaction for one call.
func WithTx(tx pgx.Tx) verdict.CallOption {
	connection, _ := newAdapter(nil, nil, tx)
	return verdict.WithAdapter(connection)
}

func (e *adapter) Query(ctx context.Context, sql string, args ...any) (verdict.Rows, error) {
	result, err := e.queryer.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return &rows{Rows: result}, nil
}

func (e *adapter) ProofScope() string {
	if e.tx != nil {
		return "transaction"
	}
	return "statement"
}

func (e *adapter) WithSnapshot(ctx context.Context, fn func(context.Context, db.Session) error) error {
	if e.tx != nil {
		return fn(ctx, snapshot{&adapter{queryer: e.tx, tx: e.tx}})
	}
	tx, err := e.begin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanupCtx)
	}()
	if err := fn(ctx, snapshot{&adapter{queryer: tx, tx: tx}}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type rows struct {
	pgx.Rows
}

func (r *rows) Columns() ([]string, error) {
	fields := r.FieldDescriptions()
	names := make([]string, len(fields))
	for i, field := range fields {
		names[i] = field.Name
	}
	return names, nil
}

func (r *rows) Close() error {
	r.Rows.Close()
	return r.Rows.Err()
}

type snapshot struct{ *adapter }

func (s snapshot) WithChunk(ctx context.Context, run func(context.Context) error) error {
	return withSavepoint(ctx, s.tx, "verdict_filter_chunk", run)
}

func (e *adapter) WithReadabilityProbe(ctx context.Context, run func(context.Context) error) error {
	if e.tx == nil {
		return run(ctx)
	}
	return withSavepoint(ctx, e.tx, "verdict_verify_tables", run)
}

func withSavepoint(ctx context.Context, tx pgx.Tx, name string, run func(context.Context) error) error {
	if _, err := tx.Exec(ctx, "SAVEPOINT "+name); err != nil {
		return err
	}
	runErr := run(ctx)
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if runErr != nil {
		if _, err := tx.Exec(cleanupCtx, "ROLLBACK TO SAVEPOINT "+name); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(cleanupCtx, "RELEASE SAVEPOINT "+name); err != nil {
		return err
	}
	return runErr
}
