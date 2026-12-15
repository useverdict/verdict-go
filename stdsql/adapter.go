// Package stdsql adapts database/sql PostgreSQL handles to Verdict.
package stdsql

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/postgres"
)

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}
type beginner interface {
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}
type adapter struct {
	queryer queryer
	begin   beginner
	tx      *sql.Tx
}

// Config selects source mappings and one caller-owned database/sql handle.
type Config struct {
	SourcesJSON   []byte
	Sources       []postgres.Source
	DB            *sql.DB
	Conn          *sql.Conn
	Tx            *sql.Tx
	UseSearchPath bool
}

// NewBackend combines PostgreSQL mappings with a caller-owned database/sql handle.
func NewBackend(cfg Config) (verdict.Backend, error) {
	connection, err := newAdapter(cfg.DB, cfg.Conn, cfg.Tx)
	if err != nil {
		return nil, err
	}
	return postgres.NewBackend(postgres.Config{SourcesJSON: cfg.SourcesJSON, Sources: cfg.Sources, Adapter: connection, UseSearchPath: cfg.UseSearchPath})
}

func newAdapter(database *sql.DB, conn *sql.Conn, tx *sql.Tx) (verdict.Adapter, error) {
	switch {
	case database != nil && conn == nil && tx == nil:
		return &adapter{queryer: database, begin: database}, nil
	case conn != nil && database == nil && tx == nil:
		return &adapter{queryer: conn, begin: conn}, nil
	case tx != nil && database == nil && conn == nil:
		return &adapter{queryer: tx, tx: tx}, nil
	default:
		return nil, &verdict.PostgresBackendError{Code: "invalid-connection", Err: errors.New("provide exactly one non-nil database, connection, or transaction")}
	}
}

// WithDB selects a caller-owned database for one call.
func WithDB(database *sql.DB) verdict.CallOption {
	connection, _ := newAdapter(database, nil, nil)
	return verdict.WithAdapter(connection)
}

// WithConn selects a caller-owned connection for one call.
func WithConn(conn *sql.Conn) verdict.CallOption {
	connection, _ := newAdapter(nil, conn, nil)
	return verdict.WithAdapter(connection)
}

// WithTx selects a caller-owned transaction for one call.
func WithTx(tx *sql.Tx) verdict.CallOption {
	connection, _ := newAdapter(nil, nil, tx)
	return verdict.WithAdapter(connection)
}

func (e *adapter) Query(ctx context.Context, query string, args ...any) (verdict.Rows, error) {
	return e.queryer.QueryContext(ctx, query, args...)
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
	tx, err := e.begin.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(ctx, snapshot{&adapter{queryer: tx, tx: tx}}); err != nil {
		return err
	}
	return tx.Commit()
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
func withSavepoint(ctx context.Context, tx *sql.Tx, name string, run func(context.Context) error) error {
	if _, err := tx.ExecContext(ctx, "SAVEPOINT "+name); err != nil {
		return err
	}
	runErr := run(ctx)
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if runErr != nil {
		if _, err := tx.ExecContext(cleanupCtx, "ROLLBACK TO SAVEPOINT "+name); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(cleanupCtx, "RELEASE SAVEPOINT "+name); err != nil {
		return err
	}
	return runErr
}
