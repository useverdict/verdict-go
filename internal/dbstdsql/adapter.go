package dbstdsql

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"time"

	"useverdict.dev/go/verdict/internal/db"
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

// Wrap adapts a database, connection, or transaction and detects its transaction capabilities.
func Wrap(handle queryer) db.Session {
	if db.IsNil(handle) {
		return nil
	}
	tx, _ := handle.(*sql.Tx)
	begin, _ := handle.(beginner)
	return &adapter{queryer: handle, begin: begin, tx: tx}
}

func (e *adapter) Query(ctx context.Context, query string, args ...any) (db.Rows, error) {
	bound := args
	cloned := false
	for i, arg := range args {
		if value, ok := arrayArgument(arg); ok {
			if !cloned {
				bound = slices.Clone(args)
				cloned = true
			}
			bound[i] = value
		}
	}
	return e.queryer.QueryContext(ctx, query, bound...)
}

// Array binds carry explicit casts in the SQL and can use a driver.Value string.
func arrayArgument(arg any) (any, bool) {
	var values []string
	switch items := arg.(type) {
	case []string:
		values = items
	case []int64:
		if items != nil {
			values = make([]string, len(items))
			for i, item := range items {
				values[i] = strconv.FormatInt(item, 10)
			}
		}
	case []bool:
		if items != nil {
			values = make([]string, len(items))
			for i, item := range items {
				values[i] = strconv.FormatBool(item)
			}
		}
	default:
		return nil, false
	}
	if values == nil {
		return nil, true
	}
	return db.EncodeArray(values), true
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
