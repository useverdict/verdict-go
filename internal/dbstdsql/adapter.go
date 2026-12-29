package dbstdsql

import (
	"context"
	"database/sql"
	"errors"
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
type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type adapter struct {
	sqlite  bool
	queryer queryer
	begin   beginner
	exec    execer
}

// Wrap uses BeginTx to open read snapshots when the handle exposes it.
// Otherwise it treats the handle as an open transaction.
func Wrap(handle queryer) db.Session {
	if db.IsNil(handle) {
		return nil
	}
	if begin, ok := handle.(beginner); ok {
		return &adapter{queryer: handle, begin: begin}
	}
	return WrapTx(handle)
}

// ForSQLite selects SQLite transaction options for database/sql handles.
func ForSQLite(session db.Session) db.Session {
	if handle, ok := session.(*adapter); ok {
		copy := *handle
		copy.sqlite = true
		return &copy
	}
	return session
}

// WrapTx uses the caller's transaction for queries and savepoints.
func WrapTx(handle queryer) db.Session {
	if db.IsNil(handle) {
		return nil
	}
	exec, _ := handle.(execer)
	return &adapter{queryer: handle, exec: exec}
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
	if e.begin == nil {
		return "transaction"
	}
	return "statement"
}
func (e *adapter) WithSnapshot(ctx context.Context, fn func(context.Context, db.Session) error) error {
	if e.begin == nil {
		return fn(ctx, snapshot{e})
	}
	options := &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	if e.sqlite {
		options = nil
	}
	tx, err := e.begin.BeginTx(ctx, options)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(ctx, snapshot{&adapter{queryer: tx, exec: tx}}); err != nil {
		return err
	}
	return tx.Commit()
}

type snapshot struct{ *adapter }

func (s snapshot) WithChunk(ctx context.Context, run func(context.Context) error) error {
	return withSavepoint(ctx, s.exec, "verdict_filter_chunk", run)
}
func (e *adapter) WithReadabilityProbe(ctx context.Context, run func(context.Context) error) error {
	if e.begin != nil {
		return run(ctx)
	}
	return withSavepoint(ctx, e.exec, "verdict_verify_tables", run)
}
func withSavepoint(ctx context.Context, tx execer, name string, run func(context.Context) error) error {
	if tx == nil {
		return errors.New("transaction handle must implement ExecContext for savepoints")
	}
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
