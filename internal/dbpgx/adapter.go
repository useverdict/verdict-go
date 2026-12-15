package dbpgx

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict/internal/db"
)

// Queryer is implemented by pgx pools, connections, and transactions.
type Queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type beginner interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

type adapter struct {
	queryer Queryer
	begin   beginner
	tx      pgx.Tx
}

// Wrap adapts the handle and detects its transaction capabilities.
func Wrap(handle Queryer) db.Session {
	if db.IsNil(handle) {
		return nil
	}
	tx, _ := handle.(pgx.Tx)
	begin, _ := handle.(beginner)
	return &adapter{queryer: handle, begin: begin, tx: tx}
}

func (e *adapter) Query(ctx context.Context, sql string, args ...any) (db.Rows, error) {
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
	if e.begin == nil {
		return errors.New("pgx handle cannot begin a snapshot")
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
			return errors.Join(runErr, err)
		}
	}
	if _, err := tx.Exec(cleanupCtx, "RELEASE SAVEPOINT "+name); err != nil {
		return errors.Join(runErr, err)
	}
	return runErr
}
