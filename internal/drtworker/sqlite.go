package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	_ "modernc.org/sqlite"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/sqlite"
)

func sqlitePolicy(bundle SemanticBundle) bool {
	return strings.Contains(bundle.RenderedPolicyVd, `@database("sqlite")`) ||
		(slices.Contains(bundle.Capabilities, "core-mapped-sqlite") && !slices.Contains(bundle.Capabilities, "core-mapped-pg"))
}

// Each bundle gets its own database. A single connection keeps the in-memory
// tables visible to the client, host SQL, and EXPLAIN replay.
func (w *Worker) openSQLite(ctx context.Context) error {
	if err := w.Close(ctx); err != nil {
		return err
	}
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	database.SetMaxOpenConns(1)
	w.db = database
	w.exec = &sqliteExecutor{stdsqlExecutor{db: database}}
	return nil
}

type sqliteExecutor struct{ stdsqlExecutor }

func (e *sqliteExecutor) QueryRows(ctx context.Context, query string, args ...any) (rowScanner, error) {
	recordQuery(ctx, query, args)
	return e.stdsqlExecutor.QueryRows(ctx, query, args...)
}

type tracedSQLiteBackend struct{ verdict.Backend }

func sqliteBackend(database *sql.DB) (verdict.Backend, error) {
	backend, err := sqlite.NewBackend(database)
	if err != nil {
		return nil, err
	}
	return tracedSQLiteBackend{backend}, nil
}

func (tracedSQLiteBackend) DefaultSchema() string { return "" }
func (tracedSQLiteBackend) Database() string      { return "sqlite" }

func (b tracedSQLiteBackend) Adapter() verdict.Adapter {
	return tracedSQLiteSession{b.Backend.Adapter()}
}

type tracedSQLiteSession struct{ db.Session }

func (s tracedSQLiteSession) Query(ctx context.Context, query string, args ...any) (db.Rows, error) {
	recordQuery(ctx, query, args)
	return s.Session.Query(ctx, query, args...)
}

// Trace the transaction-bound session as well as direct client queries.
func (s tracedSQLiteSession) WithSnapshot(ctx context.Context, fn func(context.Context, db.Session) error) error {
	snapshot, ok := s.Session.(db.Snapshotter)
	if !ok {
		return fn(ctx, s)
	}
	return snapshot.WithSnapshot(ctx, func(ctx context.Context, session db.Session) error {
		return fn(ctx, tracedSQLiteSession{session})
	})
}

func (s tracedSQLiteSession) WithChunk(ctx context.Context, run func(context.Context) error) error {
	return db.WithChunk(ctx, s.Session, run)
}

func (s tracedSQLiteSession) ProofScope() string {
	if scoped, ok := s.Session.(interface{ ProofScope() string }); ok {
		return scoped.ProofScope()
	}
	return "statement"
}

func (e *sqliteExecutor) explain(ctx context.Context, t *telemetry) error {
	for i, query := range t.SQL[len(t.SQL)-len(t.args):] {
		rows, err := e.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, t.args[i]...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				rows.Close()
				return err
			}
			// SQLite reports subquery reuse and Bloom filter creation separately
			// from scans. Preserve the detail under the corresponding plan category.
			if strings.HasPrefix(detail, "REUSE LIST SUBQUERY ") {
				detail = "LIST SUBQUERY (" + detail + ")"
			}
			if strings.HasPrefix(detail, "REUSE SUBQUERY ") {
				detail = "SCALAR SUBQUERY (" + detail + ")"
			}
			if detail == "CREATE BLOOM FILTER" {
				detail = "BLOOM FILTER (" + detail + ")"
			}
			raw, err := json.Marshal(detail)
			if err != nil {
				rows.Close()
				return err
			}
			t.Explain = append(t.Explain, raw)
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	t.args = nil
	return nil
}
