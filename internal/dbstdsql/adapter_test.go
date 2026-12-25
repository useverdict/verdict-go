package dbstdsql

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"

	"useverdict.dev/go/verdict/internal/db"
)

type transaction struct {
	statements []string
	failAt     string
	failure    error
	queryErr   error
}

func (tx *transaction) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, tx.queryErr
}

func (tx *transaction) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	tx.statements = append(tx.statements, query)
	if query == tx.failAt {
		return nil, tx.failure
	}
	return nil, nil
}

func TestWrappedTransaction(t *testing.T) {
	queryErr := errors.New("query reached transaction wrapper")
	tx := &transaction{queryErr: queryErr}
	session := Wrap(tx)
	if scope := session.(interface{ ProofScope() string }).ProofScope(); scope != "transaction" {
		t.Fatalf("proof scope = %q, want transaction", scope)
	}
	ctx := t.Context()
	err := db.WithSnapshot(ctx, session, func(ctx context.Context, snapshot db.Session) error {
		return db.WithChunk(ctx, snapshot, func(ctx context.Context) error {
			_, err := snapshot.Query(ctx, "SELECT 1")
			return err
		})
	})
	if !errors.Is(err, queryErr) {
		t.Fatalf("snapshot error = %v, want %v", err, queryErr)
	}
	err = session.(db.ReadabilityProber).WithReadabilityProbe(ctx, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"SAVEPOINT verdict_filter_chunk",
		"ROLLBACK TO SAVEPOINT verdict_filter_chunk",
		"RELEASE SAVEPOINT verdict_filter_chunk",
		"SAVEPOINT verdict_verify_tables",
		"RELEASE SAVEPOINT verdict_verify_tables",
	}
	if !slices.Equal(tx.statements, want) {
		t.Fatalf("savepoint statements = %v, want %v", tx.statements, want)
	}
}

type beginWrapper struct {
	*transaction
	options *sql.TxOptions
	err     error
}

func (w *beginWrapper) BeginTx(_ context.Context, options *sql.TxOptions) (*sql.Tx, error) {
	w.options = options
	return nil, w.err
}

func TestBeginTxSelection(t *testing.T) {
	beginErr := errors.New("begin reached wrapper")
	handle := &beginWrapper{transaction: &transaction{}, err: beginErr}
	ctx := t.Context()
	session := Wrap(handle)
	if scope := session.(interface{ ProofScope() string }).ProofScope(); scope != "statement" {
		t.Fatalf("proof scope = %q, want statement", scope)
	}
	err := db.WithSnapshot(ctx, session, func(context.Context, db.Session) error {
		t.Fatal("snapshot ran after BeginTx failed")
		return nil
	})
	if !errors.Is(err, beginErr) || handle.options == nil || *handle.options != (sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}) {
		t.Fatalf("snapshot error = %v, BeginTx options = %+v", err, handle.options)
	}

	handle.options = nil
	err = db.WithSnapshot(ctx, WrapTx(handle), func(ctx context.Context, snapshot db.Session) error {
		return db.WithChunk(ctx, snapshot, func(context.Context) error { return nil })
	})
	want := []string{"SAVEPOINT verdict_filter_chunk", "RELEASE SAVEPOINT verdict_filter_chunk"}
	if err != nil || handle.options != nil || !slices.Equal(handle.statements, want) {
		t.Fatalf("forced transaction error = %v, BeginTx options = %+v, statements = %v", err, handle.options, handle.statements)
	}
}

func TestTypedNilHandles(t *testing.T) {
	var pool *sql.DB
	var tx *transaction
	var wrapper *beginWrapper
	for _, handle := range []queryer{nil, pool, tx, wrapper} {
		if Wrap(handle) != nil || WrapTx(handle) != nil {
			t.Fatalf("expected nil sessions for %T", handle)
		}
	}
}

func TestFailedSavepointCleanupTakesPrecedence(t *testing.T) {
	runErr := errors.New("query failed")
	cleanupErr := errors.New("cleanup failed")
	const save = "SAVEPOINT verdict_verify_tables"
	const rollback = "ROLLBACK TO SAVEPOINT verdict_verify_tables"
	const release = "RELEASE SAVEPOINT verdict_verify_tables"
	for _, tc := range []struct {
		failAt string
		want   []string
	}{
		{rollback, []string{save, rollback}},
		{release, []string{save, rollback, release}},
	} {
		t.Run(tc.failAt, func(t *testing.T) {
			tx := &transaction{failAt: tc.failAt, failure: cleanupErr}
			err := WrapTx(tx).(db.ReadabilityProber).WithReadabilityProbe(t.Context(), func(context.Context) error { return runErr })
			if !errors.Is(err, cleanupErr) || !slices.Equal(tx.statements, tc.want) {
				t.Fatalf("probe error = %v, statements = %v, want %v and %v", err, tx.statements, cleanupErr, tc.want)
			}
		})
	}
}
