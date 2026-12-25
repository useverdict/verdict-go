package stdsql_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/aot/stdsql"
)

type txWrapper struct {
	stdsql.DBTX
	beginCalls int
}

func (w *txWrapper) BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error) {
	w.beginCalls++
	return nil, errors.New("unexpected BeginTx on transaction wrapper")
}

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("VERDICT_PG_TEST_URL")
	if url == "" {
		t.Skip("VERDICT_PG_TEST_URL is unset")
	}
	config, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	database := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func TestFilterWithCallerOwnedHandles(t *testing.T) {
	ctx := t.Context()
	database := openDB(t)
	conn, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	const visible = `draft,"1"\final`
	for _, statement := range []string{
		"CREATE TEMP TABLE documents (id varchar, visible boolean)",
		"INSERT INTO documents VALUES ('pending', true), ('hidden', false)",
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO documents VALUES ($1, true)", visible); err != nil {
		t.Fatal(err)
	}

	filter := aot.Template{
		SQL: `SELECT d.id FROM documents AS d
			JOIN unnest($1::text[]) AS candidate(id) ON candidate.id = d.id
			WHERE d.visible`,
		ParameterOrigins: []string{"candidate-array:value"},
	}
	ids := []string{"hidden", visible, "pending", visible, "unmapped"}
	runFilter := func(adapter aot.Adapter, template aot.Template) ([]string, error) {
		return aot.Filter(ctx, adapter, ids, 2, func(ctx context.Context, session aot.Adapter, chunk []string) ([]string, error) {
			values, _, err := aot.Read(ctx, session, template, []any{chunk}, 0, func(rows aot.Rows) (string, error) {
				var id string
				err := rows.Scan(&id)
				return id, err
			})
			return values, err
		})
	}
	wrapped := &txWrapper{DBTX: tx}
	txAdapter := stdsql.NewTx(wrapped)
	got, err := runFilter(txAdapter, filter)
	if want := []string{visible, "pending", visible}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("transaction filter returned %v, %v, want %v", got, err, want)
	}
	broken := filter
	broken.SQL = "SELECT missing FROM unnest($1::text[])"
	var pgErr *pgconn.PgError
	if _, err := runFilter(txAdapter, broken); !errors.As(err, &pgErr) || pgErr.Code != "42703" {
		t.Fatalf("failed filter returned %v, want undefined-column error", err)
	}
	check := aot.Template{SQL: "SELECT EXISTS (SELECT 1 FROM documents WHERE visible)"}
	if ok, err := aot.Check(ctx, txAdapter, check, nil); err != nil || !ok {
		t.Fatalf("check after failed filter returned %t, %v", ok, err)
	}
	if _, err := runFilter(stdsql.NewDB(database), filter); !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
		t.Fatalf("pool filter returned %v, want undefined-table error for transaction-local table", err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if wrapped.beginCalls != 0 {
		t.Fatalf("NewTx called BeginTx %d times", wrapped.beginCalls)
	}
	got, err = runFilter(stdsql.NewConn(conn), filter)
	if want := []string{visible, "pending", visible}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("connection filter returned %v, %v, want %v", got, err, want)
	}
}
