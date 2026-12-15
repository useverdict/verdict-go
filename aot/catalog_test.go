package aot_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"useverdict.dev/go/verdict/aot"
	aotpgx "useverdict.dev/go/verdict/aot/pgx"
)

func catalogTx(t *testing.T) pgx.Tx {
	t.Helper()
	url := os.Getenv("VERDICT_PG_TEST_URL")
	if url == "" {
		t.Skip("VERDICT_PG_TEST_URL is unset")
	}
	conn, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

func TestVerifyTablesVarchar(t *testing.T) {
	tx := catalogTx(t)
	ctx := t.Context()
	if _, err := tx.Exec(ctx, "CREATE TEMP TABLE documents (id varchar(32), title text)"); err != nil {
		t.Fatal(err)
	}
	tables := []aot.Table{{Table: "documents", Columns: []aot.Column{
		{Column: "id", PhysicalType: "text"},
		{Column: "title", PhysicalType: "varchar"},
	}}}
	if err := aot.VerifyTables(ctx, aotpgx.Wrap(tx), tables); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyTablesWhereProbe(t *testing.T) {
	tx := catalogTx(t)
	ctx := t.Context()
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE documents (id text, deleted_at timestamptz)`); err != nil {
		t.Fatal(err)
	}
	adapter := aotpgx.Wrap(tx)
	tables := []aot.Table{{
		Table:        "documents",
		Columns:      []aot.Column{{Column: "id", PhysicalType: "text"}},
		WhereColumns: []aot.WhereColumn{{Column: "id"}, {Column: "deleted_at"}},
		WhereSQL:     `"id" IS NOT NULL AND "deleted_at" IS NULL`,
	}}
	if err := aot.VerifyTables(ctx, adapter, tables); err != nil {
		t.Fatal(err)
	}
	tables[0].WhereSQL = `"unknown_column" IS NULL`
	var pgErr *pgconn.PgError
	if err := aot.VerifyTables(ctx, adapter, tables); !errors.As(err, &pgErr) || pgErr.Code != "42703" {
		t.Fatalf("filtered probe returned %v, want undefined-column error", err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO documents (id) VALUES ('draft')"); err != nil {
		t.Fatalf("filtered probe left the transaction unusable: %v", err)
	}
}

func TestVerifyTablesWhereDiagnostics(t *testing.T) {
	tx := catalogTx(t)
	ctx := t.Context()
	if _, err := tx.Exec(ctx, `
		CREATE TEMP TABLE documents (deleted_at timestamptz);
		CREATE COLLATION pg_temp.nondeterministic (provider = icu, locale = 'und', deterministic = false);
		ALTER TABLE documents ADD COLUMN title varchar COLLATE pg_temp.nondeterministic;
	`); err != nil {
		t.Fatal(err)
	}
	tables := []aot.Table{{
		Table:   "documents",
		Columns: []aot.Column{{Column: "title", PhysicalType: "text"}},
		WhereColumns: []aot.WhereColumn{
			{Column: "absent"},
			{Column: "deleted_at", AllowedTypes: []string{"int4", "int8"}},
			{Column: "title", AllowedTypes: []string{"text", "varchar"}, Deterministic: true},
		},
		WhereSQL: `"absent" IS NULL AND "deleted_at" = 2 AND "title" COLLATE "C" = 'draft'`,
	}}
	var mismatch *aot.TableVerificationError
	err := aot.VerifyTables(ctx, aotpgx.Wrap(tx), tables)
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected table mismatches, got %v", err)
	}
	const relation = `"documents"`
	want := []aot.TableMismatchIssue{
		{Kind: "non-deterministic-collation", Relation: relation, Column: "title", Expected: "text", Actual: "varchar"},
		{Kind: "missing-column", Relation: relation, Column: "absent"},
		{Kind: "type-mismatch", Relation: relation, Column: "deleted_at", Expected: "int4 or int8", Actual: "timestamptz"},
		{Kind: "non-deterministic-collation", Relation: relation, Column: "title", Expected: "text or varchar", Actual: "varchar"},
	}
	if !slices.Equal(mismatch.Issues, want) {
		t.Fatalf("issues = %+v, want %+v", mismatch.Issues, want)
	}
}
