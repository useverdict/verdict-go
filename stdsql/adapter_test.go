package stdsql_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/stdsql"
)

const program = `@database("postgres")
@table("grants", actor_id: "text", resource_id: "text") declare grant(actor: User, resource: Document);
allow(actor, "read", resource) if grant(actor, resource);`

func TestValidation(t *testing.T) {
	var database *sql.DB
	var tx *sql.Tx
	for _, cfg := range []stdsql.Config{
		{},
		{DB: database},
		{DB: &sql.DB{}, Conn: &sql.Conn{}},
		{DB: &sql.DB{}, Tx: &sql.Tx{}},
		{Conn: &sql.Conn{}, DBTX: &sql.DB{}},
		{Tx: &sql.Tx{}, DBTX: &sql.Tx{}},
		{Tx: tx},
		{DBTX: database},
	} {
		_, err := stdsql.NewBackend(cfg)
		var backendErr *verdict.PostgresBackendError
		if !errors.As(err, &backendErr) || backendErr.Code != "invalid-connection" {
			t.Fatalf("invalid config: %v", err)
		}
	}
	pool := &sql.DB{}
	for _, cfg := range []stdsql.Config{
		{DB: pool, Tx: tx, UseSearchPath: true},
		{Conn: &sql.Conn{}, DBTX: database, UseSearchPath: true},
	} {
		if _, err := stdsql.NewBackend(cfg); err != nil {
			t.Fatalf("valid config with a typed-nil handle: %v", err)
		}
	}
}

type queryWrapper struct {
	stdsql.DBTX
	err error
}

func (w *queryWrapper) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, w.err
}

func TestWrappedDBTX(t *testing.T) {
	queryErr := errors.New("query reached wrapper")
	wrapped := &queryWrapper{err: queryErr}
	for _, tc := range []struct {
		name    string
		config  stdsql.Config
		options []verdict.CallOption
	}{
		{"DBTX", stdsql.Config{DBTX: wrapped}, nil},
		{"Tx", stdsql.Config{Tx: wrapped}, nil},
		{"WithDBTX", stdsql.Config{DB: &sql.DB{}}, []verdict.CallOption{stdsql.WithDBTX(wrapped)}},
		{"WithTx", stdsql.Config{DB: &sql.DB{}}, []verdict.CallOption{stdsql.WithTx(wrapped)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.config.UseSearchPath = true
			backend, err := stdsql.NewBackend(tc.config)
			if err != nil {
				t.Fatal(err)
			}
			client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: program})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Authorize(t.Context(), verdict.Identity("User", "alice"), "read", verdict.Identity("Document", "a"), tc.options...)
			if !errors.Is(err, queryErr) {
				t.Fatalf("authorize error = %v, want %v", err, queryErr)
			}
		})
	}
}

func testDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	url := os.Getenv("VERDICT_PG_TEST_URL")
	if url == "" {
		t.Skip("VERDICT_PG_TEST_URL is unset")
	}
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	var schema string
	if err := admin.QueryRowContext(t.Context(), "SELECT 'verdict_stdsql_' || replace(gen_random_uuid()::text, '-', '')").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		admin.Close()
	})
	cfg.RuntimeParams["search_path"] = schema
	database := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { database.Close() })
	return database, schema
}

func TestOperationsAndHandles(t *testing.T) {
	database, _ := testDB(t)
	ctx := t.Context()
	if _, err := database.ExecContext(ctx, `CREATE TABLE grants (actor_id text, resource_id text); INSERT INTO grants VALUES ('alice', 'a'), ('alice', 'b')`); err != nil {
		t.Fatal(err)
	}
	backend, err := stdsql.NewBackend(stdsql.Config{DB: database, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: program, RuntimeOptions: &verdict.RuntimeOptions{MaxParameters: 5}})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyTables(ctx); err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	doc := func(id string) verdict.GroundTerm { return verdict.Identity("Document", id) }
	allowed, err := client.Authorize(ctx, actor, "read", doc("a"))
	if err != nil || !allowed {
		t.Fatalf("authorize: %v %v", allowed, err)
	}
	enumerated, err := client.Enumerate(ctx, actor, "read", verdict.Typed("Document"))
	if err != nil || len(enumerated.Values) != 2 || !slices.Contains(enumerated.Values, doc("a")) || !slices.Contains(enumerated.Values, doc("b")) {
		t.Fatalf("enumerate: %v %v", enumerated, err)
	}
	if err := client.Enforce(ctx, actor, "read", doc("a")); err != nil {
		t.Fatal(err)
	}
	if err := client.Enforce(ctx, actor, "read", doc("missing")); err == nil {
		t.Fatal("enforce allowed missing document")
	}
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO grants VALUES ('alice', 'pending')`); err != nil {
		t.Fatal(err)
	}
	candidates := []verdict.GroundTerm{doc("missing"), doc("pending"), doc("b"), doc("a"), doc("b")}
	for _, tc := range []struct {
		name   string
		option verdict.CallOption
		want   []verdict.GroundTerm
	}{
		{"database", stdsql.WithDB(database), []verdict.GroundTerm{doc("b"), doc("a"), doc("b")}},
		{"transaction", stdsql.WithTx(tx), []verdict.GroundTerm{doc("pending"), doc("b"), doc("a"), doc("b")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := verdict.Filter(ctx, client, actor, "read", candidates, verdict.WithFilterOptions[verdict.GroundTerm](tc.option))
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("filter: %v %v, want %v", got, err, tc.want)
			}
		})
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM grants WHERE resource_id = 'pending'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("transaction write: %d %v", count, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	allowed, err = client.Authorize(ctx, actor, "read", doc("a"), stdsql.WithConn(conn))
	if err != nil || !allowed {
		t.Fatalf("connection: %v %v", allowed, err)
	}
}

func TestVerifyTablesPermissionDeniedPreservesTransaction(t *testing.T) {
	database, schema := testDB(t)
	ctx := t.Context()
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	role := schema + "_role"
	for _, query := range []string{
		"CREATE ROLE " + role,
		"CREATE TABLE restricted (id text)",
		"CREATE VIEW restricted_view WITH (security_invoker = true) AS SELECT id FROM restricted",
		"GRANT USAGE ON SCHEMA " + schema + " TO " + role,
		"GRANT SELECT ON restricted_view TO " + role,
		"SET LOCAL ROLE " + role,
	} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	backend, err := stdsql.NewBackend(stdsql.Config{Tx: tx, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{Backend: backend, Program: `@database("postgres")
 @table("restricted_view", id: "text") declare restricted(id: string);`})
	if err != nil {
		t.Fatal(err)
	}
	var mismatch *verdict.TableVerificationError
	if err := client.VerifyTables(ctx); !errors.As(err, &mismatch) {
		t.Fatalf("expected permission mismatch: %v", err)
	}
	if len(mismatch.Issues) != 1 || mismatch.Issues[0].Kind != "unreadable-relation" {
		t.Fatalf("issues: %+v", mismatch.Issues)
	}
	var alive int
	if err := tx.QueryRowContext(ctx, "SELECT 1").Scan(&alive); err != nil || alive != 1 {
		t.Fatalf("transaction unusable: %d %v", alive, err)
	}
}

func TestTransactionRLS(t *testing.T) {
	database, schema := testDB(t)
	ctx := t.Context()
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	role := schema + "_role"
	for _, query := range []string{
		"CREATE ROLE " + role,
		"CREATE TABLE grants (actor_id text, resource_id text)",
		"ALTER TABLE grants ENABLE ROW LEVEL SECURITY",
		"CREATE POLICY tenant ON grants USING (actor_id = current_setting('verdict.actor', true))",
		"GRANT USAGE ON SCHEMA " + schema + " TO " + role,
		"GRANT SELECT ON grants TO " + role,
		"INSERT INTO grants VALUES ('alice', 'a'), ('bob', 'b')",
		"SET LOCAL ROLE " + role,
		"SET LOCAL verdict.actor = 'alice'",
	} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	backend, err := stdsql.NewBackend(stdsql.Config{DB: database, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: program})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		actor, resource string
		want            bool
	}{{"alice", "a", true}, {"bob", "b", false}} {
		got, err := client.Authorize(ctx, verdict.Identity("User", tc.actor), "read", verdict.Identity("Document", tc.resource), stdsql.WithTx(tx))
		if err != nil || got != tc.want {
			t.Fatalf("RLS %s: %v %v", tc.actor, got, err)
		}
	}
}
