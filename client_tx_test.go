package verdict_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	pgxv5 "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/pgx"
	"useverdict.dev/go/verdict/postgres"
	"useverdict.dev/go/verdict/stdsql"
)

// scopeStub is a backend adapter with a configured proof scope that counts
// executed statements and fails them, so tests can prove zero SQL ran.
type scopeStub struct {
	scope   string
	queries *int
}

func (s scopeStub) Query(context.Context, string, ...any) (verdict.Rows, error) {
	*s.queries++
	return nil, errScopeQuery
}

func (s scopeStub) ProofScope() string { return s.scope }

// txStub satisfies pgx.Tx for per-call transaction overrides.
type txStub struct{ pgxv5.Tx }

func (txStub) Query(context.Context, string, ...any) (pgxv5.Rows, error) {
	return nil, errScopeQuery
}

func (txStub) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}

// txDriver opens stub connections that fail every prepared statement.
type txDriver struct{}

func (d *txDriver) Open(string) (driver.Conn, error) { return &txConn{}, nil }

type txConn struct{}

func (d *txDriver) Connect(context.Context) (driver.Conn, error) { return &txConn{}, nil }
func (d *txDriver) Driver() driver.Driver                        { return d }

func (*txConn) Prepare(string) (driver.Stmt, error) { return nil, errScopeQuery }
func (*txConn) Close() error                        { return nil }
func (*txConn) Begin() (driver.Tx, error)           { return txTx{}, nil }

type txTx struct{}

func (txTx) Commit() error   { return nil }
func (txTx) Rollback() error { return nil }

var errScopeQuery = errors.New("scope stub rejected query")

func txClient(t *testing.T, scope string, queries *int) *verdict.AuthorizationClient {
	t.Helper()
	backend, err := postgres.NewBackend(postgres.Config{Adapter: scopeStub{scope: scope, queries: queries}})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@table("grants", actor_id: "text", resource_id: "text")
			declare grant(actor: User, resource: Document);
			allow(actor, "read", resource) if grant(actor, resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func stdsqlTx(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

// TestTransactionBoundClientRejectsPerCallOverrides verifies that per-call
// adapter overrides are rejected on clients bound to a transaction, without
// executing SQL, while decision hooks observe the failure.
func TestTransactionBoundClientRejectsPerCallOverrides(t *testing.T) {
	ctx := t.Context()
	actor := verdict.Identity("User", "alice")
	resource := verdict.Identity("Document", "a")
	overrides := map[string]verdict.CallOption{
		"verdict.WithAdapter": verdict.WithAdapter(scopeStub{scope: "statement"}),
		"stdsql.WithTx":       stdsql.WithTx(stdsqlTx(t, sql.OpenDB(&txDriver{}))),
		"pgx.WithTx":          pgx.WithTx(txStub{}),
	}
	for name, override := range overrides {
		t.Run(name, func(t *testing.T) {
			var queries int
			client := txClient(t, "transaction", &queries)
			var events []verdict.DecisionEvent
			observe := verdict.WithDecisionObserver(func(_ context.Context, event verdict.DecisionEvent) {
				events = append(events, event)
			})
			requireRejected := func(err error) {
				t.Helper()
				var backend *verdict.PostgresBackendError
				if !errors.As(err, &backend) || backend.Code != "invalid-connection" ||
					!strings.Contains(backend.Error(), "cannot override adapter on a transaction-bound client") {
					t.Fatalf("err = %v, want transaction-bound override rejection", err)
				}
			}
			requireOverrideErrorEvent := func(op verdict.DecisionOperation, err error) {
				t.Helper()
				if len(events) != 1 || events[0].Operation != op || events[0].Outcome != verdict.OutcomeError || events[0].Err != err {
					t.Fatalf("events = %+v, want one %s error event for %v", events, op, err)
				}
				events = nil
			}

			if _, err := client.Authorize(ctx, actor, "read", resource, override, observe); err == nil {
				t.Fatal("Authorize accepted a per-call override")
			} else {
				requireRejected(err)
				requireOverrideErrorEvent(verdict.OpAuthorize, err)
			}
			if err := client.Enforce(ctx, actor, "read", resource, override, observe); err == nil {
				t.Fatal("Enforce accepted a per-call override")
			} else {
				requireRejected(err)
				requireOverrideErrorEvent(verdict.OpEnforce, err)
			}
			for _, items := range [][]verdict.GroundTerm{{resource}, {}} {
				if _, err := verdict.Filter(ctx, client, actor, "read", items,
					verdict.WithFilterOptions[verdict.GroundTerm](override, observe)); err == nil {
					t.Fatalf("Filter(%d items) accepted a per-call override", len(items))
				} else {
					requireRejected(err)
					requireOverrideErrorEvent(verdict.OpFilter, err)
				}
			}
			if _, err := client.Enumerate(ctx, actor, "read", verdict.Any(), override, observe); err == nil {
				t.Fatal("Enumerate accepted a per-call override")
			} else {
				requireRejected(err)
				requireOverrideErrorEvent(verdict.OpEnumerate, err)
			}
			if _, err := client.Query(ctx, verdict.Query{Name: "authorize", Terms: []verdict.Term{actor, verdict.String("read"), resource}}, override); err == nil {
				t.Fatal("Query accepted a per-call override")
			} else {
				requireRejected(err)
			}
			if err := client.VerifyTables(ctx, override); err == nil {
				t.Fatal("VerifyTables accepted a per-call override")
			} else {
				requireRejected(err)
			}
			if queries != 0 {
				t.Fatalf("rejected overrides executed %d statements", queries)
			}
		})
	}
}

// TestPoolClientAcceptsPerCallOverrides verifies that clients backed by a pool
// or connection keep accepting per-call transaction and adapter overrides.
func TestPoolClientAcceptsPerCallOverrides(t *testing.T) {
	ctx := t.Context()
	actor := verdict.Identity("User", "alice")
	resource := verdict.Identity("Document", "a")
	db := sql.OpenDB(&txDriver{})
	t.Cleanup(func() { _ = db.Close() })
	var queries int
	client := txClient(t, "statement", &queries)
	for name, override := range map[string]verdict.CallOption{
		"verdict.WithAdapter": verdict.WithAdapter(scopeStub{scope: "transaction", queries: &queries}),
		"stdsql.WithTx":       stdsql.WithTx(stdsqlTx(t, db)),
		"pgx.WithTx":          pgx.WithTx(txStub{}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := client.Authorize(ctx, actor, "read", resource, override); !errors.Is(err, errScopeQuery) {
				t.Fatalf("Authorize err = %v, want the per-call adapter to receive the statement", err)
			}
			if _, err := client.Query(ctx, verdict.Query{Name: "authorize", Terms: []verdict.Term{actor, verdict.String("read"), resource}}, override); !errors.Is(err, errScopeQuery) {
				t.Fatalf("Query err = %v, want the per-call adapter to receive the statement", err)
			}
			if _, err := verdict.Filter(ctx, client, actor, "read", []verdict.GroundTerm{resource},
				verdict.WithFilterOptions[verdict.GroundTerm](override)); !errors.Is(err, errScopeQuery) {
				t.Fatalf("Filter err = %v, want the per-call adapter to receive the statement", err)
			}
			if _, err := client.Enumerate(ctx, actor, "read", verdict.Any(), override); !errors.Is(err, errScopeQuery) {
				t.Fatalf("Enumerate err = %v, want the per-call adapter to receive the statement", err)
			}
			if err := client.VerifyTables(ctx, override); !errors.Is(err, errScopeQuery) {
				t.Fatalf("VerifyTables err = %v, want the per-call adapter to receive the statement", err)
			}
		})
	}
}

// TestTransactionBoundClientKeepsDirectCalls verifies that a transaction-bound
// client still evaluates normally without per-call overrides.
func TestTransactionBoundClientKeepsDirectCalls(t *testing.T) {
	ctx := t.Context()
	actor := verdict.Identity("User", "alice")
	resource := verdict.Identity("Document", "a")
	var queries int
	client := txClient(t, "transaction", &queries)
	if _, err := client.Authorize(ctx, actor, "read", resource); !errors.Is(err, errScopeQuery) {
		t.Fatalf("Authorize err = %v, want the bound transaction to receive the statement", err)
	}
	if _, err := verdict.Filter[verdict.GroundTerm](ctx, client, actor, "read", nil); err != nil || queries != 1 {
		t.Fatalf("empty Filter = %v with %d statements, want no error and no new statement", err, queries)
	}
}
