package aotfixture_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"useverdict.dev/go/verdict/aot"
	general "useverdict.dev/go/verdict/internal/aotscenarios/general/sdk"
	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict"
	fakeverdict "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict/fakeverdict"
	verdictsql "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictsql"
	fakeverdictsql "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictsql/fakeverdictsql"
)

var errTxHandle = errors.New("tx stub rejected query")

// txHandle satisfies pgx.Tx, so generated clients detect it as a transaction.
type txHandle struct{ pgx.Tx }

func (txHandle) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errTxHandle
}

func (txHandle) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}

// poolHandle only satisfies the pgx query interface, so it reads statement-scoped.
type poolHandle struct{}

func (poolHandle) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errTxHandle
}

// scopeAdapter is an aot.Adapter with an explicit proof scope for the
// adapter-driven generated client.
type scopeAdapter struct{ scope string }

func (scopeAdapter) Query(context.Context, string, ...any) (aot.Rows, error) {
	return nil, errTxHandle
}

func (s scopeAdapter) ProofScope() string { return s.scope }

// stdDriver opens stub connections that fail every prepared statement.
type stdDriver struct{}

func (stdDriver) Connect(context.Context) (driver.Conn, error) { return stdConn{}, nil }
func (stdDriver) Open(string) (driver.Conn, error)             { return stdConn{}, nil }
func (stdDriver) Driver() driver.Driver                        { return stdDriver{} }

type stdConn struct{}

func (stdConn) Prepare(string) (driver.Stmt, error) { return nil, errTxHandle }
func (stdConn) Close() error                        { return nil }
func (stdConn) Begin() (driver.Tx, error)           { return stdTx{}, nil }

type stdTx struct{}

func (stdTx) Commit() error   { return nil }
func (stdTx) Rollback() error { return nil }

func requireTxRebindError(t *testing.T, err error) {
	t.Helper()
	var backend *sdk.PostgresBackendError
	if !errors.As(err, &backend) || backend.Code != "invalid-connection" ||
		!strings.Contains(err.Error(), "cannot rebind a transaction-bound client") {
		t.Fatalf("err = %v, want transaction rebind rejection", err)
	}
}

func requireErrorEvent(t *testing.T, events *[]sdk.DecisionEvent, op sdk.DecisionOperation, err error) {
	t.Helper()
	if len(*events) != 1 {
		t.Fatalf("events = %+v, want exactly one event", *events)
	}
	event := (*events)[0]
	*events = nil
	if event.Operation != op || event.Outcome != sdk.OutcomeError || event.Err != err {
		t.Fatalf("event = %+v, want %s error event for %v", event, op, err)
	}
}

// TestGeneratedClientRejectsTxRebinding verifies that generated clients bound
// to a transaction reject rebinding, execute zero SQL, and report the failure
// to decision hooks, while pool-backed clients keep accepting WithTx.
func TestGeneratedClientRejectsTxRebinding(t *testing.T) {
	ctx := t.Context()
	actor, action := sdk.User("alice"), sdk.DocumentRead
	var events []sdk.DecisionEvent

	txb := sdk.New(txHandle{})
	rebound := txb.Bind(sdk.Bindings{Org: "org"}).
		WithOptions(sdk.WithObserver(func(_ context.Context, event sdk.DecisionEvent) {
			events = append(events, event)
		})).
		WithTx(txHandle{})
	document := rebound.Document()
	if allowed, err := document.Authorize(ctx, actor, action, "a"); allowed || err == nil {
		t.Fatalf("Authorize = %v, %v, want rebind rejection", allowed, err)
	} else {
		requireTxRebindError(t, err)
		requireErrorEvent(t, &events, sdk.OpAuthorize, err)
	}
	if err := document.Enforce(ctx, actor, action, "a"); err == nil {
		t.Fatal("Enforce accepted a rebind")
	} else {
		requireTxRebindError(t, err)
		requireErrorEvent(t, &events, sdk.OpEnforce, err)
	}
	for _, ids := range [][]string{{"a", "b"}, {}} {
		if got, err := document.FilterIDs(ctx, actor, action, ids); err == nil {
			t.Fatalf("FilterIDs(%d) accepted a rebind", len(ids))
		} else {
			requireTxRebindError(t, err)
			requireErrorEvent(t, &events, sdk.OpFilter, err)
			if got != nil {
				t.Fatalf("FilterIDs(%d) = %v, want nil result", len(ids), got)
			}
		}
	}
	if got, truncated, err := document.Enumerate(ctx, actor, action); err == nil {
		t.Fatal("Enumerate accepted a rebind")
	} else {
		requireTxRebindError(t, err)
		requireErrorEvent(t, &events, sdk.OpEnumerate, err)
		if got != nil || truncated {
			t.Fatalf("Enumerate = %v, %t, want nil result", got, truncated)
		}
	}
	if err := rebound.VerifyTables(ctx); err == nil {
		t.Fatal("VerifyTables accepted a rebind")
	} else {
		requireTxRebindError(t, err)
	}
	// A client that already failed to rebind stays failed and keeps its options.
	failed := rebound.WithOptions(sdk.WithObserver(func(context.Context, sdk.DecisionEvent) {}))
	if _, err := failed.Document().Authorize(ctx, actor, action, "a"); err == nil {
		t.Fatal("failed client recovered after WithOptions")
	}
	if _, err := rebound.WithTx(txHandle{}).Document().Authorize(ctx, actor, action, "a"); err == nil {
		t.Fatal("failed client recovered after another WithTx")
	}
	// Rebinding a WithTx-derived client is rejected as well.
	derived := sdk.New(poolHandle{}).Bind(sdk.Bindings{Org: "org"}).WithTx(txHandle{})
	if _, err := derived.WithTx(txHandle{}).Document().Authorize(ctx, actor, action, "a"); err == nil {
		t.Fatal("rebinding a WithTx-derived client was accepted")
	}
	// Pool-backed clients keep accepting transactions and later options.
	pool := sdk.New(poolHandle{})
	ok := pool.Bind(sdk.Bindings{Org: "org"}).
		WithTx(txHandle{}).
		WithOptions(sdk.WithObserver(func(_ context.Context, event sdk.DecisionEvent) {
			events = append(events, event)
		}))
	if _, err := ok.Document().Authorize(ctx, actor, action, "a"); !errors.Is(err, errTxHandle) {
		t.Fatalf("pool client WithTx err = %v, want the transaction to receive the statement", err)
	}
	events = nil
}

// TestGeneratedAdapterClientTxRebinding covers the adapter-driven generated
// client, including custom queries and transaction-bound construction.
func TestGeneratedAdapterClientTxRebinding(t *testing.T) {
	ctx := t.Context()
	bound := general.New(scopeAdapter{scope: "transaction"})
	rebound := bound.WithTx(scopeAdapter{scope: "statement"})
	if rows, err := rebound.ImpactedServices(ctx, "incident-1"); err == nil {
		t.Fatalf("ImpactedServices = %v, want rebind rejection", rows)
	} else {
		requireTxRebindError(t, err)
	}
	if allowed, err := rebound.HasImpact(ctx, "incident-1", "service-1", 1); allowed || err == nil {
		t.Fatalf("HasImpact = %v, %v, want rebind rejection", allowed, err)
	} else {
		requireTxRebindError(t, err)
	}
	if err := rebound.VerifyTables(ctx); err == nil {
		t.Fatal("VerifyTables accepted a rebind")
	}
	if rows, err := rebound.WithOptions(general.WithObserver(func(context.Context, general.DecisionEvent) {})).ImpactedServices(ctx, "incident-1"); err == nil {
		t.Fatalf("ImpactedServices after WithOptions = %v, want rebind rejection", rows)
	}
	// Pool-backed clients keep accepting transactions and later options.
	ok := general.New(scopeAdapter{scope: "statement"}).
		WithTx(scopeAdapter{scope: "transaction"}).
		WithOptions(general.WithObserver(func(context.Context, general.DecisionEvent) {}))
	if _, err := ok.ImpactedServices(ctx, "incident-1"); !errors.Is(err, errTxHandle) {
		t.Fatalf("ImpactedServices err = %v, want the transaction to receive the statement", err)
	}
	if _, err := ok.HasImpact(ctx, "incident-1", "service-1", 1); !errors.Is(err, errTxHandle) {
		t.Fatalf("HasImpact err = %v, want the transaction to receive the statement", err)
	}
}

// TestGeneratedStdSQLClientTxRebinding covers the stdsql generated client
// constructors and rebinding across FilterIDs and VerifyTables.
func TestGeneratedStdSQLClientTxRebinding(t *testing.T) {
	ctx := t.Context()
	db := sql.OpenDB(stdDriver{})
	t.Cleanup(func() { _ = db.Close() })
	begin := func() *sql.Tx {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		return tx
	}
	user, action := verdictsql.User("alice"), verdictsql.DocumentRead

	rebound := verdictsql.NewTx(begin()).Bind(verdictsql.Bindings{Org: "org"}).WithTx(begin())
	for _, ids := range [][]string{{"alpha"}, {}} {
		if got, err := rebound.Document().FilterIDs(ctx, user, action, ids); err == nil {
			t.Fatalf("FilterIDs(%d) accepted a rebind", len(ids))
		} else {
			requireTxRebindError(t, err)
			if got != nil {
				t.Fatalf("FilterIDs(%d) = %v, want nil result", len(ids), got)
			}
		}
	}
	if err := rebound.VerifyTables(ctx); err == nil {
		t.Fatal("VerifyTables accepted a rebind")
	} else {
		requireTxRebindError(t, err)
	}
	if err := rebound.WithOptions(verdictsql.WithObserver(func(context.Context, verdictsql.DecisionEvent) {})).VerifyTables(ctx); err == nil {
		t.Fatal("failed client recovered after WithOptions")
	}
	// A pool-backed client accepts a transaction and reaches the database.
	pool := verdictsql.New(db).Bind(verdictsql.Bindings{Org: "org"}).WithTx(begin())
	if _, err := pool.Document().FilterIDs(ctx, user, action, []string{"alpha"}); !errors.Is(err, errTxHandle) {
		t.Fatalf("FilterIDs err = %v, want the transaction to receive the statement", err)
	}
	// Independent WithTx derivations from the same root stay usable.
	first := verdictsql.New(db).Bind(verdictsql.Bindings{Org: "org"}).WithTx(begin())
	second := verdictsql.New(db).Bind(verdictsql.Bindings{Org: "org"}).WithTx(begin())
	if _, err := first.Document().FilterIDs(ctx, user, action, []string{"alpha"}); !errors.Is(err, errTxHandle) {
		t.Fatalf("first derivation err = %v", err)
	}
	if _, err := second.Document().FilterIDs(ctx, user, action, []string{"alpha"}); !errors.Is(err, errTxHandle) {
		t.Fatalf("second derivation err = %v", err)
	}
	// NewDBTX detects whether the supplied handle is already a transaction.
	reboundDBTX := verdictsql.NewDBTX(begin()).Bind(verdictsql.Bindings{Org: "org"}).WithTx(begin())
	if _, err := reboundDBTX.Document().FilterIDs(ctx, user, action, []string{"alpha"}); err == nil {
		t.Fatal("NewDBTX(tx).WithTx accepted a rebind")
	} else {
		requireTxRebindError(t, err)
	}
	poolDBTX := verdictsql.NewDBTX(db).Bind(verdictsql.Bindings{Org: "org"}).WithTx(begin())
	if _, err := poolDBTX.Document().FilterIDs(ctx, user, action, []string{"alpha"}); !errors.Is(err, errTxHandle) {
		t.Fatalf("NewDBTX(db).WithTx err = %v, want the transaction to receive the statement", err)
	}
}

// TestFakeRejectsTxRebinding verifies the fake mirrors the generated client:
// rebinding records no transaction, fails every operation, and reports the
// failure to decision hooks, while valid chains keep working.
func TestFakeRejectsTxRebinding(t *testing.T) {
	ctx := t.Context()
	actor, action := sdk.User("alice"), sdk.DocumentRead
	var events []sdk.DecisionEvent
	fake := fakeverdict.New(fakeverdict.AllowDocument(actor, action, "ok"))

	hooked := fake.Bind(sdk.Bindings{Org: "org"}).
		WithOptions(sdk.WithObserver(func(_ context.Context, event sdk.DecisionEvent) {
			events = append(events, event)
		})).
		WithTx(txHandle{})
	rebound := hooked.WithTx(txHandle{})
	document := rebound.Document()
	if allowed, err := document.Authorize(ctx, actor, action, "ok"); allowed || err == nil {
		t.Fatalf("Authorize = %v, %v, want rebind rejection", allowed, err)
	} else {
		requireTxRebindError(t, err)
		requireErrorEvent(t, &events, sdk.OpAuthorize, err)
	}
	if err := document.Enforce(ctx, actor, action, "ok"); err == nil {
		t.Fatal("Enforce accepted a rebind")
	} else {
		requireTxRebindError(t, err)
		requireErrorEvent(t, &events, sdk.OpEnforce, err)
	}
	for _, ids := range [][]string{{"ok", "no"}, {}} {
		if got, err := document.FilterIDs(ctx, actor, action, ids); err == nil {
			t.Fatalf("FilterIDs(%d) accepted a rebind", len(ids))
		} else {
			requireTxRebindError(t, err)
			requireErrorEvent(t, &events, sdk.OpFilter, err)
			if got != nil {
				t.Fatalf("FilterIDs(%d) = %v, want nil result", len(ids), got)
			}
		}
	}
	if got, truncated, err := document.Enumerate(ctx, actor, action); err == nil {
		t.Fatal("Enumerate accepted a rebind")
	} else {
		requireTxRebindError(t, err)
		requireErrorEvent(t, &events, sdk.OpEnumerate, err)
		if got != nil || truncated {
			t.Fatalf("Enumerate = %v, %t, want nil result", got, truncated)
		}
	}
	if err := rebound.VerifyTables(ctx); err == nil {
		t.Fatal("VerifyTables accepted a rebind")
	} else {
		requireTxRebindError(t, err)
	}
	if len(fake.Transactions) != 1 {
		t.Fatalf("fake recorded %d transactions, want exactly the first one", len(fake.Transactions))
	}

	// The rebound view keeps failing after further option chaining.
	if _, err := rebound.WithOptions(sdk.WithObserver(func(context.Context, sdk.DecisionEvent) {})).Document().Authorize(ctx, actor, action, "ok"); err == nil {
		t.Fatal("failed fake recovered after WithOptions")
	}
	// Valid chains keep working and observe decisions.
	events = nil
	working := fake.Bind(sdk.Bindings{Org: "org"}).
		WithOptions(sdk.WithObserver(func(_ context.Context, event sdk.DecisionEvent) {
			events = append(events, event)
		})).
		WithTx(txHandle{}).
		WithOptions(sdk.WithObserver(func(context.Context, sdk.DecisionEvent) {}))
	if allowed, err := working.Document().Authorize(ctx, actor, action, "ok"); !allowed || err != nil {
		t.Fatalf("Authorize = %v, %v, want the granted decision", allowed, err)
	}
	if len(events) != 1 || events[0].Operation != sdk.OpAuthorize || events[0].Outcome != sdk.OutcomeAllowed || events[0].Err != nil || !events[0].Allowed {
		t.Fatalf("events = %+v, want one allowed authorize event", events)
	}
	// Sibling transactions from the unbound fake base stay independent.
	sibling := fake.Bind(sdk.Bindings{Org: "org"}).WithTx(txHandle{})
	if allowed, err := sibling.Document().Authorize(ctx, actor, action, "ok"); !allowed || err != nil {
		t.Fatalf("sibling Authorize = %v, %v", allowed, err)
	}
	if len(fake.Transactions) != 3 {
		t.Fatalf("fake recorded %d transactions, want 3", len(fake.Transactions))
	}
}

// TestFakeStdSQLTxRebinding covers the stdsql fake, including NewTx.
func TestFakeStdSQLTxRebinding(t *testing.T) {
	ctx := t.Context()
	db := sql.OpenDB(stdDriver{})
	t.Cleanup(func() { _ = db.Close() })
	begin := func() *sql.Tx {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		return tx
	}
	user, action := verdictsql.User("alice"), verdictsql.DocumentRead

	bound := fakeverdictsql.NewTx(begin(), fakeverdictsql.AllowDocument(user, action, "alpha"))
	if len(bound.Transactions) != 1 {
		t.Fatalf("NewTx recorded %d transactions", len(bound.Transactions))
	}
	rebound := bound.Bind(verdictsql.Bindings{Org: "org"}).WithTx(begin())
	for _, ids := range [][]string{{"alpha"}, {}} {
		if got, err := rebound.Document().FilterIDs(ctx, user, action, ids); err == nil {
			t.Fatalf("FilterIDs(%d) accepted a rebind", len(ids))
		} else {
			requireTxRebindError(t, err)
			if got != nil {
				t.Fatalf("FilterIDs(%d) = %v, want nil result", len(ids), got)
			}
		}
	}
	if err := rebound.VerifyTables(ctx); err == nil {
		t.Fatal("VerifyTables accepted a rebind")
	} else {
		requireTxRebindError(t, err)
	}
	if len(bound.Transactions) != 1 {
		t.Fatalf("fake recorded %d transactions, want only the NewTx one", len(bound.Transactions))
	}
	// The transaction-bound fake keeps serving decisions without rebinding.
	ok := bound.Bind(verdictsql.Bindings{Org: "org"})
	if got, err := ok.Document().FilterIDs(ctx, user, action, []string{"alpha", "denied"}); err != nil || len(got) != 1 || got[0] != "alpha" {
		t.Fatalf("FilterIDs = %v, %v, want the granted id", got, err)
	}
	// The unbound fake base still records transactions through WithTx.
	base := fakeverdictsql.New(fakeverdictsql.AllowDocument(user, action, "alpha"))
	if _, err := base.Bind(verdictsql.Bindings{Org: "org"}).WithTx(begin()).Document().FilterIDs(ctx, user, action, []string{"alpha"}); err != nil {
		t.Fatalf("FilterIDs = %v, want granted decision", err)
	}
	if len(base.Transactions) != 1 {
		t.Fatalf("fake recorded %d transactions, want 1", len(base.Transactions))
	}
}
