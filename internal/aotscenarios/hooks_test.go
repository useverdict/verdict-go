package aotfixture_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict"
	contextsdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictcontext"
)

func matchesDecisionID[T comparable](id sdk.DecisionID, want T) bool {
	value, ok := id.Value().(T)
	return id.Present() && ok && value == want
}

type hookContextKey struct{}

type generatedHook func(context.Context, sdk.DecisionStart) (context.Context, func(sdk.DecisionEvent))

func (h generatedHook) StartDecision(ctx context.Context, start sdk.DecisionStart) (context.Context, func(sdk.DecisionEvent)) {
	return h(ctx, start)
}

type scriptedTx struct {
	pgx.Tx
	query func(context.Context) (pgx.Rows, error)
}

func (tx scriptedTx) Query(ctx context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return tx.query(ctx)
}

func (scriptedTx) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}

type scriptedRows struct {
	pgx.Rows
	values [][]any
	index  int
}

func (r *scriptedRows) Next() bool {
	r.index++
	return r.index <= len(r.values)
}
func (*scriptedRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (*scriptedRows) Close()                                       {}
func (*scriptedRows) Err() error                                   { return nil }
func (r *scriptedRows) Scan(dest ...any) error {
	values := r.values[r.index-1]
	if len(dest) != len(values) {
		return fmt.Errorf("got %d scan targets, want %d", len(dest), len(values))
	}
	for i, target := range dest {
		switch target := target.(type) {
		case *bool:
			*target = values[i].(bool)
		case *string:
			*target = values[i].(string)
		case *uuid.UUID:
			*target = values[i].(uuid.UUID)
		default:
			return fmt.Errorf("unexpected scan target %T", target)
		}
	}
	return nil
}

func TestGeneratedDecisionHooks(t *testing.T) {
	ctx := t.Context()
	var events []sdk.DecisionEvent
	var starts []sdk.DecisionStart
	hook := generatedHook(func(ctx context.Context, start sdk.DecisionStart) (context.Context, func(sdk.DecisionEvent)) {
		starts = append(starts, start)
		return context.WithValue(ctx, hookContextKey{}, true), nil
	})
	var values [][]any
	var queryErr error
	var queryCount int
	tx := scriptedTx{query: func(ctx context.Context) (pgx.Rows, error) {
		queryCount++
		if ctx.Value(hookContextKey{}) != true {
			t.Fatal("adapter did not receive hook context")
		}
		if queryErr != nil {
			return nil, queryErr
		}
		return &scriptedRows{values: values}, nil
	}}
	defaultDenied := errors.New("default denial")
	customDenied := errors.New("call denial")
	backendFailure := errors.New("query failed")
	root := sdk.New(nil, sdk.WithHook(hook), sdk.WithDenialError(defaultDenied))
	base := root.Bind(sdk.Bindings{Org: "org-1"}).WithTx(tx)
	observed := base.WithOptions(nil, sdk.WithObserver(nil), sdk.WithObserver(func(ctx context.Context, event sdk.DecisionEvent) {
		if ctx.Value(hookContextKey{}) != true {
			t.Fatal("observer did not receive hook context")
		}
		events = append(events, event)
	}))
	requireEvent := func(op sdk.DecisionOperation, outcome sdk.DecisionOutcome, err error) sdk.DecisionEvent {
		t.Helper()
		if len(events) != 1 {
			t.Fatalf("events = %+v, want exactly one", events)
		}
		event := events[0]
		events = nil
		if event.Operation != op || event.Outcome != outcome || event.Err != err {
			t.Fatalf("event = %+v, want %s/%s, %v", event, op, outcome, err)
		}
		return event
	}
	document := observed.Document()
	actor, action := sdk.ServiceAccount("service-1"), sdk.DocumentRead
	values = [][]any{{true}}
	allowed, err := document.Authorize(ctx, actor, action, "a")
	if err != nil || !allowed {
		t.Fatalf("Authorize = %v, %v", allowed, err)
	}
	event := requireEvent(sdk.OpAuthorize, sdk.OutcomeAllowed, nil)
	if !event.Allowed || event.ActorKind != "ServiceAccount" || !matchesDecisionID(event.ActorID, "service-1") ||
		event.ResourceKind != "Document" || !matchesDecisionID(event.ResourceID, "a") || event.Bindings["org"] != "org-1" {
		t.Fatalf("authorization event = %+v", event)
	}
	if allowed, err := root.Bind(sdk.Bindings{Org: "org-2"}).WithTx(tx).Document().Authorize(ctx, actor, action, "a"); err != nil || !allowed {
		t.Fatalf("sibling Authorize = %v, %v", allowed, err)
	}
	if len(events) != 0 || starts[len(starts)-1].Bindings["org"] != "org-2" {
		t.Fatalf("sibling client leaked options or bindings: %+v, %+v", events, starts)
	}

	values = [][]any{{false}}
	for _, tc := range []struct {
		opts []sdk.EnforceOption
		want error
	}{
		{want: defaultDenied},
		{opts: []sdk.EnforceOption{sdk.WithDenied(customDenied)}, want: customDenied},
	} {
		err := document.Enforce(ctx, actor, action, "a", tc.opts...)
		if err != tc.want {
			t.Fatalf("Enforce = %v, want %v", err, tc.want)
		}
		if requireEvent(sdk.OpEnforce, sdk.OutcomeDenied, err).Allowed {
			t.Fatal("denied decision marked allowed")
		}
	}
	queryErr = backendFailure
	err = document.Enforce(ctx, actor, action, "a", sdk.WithDenied(customDenied))
	if !errors.Is(err, backendFailure) {
		t.Fatalf("Enforce backend error = %v", err)
	}
	requireEvent(sdk.OpEnforce, sdk.OutcomeError, err)
	queryErr = nil

	values = [][]any{{"identity:Document", "a"}, {"identity:Document", "b"}}
	ids, truncated, err := document.Enumerate(ctx, actor, action, sdk.WithLimit(1), sdk.WithOverflowTruncate())
	if err != nil || !truncated || !slices.Equal(ids, []string{"a"}) {
		t.Fatalf("Enumerate = %v, %t, %v", ids, truncated, err)
	}
	event = requireEvent(sdk.OpEnumerate, sdk.OutcomeAllowed, nil)
	if event.EnumeratedField != "resource" || event.ResourceID.Present() || !event.Truncated || !slices.EqualFunc(event.AllowedIDs, []string{"a"}, matchesDecisionID) {
		t.Fatalf("enumeration event = %+v", event)
	}
	_, _, err = document.Enumerate(ctx, actor, action, sdk.WithLimit(1), sdk.WithOverflowThrow())
	var exceeded *sdk.EnumerationLimitExceededError
	if !errors.As(err, &exceeded) || !requireEvent(sdk.OpEnumerate, sdk.OutcomeError, err).Truncated {
		t.Fatalf("expected enumeration overflow, got %v", err)
	}

	folder := observed.Folder()
	a := uuid.MustParse("10000000-0000-0000-0000-000000000001")
	b := uuid.MustParse("10000000-0000-0000-0000-000000000002")
	values = [][]any{{a}}
	got, err := folder.FilterIDs(ctx, "alice", sdk.FolderRead, []uuid.UUID{a, b, a})
	if err != nil || !slices.Equal(got, []uuid.UUID{a, a}) {
		t.Fatalf("FilterIDs = %v, %v", got, err)
	}
	event = requireEvent(sdk.OpFilter, sdk.OutcomeAllowed, nil)
	if !slices.EqualFunc(event.CandidateIDs, []uuid.UUID{a, b, a}, matchesDecisionID) ||
		!slices.EqualFunc(starts[len(starts)-1].CandidateIDs, event.CandidateIDs, func(start, end sdk.DecisionID) bool {
			return start.Value() == end.Value()
		}) ||
		!slices.EqualFunc(event.AllowedIDs, []uuid.UUID{a, a}, matchesDecisionID) {
		t.Fatalf("filter event = %+v", event)
	}
	before := queryCount
	if got, err := sdk.FilterFolders(ctx, folder, "alice", sdk.FolderRead, []uuid.UUID{}, func(id uuid.UUID) uuid.UUID { return id }); err != nil || len(got) != 0 {
		t.Fatalf("empty FilterFolders = %v, %v", got, err)
	}
	requireEvent(sdk.OpFilter, sdk.OutcomeAllowed, nil)
	if _, err := folder.FilterIDs(ctx, "alice", sdk.FolderRead, []uuid.UUID{uuid.Nil}); err == nil {
		t.Fatal("expected invalid UUID error")
	} else {
		event = requireEvent(sdk.OpFilter, sdk.OutcomeError, err)
		if !slices.EqualFunc(event.CandidateIDs, []uuid.UUID{uuid.Nil}, matchesDecisionID) {
			t.Fatalf("invalid candidate event = %+v", event)
		}
	}
	if _, err := document.IsAuthorizedSQL(actor, action, "d.id", 1); err != nil || len(events) != 0 || queryCount != before {
		t.Fatalf("unexpected work from empty/invalid filter or SQL fragment, err = %v, events = %+v", err, events)
	}
}

func TestGeneratedDecisionHooksWithNewtypesAndContext(t *testing.T) {
	user := uuid.MustParse("10000000-0000-0000-0000-000000000001")
	org := uuid.MustParse("20000000-0000-0000-0000-000000000002")
	report := uuid.MustParse("30000000-0000-0000-0000-000000000003")
	var events []contextsdk.DecisionEvent
	tx := scriptedTx{query: func(ctx context.Context) (pgx.Rows, error) {
		return &scriptedRows{values: [][]any{{true}}}, nil
	}}
	client := contextsdk.New(tx, contextsdk.WithObserver(func(_ context.Context, event contextsdk.DecisionEvent) {
		events = append(events, event)
	})).Bind(contextsdk.Bindings{OrgID: contextsdk.OrganizationID(org)})
	contextRow := contextsdk.HasSessionRoleContextRow{
		Value1: contextsdk.UserID(user), Value2: "org:member", Value3: contextsdk.OrganizationID(org),
	}
	allowed, err := client.Report().Authorize(t.Context(), contextsdk.UserID(user), contextsdk.ReportRead, contextsdk.ReportID(report),
		contextsdk.WithHasSessionRole([]contextsdk.HasSessionRoleContextRow{contextRow}))
	if err != nil || !allowed || len(events) != 1 {
		t.Fatalf("Authorize = %v, %v, events = %+v", allowed, err, events)
	}
	event := events[0]
	if event.ActorKind != "User" || !matchesDecisionID(event.ActorID, contextsdk.UserID(user)) || event.ActorID.String() != user.String() || event.ResourceKind != "Report" || !matchesDecisionID(event.ResourceID, contextsdk.ReportID(report)) || event.ResourceID.String() != report.String() ||
		event.Bindings["org_id"] != org.String() || len(event.Bindings) != 1 || !event.HasContext {
		t.Fatalf("authorization event = %+v", event)
	}
}
