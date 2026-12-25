package aotfixture_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict/fakeverdict"
	pgsdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictcontextpgtype"
	pgfake "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictcontextpgtype/fakeverdictcontextpgtype"
)

func TestFakeGrantConsistency(t *testing.T) {
	ctx := t.Context()
	actor := sdk.User("alice")
	action := sdk.DocumentRead
	fake := fakeverdict.New(fakeverdict.AllowDocument(actor, action, "ok"), fakeverdict.DenyDocument(actor, action, "no"))
	document := fake.Bind(sdk.Bindings{Org: "org"}).WithTx(nil).Document()
	if fake.Bindings.Org != "org" || len(fake.Transactions) != 1 {
		t.Fatal("fake did not record scope")
	}
	if allowed, err := document.Authorize(ctx, actor, action, "ok"); !allowed || err != nil {
		t.Fatalf("can: %v %v", allowed, err)
	}
	var denied *sdk.AuthorizationDeniedError
	if err := document.Enforce(ctx, actor, action, "no"); !errors.As(err, &denied) {
		t.Fatalf("denial: %v", err)
	}
	if got, _, err := document.Enumerate(ctx, actor, action); err != nil || !slices.Equal(got, []string{"ok"}) {
		t.Fatalf("enumerate: %v %v", got, err)
	}
	if got, err := sdk.FilterDocuments(ctx, document, actor, action, []string{"ok", "no", "ok"}, func(s string) string { return s }); err != nil || !slices.Equal(got, []string{"ok", "ok"}) {
		t.Fatalf("filter: %v %v", got, err)
	}
	if fragment, err := document.IsAuthorizedSQL(actor, action, "d.id", 4); err != nil || !strings.Contains(fragment.SQL, "$4") || fragment.NextParameter != 5 {
		t.Fatalf("fragment: %+v %v", fragment, err)
	}
	if allowed, err := fakeverdict.AllowAll().Document().Authorize(ctx, actor, action, "no"); !allowed || err != nil {
		t.Fatalf("allow all: %v %v", allowed, err)
	}
	if allowed, err := fakeverdict.DenyAll().Document().Authorize(ctx, actor, action, "ok"); allowed || err != nil {
		t.Fatalf("deny all: %v %v", allowed, err)
	}
	failure := errors.New("adapter failed")
	fake.OnDocumentEnforce = func(context.Context, sdk.DocumentActor, sdk.DocumentAction, string, ...sdk.EnforceOption) error {
		return failure
	}
	if err := document.Enforce(ctx, actor, action, "ok"); !errors.Is(err, failure) {
		t.Fatalf("hook: %v", err)
	}
}

func TestFakeDecisionHooks(t *testing.T) {
	ctx := t.Context()
	actor, action := sdk.User("alice"), sdk.DocumentRead
	fake := fakeverdict.DenyAll()
	base := fake.Bind(sdk.Bindings{Org: "org-1"})
	var events []sdk.DecisionEvent
	hook := generatedHook(func(ctx context.Context, _ sdk.DecisionStart) (context.Context, func(sdk.DecisionEvent)) {
		return context.WithValue(ctx, hookContextKey{}, true), nil
	})
	observe := sdk.WithObserver(func(ctx context.Context, event sdk.DecisionEvent) {
		if ctx.Value(hookContextKey{}) != true {
			t.Fatal("observer did not receive hook context")
		}
		events = append(events, event)
	})
	defaultDenied, callDenied := errors.New("fake client denial"), errors.New("fake call denial")
	document := base.WithOptions(sdk.WithHook(hook), observe, sdk.WithDenialError(defaultDenied)).WithTx(nil).Document()
	requireEvent := func(op sdk.DecisionOperation, outcome sdk.DecisionOutcome, err error) sdk.DecisionEvent {
		t.Helper()
		if len(events) != 1 {
			t.Fatalf("events = %+v, want exactly one", events)
		}
		event := events[0]
		events = nil
		if event.Operation != op || event.Outcome != outcome || event.Err != err || event.Bindings["org"] != "org-1" {
			t.Fatalf("event = %+v, want %s/%s, %v", event, op, outcome, err)
		}
		return event
	}
	if err := document.Enforce(ctx, actor, action, "a"); err != defaultDenied {
		t.Fatalf("Enforce = %v, want client denial", err)
	}
	requireEvent(sdk.OpEnforce, sdk.OutcomeDenied, defaultDenied)
	if err := document.Enforce(ctx, actor, action, "a", sdk.WithDenied(callDenied)); err != callDenied {
		t.Fatalf("Enforce = %v, want call denial", err)
	}
	requireEvent(sdk.OpEnforce, sdk.OutcomeDenied, callDenied)

	requireContext := func(ctx context.Context) {
		t.Helper()
		if ctx.Value(hookContextKey{}) != true {
			t.Fatal("override did not receive hook context")
		}
	}
	fake.OnDocumentAuthorize = func(ctx context.Context, _ sdk.DocumentActor, _ sdk.DocumentAction, _ string, _ ...sdk.CallOption) (bool, error) {
		requireContext(ctx)
		return true, nil
	}
	facts := sdk.WithEmergency([]sdk.EmergencyContextRow{{Value1: "alice", Value2: "a"}})
	if allowed, err := document.Authorize(ctx, actor, action, "a", facts); err != nil || !allowed {
		t.Fatalf("Authorize = %v, %v", allowed, err)
	}
	event := requireEvent(sdk.OpAuthorize, sdk.OutcomeAllowed, nil)
	if !event.Allowed || !event.HasContext || !matchesDecisionID(event.ActorID, "alice") || !matchesDecisionID(event.ResourceID, "a") {
		t.Fatalf("authorization event = %+v", event)
	}

	failure := errors.New("fake query failure")
	for _, tc := range []struct {
		err     error
		outcome sdk.DecisionOutcome
	}{
		{callDenied, sdk.OutcomeDenied},
		{failure, sdk.OutcomeError},
		{nil, sdk.OutcomeAllowed},
	} {
		fake.OnDocumentEnforce = func(ctx context.Context, _ sdk.DocumentActor, _ sdk.DocumentAction, _ string, _ ...sdk.EnforceOption) error {
			requireContext(ctx)
			return tc.err
		}
		if err := document.Enforce(ctx, actor, action, "a", sdk.WithDenied(callDenied)); err != tc.err {
			t.Fatalf("Enforce = %v, want %v", err, tc.err)
		}
		event := requireEvent(sdk.OpEnforce, tc.outcome, tc.err)
		if event.Allowed != (tc.err == nil) {
			t.Fatalf("enforcement event = %+v", event)
		}
	}

	fake.OnDocumentFilterIDs = func(ctx context.Context, _ sdk.DocumentActor, _ sdk.DocumentAction, _ []string, _ ...sdk.CallOption) ([]string, error) {
		requireContext(ctx)
		return []string{"a"}, nil
	}
	if ids, err := document.FilterIDs(ctx, actor, action, []string{"b", "a"}); err != nil || !slices.Equal(ids, []string{"a"}) {
		t.Fatalf("FilterIDs = %v, %v", ids, err)
	}
	event = requireEvent(sdk.OpFilter, sdk.OutcomeAllowed, nil)
	if !slices.EqualFunc(event.CandidateIDs, []string{"b", "a"}, matchesDecisionID) || !slices.EqualFunc(event.AllowedIDs, []string{"a"}, matchesDecisionID) {
		t.Fatalf("filter event = %+v", event)
	}
	fake.OnDocumentFilterIDs = nil
	if ids, err := document.FilterIDs(ctx, actor, action, nil); err != nil || len(ids) != 0 {
		t.Fatalf("empty FilterIDs = %v, %v", ids, err)
	}
	requireEvent(sdk.OpFilter, sdk.OutcomeAllowed, nil)

	fake.OnDocumentEnumerate = func(ctx context.Context, _ sdk.DocumentActor, _ sdk.DocumentAction, _ ...sdk.EnumerateOption) ([]string, bool, error) {
		requireContext(ctx)
		return []string{"a"}, true, nil
	}
	if ids, truncated, err := document.Enumerate(ctx, actor, action); err != nil || !truncated || !slices.Equal(ids, []string{"a"}) {
		t.Fatalf("Enumerate = %v, %t, %v", ids, truncated, err)
	}
	event = requireEvent(sdk.OpEnumerate, sdk.OutcomeAllowed, nil)
	if !event.Truncated || event.EnumeratedField != "resource" || event.ResourceID.Present() || !slices.EqualFunc(event.AllowedIDs, []string{"a"}, matchesDecisionID) {
		t.Fatalf("enumeration event = %+v", event)
	}
	fake.OnDocumentEnforce = nil
	var denied *sdk.AuthorizationDeniedError
	if err := base.WithTx(nil).Document().Enforce(ctx, actor, action, "a"); !errors.As(err, &denied) || len(events) != 0 || len(fake.Transactions) != 2 {
		t.Fatalf("sibling transaction leaked options or didn't record transaction: %v, %+v, %v", err, events, fake.Transactions)
	}
}

func TestFakeDecisionHooksWithPGTypeUUIDNewtypes(t *testing.T) {
	var user, report pgtype.UUID
	if err := user.Scan("10000000-0000-0000-0000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if err := report.Scan("30000000-0000-0000-0000-000000000003"); err != nil {
		t.Fatal(err)
	}
	var event pgsdk.DecisionEvent
	client := pgfake.New(pgfake.AllowReport(pgsdk.UserID(user), pgsdk.ReportRead, pgsdk.ReportID(report))).WithOptions(pgsdk.WithObserver(func(_ context.Context, observed pgsdk.DecisionEvent) {
		event = observed
	}))
	allowed, err := client.Report().Authorize(t.Context(), pgsdk.UserID(user), pgsdk.ReportRead, pgsdk.ReportID(report))
	if err != nil || !allowed {
		t.Fatalf("Authorize = %v, %v", allowed, err)
	}
	if !matchesDecisionID(event.ActorID, pgsdk.UserID(user)) || event.ActorID.String() != user.String() ||
		!matchesDecisionID(event.ResourceID, pgsdk.ReportID(report)) || event.ResourceID.String() != report.String() {
		t.Fatalf("authorization event = %+v", event)
	}
}
