package verdict_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/postgres"
)

func TestDynamicDecisionGuards(t *testing.T) {
	var queries int
	backend, err := postgres.NewBackend(postgres.Config{Adapter: decisionAdapterFunc(func(ctx context.Context) (verdict.Rows, error) {
		queries++
		if ctx.Value(decisionContextKey{}) != true {
			t.Fatal("query context did not include hook value")
		}
		return &decisionRows{tag: "identity:Document", values: []string{"a"}}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	var event verdict.DecisionEvent
	hook := decisionHookFunc(func(ctx context.Context, _ verdict.DecisionStart) (context.Context, func(verdict.DecisionEvent)) {
		return context.WithValue(ctx, decisionContextKey{}, true), func(e verdict.DecisionEvent) { event = e }
	})
	configured := []verdict.DecisionGuard{verdict.DenyZeroIDs()}
	defaultDenial := errors.New("client denial")
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend, DecisionHooks: []verdict.DecisionHook{hook}, DecisionGuards: configured,
		DefaultError: func(_ verdict.GroundTerm, _ string, _ verdict.GroundTerm) error { return defaultDenial },
		Program: `@database("postgres")
			@table("grants", actor_id: "text", resource_id: "text")
			declare grant(actor: User, resource: Document);
			allow(actor, "read", resource) if grant(actor, resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	configured[0] = nil
	ctx := t.Context()
	actor, resource := verdict.Identity("User", "alice"), verdict.Identity("Document", "a")
	empty := verdict.Identity("Document", "")
	zeroActor := verdict.Identity("User", "00000000-0000-0000-0000-000000000000")
	assertEvent := func(op verdict.DecisionOperation, outcome verdict.DecisionOutcome, err error) {
		t.Helper()
		if event.Operation != op || event.Outcome != outcome || event.Err != err {
			t.Fatalf("event = %+v, want %s/%s (%v)", event, op, outcome, err)
		}
	}
	if allowed, err := client.Authorize(ctx, actor, "read", empty); allowed || err != nil {
		t.Fatalf("Authorize = %t, %v", allowed, err)
	}
	assertEvent(verdict.OpAuthorize, verdict.OutcomeDenied, nil)

	mfa, fallback := errors.New("MFA required"), errors.New("request denied")
	calls := 0
	guard := verdict.DecisionGuardFunc(func(ctx context.Context, start verdict.DecisionStart) (bool, error) {
		calls++
		if ctx.Value(decisionContextKey{}) != true || start.Action != "read" {
			t.Fatalf("guard received context and metadata %+v", start)
		}
		return true, mfa
	})
	err = client.WithDecisionGuards(nil, guard).Enforce(ctx, actor, "read", resource, verdict.WithEnforceError(fallback))
	if err != mfa {
		t.Fatalf("Enforce = %v, want %v", err, mfa)
	}
	assertEvent(verdict.OpEnforce, verdict.OutcomeDenied, mfa)
	if err := client.Enforce(ctx, actor, "read", empty, verdict.WithEnforceError(fallback)); err != fallback {
		t.Fatalf("Enforce = %v, want %v", err, fallback)
	}
	assertEvent(verdict.OpEnforce, verdict.OutcomeDenied, fallback)
	if err := client.Enforce(ctx, actor, "read", empty); err != defaultDenial {
		t.Fatalf("Enforce = %v, want configured default %v", err, defaultDenial)
	}
	assertEvent(verdict.OpEnforce, verdict.OutcomeDenied, defaultDenial)
	_, err = client.Authorize(ctx, actor, "read", resource, verdict.WithDecisionGuard(guard), verdict.WithAdapter(nil))
	if err == nil || calls != 1 {
		t.Fatalf("invalid adapter = %v, guard calls = %d", err, calls)
	}
	assertEvent(verdict.OpAuthorize, verdict.OutcomeError, err)

	result, err := client.Enumerate(ctx, zeroActor, "read", verdict.Typed("Document"))
	if err != nil || len(result.Values) != 0 || result.Truncated {
		t.Fatalf("Enumerate = %+v, %v", result, err)
	}
	assertEvent(verdict.OpEnumerate, verdict.OutcomeDenied, nil)
	if _, err := client.Enumerate(ctx, zeroActor, "read", verdict.Typed("Document"), verdict.WithOverflow(verdict.OverflowThrow)); err == nil {
		t.Fatal("guard masked invalid overflow")
	} else {
		assertEvent(verdict.OpEnumerate, verdict.OutcomeError, err)
	}

	for _, tc := range []struct {
		actor   verdict.GroundTerm
		ids     []verdict.GroundTerm
		outcome verdict.DecisionOutcome
	}{
		{zeroActor, []verdict.GroundTerm{resource}, verdict.OutcomeDenied},
		{actor, []verdict.GroundTerm{empty, {}}, verdict.OutcomeAllowed},
	} {
		got, err := verdict.Filter(ctx, client, tc.actor, "read", tc.ids)
		if err != nil || got == nil || len(got) != 0 || len(event.AllowedIDs) != 0 {
			t.Fatalf("Filter = %v, %v, event %+v", got, err, event)
		}
		assertEvent(verdict.OpFilter, tc.outcome, nil)
	}
	if _, err := verdict.Filter(ctx, client, actor, "read", []verdict.GroundTerm{resource},
		verdict.WithFilterOptions[verdict.GroundTerm](verdict.WithDecisionGuard(guard))); err != nil || calls != 2 {
		t.Fatalf("per-call filter guard, error = %v, guard calls = %d", err, calls)
	}
	assertEvent(verdict.OpFilter, verdict.OutcomeDenied, nil)
	if queries != 0 {
		t.Fatalf("guards and validation executed %d queries", queries)
	}

	items := []verdict.GroundTerm{resource, empty, resource}
	got, err := verdict.Filter(ctx, client, actor, "read", items)
	if err != nil || queries != 1 || !slices.Equal(got, []verdict.GroundTerm{resource, resource}) {
		t.Fatalf("mixed Filter = %v, %v, queries = %d", got, err, queries)
	}
	assertEvent(verdict.OpFilter, verdict.OutcomeAllowed, nil)
	if !slices.EqualFunc(event.CandidateIDs, []string{"a", "", "a"}, matchesDecisionID) ||
		!slices.EqualFunc(event.AllowedIDs, []string{"a", "a"}, matchesDecisionID) {
		t.Fatalf("mixed filter event = %+v", event)
	}
}
