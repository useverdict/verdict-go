package verdict_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/postgres"
)

type decisionHookFunc func(context.Context, verdict.DecisionStart) (context.Context, func(verdict.DecisionEvent))

func (f decisionHookFunc) StartDecision(ctx context.Context, start verdict.DecisionStart) (context.Context, func(verdict.DecisionEvent)) {
	return f(ctx, start)
}

func matchesDecisionID(id verdict.DecisionID, want string) bool {
	value, ok := id.Value().(string)
	return id.Present() && ok && value == want && id.String() == want
}

func TestFilterDecisionStartIncludesMappedCandidates(t *testing.T) {
	backend, err := postgres.NewBackend(postgres.Config{Adapter: rejectAdapter{}})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `@database("postgres")
		@table("grants", actor_id: "text", resource_id: "text")
		declare grant(actor: User, resource: Document);
		allow(actor, "read", resource) if grant(actor, resource);`})
	if err != nil {
		t.Fatal(err)
	}
	var starts []verdict.DecisionStart
	var events []verdict.DecisionEvent
	hook := decisionHookFunc(func(ctx context.Context, start verdict.DecisionStart) (context.Context, func(verdict.DecisionEvent)) {
		starts = append(starts, start)
		return ctx, func(event verdict.DecisionEvent) { events = append(events, event) }
	})
	_, err = verdict.Filter(t.Context(), client, verdict.Identity("User", "alice"), "read", []string{"a", "b", "a"},
		verdict.WithMapResource(func(id string) verdict.GroundTerm { return verdict.Identity("Document", id) }),
		verdict.WithFilterOptions[string](verdict.WithDecisionHook(hook)))
	if err == nil {
		t.Fatal("expected backend error")
	}
	if len(starts) != 1 || starts[0].Operation != verdict.OpFilter || !slices.EqualFunc(starts[0].CandidateIDs, []string{"a", "b", "a"}, matchesDecisionID) {
		t.Fatalf("filter starts = %+v", starts)
	}
	if len(events) != 1 || events[0].Outcome != verdict.OutcomeError || events[0].Err != err {
		t.Fatalf("filter events = %+v, returned error = %v", events, err)
	}
}

type decisionContextKey struct{}

type decisionAdapterFunc func(context.Context) (verdict.Rows, error)

func (f decisionAdapterFunc) Query(ctx context.Context, _ string, _ ...any) (verdict.Rows, error) {
	return f(ctx)
}

type decisionRows struct {
	allowed bool
	tag     string
	values  []string
	index   int
}

func (r *decisionRows) Next() bool {
	r.index++
	return r.index <= max(1, len(r.values))
}
func (r *decisionRows) Columns() ([]string, error) { return []string{"t0_tag", "t0_value"}, nil }
func (r *decisionRows) Err() error                 { return nil }
func (r *decisionRows) Close() error               { return nil }
func (r *decisionRows) Scan(dest ...any) error {
	if len(dest) == 1 {
		*dest[0].(*bool) = r.allowed
	} else {
		*dest[0].(*string), *dest[1].(*string) = r.tag, r.values[r.index-1]
	}
	return nil
}

func TestDynamicDecisionHooks(t *testing.T) {
	actor, resource := verdict.Identity("User", "alice"), verdict.Identity("Document", "a")
	var response decisionRows
	var backendErr error
	var queryContexts []bool
	backend, err := postgres.NewBackend(postgres.Config{Adapter: decisionAdapterFunc(func(ctx context.Context) (verdict.Rows, error) {
		queryContexts = append(queryContexts, ctx.Value(decisionContextKey{}) == true)
		if backendErr != nil {
			return nil, backendErr
		}
		rows := response
		return &rows, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	var starts []verdict.DecisionStart
	var events []verdict.DecisionEvent
	hook := decisionHookFunc(func(ctx context.Context, start verdict.DecisionStart) (context.Context, func(verdict.DecisionEvent)) {
		starts = append(starts, start)
		return context.WithValue(ctx, decisionContextKey{}, true), nil
	})
	hooks := []verdict.DecisionHook{nil, hook}
	defaultDenied := errors.New("default denial")
	customDenied := errors.New("custom denial")
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend, DecisionHooks: hooks,
		DefaultError: func(verdict.GroundTerm, string, verdict.GroundTerm) error { return defaultDenied },
		Program: `@database("postgres")
			declare $scope: Project;
			@table("grants", actor_id: "text", resource_id: "text", scope: "text")
			declare grant(actor: User, resource: Document, scope: Project);
			@context declare emergency(actor: User, resource: Document);
			allow(actor, "read", resource) if grant(actor, resource, $scope);
			allow(actor, "read", resource) if emergency(actor, resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	hooks[1] = nil
	var observationContexts []bool
	observe := func(ctx context.Context, event verdict.DecisionEvent) {
		events = append(events, event)
		observationContexts = append(observationContexts, ctx.Value(decisionContextKey{}) == true)
	}
	derived := client.WithDecisionObservers(nil, observe)
	bindings := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"scope": verdict.Identity("Project", "project-1")})
	facts := verdict.WithContextFacts([]verdict.Fact{{Name: "emergency", Terms: []verdict.GroundTerm{actor, resource}}})

	requireEvent := func(op verdict.DecisionOperation, outcome verdict.DecisionOutcome, err error) verdict.DecisionEvent {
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
	response.allowed = true
	if allowed, err := client.Authorize(t.Context(), actor, "read", resource, bindings); err != nil || !allowed || len(events) != 0 {
		t.Fatalf("parent Authorize = %v, %v, events = %+v", allowed, err, events)
	}
	if allowed, err := client.Authorize(t.Context(), actor, "read", resource, bindings, facts, verdict.WithDecisionObserver(observe)); err != nil || !allowed {
		t.Fatalf("Authorize = %v, %v", allowed, err)
	}
	event := requireEvent(verdict.OpAuthorize, verdict.OutcomeAllowed, nil)
	if !event.Allowed || event.ActorKind != "User" || !matchesDecisionID(event.ActorID, "alice") || event.ResourceKind != "Document" ||
		!matchesDecisionID(event.ResourceID, "a") || event.Action != "read" || event.Bindings["scope"] != "project-1" || !event.HasContext {
		t.Fatalf("authorization event = %+v", event)
	}

	response.allowed = false
	for _, tc := range []struct {
		name string
		opts []verdict.EnforceOption
		want error
	}{
		{name: "default", want: defaultDenied},
		{name: "call error", opts: []verdict.EnforceOption{verdict.WithEnforceError(customDenied)}, want: customDenied},
		{name: "call factory", opts: []verdict.EnforceOption{verdict.WithEnforceErrorFactory(func(a verdict.GroundTerm, action string, r verdict.GroundTerm) error {
			if a != actor || action != "read" || r != resource {
				t.Fatalf("denial factory received %v, %q, %v", a, action, r)
			}
			return customDenied
		})}, want: customDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := derived.Enforce(t.Context(), actor, "read", resource, append([]verdict.EnforceOption{bindings}, tc.opts...)...)
			if err != tc.want {
				t.Fatalf("Enforce = %v, want %v", err, tc.want)
			}
			if requireEvent(verdict.OpEnforce, verdict.OutcomeDenied, err).Allowed {
				t.Fatal("denied decision marked allowed")
			}
		})
	}

	backendErr = rejected
	err = derived.Enforce(t.Context(), actor, "read", resource, bindings, verdict.WithEnforceError(customDenied))
	if !errors.Is(err, rejected) {
		t.Fatalf("backend error = %v", err)
	}
	requireEvent(verdict.OpEnforce, verdict.OutcomeError, err)
	backendErr = nil

	for _, tc := range []struct {
		actor, action, resource verdict.EnumArg
		field, tag, value       string
	}{
		{actor, "read", verdict.Typed("Document"), "resource", "identity:Document", "a"},
		{verdict.Typed("User"), verdict.Action("read"), resource, "actor", "identity:User", "alice"},
		{actor, verdict.Any(), resource, "action", "string", "read"},
	} {
		response = decisionRows{tag: tc.tag, values: []string{tc.value, "overflow"}}
		result, err := derived.Enumerate(t.Context(), tc.actor, tc.action, tc.resource, bindings,
			verdict.WithLimit(1), verdict.WithOverflow(verdict.OverflowTruncate))
		if err != nil || !result.Truncated {
			t.Fatalf("Enumerate %s = %+v, %v", tc.field, result, err)
		}
		event := requireEvent(verdict.OpEnumerate, verdict.OutcomeAllowed, nil)
		if event.EnumeratedField != tc.field || !event.Truncated || !slices.EqualFunc(event.AllowedIDs, []string{tc.value}, matchesDecisionID) ||
			event.ActorKind != "User" || event.ResourceKind != "Document" ||
			event.ActorID.Present() != (tc.field != "actor") || event.ResourceID.Present() != (tc.field != "resource") {
			t.Fatalf("enumeration event = %+v", event)
		}
	}
	_, err = derived.Enumerate(t.Context(), actor, "read", verdict.Typed("Document"), bindings,
		verdict.WithLimit(1), verdict.WithOverflow(verdict.OverflowThrow))
	var exceeded *verdict.EnumerationLimitExceededError
	if !errors.As(err, &exceeded) || !requireEvent(verdict.OpEnumerate, verdict.OutcomeError, err).Truncated {
		t.Fatalf("expected enumeration overflow, got %v", err)
	}

	response = decisionRows{tag: "identity:Document", values: []string{"a"}}
	items := []verdict.GroundTerm{resource, verdict.Identity("Document", "b"), resource}
	got, err := verdict.Filter(t.Context(), derived, actor, "read", items, verdict.WithFilterOptions[verdict.GroundTerm](bindings, facts))
	if err != nil || !slices.Equal(got, []verdict.GroundTerm{resource, resource}) {
		t.Fatalf("Filter = %v, %v", got, err)
	}
	event = requireEvent(verdict.OpFilter, verdict.OutcomeAllowed, nil)
	if !slices.EqualFunc(event.AllowedIDs, []string{"a", "a"}, matchesDecisionID) || !event.HasContext || event.Bindings["scope"] != "project-1" {
		t.Fatalf("filter event = %+v", event)
	}

	if _, err := verdict.Filter(t.Context(), derived, actor, "read", []string{}); err != nil {
		t.Fatal(err)
	}
	requireEvent(verdict.OpFilter, verdict.OutcomeAllowed, nil)
	if _, err := verdict.Filter(t.Context(), derived, actor, "read", []string{"a"}); err == nil {
		t.Fatal("expected missing mapper error")
	} else {
		requireEvent(verdict.OpFilter, verdict.OutcomeError, err)
	}

	for _, tc := range []struct {
		term  verdict.GroundTerm
		value any
	}{
		{verdict.Int(0), int64(0)},
		{verdict.Bool(false), false},
		{verdict.String(""), ""},
		{verdict.GroundTerm{}, nil},
	} {
		before := len(starts)
		_, _ = derived.Authorize(t.Context(), actor, "read", tc.term, bindings)
		if len(starts) != before+1 {
			t.Fatal("expected a start event for the supplied term")
		}
		id := starts[before].ResourceID
		if id.Value() != tc.value || id.Present() != (tc.value != nil) || id.String() != tc.term.Text() {
			t.Errorf("resource ID for %#v has value %#v, presence %v, text %q", tc.term, id.Value(), id.Present(), id.String())
		}
	}

	if slices.Contains(queryContexts, false) || slices.Contains(observationContexts, false) || len(starts) != len(observationContexts)+1 {
		t.Fatalf("context propagation or observer isolation failed: starts=%d, query=%v, observer=%v",
			len(starts), queryContexts, observationContexts)
	}
}
