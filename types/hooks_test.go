package types_test

import (
	"context"
	"testing"

	"useverdict.dev/go/verdict/types"
)

func TestDecisionObserverAsHook(t *testing.T) {
	ctx := t.Context()
	var disabled types.DecisionObserver
	if next, finish := disabled.StartDecision(ctx, types.DecisionStart{}); next != ctx || finish != nil {
		t.Fatal("nil observer should preserve the context and skip completion")
	}

	start := types.DecisionStart{Operation: types.OpEnforce, Action: "read"}
	calls := 0
	var hook types.DecisionHook = types.DecisionObserver(func(gotCtx context.Context, event types.DecisionEvent) {
		calls++
		if gotCtx != ctx || event.Operation != start.Operation || event.Action != start.Action || event.Outcome != types.OutcomeDenied {
			t.Fatalf("observer received context %v and event %+v", gotCtx, event)
		}
	})
	next, finish := hook.StartDecision(ctx, start)
	if next != ctx || finish == nil || calls != 0 {
		t.Fatal("observer should preserve the context and wait for completion")
	}
	finish(types.DecisionEvent{DecisionStart: start, Outcome: types.OutcomeDenied})
	if calls != 1 {
		t.Fatalf("observer called %d times, want 1", calls)
	}
}

type countedDecisionID struct{ calls *int }

func (id countedDecisionID) String() string {
	(*id.calls)++
	return "formatted"
}

func TestDecisionID(t *testing.T) {
	var absent types.DecisionID
	if absent.Present() || absent.Value() != nil || absent.String() != "" {
		t.Fatal("zero DecisionID must be absent")
	}
	for _, tc := range []struct {
		value any
		text  string
	}{
		{"", ""},
		{int64(-42), "-42"},
		{false, "false"},
	} {
		id := types.NewDecisionID(tc.value)
		if !id.Present() || id.Value() != tc.value || id.String() != tc.text {
			t.Errorf("DecisionID for %#v lost its value, presence, or text", tc.value)
		}
	}

	calls := 0
	value := countedDecisionID{calls: &calls}
	id := types.NewDecisionID(value)
	if !id.Present() || id.Value() != value || calls != 0 {
		t.Fatal("reading the typed ID must not format it")
	}
	if id.String() != "formatted" || calls != 1 {
		t.Fatal("String must format the ID on demand")
	}

	formatCalls := 0
	formatted := types.NewFormattedDecisionID(42, func(v any) string {
		formatCalls++
		if v != 42 {
			t.Fatalf("formatter received %#v, want 42", v)
		}
		return "custom-42"
	})
	if !formatted.Present() || formatted.Value() != 42 || formatCalls != 0 {
		t.Fatal("reading a formatted DecisionID must not call the formatter")
	}
	if formatted.String() != "custom-42" || formatCalls != 1 {
		t.Fatal("String must invoke the custom formatter on demand")
	}
}
