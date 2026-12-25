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
