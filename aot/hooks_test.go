package aot

import (
	"context"
	"reflect"
	"testing"
)

type testHook func(context.Context, DecisionStart) (context.Context, func(DecisionEvent))

func (h testHook) StartDecision(ctx context.Context, s DecisionStart) (context.Context, func(DecisionEvent)) {
	return h(ctx, s)
}

func TestStartHooksOrderAndContext(t *testing.T) {
	type key struct{}
	var order []string
	outer := testHook(func(ctx context.Context, _ DecisionStart) (context.Context, func(DecisionEvent)) {
		order = append(order, "start outer")
		return context.WithValue(ctx, key{}, "outer"), func(e DecisionEvent) {
			order = append(order, "finish outer")
			if e.Duration < 0 {
				t.Fatal("negative duration")
			}
		}
	})
	inner := testHook(func(ctx context.Context, _ DecisionStart) (context.Context, func(DecisionEvent)) {
		if ctx.Value(key{}) != "outer" {
			t.Fatal("context not propagated")
		}
		order = append(order, "start inner")
		return nil, func(DecisionEvent) { order = append(order, "finish inner") }
	})
	ctx, finish := StartHooks(context.Background(), []DecisionHook{outer, nil, inner}, DecisionStart{})
	if ctx.Value(key{}) != "outer" {
		t.Fatal("nil context replaced propagated context")
	}
	finish(DecisionEvent{})
	if want := []string{"start outer", "start inner", "finish inner", "finish outer"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("got %v, want %v", order, want)
	}
}

func TestOptionsIsolationAndObserver(t *testing.T) {
	var called int
	observer := DecisionObserver(func(context.Context, DecisionEvent) { called++ })
	base := ClientOptions{Hooks: make([]DecisionHook, 1, 4)}
	base.Hooks[0] = observer
	derived := ApplyOptions(base, nil, WithHook(nil), WithObserver(nil), WithObserver(observer))
	if len(derived.Hooks) != 2 || len(base.Hooks) != 1 {
		t.Fatal("incorrect hook count")
	}
	derived.Hooks[0] = nil
	if base.Hooks[0] == nil {
		t.Fatal("base hooks mutated")
	}
	_, done := StartHooks(context.Background(), derived.Hooks, DecisionStart{})
	done(DecisionEvent{})
	if called != 1 {
		t.Fatalf("observer called %d times", called)
	}
}
