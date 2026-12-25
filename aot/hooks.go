package aot

import (
	"context"
	"slices"
	"time"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/types"
)

// DecisionOperation identifies an authorization operation.
type DecisionOperation = types.DecisionOperation

// DecisionOutcome describes the result of an authorization operation.
type DecisionOutcome = types.DecisionOutcome

// DecisionID holds an ID supplied to or returned by an authorization operation.
type DecisionID = types.DecisionID

// NewDecisionID wraps a typed ID. Passing nil represents an absent ID.
// Use NewFormattedDecisionID for defined types based on uuid.UUID or
// pgtype.UUID that lack a String method.
func NewDecisionID(value any) DecisionID {
	return types.NewDecisionID(value)
}

// NewFormattedDecisionID wraps a typed ID with a formatter for its canonical
// text. The formatter receives the original value when String is called.
func NewFormattedDecisionID(value any, format func(any) string) DecisionID {
	return types.NewFormattedDecisionID(value, format)
}

// DecisionStart describes an authorization operation before it runs.
type DecisionStart = types.DecisionStart

// DecisionEvent describes a completed authorization operation.
type DecisionEvent = types.DecisionEvent

// DecisionHook observes an authorization operation.
type DecisionHook = types.DecisionHook

// DecisionObserver observes a completed authorization operation.
type DecisionObserver = types.DecisionObserver

const (
	OpAuthorize    = types.OpAuthorize
	OpEnforce      = types.OpEnforce
	OpFilter       = types.OpFilter
	OpEnumerate    = types.OpEnumerate
	OutcomeAllowed = types.OutcomeAllowed
	OutcomeDenied  = types.OutcomeDenied
	OutcomeError   = types.OutcomeError
)

// ClientOptions holds defaults for a generated client.
type ClientOptions struct {
	Denial error
	Hooks  []DecisionHook
	Guards []DecisionGuard
}

// Option changes generated client defaults.
type Option func(*ClientOptions)

// WithDenialError sets the default error returned on denial.
func WithDenialError(err error) Option { return func(o *ClientOptions) { o.Denial = err } }

// WithHook adds a hook to a generated client.
func WithHook(hook DecisionHook) Option {
	return func(o *ClientOptions) {
		if !db.IsNil(hook) {
			o.Hooks = append(o.Hooks, hook)
		}
	}
}

// WithObserver adds an observer to a generated client.
func WithObserver(observer DecisionObserver) Option {
	if observer == nil {
		return nil
	}
	return WithHook(observer)
}

// ApplyOptions returns a copy of base with the supplied options applied.
func ApplyOptions(base ClientOptions, opts ...Option) ClientOptions {
	base.Hooks = slices.Clone(base.Hooks)
	base.Guards = slices.Clone(base.Guards)
	for _, opt := range opts {
		if opt != nil {
			opt(&base)
		}
	}
	base.Hooks = slices.DeleteFunc(base.Hooks, func(hook DecisionHook) bool { return db.IsNil(hook) })
	base.Guards = slices.DeleteFunc(base.Guards, func(guard DecisionGuard) bool { return db.IsNil(guard) })
	return base
}

// StartHooks starts hooks in order and returns a function that finishes them in reverse order.
func StartHooks(ctx context.Context, hooks []DecisionHook, start DecisionStart) (context.Context, func(DecisionEvent)) {
	if len(hooks) == 0 {
		return ctx, func(DecisionEvent) {}
	}
	started := time.Now()
	finishes := make([]func(DecisionEvent), 0, len(hooks))
	for _, hook := range hooks {
		if db.IsNil(hook) {
			continue
		}
		next, finish := hook.StartDecision(ctx, start)
		if next != nil {
			ctx = next
		}
		if finish != nil {
			finishes = append(finishes, finish)
		}
	}
	return ctx, func(event DecisionEvent) {
		event.DecisionStart = start
		event.Duration = time.Since(started)
		for i := len(finishes) - 1; i >= 0; i-- {
			finishes[i](event)
		}
	}
}
