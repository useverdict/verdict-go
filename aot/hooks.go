package aot

import (
	"context"
	"slices"
	"time"

	"useverdict.dev/go/verdict/internal/db"
)

// DecisionOperation identifies an authorization operation.
type DecisionOperation string

const (
	OpAuthorize DecisionOperation = "authorize"
	OpEnforce   DecisionOperation = "enforce"
	OpFilter    DecisionOperation = "filter"
	OpEnumerate DecisionOperation = "enumerate"
)

// DecisionOutcome describes the result of an authorization operation.
type DecisionOutcome string

const (
	OutcomeAllowed DecisionOutcome = "allowed"
	OutcomeDenied  DecisionOutcome = "denied"
	OutcomeError   DecisionOutcome = "error"
)

// DecisionStart describes an authorization operation before it runs.
// Treat its slices and maps as read-only.
type DecisionStart struct {
	Operation       DecisionOperation
	ActorKind       string
	ActorID         string
	Action          string
	ResourceKind    string
	ResourceID      string
	CandidateIDs    []string          // Filter inputs in caller order, including duplicates.
	EnumeratedField string            // "actor", "action", or "resource" for Enumerate.
	Bindings        map[string]string // Runtime variable names and their text values.
	HasContext      bool              // True when the call supplies context facts.
}

// DecisionEvent describes a completed authorization operation.
// Treat its slices and maps as read-only.
type DecisionEvent struct {
	DecisionStart
	Outcome    DecisionOutcome
	Allowed    bool     // True for a successful Authorize or Enforce that grants access.
	AllowedIDs []string // Values returned by Filter or Enumerate.
	Truncated  bool     // True when an enumeration limit excludes matches.
	Duration   time.Duration
	Err        error // The returned error, including any error used to report denial.
}

// DecisionHook observes the start and end of an authorization operation.
// A non-nil returned context is passed to subsequent hooks and the operation.
// The returned callback, if any, runs when the operation completes.
type DecisionHook interface {
	StartDecision(context.Context, DecisionStart) (context.Context, func(DecisionEvent))
}

// DecisionObserver observes a completed authorization operation.
type DecisionObserver func(context.Context, DecisionEvent)

// StartDecision adapts the observer to a decision hook.
func (fn DecisionObserver) StartDecision(ctx context.Context, _ DecisionStart) (context.Context, func(DecisionEvent)) {
	if fn == nil {
		return ctx, nil
	}
	return ctx, func(event DecisionEvent) { fn(ctx, event) }
}

// ClientOptions holds defaults for a generated client.
type ClientOptions struct {
	Denial error
	Hooks  []DecisionHook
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
	for _, opt := range opts {
		if opt != nil {
			opt(&base)
		}
	}
	base.Hooks = slices.DeleteFunc(base.Hooks, func(hook DecisionHook) bool { return db.IsNil(hook) })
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
