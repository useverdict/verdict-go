package types

import (
	"context"
	"time"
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
