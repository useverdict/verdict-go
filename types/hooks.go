package types

import (
	"context"
	"fmt"
	"strconv"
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

// DecisionID holds an ID supplied to or returned by an authorization operation.
// Its zero value represents an absent ID.
type DecisionID struct {
	value  any
	format func(any) string
}

// NewDecisionID wraps a typed ID. Passing nil represents an absent ID.
// Use NewFormattedDecisionID for defined types based on uuid.UUID or
// pgtype.UUID that lack a String method.
func NewDecisionID(value any) DecisionID {
	return DecisionID{value: value}
}

// NewFormattedDecisionID wraps a typed ID with a formatter for its canonical
// text. The formatter receives the original value when String is called.
func NewFormattedDecisionID(value any, format func(any) string) DecisionID {
	return DecisionID{value: value, format: format}
}

// Value returns the original Go value, or nil if the ID is absent.
// Use a type assertion to recover its concrete type.
func (id DecisionID) Value() any { return id.value }

// Present reports whether an ID was supplied, including zero values such as
// an empty string or an all-zero UUID.
func (id DecisionID) Present() bool { return id.value != nil }

// String returns the canonical text of the ID, or an empty string if absent.
// The text is computed on each call.
func (id DecisionID) String() string {
	if !id.Present() {
		return ""
	}
	if id.format != nil {
		return id.format(id.value)
	}
	switch value := id.value.(type) {
	case string:
		return value
	case int64:
		return strconv.FormatInt(value, 10)
	case bool:
		return strconv.FormatBool(value)
	case fmt.Stringer:
		return value.String()
	default:
		return fmt.Sprint(value)
	}
}

// DecisionStart describes an authorization operation before it runs.
// Treat its slices and maps as read-only.
type DecisionStart struct {
	Operation       DecisionOperation
	ActorKind       string
	ActorID         DecisionID
	Action          string
	ResourceKind    string
	ResourceID      DecisionID
	CandidateIDs    []DecisionID      // Filter inputs in caller order, including duplicates.
	EnumeratedField string            // "actor", "action", or "resource" for Enumerate.
	Bindings        map[string]string // Runtime variable names and their text values.
	HasContext      bool              // True when the call supplies context facts.
}

// DecisionEvent describes a completed authorization operation.
// Treat its slices and maps as read-only.
type DecisionEvent struct {
	DecisionStart
	Outcome    DecisionOutcome
	Allowed    bool         // True for a successful Authorize or Enforce that grants access.
	AllowedIDs []DecisionID // Values returned by Filter or Enumerate.
	Truncated  bool         // True when an enumeration limit excludes matches.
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
