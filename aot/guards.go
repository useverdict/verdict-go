package aot

import (
	"context"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/types"
)

// GuardResult can deny a call or exclude Filter candidates before SQL runs.
// Its zero value continues to policy evaluation.
type GuardResult = types.GuardResult

// DecisionGuard can restrict an authorization operation before policy evaluation.
// CheckDecision receives the context returned by the last decision hook.
type DecisionGuard = types.DecisionGuard

// DecisionGuardFunc adapts a function that can deny an entire call.
// Its error is used by Enforce only when denied is true.
type DecisionGuardFunc = types.DecisionGuardFunc

// EvaluateGuards runs guards in order until one denies the call.
// For Filter, it combines masks with one entry per candidate. Masks of other
// lengths are ignored.
func EvaluateGuards(ctx context.Context, guards []DecisionGuard, start DecisionStart) GuardResult {
	return types.EvaluateGuards(ctx, guards, start)
}

// WithGuard adds a decision guard to a generated client. Nil guards are ignored.
func WithGuard(guard DecisionGuard) Option {
	return func(o *ClientOptions) {
		if !db.IsNil(guard) {
			o.Guards = append(o.Guards, guard)
		}
	}
}

// DenyZeroIDs rejects absent IDs, empty strings, and zero or invalid UUIDs.
// Filter excludes matching candidates individually. Enumerate permits an absent
// ID for the field being enumerated. Integer and boolean IDs are evaluated as
// supplied.
func DenyZeroIDs() DecisionGuard { return types.DenyZeroIDs() }
