package verdict

import (
	"context"
	"slices"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/pg"
	"useverdict.dev/go/verdict/types"
)

// GuardResult can deny an authorization call or exclude Filter candidates.
type GuardResult = types.GuardResult

// DecisionGuard can restrict an authorization operation before policy evaluation.
type DecisionGuard = types.DecisionGuard

// DecisionGuardFunc adapts a function that can deny an entire call.
type DecisionGuardFunc = types.DecisionGuardFunc

// DenyZeroIDs rejects absent IDs, empty strings, and zero or invalid UUIDs.
// Filter excludes matching candidates individually. Enumerate permits an absent
// ID for the field being enumerated. Integer and boolean IDs are evaluated as
// supplied.
func DenyZeroIDs() DecisionGuard { return types.DenyZeroIDs() }

// WithDecisionGuards returns a client with additional guards in registration order.
func (c *AuthorizationClient) WithDecisionGuards(guards ...DecisionGuard) *AuthorizationClient {
	clone := *c
	clone.guards = slices.Clone(c.guards)
	for _, guard := range guards {
		if !db.IsNil(guard) {
			clone.guards = append(clone.guards, guard)
		}
	}
	return &clone
}

// WithDecisionGuard adds a guard to one authorization call, after client guards.
func WithDecisionGuard(guard DecisionGuard) CallOption {
	return optionFunc(func(o *options) {
		if !db.IsNil(guard) {
			o.guards = append(o.guards, guard)
		}
	})
}

func (c *AuthorizationClient) evaluateGuards(ctx context.Context, o options, start DecisionStart) GuardResult {
	guards := c.guards
	if len(o.guards) > 0 {
		guards = slices.Concat(guards, o.guards)
	}
	return types.EvaluateGuards(ctx, guards, start)
}

// Validate supplied inputs before a guard runs. Absent IDs remain available
// for guards to deny or exclude before the policy validates its own inputs.
func (c *AuthorizationClient) validateGuardInputs(o options, request pg.Request) error {
	if _, err := requestLimit(o); err != nil {
		return err
	}
	if err := c.validateRequestInputs(request, true); err != nil {
		return err
	}
	_, err := c.bind(o)
	return err
}
