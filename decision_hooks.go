package verdict

import (
	"context"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/types"
)

// DecisionOperation identifies an authorization operation.
type DecisionOperation = types.DecisionOperation

// DecisionOutcome describes the result of an authorization operation.
type DecisionOutcome = types.DecisionOutcome

// DecisionID holds the typed ID supplied to or returned by an authorization operation.
type DecisionID = types.DecisionID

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

// WithDecisionHooks returns a client with additional hooks.
func (c *AuthorizationClient) WithDecisionHooks(hooks ...DecisionHook) *AuthorizationClient {
	clone := *c
	clone.hooks = append([]DecisionHook(nil), c.hooks...)
	for _, h := range hooks {
		if !db.IsNil(h) {
			clone.hooks = append(clone.hooks, h)
		}
	}
	return &clone
}

// WithDecisionObservers returns a client with additional observers.
func (c *AuthorizationClient) WithDecisionObservers(observers ...DecisionObserver) *AuthorizationClient {
	var hooks []DecisionHook
	for _, observer := range observers {
		if observer != nil {
			hooks = append(hooks, observer)
		}
	}
	return c.WithDecisionHooks(hooks...)
}

func (c *AuthorizationClient) decisionStart(ctx context.Context, o options, start DecisionStart) (context.Context, func(DecisionEvent)) {
	hooks := c.hooks
	if len(o.hooks) > 0 {
		hooks = append(append([]DecisionHook(nil), hooks...), o.hooks...)
	}
	if len(o.runtime) > 0 {
		start.Bindings = make(map[string]string, len(o.runtime))
		for k, v := range o.runtime {
			start.Bindings[k] = v.Text()
		}
	}
	start.HasContext = len(o.context) > 0
	return aot.StartHooks(ctx, hooks, start)
}

func (c *AuthorizationClient) startFilterDecision(ctx context.Context, o options, actor GroundTerm, action string, keys []GroundTerm) (context.Context, func(DecisionEvent)) {
	start := DecisionStart{Operation: OpFilter, ActorKind: actor.IdentityType(), ActorID: decisionID(actor), Action: action}
	if len(keys) > 0 {
		start.ResourceKind = keys[0].IdentityType()
		start.CandidateIDs = make([]DecisionID, len(keys))
		for i, key := range keys {
			start.CandidateIDs[i] = decisionID(key)
			if key.IdentityType() != start.ResourceKind {
				start.ResourceKind = ""
			}
		}
	}
	return c.decisionStart(ctx, o, start)
}

func decisionID(term GroundTerm) DecisionID {
	switch term.Tag() {
	case "":
		return DecisionID{}
	case "integer":
		return types.NewDecisionID(term.IntValue())
	case "boolean":
		return types.NewDecisionID(term.BoolValue())
	default:
		return types.NewDecisionID(term.Text())
	}
}
