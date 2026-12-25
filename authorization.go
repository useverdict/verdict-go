package verdict

import (
	"context"
	"errors"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/pg"
)

// Authorize checks whether an actor may perform an action on a resource.
func (c *AuthorizationClient) Authorize(ctx context.Context, actor GroundTerm, action string, resource GroundTerm, opts ...CallOption) (allowed bool, err error) {
	o := collect(opts)
	request := evaluationRequest(authorizationQuery(actor, String(action), resource), o, pg.Check)
	if len(c.hooks)+len(o.hooks)+len(c.guards)+len(o.guards) > 0 {
		start := DecisionStart{Operation: OpAuthorize, ActorKind: actor.IdentityType(), ActorID: decisionID(actor), Action: action, ResourceKind: resource.IdentityType(), ResourceID: decisionID(resource)}
		var finish func(DecisionEvent)
		ctx, finish = c.decisionStart(ctx, o, &start)
		defer func() {
			event := DecisionEvent{Allowed: allowed && err == nil, Err: err}
			if err != nil {
				event.Outcome = OutcomeError
			} else if allowed {
				event.Outcome = OutcomeAllowed
			} else {
				event.Outcome = OutcomeDenied
			}
			finish(event)
		}()
		if len(c.guards)+len(o.guards) > 0 {
			if err := c.validateGuardInputs(o, request); err != nil {
				return false, err
			}
			if c.evaluateGuards(ctx, o, start).Denied {
				return false, nil
			}
		}
	}
	return c.check(ctx, request, o)
}

// Enforce evaluates authorization and returns a configured error on denial.
func (c *AuthorizationClient) Enforce(ctx context.Context, actor GroundTerm, action string, resource GroundTerm, opts ...EnforceOption) (err error) {
	o := collect(opts)
	var allowed bool
	var evaluationErr error
	var guard GuardResult
	request := evaluationRequest(authorizationQuery(actor, String(action), resource), o, pg.Check)
	if len(c.hooks)+len(o.hooks)+len(c.guards)+len(o.guards) > 0 {
		start := DecisionStart{Operation: OpEnforce, ActorKind: actor.IdentityType(), ActorID: decisionID(actor), Action: action, ResourceKind: resource.IdentityType(), ResourceID: decisionID(resource)}
		var finish func(DecisionEvent)
		ctx, finish = c.decisionStart(ctx, o, &start)
		defer func() {
			event := DecisionEvent{Allowed: allowed && err == nil, Err: err}
			if evaluationErr != nil {
				event.Outcome = OutcomeError
			} else if allowed {
				event.Outcome = OutcomeAllowed
			} else {
				event.Outcome = OutcomeDenied
			}
			finish(event)
		}()
		if len(c.guards)+len(o.guards) > 0 {
			evaluationErr = c.validateGuardInputs(o, request)
			if evaluationErr != nil {
				return evaluationErr
			}
			guard = c.evaluateGuards(ctx, o, start)
		}
	}
	if guard.Denied {
		if guard.Err != nil {
			return guard.Err
		}
	} else {
		allowed, evaluationErr = c.check(ctx, request, o)
		if evaluationErr != nil || allowed {
			return evaluationErr
		}
	}
	factory := o.enforceError
	if factory == nil {
		factory = c.defaultError
	}
	if factory != nil {
		if custom := factory(actor, action, resource); custom != nil {
			return custom
		}
	}
	return &AuthorizationDeniedError{Actor: actor, Action: action, Resource: resource}
}

// EnumArg is an authorization argument or the single placeholder to project.
type EnumArg any

// Placeholder marks an authorization argument to enumerate.
type Placeholder interface{ placeholder() }

type placeholder string

func (placeholder) placeholder() {}

// Any enumerates all matching term types in the selected argument.
func Any() Placeholder { return placeholder("") }

// Typed enumerates identities of the named type.
func Typed(typ string) Placeholder { return placeholder(typ) }

// Action wraps the action for an enumeration request.
func Action(action string) EnumArg { return String(action) }

// EnumerateResult contains distinct matching values and overflow metadata.
type EnumerateResult struct {
	Values    []GroundTerm
	Truncated bool
}

// Enumerate projects the finite distinct values for one authorization argument.
func (c *AuthorizationClient) Enumerate(ctx context.Context, actor, action, resource EnumArg, opts ...EnumerateOption) (result EnumerateResult, err error) {
	o := collect(opts)
	var limited, denied bool
	var start DecisionStart
	if len(c.hooks)+len(o.hooks)+len(c.guards)+len(o.guards) > 0 {
		start.Operation = OpEnumerate
		for i, arg := range []EnumArg{actor, action, resource} {
			switch v := arg.(type) {
			case placeholder:
				switch i {
				case 0:
					start.EnumeratedField = "actor"
					start.ActorKind = string(v)
				case 1:
					start.EnumeratedField = "action"
					start.Action = string(v)
				case 2:
					start.EnumeratedField = "resource"
					start.ResourceKind = string(v)
				}
			case GroundTerm:
				switch i {
				case 0:
					start.ActorKind, start.ActorID = v.IdentityType(), decisionID(v)
				case 1:
					start.Action = v.Text()
				case 2:
					start.ResourceKind, start.ResourceID = v.IdentityType(), decisionID(v)
				}
			case string:
				if i == 1 {
					start.Action = v
				}
			}
		}
		var finish func(DecisionEvent)
		ctx, finish = c.decisionStart(ctx, o, &start)
		defer func() {
			event := DecisionEvent{Outcome: OutcomeAllowed, Truncated: limited, Err: err}
			if err != nil {
				event.Outcome = OutcomeError
			} else if denied {
				event.Outcome = OutcomeDenied
			}
			for _, v := range result.Values {
				event.AllowedIDs = append(event.AllowedIDs, decisionID(v))
			}
			finish(event)
		}()
	}
	limit, err := requestLimit(o)
	if err != nil {
		return EnumerateResult{}, err
	}
	args := []EnumArg{actor, action, resource}
	terms := make([]Term, len(args))
	holeCount := 0
	for i, arg := range args {
		switch value := arg.(type) {
		case placeholder:
			holeCount++
			terms[i] = TypedVar(string(value), "value")
		case GroundTerm:
			terms[i] = value
		case string:
			if i != 1 {
				return EnumerateResult{}, engine.Invalid("invalid-argument", "string shorthand is available only for action")
			}
			terms[i] = String(value)
		default:
			return EnumerateResult{}, engine.Invalid("invalid-argument", "invalid enumeration argument at position %d", i)
		}
	}
	if holeCount != 1 {
		return EnumerateResult{}, engine.Invalid("invalid-argument", "enumeration requires exactly one placeholder")
	}
	request := evaluationRequest(authorizationQuery(terms[0], terms[1], terms[2]), o, pg.Bindings)
	request.Limit, request.Distinct = limit, true
	if len(c.guards)+len(o.guards) > 0 {
		if err := c.validateGuardInputs(o, request); err != nil {
			return EnumerateResult{}, err
		}
		denied = c.evaluateGuards(ctx, o, start).Denied
		if denied {
			return EnumerateResult{}, nil
		}
	}
	statement, err := c.prepare(request)
	if err != nil {
		var invalid *EngineError
		if errors.As(err, &invalid) && invalid.Code == "unbound-output" {
			return EnumerateResult{Values: []GroundTerm{}}, nil
		}
		return EnumerateResult{}, err
	}
	session, err := c.bind(o)
	if err != nil {
		return EnumerateResult{}, err
	}
	bindings, err := bindingRows(ctx, session, statement)
	if err != nil {
		return EnumerateResult{}, err
	}
	result = EnumerateResult{Values: make([]GroundTerm, 0, len(bindings))}
	if o.limit > 0 && len(bindings) > o.limit {
		limited = true
		if o.overflow == OverflowThrow {
			return EnumerateResult{}, &EnumerationLimitExceededError{Limit: o.limit}
		}
		result.Truncated = o.overflow == OverflowTruncate
		bindings = bindings[:o.limit]
	}
	for _, binding := range bindings {
		result.Values = append(result.Values, binding["value"])
	}
	return result, nil
}

// Filter keeps authorized items in caller order, preserving duplicates.
func Filter[T any](ctx context.Context, c *AuthorizationClient, actor GroundTerm, action string, items []T, opts ...FilterOption[T]) (result []T, err error) {
	result = make([]T, 0, len(items))
	o := filterOptions[T]{chunkSize: 100}
	for _, opt := range opts {
		opt.apply(&o)
	}
	hasHooks := len(c.hooks)+len(o.hooks) > 0
	hasGuards := len(c.guards)+len(o.guards) > 0
	var guard GuardResult
	var finish func(DecisionEvent)
	var keys []GroundTerm
	var mapped int
	var allowedIDs []DecisionID
	if hasHooks {
		defer func() {
			if finish == nil {
				start := filterDecisionStart(actor, action, keys[:mapped])
				_, finish = c.decisionStart(ctx, o.options, &start)
			}
			event := DecisionEvent{Outcome: OutcomeAllowed, AllowedIDs: allowedIDs, Err: err}
			if err != nil {
				event.Outcome = OutcomeError
			} else if guard.Denied {
				event.Outcome = OutcomeDenied
			}
			finish(event)
		}()
	}
	if o.chunkSize < 1 {
		return nil, engine.Invalid("invalid-chunk-size", "filter chunk size must be positive")
	}
	if err := c.plan.ValidateContext(o.context, true); err != nil {
		return nil, err
	}
	if err := c.rejectConstantOverrides(o.runtime); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		// Validate per-call bindings so empty and non-empty filters fail alike.
		if _, err := c.bind(o.options); err != nil {
			return nil, err
		}
		if !hasGuards {
			return result, nil
		}
	}
	keys = make([]GroundTerm, len(items))
	for i, item := range items {
		if o.mapResource != nil {
			keys[i] = o.mapResource(item)
		} else {
			key, ok := any(item).(GroundTerm)
			if !ok {
				mapped = i
				return nil, engine.Invalid("missing-resource-mapper", "filter requires a resource mapper for application items")
			}
			keys[i] = key
		}
	}
	request := evaluationRequest(authorizationQuery(actor, String(action), Var("candidate")), o.options, pg.Bindings)
	request.Distinct = true
	if hasHooks || hasGuards {
		start := filterDecisionStart(actor, action, keys)
		ctx, finish = c.decisionStart(ctx, o.options, &start)
		if hasGuards {
			if err := c.validateGuardInputs(o.options, request); err != nil {
				return nil, err
			}
			for _, key := range keys {
				if key.Tag() != "" {
					if err := key.Validate(); err != nil {
						return nil, engine.Invalid("invalid-term", "%v", err)
					}
				}
			}
			guard = c.evaluateGuards(ctx, o.options, start)
			if guard.Denied {
				return result, nil
			}
		}
	}
	var candidates []GroundTerm
	seen := make(map[GroundTerm]bool)
	for i, key := range keys {
		if len(guard.ExcludedIDs) > 0 && guard.ExcludedIDs[i] {
			continue
		}
		if !seen[key] {
			candidates = append(candidates, key)
			seen[key] = true
		}
	}
	if len(candidates) == 0 {
		return result, nil
	}
	session, err := c.bind(o.options)
	if err != nil {
		return nil, err
	}
	allowed := make(map[GroundTerm]bool)
	read := func(ctx context.Context, session db.Session) error {
		for start, size := 0, o.chunkSize; start < len(candidates); {
			end := start + min(size, len(candidates)-start)
			request.Candidates = candidates[start:end]
			var rows []map[string]GroundTerm
			runChunk := func(ctx context.Context) error {
				statement, err := c.prepare(request)
				if err != nil {
					return err
				}
				rows, err = bindingRows(ctx, session, statement)
				return err
			}
			err := db.WithChunk(ctx, session, runChunk)
			if err != nil {
				var invalid *EngineError
				if end-start > 1 && errors.As(err, &invalid) && (invalid.Code == "parameter-limit-exceeded" || invalid.Code == "sql-length-limit-exceeded") {
					size = max(1, (end-start)/2)
					continue
				}
				return err
			}
			for _, row := range rows {
				allowed[row["candidate"]] = true
			}
			start = end
		}
		return nil
	}
	err = db.WithSnapshot(ctx, session, read)
	if err != nil {
		return nil, err
	}
	for i, item := range items {
		if (len(guard.ExcludedIDs) == 0 || !guard.ExcludedIDs[i]) && allowed[keys[i]] {
			result = append(result, item)
			if hasHooks {
				allowedIDs = append(allowedIDs, decisionID(keys[i]))
			}
		}
	}
	return result, nil
}

func authorizationQuery(actor, action, resource Term) Query {
	return Query{Name: "authorize", Terms: []Term{actor, action, resource}}
}
