package verdict

import (
	"context"
	"errors"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/pg"
)

// Authorize checks whether an actor may perform an action on a resource.
func (c *AuthorizationClient) Authorize(ctx context.Context, actor GroundTerm, action string, resource GroundTerm, opts ...CallOption) (bool, error) {
	return c.Check(ctx, authorizationQuery(actor, String(action), resource), opts...)
}

// Enforce evaluates authorization and returns a configured error on denial.
func (c *AuthorizationClient) Enforce(ctx context.Context, actor GroundTerm, action string, resource GroundTerm, opts ...EnforceOption) error {
	allowed, err := c.Authorize(ctx, actor, action, resource, opts...)
	if err != nil || allowed {
		return err
	}
	factory := collect(opts).enforceError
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
func (c *AuthorizationClient) Enumerate(ctx context.Context, actor, action, resource EnumArg, opts ...EnumerateOption) (EnumerateResult, error) {
	o := collect(opts)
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
	result := EnumerateResult{Values: make([]GroundTerm, 0, len(bindings))}
	if o.limit > 0 && len(bindings) > o.limit {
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
func Filter[T any](ctx context.Context, c *AuthorizationClient, actor GroundTerm, action string, items []T, opts ...FilterOption[T]) ([]T, error) {
	result := make([]T, 0, len(items))
	o := filterOptions[T]{chunkSize: 100}
	for _, opt := range opts {
		opt.apply(&o)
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
		return result, nil
	}
	keys := make([]GroundTerm, len(items))
	var candidates []GroundTerm
	seen := make(map[GroundTerm]bool)
	for i, item := range items {
		if o.mapResource != nil {
			keys[i] = o.mapResource(item)
		} else {
			key, ok := any(item).(GroundTerm)
			if !ok {
				return nil, engine.Invalid("missing-resource-mapper", "filter requires a resource mapper for application items")
			}
			keys[i] = key
		}
		if !seen[keys[i]] {
			candidates = append(candidates, keys[i])
			seen[keys[i]] = true
		}
	}
	session, err := c.bind(o.options)
	if err != nil {
		return nil, err
	}
	request := evaluationRequest(authorizationQuery(actor, String(action), Var("candidate")), o.options, pg.Bindings)
	request.Distinct = true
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
		if allowed[keys[i]] {
			result = append(result, item)
		}
	}
	return result, nil
}

func authorizationQuery(actor, action, resource Term) Query {
	return Query{Name: "authorize", Terms: []Term{actor, action, resource}}
}
