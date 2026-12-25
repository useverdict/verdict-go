package types

import (
	"context"
	"reflect"
)

// GuardResult can deny a call or exclude Filter candidates before SQL runs.
// Its zero value continues to policy evaluation.
type GuardResult struct {
	Denied      bool
	Err         error  // Optional Enforce error when Denied is true.
	ExcludedIDs []bool // For Filter, true excludes the candidate at the same index.
}

// DecisionGuard can restrict an authorization operation before policy evaluation.
// CheckDecision receives the context returned by the last decision hook.
type DecisionGuard interface {
	CheckDecision(context.Context, DecisionStart) GuardResult
}

// DecisionGuardFunc adapts a function that can deny an entire call.
// Its error is used by Enforce only when denied is true.
type DecisionGuardFunc func(context.Context, DecisionStart) (denied bool, err error)

// CheckDecision runs the wrapped guard function.
func (fn DecisionGuardFunc) CheckDecision(ctx context.Context, start DecisionStart) GuardResult {
	if fn == nil {
		return GuardResult{}
	}
	denied, err := fn(ctx, start)
	return GuardResult{Denied: denied, Err: err}
}

// EvaluateGuards runs guards in order until one denies the call.
// For Filter, it combines masks with one entry per candidate. Masks of other
// lengths are ignored.
func EvaluateGuards(ctx context.Context, guards []DecisionGuard, start DecisionStart) GuardResult {
	var result GuardResult
	for _, guard := range guards {
		if isNil(guard) {
			continue
		}
		next := guard.CheckDecision(ctx, start)
		if next.Denied {
			return GuardResult{Denied: true, Err: next.Err}
		}
		if start.Operation != OpFilter || len(next.ExcludedIDs) != len(start.CandidateIDs) {
			continue
		}
		for i, excluded := range next.ExcludedIDs {
			if excluded {
				if result.ExcludedIDs == nil {
					result.ExcludedIDs = make([]bool, len(start.CandidateIDs))
				}
				result.ExcludedIDs[i] = true
			}
		}
	}
	return result
}

// DenyZeroIDs rejects absent IDs, empty strings, and zero or invalid UUIDs.
// Filter excludes matching candidates individually. Enumerate permits an absent
// ID for the field being enumerated. Integer and boolean IDs are evaluated as
// supplied.
func DenyZeroIDs() DecisionGuard { return zeroIDGuard{} }

type zeroIDGuard struct{}

func (zeroIDGuard) CheckDecision(_ context.Context, start DecisionStart) GuardResult {
	switch start.Operation {
	case OpAuthorize, OpEnforce:
		return GuardResult{Denied: zeroID(start.ActorID) || zeroID(start.ResourceID)}
	case OpEnumerate:
		return GuardResult{Denied: (start.EnumeratedField != "actor" && zeroID(start.ActorID)) ||
			(start.EnumeratedField != "resource" && zeroID(start.ResourceID))}
	case OpFilter:
		if zeroID(start.ActorID) {
			return GuardResult{Denied: true}
		}
		var excluded []bool
		for i, id := range start.CandidateIDs {
			if zeroID(id) {
				if excluded == nil {
					excluded = make([]bool, len(start.CandidateIDs))
				}
				excluded[i] = true
			}
		}
		return GuardResult{ExcludedIDs: excluded}
	default:
		return GuardResult{}
	}
}

// Match the representation shared by pgtype.UUID and types defined from it.
type nullableUUID struct {
	Bytes [16]byte
	Valid bool
}

func zeroID(id DecisionID) bool {
	v := reflect.ValueOf(id.Value())
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.String:
		return v.Len() == 0 || v.String() == "00000000-0000-0000-0000-000000000000"
	case reflect.Array:
		return v.Len() == 16 && v.Type().Elem().Kind() == reflect.Uint8 && v.IsZero()
	case reflect.Struct:
		typ := reflect.TypeFor[nullableUUID]()
		if v.Type().ConvertibleTo(typ) {
			u := v.Convert(typ).Interface().(nullableUUID)
			return !u.Valid || u.Bytes == [16]byte{}
		}
	case reflect.Pointer:
		return v.IsNil()
	}
	return false
}

// isNil also detects typed nil values supplied through an interface.
func isNil(value any) bool {
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
