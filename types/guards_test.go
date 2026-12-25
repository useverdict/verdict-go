package types_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"useverdict.dev/go/verdict/types"
)

func TestDenyZeroIDs(t *testing.T) {
	type uuidID uuid.UUID
	type nullableID pgtype.UUID
	type stringID string
	valid := uuid.UUID{1}
	for _, tc := range []struct {
		name   string
		id     any
		denied bool
	}{
		{"absent", nil, true},
		{"empty", "", true},
		{"zero UUID text", uuid.Nil.String(), true},
		{"zero UUID array", [16]byte{}, true},
		{"zero UUID", uuid.Nil, true},
		{"zero UUID newtype", uuidID{}, true},
		{"invalid pgtype UUID with bytes", pgtype.UUID{Bytes: valid}, true},
		{"valid pgtype UUID with zero bytes", pgtype.UUID{Valid: true}, true},
		{"invalid pgtype UUID newtype", nullableID{Bytes: valid}, true},
		{"empty string newtype", stringID(""), true},
		{"integer zero", int64(0), false},
		{"boolean false", false, false},
		{"nonzero UUID newtype", uuidID(valid), false},
		{"valid pgtype UUID newtype", nullableID{Valid: true, Bytes: valid}, false},
		{"nonempty text", stringID("alice"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guard := types.DenyZeroIDs()
			for _, op := range []types.DecisionOperation{types.OpAuthorize, types.OpEnforce} {
				for _, start := range []types.DecisionStart{
					{Operation: op, ActorID: types.NewDecisionID("alice"), ResourceID: types.NewDecisionID(tc.id)},
					{Operation: op, ActorID: types.NewDecisionID(tc.id), ResourceID: types.NewDecisionID("doc")},
				} {
					if got := guard.CheckDecision(t.Context(), start); got.Denied != tc.denied {
						t.Fatalf("%s: denied = %t, want %t", op, got.Denied, tc.denied)
					}
				}
			}
		})
	}
}

func TestDenyZeroIDsByOperation(t *testing.T) {
	guard := types.DenyZeroIDs()
	actor, resource := types.NewDecisionID("alice"), types.NewDecisionID("doc")
	for _, start := range []types.DecisionStart{
		{Operation: types.OpEnumerate, EnumeratedField: "actor", ResourceID: resource},
		{Operation: types.OpEnumerate, EnumeratedField: "resource", ActorID: actor},
	} {
		if guard.CheckDecision(t.Context(), start).Denied {
			t.Fatalf("enumeration rejected absent %s", start.EnumeratedField)
		}
	}
	if !guard.CheckDecision(t.Context(), types.DecisionStart{Operation: types.OpEnumerate, EnumeratedField: "resource"}).Denied {
		t.Fatal("enumeration accepted absent fixed actor")
	}
	start := types.DecisionStart{Operation: types.OpFilter, CandidateIDs: []types.DecisionID{resource, {}, types.NewDecisionID(uuid.Nil)}}
	if !guard.CheckDecision(t.Context(), start).Denied {
		t.Fatal("filter accepted absent actor")
	}
	start.ActorID = actor
	if got := guard.CheckDecision(t.Context(), start); got.Denied || !slices.Equal(got.ExcludedIDs, []bool{false, true, true}) {
		t.Fatalf("filter guard = %+v", got)
	}
}

type maskGuard []bool

func (g maskGuard) CheckDecision(context.Context, types.DecisionStart) types.GuardResult {
	return types.GuardResult{ExcludedIDs: g}
}

func TestEvaluateGuards(t *testing.T) {
	first := maskGuard{true, false, false}
	second := maskGuard{false, true, false}
	start := types.DecisionStart{Operation: types.OpFilter, CandidateIDs: make([]types.DecisionID, 3)}
	guards := []types.DecisionGuard{nil, types.DecisionGuardFunc(nil), first, maskGuard{true}, second}
	result := types.EvaluateGuards(t.Context(), guards, start)
	if result.Denied || !slices.Equal(result.ExcludedIDs, []bool{true, true, false}) || first[1] || second[0] {
		t.Fatalf("union = %+v, guard masks = %v and %v", result, first, second)
	}
	start.Operation = types.OpAuthorize
	if result := types.EvaluateGuards(t.Context(), guards, start); result.ExcludedIDs != nil {
		t.Fatalf("authorization returned filter mask: %+v", result)
	}
	mfa := errors.New("MFA required")
	guards = append(guards, types.DecisionGuardFunc(func(context.Context, types.DecisionStart) (bool, error) { return true, mfa }),
		types.DecisionGuardFunc(func(context.Context, types.DecisionStart) (bool, error) {
			t.Fatal("guard ran after denial")
			return false, nil
		}))
	if got := types.EvaluateGuards(t.Context(), guards, start); !got.Denied || got.Err != mfa {
		t.Fatalf("guard result = %+v", got)
	}
}
