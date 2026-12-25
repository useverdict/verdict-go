package aotfixture_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/aot"
	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict/fakeverdict"
	connectionless "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictconnectionless"
	"useverdict.dev/go/verdict/types"
)

func requireSharedType[T any](_ ...*T) {}

func TestSharedTypeIdentity(t *testing.T) {
	requireSharedType[types.GroundTerm]((*verdict.GroundTerm)(nil), (*aot.GroundTerm)(nil))
	requireSharedType[types.SQLFragment]((*verdict.SQLFragment)(nil), (*aot.SQLFragment)(nil), (*sdk.SQLFragment)(nil), (*connectionless.SQLFragment)(nil))
	requireSharedType[types.AuthorizationDeniedError]((*verdict.AuthorizationDeniedError)(nil), (*aot.AuthorizationDeniedError)(nil), (*sdk.AuthorizationDeniedError)(nil), (*connectionless.AuthorizationDeniedError)(nil))
	requireSharedType[types.PostgresBackendError]((*verdict.PostgresBackendError)(nil), (*aot.PostgresBackendError)(nil), (*sdk.PostgresBackendError)(nil), (*connectionless.PostgresBackendError)(nil))
	requireSharedType[types.QueryLimitExceededError]((*verdict.QueryLimitExceededError)(nil), (*aot.QueryLimitExceededError)(nil), (*sdk.QueryLimitExceededError)(nil), (*connectionless.QueryLimitExceededError)(nil))
	requireSharedType[types.EnumerationLimitExceededError]((*verdict.EnumerationLimitExceededError)(nil), (*aot.EnumerationLimitExceededError)(nil), (*sdk.EnumerationLimitExceededError)(nil), (*connectionless.EnumerationLimitExceededError)(nil))
	requireSharedType[types.TableMismatchIssue]((*verdict.TableMismatchIssue)(nil), (*aot.TableMismatchIssue)(nil), (*sdk.TableMismatchIssue)(nil), (*connectionless.TableMismatchIssue)(nil))
	requireSharedType[types.TableVerificationError]((*verdict.TableVerificationError)(nil), (*aot.TableVerificationError)(nil), (*sdk.TableVerificationError)(nil), (*connectionless.TableVerificationError)(nil))
	requireSharedType[types.DecisionOperation]((*verdict.DecisionOperation)(nil), (*aot.DecisionOperation)(nil), (*sdk.DecisionOperation)(nil))
	requireSharedType[types.DecisionOutcome]((*verdict.DecisionOutcome)(nil), (*aot.DecisionOutcome)(nil), (*sdk.DecisionOutcome)(nil))
	requireSharedType[types.DecisionID]((*verdict.DecisionID)(nil), (*aot.DecisionID)(nil), (*sdk.DecisionID)(nil), (*connectionless.DecisionID)(nil))
	requireSharedType[types.DecisionStart]((*verdict.DecisionStart)(nil), (*aot.DecisionStart)(nil), (*sdk.DecisionStart)(nil))
	requireSharedType[types.DecisionEvent]((*verdict.DecisionEvent)(nil), (*aot.DecisionEvent)(nil), (*sdk.DecisionEvent)(nil))
	requireSharedType[types.DecisionHook]((*verdict.DecisionHook)(nil), (*aot.DecisionHook)(nil), (*sdk.DecisionHook)(nil))
	requireSharedType[types.DecisionObserver]((*verdict.DecisionObserver)(nil), (*aot.DecisionObserver)(nil), (*sdk.DecisionObserver)(nil))
	requireSharedType[types.GuardResult]((*verdict.GuardResult)(nil), (*aot.GuardResult)(nil), (*sdk.GuardResult)(nil), (*connectionless.GuardResult)(nil))
	requireSharedType[types.DecisionGuard]((*verdict.DecisionGuard)(nil), (*aot.DecisionGuard)(nil), (*sdk.DecisionGuard)(nil), (*connectionless.DecisionGuard)(nil))
	requireSharedType[types.DecisionGuardFunc]((*verdict.DecisionGuardFunc)(nil), (*aot.DecisionGuardFunc)(nil), (*sdk.DecisionGuardFunc)(nil), (*connectionless.DecisionGuardFunc)(nil))
}

func TestSharedHookObservesFakeDenial(t *testing.T) {
	var events []types.DecisionEvent
	var hook types.DecisionHook = types.DecisionObserver(func(_ context.Context, event types.DecisionEvent) {
		events = append(events, event)
	})
	fake := fakeverdict.DenyAll()
	fake.OnDocumentEnforce = func(context.Context, sdk.DocumentActor, sdk.DocumentAction, string, ...sdk.EnforceOption) error {
		return fmt.Errorf("document access: %w", aot.Denied("User", "alice", "read", "Document", "document-1"))
	}
	client := fake.WithOptions(sdk.WithHook(hook))
	err := client.Document().Enforce(t.Context(), sdk.User("alice"), sdk.DocumentRead, "document-1")
	var denied *types.AuthorizationDeniedError
	if !errors.As(err, &denied) || denied.Resource.Text() != "document-1" {
		t.Fatalf("Enforce returned %v, want a denial for document-1", err)
	}
	if len(events) != 1 || events[0].Operation != types.OpEnforce || events[0].Outcome != types.OutcomeDenied || events[0].Err != err {
		t.Fatalf("events = %+v, want the Enforce denial event", events)
	}
}
