package aotfixture_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict/fakeverdict"
	pgsdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictcontextpgtype"
	pgfake "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictcontextpgtype/fakeverdictcontextpgtype"
)

func TestGeneratedAndFakeDecisionGuards(t *testing.T) {
	validID := uuid.UUID{1}
	var queried, fakeCalls int
	tx := scriptedTx{query: func(ctx context.Context) (pgx.Rows, error) {
		queried++
		if ctx.Value(hookContextKey{}) != true {
			t.Fatal("query missing hook context")
		}
		return &scriptedRows{values: [][]any{{validID}}}, nil
	}}
	fake := fakeverdict.AllowAll()
	fake.OnFolderFilterIDs = func(_ context.Context, _ string, _ sdk.FolderAction, ids []uuid.UUID, _ ...sdk.CallOption) ([]uuid.UUID, error) {
		fakeCalls++
		if !slices.Equal(ids, []uuid.UUID{validID, validID}) {
			t.Fatalf("fake filter received %v", ids)
		}
		return ids, nil
	}
	for _, tc := range []struct {
		name   string
		client sdk.Client
		hits   *int
	}{
		{"live", sdk.New(nil).Bind(sdk.Bindings{Org: "org"}).WithTx(tx), &queried},
		{"fake", fake.Bind(sdk.Bindings{Org: "org"}), &fakeCalls},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mfa := errors.New("MFA required")
			callDenial := errors.New("call denial")
			defaultDenial := errors.New("client denial")
			var events []sdk.DecisionEvent
			var guardCalls int
			hook := generatedHook(func(ctx context.Context, _ sdk.DecisionStart) (context.Context, func(sdk.DecisionEvent)) {
				return context.WithValue(ctx, hookContextKey{}, true), func(event sdk.DecisionEvent) { events = append(events, event) }
			})
			guard := sdk.DecisionGuardFunc(func(ctx context.Context, start sdk.DecisionStart) (bool, error) {
				guardCalls++
				if ctx.Value(hookContextKey{}) != true || start.Bindings["org"] != "org" {
					t.Fatalf("guard missing hook context or bindings: %+v", start)
				}
				return start.Operation == sdk.OpEnforce, mfa
			})
			client := tc.client.WithOptions(sdk.WithHook(hook), sdk.WithGuard(sdk.DenyZeroIDs()), sdk.WithGuard(guard), sdk.WithDenialError(defaultDenial))
			event := func(op sdk.DecisionOperation, outcome sdk.DecisionOutcome, err error) sdk.DecisionEvent {
				t.Helper()
				if len(events) != 1 || events[0].Operation != op || events[0].Outcome != outcome || events[0].Err != err {
					t.Fatalf("events = %+v, want %s/%s with %v", events, op, outcome, err)
				}
				got := events[0]
				events = nil
				return got
			}
			ctx := t.Context()
			document, folder := client.Document(), client.Folder()
			actor, action := sdk.User("alice"), sdk.DocumentRead
			if allowed, err := document.Authorize(ctx, actor, action, ""); allowed || err != nil {
				t.Fatalf("Authorize = %t, %v", allowed, err)
			}
			event(sdk.OpAuthorize, sdk.OutcomeDenied, nil)
			if err := document.Enforce(ctx, actor, action, "doc", sdk.WithDenied(callDenial)); err != mfa {
				t.Fatalf("Enforce = %v, want %v", err, mfa)
			}
			event(sdk.OpEnforce, sdk.OutcomeDenied, mfa)
			for _, tc := range []struct {
				opts []sdk.EnforceOption
				want error
			}{
				{nil, defaultDenial},
				{[]sdk.EnforceOption{sdk.WithDenied(callDenial)}, callDenial},
			} {
				if err := document.Enforce(ctx, actor, action, "", tc.opts...); err != tc.want {
					t.Fatalf("Enforce = %v, want %v", err, tc.want)
				}
				event(sdk.OpEnforce, sdk.OutcomeDenied, tc.want)
			}
			zeroActor := sdk.DocumentActor{}
			if err := tc.client.WithOptions(sdk.WithGuard(sdk.DenyZeroIDs())).Document().Enforce(ctx, zeroActor, action, "doc"); !errors.As(err, new(*sdk.AuthorizationDeniedError)) {
				t.Fatalf("Enforce fallback = %v", err)
			}
			if ids, truncated, err := document.Enumerate(ctx, zeroActor, action); len(ids) != 0 || truncated || err != nil {
				t.Fatalf("Enumerate = %v, %t, %v", ids, truncated, err)
			}
			event(sdk.OpEnumerate, sdk.OutcomeDenied, nil)
			if got, err := folder.FilterIDs(ctx, "", sdk.FolderRead, []uuid.UUID{validID}); got == nil || len(got) != 0 || err != nil {
				t.Fatalf("FilterIDs denied = %v, %v", got, err)
			}
			event(sdk.OpFilter, sdk.OutcomeDenied, nil)
			if got, err := folder.FilterIDs(ctx, "alice", sdk.FolderRead, []uuid.UUID{uuid.Nil}); got == nil || len(got) != 0 || err != nil {
				t.Fatalf("FilterIDs all excluded = %v, %v", got, err)
			}
			event(sdk.OpFilter, sdk.OutcomeAllowed, nil)
			if guardCalls != 2 || *tc.hits != 0 {
				t.Fatalf("guard calls = %d, query or fake callback calls = %d", guardCalls, *tc.hits)
			}
			invalid := sdk.WithOverflowThrow()
			_, err := document.Authorize(ctx, actor, action, "", invalid)
			checkInvalid := func(op sdk.DecisionOperation, err error) {
				t.Helper()
				if err == nil || err == mfa || guardCalls != 2 || *tc.hits != 0 {
					t.Fatalf("%s invalid option = %v, guard calls = %d, query or fake callback calls = %d", op, err, guardCalls, *tc.hits)
				}
				event(op, sdk.OutcomeError, err)
			}
			checkInvalid(sdk.OpAuthorize, err)
			checkInvalid(sdk.OpEnforce, document.Enforce(ctx, actor, action, "doc", invalid))
			_, _, err = document.Enumerate(ctx, zeroActor, action, invalid)
			checkInvalid(sdk.OpEnumerate, err)
			_, err = folder.FilterIDs(ctx, "", sdk.FolderRead, nil, sdk.WithChunkSize(0))
			checkInvalid(sdk.OpFilter, err)

			input := []uuid.UUID{validID, uuid.Nil, validID}
			got, err := folder.FilterIDs(ctx, "alice", sdk.FolderRead, input)
			if err != nil || !slices.Equal(got, []uuid.UUID{validID, validID}) || *tc.hits != 1 {
				t.Fatalf("FilterIDs mixed = %v, %v, query or fake callback calls = %d", got, err, *tc.hits)
			}
			filterEvent := event(sdk.OpFilter, sdk.OutcomeAllowed, nil)
			if !slices.EqualFunc(filterEvent.CandidateIDs, []uuid.UUID{validID, uuid.Nil, validID}, matchesDecisionID) ||
				!slices.EqualFunc(filterEvent.AllowedIDs, got, matchesDecisionID) ||
				!slices.Equal(input, []uuid.UUID{validID, uuid.Nil, validID}) {
				t.Fatalf("filter decision = %+v, input = %v", filterEvent, input)
			}
		})
	}
}

func TestGeneratedAndFakeGuardPGTypeNewtypes(t *testing.T) {
	good := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}
	var queries int
	live := pgsdk.New(nil).Bind(pgsdk.Bindings{OrgID: pgsdk.OrganizationID(good)}).WithTx(scriptedTx{query: func(context.Context) (pgx.Rows, error) {
		queries++
		return &scriptedRows{values: [][]any{{true}}}, nil
	}})
	for _, client := range []pgsdk.Client{live, pgfake.AllowAll()} {
		report := client.WithOptions(pgsdk.WithGuard(pgsdk.DenyZeroIDs())).Report()
		for _, actor := range []pgsdk.UserID{{Bytes: good.Bytes}, {Valid: true}} {
			if allowed, err := report.Authorize(t.Context(), actor, pgsdk.ReportRead, pgsdk.ReportID(good)); allowed || err != nil {
				t.Fatalf("zero actor %+v: Authorize = %t, %v", actor, allowed, err)
			}
		}
		if allowed, err := report.Authorize(t.Context(), pgsdk.UserID(good), pgsdk.ReportRead, pgsdk.ReportID(good)); !allowed || err != nil {
			t.Fatalf("valid IDs: Authorize = %t, %v", allowed, err)
		}
	}
	if queries != 1 {
		t.Fatalf("executed %d queries, want one for valid IDs", queries)
	}
}
