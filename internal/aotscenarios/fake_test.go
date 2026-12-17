package aotfixture_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict/fakeverdict"
)

func TestFakeGrantConsistency(t *testing.T) {
	ctx := t.Context()
	actor := sdk.User("alice")
	action := sdk.DocumentRead
	fake := fakeverdict.New(fakeverdict.AllowDocument(actor, action, "ok"), fakeverdict.DenyDocument(actor, action, "no"))
	document := fake.Bind(sdk.Bindings{Org: "org"}).WithTx(nil).Document()
	if fake.Bindings.Org != "org" || len(fake.Transactions) != 1 {
		t.Fatal("fake did not record scope")
	}
	if allowed, err := document.Authorize(ctx, actor, action, "ok"); !allowed || err != nil {
		t.Fatalf("can: %v %v", allowed, err)
	}
	var denied *sdk.AuthorizationDeniedError
	if err := document.Enforce(ctx, actor, action, "no"); !errors.As(err, &denied) {
		t.Fatalf("denial: %v", err)
	}
	if got, _, err := document.AuthorizedIDs(ctx, actor, action); err != nil || !slices.Equal(got, []string{"ok"}) {
		t.Fatalf("enumerate: %v %v", got, err)
	}
	if got, err := sdk.FilterDocuments(ctx, document, actor, action, []string{"ok", "no", "ok"}, func(s string) string { return s }); err != nil || !slices.Equal(got, []string{"ok", "ok"}) {
		t.Fatalf("filter: %v %v", got, err)
	}
	if fragment, err := document.IsAuthorizedSQL(actor, action, "d.id", 4); err != nil || !strings.Contains(fragment.SQL, "$4") || fragment.NextParameter != 5 {
		t.Fatalf("fragment: %+v %v", fragment, err)
	}
	if allowed, err := fakeverdict.AllowAll().Document().Authorize(ctx, actor, action, "no"); !allowed || err != nil {
		t.Fatalf("allow all: %v %v", allowed, err)
	}
	if allowed, err := fakeverdict.DenyAll().Document().Authorize(ctx, actor, action, "ok"); allowed || err != nil {
		t.Fatalf("deny all: %v %v", allowed, err)
	}
	failure := errors.New("adapter failed")
	fake.OnDocumentEnforce = func(context.Context, sdk.DocumentActor, sdk.DocumentAction, string, ...sdk.EnforceOption) error {
		return failure
	}
	if err := document.Enforce(ctx, actor, action, "ok"); !errors.Is(err, failure) {
		t.Fatalf("hook: %v", err)
	}
}
