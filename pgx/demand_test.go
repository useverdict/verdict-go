package pgx_test

import (
	"testing"

	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
)

func TestGeneralAuthorizeRetainsOrdinaryPredicateSemantics(t *testing.T) {
	pool := testPool(t, "SELECT 1")
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		policy  string
		actions []string
	}{
		{
			name: "dependency with different action",
			policy: `allow(User:alice, "write", Document:example);
				authorize(actor, "read", resource) if allow(actor, "write", resource);`,
			actions: []string{"read"},
		},
		{
			name: "successive actions share a general query shape",
			policy: `authorize(User:alice, "read", Document:example);
				authorize(User:alice, "write", Document:example);`,
			actions: []string{"read", "write"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, err := verdict.NewGeneralClient(verdict.Config{
				Backend: backend,
				Program: `@database("postgres")
					@context declare input(value: string);
				` + test.policy,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, action := range test.actions {
				allowed, err := client.Check(t.Context(), verdict.Query{
					Name: "authorize",
					Terms: []verdict.Term{
						verdict.Identity("User", "alice"), verdict.String(action), doc("example"),
					},
				})
				if err != nil || !allowed {
					t.Fatalf("ordinary authorize/3 action %q returned %v, %v", action, allowed, err)
				}
			}
		})
	}
}
