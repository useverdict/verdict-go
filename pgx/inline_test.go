package pgx_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
)

func TestInlineLiteralAuthorization(t *testing.T) {
	ctx := t.Context()
	policy, ddl := snapshotFixture(t, "inline-literals")
	pool := testPool(t, ddl)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: policy})
	if err != nil {
		t.Fatal(err)
	}
	record := &recordingAdapter{Adapter: backend.Adapter()}
	actor := verdict.Identity("Item", "one")
	docs := []verdict.GroundTerm{verdict.Identity("Document", "a"), verdict.Identity("Document", "b"), verdict.Identity("Document", "c")}
	check := func(name, sql string) {
		t.Helper()
		if strings.Count(sql, " IN (") != 1 || strings.Count(sql, `"memberships"`) != 1 ||
			strings.Count(sql, `"teams"`) != 1 || strings.Contains(sql, "UNION ALL") ||
			strings.Contains(strings.TrimPrefix(sql, "WITH filter_candidates"), "WITH ") ||
			name == "Authorize" && strings.Count(sql, "EXISTS (") != 1 {
			t.Errorf("%s: unexpected SQL:\n%s", name, sql)
		}
	}
	for i, doc := range docs {
		ok, err := client.Authorize(ctx, actor, "edit", doc, verdict.WithAdapter(record))
		if err != nil || ok != (i < 2) {
			t.Fatalf("authorize %v: %v, %v", doc, ok, err)
		}
		check("Authorize", record.sql)
	}
	filtered, err := verdict.Filter(ctx, client, actor, "edit", docs, verdict.WithFilterOptions[verdict.GroundTerm](verdict.WithAdapter(record)))
	if err != nil || !slices.Equal(filtered, docs[:2]) {
		t.Fatalf("filter: %v, %v", filtered, err)
	}
	check("Filter", record.sql)
	result, err := client.Enumerate(ctx, actor, "edit", verdict.Typed("Document"), verdict.WithAdapter(record))
	if err != nil || len(result.Values) != 2 || !slices.Contains(result.Values, docs[0]) || !slices.Contains(result.Values, docs[1]) {
		t.Fatalf("enumerate: %v, %v", result, err)
	}
	check("Enumerate", record.sql)
	fragment, err := client.SQL().AuthorizedIDs(actor, "edit", verdict.Typed("Document"), verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	check("AuthorizedIDs", fragment.SQL)
	rows, err := pool.Query(ctx, fragment.SQL, fragment.Parameters...)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	slices.Sort(ids)
	if err != nil || !slices.Equal(ids, []string{"a", "b"}) {
		t.Fatalf("authorized IDs: %v, %v", ids, err)
	}
}
