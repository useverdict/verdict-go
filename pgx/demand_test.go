package pgx_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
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

func TestMultiRoleAuthorizationSpecializesCallSites(t *testing.T) {
	var ddl, policy strings.Builder
	ddl.WriteString(`
		CREATE TABLE items(id uuid, organization text, kind text);
		CREATE TABLE item_lineage(descendant uuid, ancestor uuid);
		CREATE TABLE item_shares(actor text, role text, item uuid);
		CREATE TABLE suspended(actor text);
		INSERT INTO items
			SELECT lpad(i::text,32,'0')::uuid,
				CASE WHEN i = 7 THEN 'other' ELSE 'org' END,
				CASE WHEN i IN (1,3,5) THEN 'folder' ELSE 'item' END
			FROM generate_series(1,7) i;
		INSERT INTO item_lineage SELECT id,id FROM items;
		INSERT INTO item_lineage
			SELECT child.id, parent.id FROM items child, items parent
			WHERE (child.id, parent.id) IN (
				(lpad('2',32,'0')::uuid,lpad('1',32,'0')::uuid),
				(lpad('4',32,'0')::uuid,lpad('3',32,'0')::uuid),
				(lpad('6',32,'0')::uuid,lpad('5',32,'0')::uuid),
				(lpad('7',32,'0')::uuid,lpad('1',32,'0')::uuid));
		INSERT INTO item_shares VALUES ('alice','editor',lpad('3',32,'0')::uuid),
			('bob','editor',lpad('3',32,'0')::uuid);
		INSERT INTO suspended VALUES ('bob');
	`)
	policy.WriteString(`@database("postgres")
		declare $org_id: Organization;
		@table("items",id:"uuid",organization:"text") declare belongs_to(Item, Organization);
		@table("items",id:"uuid") @where(kind == "folder") declare is_folder(Item);
		@table("item_lineage",descendant:"uuid",ancestor:"uuid") declare is_within(Item, Item);
		@table("item_shares",actor:"text",role:"text",item:"uuid") declare has_role(User, string, Item);
		@table("suspended",actor:"text") declare is_suspended(User);
		propagating_role_grants("viewer", "view");
		propagating_role_grants("editor", "view");
		propagating_role_grants("editor", "edit");
		has_permission(u: User, a: string, i: Item) if
			is_within(i, parent) and has_role(u, role, parent) and propagating_role_grants(role, a);
		has_permission(u, "view", f) if is_folder(f) and has_role(u, "folder_viewer", f);
		allow(u,a,i) if belongs_to(i,$org_id) and has_permission(u,a,i);
		deny(u: User,_,_) if is_suspended(u);
	`)
	var sources []string
	for roleIndex, role := range []string{"viewer", "editor", "folder_viewer"} {
		for i := range 5 {
			source := fmt.Sprintf("%s_grants_%d", role, i)
			sources = append(sources, source)
			fmt.Fprintf(&ddl, "CREATE TABLE %s(actor text, item uuid);\n", source)
			if i == 0 && role != "editor" {
				fmt.Fprintf(&ddl, "INSERT INTO %s VALUES ('alice',lpad('%d',32,'0')::uuid);\n", source, 2*roleIndex+1)
			}
			fmt.Fprintf(&policy, "@table(%q,actor:\"text\",item:\"uuid\") declare %s(User, Item);\n", source, source)
			fmt.Fprintf(&policy, "has_role(u,%q,i) if %s(u,i);\n", role, source)
		}
	}
	pool := testPool(t, ddl.String())
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: policy.String()})
	if err != nil {
		t.Fatal(err)
	}
	column, err := verdict.Column("i.id", "Item")
	if err != nil {
		t.Fatal(err)
	}
	var items []verdict.GroundTerm
	for i := 1; i <= 7; i++ {
		items = append(items, verdict.Identity("Item", fmt.Sprintf("00000000-0000-0000-0000-%012d", i)))
	}
	runtime := map[string]verdict.GroundTerm{"org_id": verdict.Identity("Organization", "org")}
	bind := verdict.WithRuntimeBindings(runtime)
	ctx := t.Context()
	for _, user := range []string{"alice", "bob"} {
		t.Run(user, func(t *testing.T) {
			actor := verdict.Identity("User", user)
			want := items[:5]
			if user == "bob" {
				want = nil
			}
			fragment, err := client.SQL().IsAuthorized(actor, "view", column, verdict.SQLOptions{RuntimeBindings: runtime})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(fragment.SQL, "(NOT EXISTS (") || !strings.Contains(fragment.SQL, `AND "i"."id" IN (SELECT `) ||
				strings.Contains(fragment.SQL, "WITH ") {
				t.Fatalf("expected a deny gate and CTE-free membership: %s", fragment.SQL)
			}
			for _, source := range sources {
				if count := strings.Count(fragment.SQL, "FROM "+fmt.Sprintf("%q", source)); count != 1 {
					t.Errorf("%s appears %d times, want once", source, count)
				}
			}
			rows, err := pool.Query(ctx, "SELECT i.id::text FROM items i WHERE "+fragment.SQL+" ORDER BY 1", fragment.Parameters...)
			if err != nil {
				t.Fatal(err)
			}
			gotIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
			var wantIDs []string
			for _, item := range want {
				wantIDs = append(wantIDs, item.Text())
			}
			if err != nil || !slices.Equal(gotIDs, wantIDs) {
				t.Fatalf("exists = %v, %v, want %v", gotIDs, err, wantIDs)
			}
			for _, item := range items {
				if got, err := client.Authorize(ctx, actor, "view", item, bind); err != nil || got != slices.Contains(want, item) {
					t.Errorf("authorize %v = %t, %v", item, got, err)
				}
			}
			got, err := verdict.Filter(ctx, client, actor, "view", items, verdict.WithFilterOptions[verdict.GroundTerm](bind))
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("filter = %v, %v, want %v", got, err, want)
			}
			result, err := client.Enumerate(ctx, actor, "view", verdict.Typed("Item"), bind)
			slices.SortFunc(result.Values, func(a, b verdict.GroundTerm) int { return strings.Compare(a.Text(), b.Text()) })
			if err != nil || !slices.Equal(result.Values, want) {
				t.Errorf("enumerate = %v, %v, want %v", result.Values, err, want)
			}
		})
	}
}
