package pgx_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
)

const filterProgram = `@database("postgres")
@table("grants", actor_id: "text", resource_id: "text")
declare grant(actor: User, resource: Document);
allow(actor, "read", resource) if grant(actor, resource);`

func TestFilterRetriesAcrossPGXHandles(t *testing.T) {
	pool := testPool(t, `CREATE TABLE grants (actor_id text, resource_id text);
		INSERT INTO grants VALUES ('alice', 'a'), ('alice', 'b');`)
	conn, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `INSERT INTO grants VALUES ('alice', 'tx')`); err != nil {
		t.Fatal(err)
	}

	actor := verdict.Identity("User", "alice")
	a, b, missing, pending := doc("a"), doc("b"), doc("missing"), doc("tx")
	for _, test := range []struct {
		name   string
		option verdict.CallOption
		want   []verdict.GroundTerm
	}{
		{"pool", adapter.WithPool(pool), []verdict.GroundTerm{b, a, b}},
		{"transaction", adapter.WithTx(tx), []verdict.GroundTerm{pending, b, a, b}},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkFilter(t, pool, test.option, actor, []verdict.GroundTerm{missing, pending, b, a, b}, test.want)
		})
	}
	var pendingRows int
	if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM grants WHERE resource_id = 'tx'`).Scan(&pendingRows); err != nil || pendingRows != 1 {
		t.Fatalf("caller-owned transaction lost its write: count=%d, error=%v", pendingRows, err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Run("connection", func(t *testing.T) {
		checkFilter(t, pool, adapter.WithConn(conn.Conn()), actor, []verdict.GroundTerm{missing, pending, b, a, b}, []verdict.GroundTerm{b, a, b})
	})
}

func checkFilter(t *testing.T, pool *pgxpool.Pool, option verdict.CallOption, actor verdict.GroundTerm, candidates, want []verdict.GroundTerm) {
	t.Helper()
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend, Program: filterProgram, RuntimeOptions: &verdict.RuntimeOptions{MaxParameters: 5},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := verdict.Filter(t.Context(), client, actor, "read", candidates,
		verdict.WithFilterOptions[verdict.GroundTerm](option))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("filter returned %+v, want %+v", got, want)
	}
}

func TestVerifyTablesAggregatesMismatches(t *testing.T) {
	pool := testPool(t, `CREATE COLLATION nondeterministic (provider = icu, locale = 'und', deterministic = false);
		CREATE TABLE mixed (wrong_type bigint, name text COLLATE nondeterministic);
		CREATE TABLE restricted (id text);
		CREATE VIEW restricted_view WITH (security_invoker = true) AS SELECT id FROM restricted;`)
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	role := "verdict_role_" + randomSuffix(t)
	if _, err := tx.Exec(t.Context(), "CREATE ROLE "+role); err != nil {
		t.Fatal(err)
	}
	schema := tx.Conn().Config().RuntimeParams["search_path"]
	if _, err := tx.Exec(t.Context(), "GRANT USAGE ON SCHEMA "+schema+" TO "+role); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "GRANT SELECT ON mixed, restricted_view TO "+role); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "SET LOCAL ROLE "+role); err != nil {
		t.Fatal(err)
	}
	backend, err := adapter.NewBackend(adapter.Config{Tx: tx, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{Backend: backend, Program: `
		@database("postgres")
		@table("missing", id: "text") declare missing(id: string);
		@table("mixed", absent: "text", wrong_type: "text", name: "text")
		declare mixed(absent: string, wrong_type: string, name: string);
		@table("restricted", id: "text") declare restricted(id: string);
		@table("restricted_view", id: "text") declare restricted_view(id: string);
	`})
	if err != nil {
		t.Fatal(err)
	}
	var mismatch *verdict.TableVerificationError
	if err := client.VerifyTables(t.Context()); !errors.As(err, &mismatch) {
		t.Fatalf("expected table mismatches, got %v", err)
	}
	kinds := make([]string, 0, len(mismatch.Issues))
	for _, issue := range mismatch.Issues {
		kinds = append(kinds, issue.Kind)
	}
	want := []string{"missing-relation", "missing-column", "type-mismatch", "non-deterministic-collation", "unreadable-relation", "unreadable-relation"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("mismatch kinds %v, want %v", kinds, want)
	}
	var alive int
	if err := tx.QueryRow(t.Context(), "SELECT 1").Scan(&alive); err != nil || alive != 1 {
		t.Fatalf("readability probe left caller transaction unusable: result=%d, error=%v", alive, err)
	}
}

func doc(id string) verdict.GroundTerm { return verdict.Identity("Document", id) }

func testPool(t *testing.T, ddl string) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("VERDICT_PG_TEST_URL")
	if url == "" {
		t.Skip("VERDICT_PG_TEST_URL is unset")
	}
	admin, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	schema := "verdict_test_" + randomSuffix(t)
	if _, err := admin.Exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		admin.Close(t.Context())
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		admin.Close(ctx)
	})
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(t.Context(), ddl, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	return pool
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	var bytes [8]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(bytes[:])
}

func TestBooleanOrderingPreservesDeny(t *testing.T) {
	pool := testPool(t, "CREATE TABLE flags (approved boolean); INSERT INTO flags VALUES (FALSE)")
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@table("flags", approved: "boolean") declare approved(flag: boolean);
			allow(User:alice, "read", Document:a);
			deny(User:alice, "read", Document:a) if approved(flag) and flag < true;`,
	})
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := client.Authorize(t.Context(), verdict.Identity("User", "alice"), "read", doc("a"))
	if err != nil || allowed {
		t.Fatalf("Boolean comparison must preserve deny precedence, got %t, %v", allowed, err)
	}
}

func TestWildcardResourcesUseRequestedDemand(t *testing.T) {
	pool := testPool(t, `CREATE TABLE viewers (id text);
		CREATE TABLE exempt (id text);
		INSERT INTO viewers VALUES ('alice');
		INSERT INTO exempt VALUES ('exempt');`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@table("viewers", id: "text") declare viewer(actor: User);
			@table("exempt", id: "text") declare exempt(resource: Document);
			allow(actor, "read", resource) if viewer(actor);
			deny(actor, "read", resource) if viewer(actor) and not exempt(resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	exempt, blocked := doc("exempt"), doc("blocked")
	t.Run("deny binds the requested resource", func(t *testing.T) {
		allowed, err := client.Authorize(t.Context(), actor, "read", blocked)
		if err != nil || allowed {
			t.Fatalf("another resource's exemption must not grant access, got %t, %v", allowed, err)
		}
	})
	t.Run("filter binds finite candidates", func(t *testing.T) {
		actual, err := verdict.Filter(t.Context(), client, actor, "read", []verdict.GroundTerm{blocked, exempt, exempt})
		if err != nil || !slices.Equal(actual, []verdict.GroundTerm{exempt, exempt}) {
			t.Fatalf("filter returned %+v, %v", actual, err)
		}
	})
}

func TestComposedTextUsesExactIdentityEquality(t *testing.T) {
	pool := testPool(t, `CREATE COLLATION case_insensitive (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
		CREATE TABLE candidates (id text COLLATE case_insensitive);
		INSERT INTO candidates VALUES ('leaf'), ('LEAF');`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@context declare selected(resource: Document);
			allow(User:alice, "read", resource) if selected(resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	column, err := verdict.Column("c.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := client.SQL().IsAuthorized(verdict.Identity("User", "alice"), "read", column, verdict.SQLOptions{
		PhysicalType: "text",
		ContextFacts: []verdict.Fact{{Name: "selected", Terms: []verdict.GroundTerm{doc("leaf")}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(t.Context(), "SELECT c.id FROM candidates AS c WHERE "+fragment.SQL, fragment.Parameters...)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(got, []string{"leaf"}) {
		t.Fatalf("case-insensitive outer column changed authorization: %v, %v", got, err)
	}
}

func TestComposedCTENamesDoNotCaptureMappedTables(t *testing.T) {
	pool := testPool(t, `CREATE TABLE verdict_outer (value text);
		INSERT INTO verdict_outer VALUES ('leaf');
		CREATE TABLE candidates (value text);
		INSERT INTO candidates VALUES ('leaf'), ('missing');`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@table("verdict_outer", value: "text") declare visible(resource: Document);
			allow(User:alice, "read", resource) if visible(resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	column, err := verdict.Column("c.value", "Document")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := client.SQL().IsAuthorized(verdict.Identity("User", "alice"), "read", column, verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(t.Context(), "SELECT c.value FROM candidates AS c WHERE "+fragment.SQL, fragment.Parameters...)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(got, []string{"leaf"}) {
		t.Fatalf("CTE captured the mapped relation: %v, %v", got, err)
	}
}
func TestFilterKeepsMappedTableSeparateFromCandidateCTE(t *testing.T) {
	pool := testPool(t, `CREATE TABLE filter_candidates (value text);
		INSERT INTO filter_candidates VALUES ('allowed');`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@table("filter_candidates", value: "text") declare permitted(resource: Document);
			allow(User:alice, "read", resource) if permitted(resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	allowed := doc("allowed")
	got, err := verdict.Filter(t.Context(), client, verdict.Identity("User", "alice"), "read", []verdict.GroundTerm{doc("missing"), allowed})
	if err != nil || !slices.Equal(got, []verdict.GroundTerm{allowed}) {
		t.Fatalf("candidate CTE captured a mapped table: %v, %v", got, err)
	}
}

func TestBoundMappedUUIDPreservesExactIdentity(t *testing.T) {
	const id = "a1234567-1234-1234-1234-123456789abc"
	pool := testPool(t, "CREATE TABLE resources (id uuid); INSERT INTO resources VALUES ('"+id+"');")
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{
		Backend: backend,
		Program: `
			@database("postgres")
			declare $input: Document;
			@table("resources", id: "uuid") declare resource(id: Document);
			matches(true) if resource($input);
			differs(true) if resource(id) and id != $input;
			matches_or_differs(true) if matches(true) or differs(true);
		`,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, item := range []struct {
		id    string
		found bool
	}{
		{id, true},
		{"A1234567-1234-1234-1234-123456789ABC", false},
		{"malformed-uuid", false},
		{id, true},
	} {
		got, err := client.Check(t.Context(), verdict.Query{Name: "resource", Terms: []verdict.Term{doc(item.id)}})
		if err != nil || got != item.found {
			t.Fatalf("resource %q: got %t, %v; want %t", item.id, got, err, item.found)
		}
	}
	t.Run("a shared runtime slot also used for inequality", func(t *testing.T) {
		for _, input := range []string{id, strings.ToUpper(id), "malformed-uuid"} {
			opts := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"input": doc(input)})
			differs, err := client.Check(t.Context(), verdict.Query{Name: "differs", Terms: []verdict.Term{verdict.Bool(true)}}, opts)
			if err != nil || differs != (input != id) {
				t.Fatalf("differs for %q = %t, %v", input, differs, err)
			}
			matchesOrDiffers, err := client.Check(t.Context(), verdict.Query{Name: "matches_or_differs", Terms: []verdict.Term{verdict.Bool(true)}}, opts)
			if err != nil || !matchesOrDiffers {
				t.Fatalf("matches_or_differs for %q = %t, %v", input, matchesOrDiffers, err)
			}
		}
	})
}

func TestFilterQualifiesMappedValueInCandidateProbe(t *testing.T) {
	const id = "a1234567-1234-1234-1234-123456789abc"
	pool := testPool(t, `
		CREATE TABLE grants (actor_id text, value uuid);
		INSERT INTO grants VALUES ('alice', '`+id+`');
		CREATE TABLE external_grants (actor_id text, value text);
		INSERT INTO external_grants VALUES ('alice', 'external-id');`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@table("grants", actor_id: "text", value: "uuid") declare grant(actor: User, resource: Document);
			@table("external_grants", actor_id: "text", value: "text") declare external_grant(actor: User, resource: Document);
			allow(actor, "read", resource) if grant(actor, resource);
			allow(actor, "mixed", resource) if grant(actor, resource);
			allow(actor, "mixed", resource) if external_grant(actor, resource);
			allow(actor, "different", resource) if external_grant(actor, resource) and grant(actor, known) and resource != known;`,
	})
	if err != nil {
		t.Fatal(err)
	}

	allowed, external, uppercase := doc(id), doc("external-id"), doc(strings.ToUpper(id))
	actor := verdict.Identity("User", "alice")
	for _, tc := range []struct {
		action string
		want   []verdict.GroundTerm
	}{
		{"read", []verdict.GroundTerm{allowed}},
		{"mixed", []verdict.GroundTerm{allowed, external}},
		{"different", []verdict.GroundTerm{external}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			got, err := verdict.Filter(t.Context(), client, actor, tc.action, []verdict.GroundTerm{allowed, external, uppercase})
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("Filter returned %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestSpecializedAuthorization(t *testing.T) {
	pool := testPool(t, `CREATE TABLE roles (actor text, role text, folder uuid, org uuid, distance integer, depth bigint);
		INSERT INTO roles VALUES
		('alice','viewer','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002',1,2),
		('bob','editor','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002',1,2),
		('eve','editor','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002',1,1),
		('sam','member','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002',1,2);
		CREATE TABLE suspended (actor text);`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	newClient := func(program string) *verdict.AuthorizationClient {
		t.Helper()
		client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `@database("postgres")` + "\n" + program})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	client := newClient(`
		declare $org_id: Organization;
		declare $team_role: string;
		@table("roles", actor: "text", role: "text", folder: "uuid")
		declare role_row(actor: User, role: string, folder: Folder);
		@table("roles", actor: "text", org: "uuid", distance: "integer")
		declare role_scope(actor: User, org: Organization, distance: int);
		@table("roles", actor: "text", depth: "bigint")
		declare role_depth(actor: User, depth: int);
		@table("suspended", actor: "text") declare suspended(actor: User);
		role_grants("viewer", "view");
		role_grants("editor", "view");
		role_grants("editor", "edit");
		staff_role("member");
		staff_role("admin");
		has_role(u, r, f) if role_row(u, r, f) and role_scope(u, $org_id, distance) and role_depth(u, depth) and distance < depth;
		has_permission(u, a, f) if has_role(u, r, f) and role_grants(r, a);
		has_permission(u, "view", f) if has_role(u, "folder_viewer", f);
		has_permission(u, "edit", f) if has_role(u, r, f) and staff_role(r);
		allow(u, a, f) if has_permission(u, a, f);
		allow(u, "view", Team:one) if has_role(u, $team_role, _);
		deny(u: User, _, _) if suspended(u);`)
	folder := verdict.Identity("Folder", "00000000-0000-0000-0000-000000000001")
	runtime := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"org_id": verdict.Identity("Organization", "00000000-0000-0000-0000-000000000002")})
	check := func(user, action string, want bool) {
		t.Helper()
		allowed, err := client.Authorize(t.Context(), verdict.Identity("User", user), action, folder, runtime)
		if err != nil || allowed != want {
			t.Errorf("%s %s: got %t, %v, want %t", user, action, allowed, err, want)
		}
	}
	check("alice", "view", true)
	check("alice", "edit", false)
	check("bob", "edit", true)
	check("eve", "edit", false)
	check("sam", "edit", true)
	if _, err := pool.Exec(t.Context(), "INSERT INTO suspended VALUES ('bob')"); err != nil {
		t.Fatal(err)
	}
	check("bob", "edit", false)
	for _, tc := range []struct {
		actor string
		want  int
	}{{"alice", 1}, {"bob", 0}} {
		result, err := client.Enumerate(t.Context(), verdict.Identity("User", tc.actor), "view", verdict.Typed("Folder"), runtime)
		if err != nil || len(result.Values) != tc.want {
			t.Errorf("enumerate %s: %+v, %v", tc.actor, result, err)
		}
	}
	check("alice", "view", true)
	var invalid *verdict.EngineError
	_, err = client.Authorize(t.Context(), verdict.Identity("User", "alice"), "view", verdict.Identity("Team", "one"), runtime)
	if !errors.As(err, &invalid) || invalid.Code != "missing-runtime-bindings" {
		t.Fatalf("missing team role: %v", err)
	}

	static := newClient(`
		@table("suspended", actor: "text") declare suspended(actor: User);
		allow(User:bob, "view", Document:one);
		deny(u: User, _, _) if suspended(u);`)
	if allowed, err := static.Authorize(t.Context(), verdict.Identity("User", "bob"), "view", doc("one")); err != nil || allowed {
		t.Fatalf("suspended user with static grant: %t, %v", allowed, err)
	}

	mixed := newClient(`
		@context declare operand(int);
		operand(1);
		operand(User:bob);
		allow(User:alice, "view", Document:one);
		allow(User:bob, "edit", Document:one) if operand(x) and x < 2;`)
	_, err = mixed.Authorize(t.Context(), verdict.Identity("User", "alice"), "view", doc("one"))
	if !errors.As(err, &invalid) || invalid.Code != "invalid-identity-operand" {
		t.Fatalf("identity ordering: %v", err)
	}
}
