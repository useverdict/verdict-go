package pgx_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
)

type planNode struct {
	Node   string `json:"Node Type"`
	Cond   string `json:"Index Cond"`
	Index  string `json:"Index Name"`
	Join   string `json:"Join Type"`
	Unique bool   `json:"Inner Unique"`
	Parent string `json:"Parent Relationship"`
	Plans  []planNode
}

func explain(t *testing.T, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, sql string, args ...any) []planNode {
	t.Helper()
	var plans []struct{ Plan planNode }
	if err := db.QueryRow(t.Context(), "EXPLAIN (FORMAT JSON) "+sql, args...).Scan(&plans); err != nil {
		t.Fatal(err, sql)
	}
	nodes := []planNode{plans[0].Plan}
	for i := 0; i < len(nodes); i++ {
		nodes = append(nodes, nodes[i].Plans...)
		nodes[i].Plans = nil
	}
	return nodes
}

type recordingAdapter struct {
	verdict.Adapter
	sql  string
	args []any
}

func (a *recordingAdapter) Query(ctx context.Context, sql string, args ...any) (verdict.Rows, error) {
	a.sql, a.args = sql, slices.Clone(args)
	return a.Adapter.Query(ctx, sql, args...)
}

func TestEnumerateUsesUserIndexUnderRLS(t *testing.T) {
	ctx := t.Context()
	pool := testPool(t, `CREATE TABLE users(id uuid PRIMARY KEY, org_id text);
		CREATE TABLE shares(user_id uuid, folder text, role text);
		INSERT INTO users SELECT md5(i::text)::uuid, 'one' FROM generate_series(1,2000) i;
		INSERT INTO shares SELECT md5(i::text)::uuid,'root','reader' FROM generate_series(1,5) i;
		ALTER TABLE users ENABLE ROW LEVEL SECURITY;
		CREATE POLICY organization ON users USING (org_id = current_setting('app.org_id',true));
		ANALYZE users; ANALYZE shares;`)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	backend, err := adapter.NewBackend(adapter.Config{Tx: tx, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	poolBackend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	const program = `@database("postgres")
		@table("users", id:"uuid") declare active(user: User);
		@table("shares", user_id:"uuid", folder:"text", role:"text") declare share(user: User, folder: Folder, role: string);
		eligible_target(u,f) if share(u,f,_) and active(u);`
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: poolBackend, Program: program + `
		allow(u,"read",f) if eligible_target(u,f);`})
	if err != nil {
		t.Fatal(err)
	}
	folder := verdict.Identity("Folder", "root")
	fragment, err := client.SQL().AuthorizedIDs(verdict.Typed("User"), "read", folder, verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	role := "reader_" + randomSuffix(t)
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	_, err = tx.Exec(ctx, fmt.Sprintf(`CREATE ROLE %[1]s NOSUPERUSER NOBYPASSRLS;
		GRANT USAGE ON SCHEMA %[2]s TO %[1]s;
		GRANT SELECT ON users, shares TO %[1]s;
		SET LOCAL ROLE %[1]s; SET LOCAL app.org_id='one';`, role, schema))
	if err != nil {
		t.Fatal(err)
	}
	record := &recordingAdapter{Adapter: backend.Adapter()}
	result, err := client.Enumerate(ctx, verdict.Typed("User"), "read", folder, verdict.WithAdapter(record))
	if err != nil || len(result.Values) != 5 {
		t.Fatalf("enumeration: %v, %v", result, err)
	}
	for _, stmt := range []struct {
		sql  string
		args []any
	}{{record.sql, record.args}, {fragment.SQL, fragment.Parameters}} {
		nodes := explain(t, tx, stmt.sql, stmt.args...)
		if !slices.ContainsFunc(nodes, func(n planNode) bool {
			return n.Index == "users_pkey" && n.Cond != "" && (n.Node == "Index Scan" || n.Node == "Index Only Scan")
		}) {
			t.Errorf("missing primary key lookup: %+v\n%s", nodes, stmt.sql)
		}
	}

	if _, err := tx.Exec(ctx, `RESET ROLE; INSERT INTO shares SELECT * FROM shares;
		INSERT INTO shares VALUES(md5('1')::uuid,'root','editor')`); err != nil {
		t.Fatal(err)
	}
	general, err := verdict.NewGeneralClient(verdict.Config{Backend: backend, Program: program})
	if err != nil {
		t.Fatal(err)
	}
	q := verdict.Query{Name: "eligible_target", Terms: []verdict.Term{verdict.Var("user"), folder}}
	rows, err := general.Query(ctx, q)
	if err != nil || len(rows.Bindings) != 6 {
		t.Fatalf("expected one derivation per distinct share: %+v, %v", rows, err)
	}
	limited, err := general.Query(ctx, q, verdict.WithLimit(10))
	if err != nil || len(limited.Bindings) != 5 {
		t.Fatalf("expected distinct users: %+v, %v", limited, err)
	}
}

func TestExistsPullsUpFolderGrants(t *testing.T) {
	ctx := t.Context()
	pool := testPool(t, `CREATE TABLE candidates(id uuid);
		CREATE TABLE folder_lineage(descendant_id uuid, ancestor_id uuid);
		CREATE TABLE shares(folder uuid, team text, org text, deleted_at timestamp);
		CREATE TABLE memberships(actor text, team text, role text);
		CREATE TABLE suspended(actor text);
		INSERT INTO candidates SELECT lpad(i::text,32,'0')::uuid FROM generate_series(1,2000) i;
		INSERT INTO folder_lineage SELECT id,id FROM candidates;
		INSERT INTO folder_lineage VALUES
			(lpad('2',32,'0')::uuid,lpad('1',32,'0')::uuid),
			(lpad('2',32,'0')::uuid,lpad('1',32,'0')::uuid);
		INSERT INTO candidates VALUES(NULL);
		INSERT INTO shares VALUES
			(lpad('1',32,'0')::uuid,'team','org',NULL),
			(lpad('3',32,'0')::uuid,'team','org',now()),
			(lpad('4',32,'0')::uuid,'team','other',NULL);
		INSERT INTO memberships VALUES ('alice','team','viewer'),('bob','team','viewer');
		INSERT INTO suspended VALUES ('bob');
		ANALYZE candidates; ANALYZE folder_lineage; ANALYZE shares; ANALYZE memberships; ANALYZE suspended;`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `@database("postgres")
		declare $org_id: Organization;
		@table("folder_lineage",descendant_id:"uuid",ancestor_id:"uuid") declare lineage(child: Folder,parent: Folder);
		@table("shares",folder:"uuid",team:"text",org:"text") @where(deleted_at == null) declare share(folder: Folder,team: Team,org: Organization);
		@table("memberships",actor:"text",team:"text",role:"text") declare member(actor: User,team: Team,role: string);
		@table("suspended",actor:"text") declare is_suspended(actor: User);
		role_grants("viewer","read");
		access(u,a,f) if member(u,t,r) and role_grants(r,a) and share(f,t,$org_id);
		allow(u,a,f) if access(u,a,parent) and lineage(f,parent);
		deny(u: User,_,_) if is_suspended(u);`})
	if err != nil {
		t.Fatal(err)
	}
	column, err := verdict.Column("c.id", "Folder")
	if err != nil {
		t.Fatal(err)
	}
	runtime := map[string]verdict.GroundTerm{"org_id": verdict.Identity("Organization", "org")}
	var folders []verdict.GroundTerm
	for i := 1; i <= 4; i++ {
		folders = append(folders, verdict.Identity("Folder", fmt.Sprintf("00000000-0000-0000-0000-%012d", i)))
	}
	for _, user := range []string{"alice", "bob"} {
		actor := verdict.Identity("User", user)
		want := folders[:2]
		if user == "bob" {
			want = nil
		}
		got, err := verdict.Filter(ctx, client, actor, "read", folders, verdict.WithFilterOptions[verdict.GroundTerm](verdict.WithRuntimeBindings(runtime)))
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("filter %s: %v, %v", user, got, err)
		}
		for _, f := range folders {
			ok, err := client.Authorize(ctx, actor, "read", f, verdict.WithRuntimeBindings(runtime))
			if err != nil || ok != slices.Contains(want, f) {
				t.Fatalf("authorize %s %v: %t, %v", user, f, ok, err)
			}
		}
		for _, correlated := range []bool{false, true} {
			fragment, err := client.SQL().IsAuthorized(actor, "read", column, verdict.SQLOptions{RuntimeBindings: runtime, Correlated: correlated})
			if err != nil {
				t.Fatal(err)
			}
			sql := "SELECT c.id::text FROM candidates c WHERE " + fragment.SQL + " ORDER BY 1"
			rows, err := pool.Query(ctx, sql, fragment.Parameters...)
			if err != nil {
				t.Fatal(err, sql)
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || len(ids) != len(want) {
				t.Fatalf("exists %s: %v, %v", user, ids, err)
			}
			for i, id := range ids {
				if id != want[i].Text() {
					t.Fatalf("unexpected folder %s", id)
				}
			}
			if correlated {
				if strings.Contains(fragment.SQL, "WITH ") || !strings.Contains(fragment.SQL, `"descendant_id" = verdict_outer.value`) {
					t.Fatalf("expected a correlated lineage scan: %s", fragment.SQL)
				}
				continue
			}
			if strings.Contains(fragment.SQL, "WITH ") || strings.Count(fragment.SQL, "SELECT DISTINCT") != 1 {
				t.Fatalf("expected one DISTINCT in the membership query: %s", fragment.SQL)
			}
			nodes := explain(t, pool, sql, fragment.Parameters...)
			if !slices.ContainsFunc(nodes, func(n planNode) bool { return n.Join == "Semi" || n.Join == "Inner" && n.Unique }) ||
				!slices.ContainsFunc(nodes, func(n planNode) bool { return n.Parent == "InitPlan" }) ||
				slices.ContainsFunc(nodes, func(n planNode) bool { return n.Parent == "SubPlan" }) {
				t.Fatalf("expected set-oriented membership without subplans: %+v\n%s", nodes, sql)
			}
		}
	}
}

func TestExistsMatchesCanonicalUUIDsWithResourceExceptions(t *testing.T) {
	const allowed = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	const denied = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	const noncanonical = "cccccccc-cccc-cccc-cccc-cccccccccccc"
	pool := testPool(t, `CREATE TABLE candidates(id uuid);
		INSERT INTO candidates VALUES ('`+allowed+`'), ('`+denied+`'), ('`+noncanonical+`'), (NULL);`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `@database("postgres")
		@context declare visible(d: Document);
		@context declare exempt(d: Document);
		allow(User:alice,"read",d) if visible(d);
		deny(User:alice,"read",d) if not exempt(d);`})
	if err != nil {
		t.Fatal(err)
	}
	column, err := verdict.Column("c.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	var facts []verdict.Fact
	for _, id := range []string{allowed, denied, strings.ToUpper(noncanonical), "malformed"} {
		facts = append(facts, verdict.Fact{Name: "visible", Terms: []verdict.GroundTerm{doc(id)}})
		if id != denied {
			facts = append(facts, verdict.Fact{Name: "exempt", Terms: []verdict.GroundTerm{doc(id)}})
		}
	}
	frag, err := client.SQL().IsAuthorized(verdict.Identity("User", "alice"), "read", column, verdict.SQLOptions{PhysicalType: "uuid", ContextFacts: facts})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(t.Context(), "SELECT c.id::text FROM candidates c WHERE "+frag.SQL, frag.Parameters...)
	if err != nil {
		t.Fatal(err, frag.SQL)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(ids, []string{allowed}) {
		t.Fatalf("unexpected authorized documents %v, %v", ids, err)
	}
}

func TestNativeUUIDAndMembershipIndexes(t *testing.T) {
	const user = "00000000-0000-0000-0000-000000000031"
	const visible = "00000000-0000-0000-0000-000000000041"
	pool := testPool(t, `CREATE TABLE items(id uuid PRIMARY KEY);
 CREATE TABLE item_shares(user_id uuid, item_id uuid, PRIMARY KEY(user_id,item_id));
 INSERT INTO items VALUES ('`+visible+`'),('00000000-0000-0000-0000-000000000042');
 INSERT INTO item_shares VALUES ('`+user+`','`+visible+`');`)
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Authorization: true, UseSearchPath: true, Program: `@database("postgres")
 @table("item_shares", user_id:"uuid", item_id:"uuid") declare share(User,Item);
 allow(u,"read",i) if share(u,i);`})
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", user)
	statement, err := compiler.Compile(verdict.Query{Name: "authorize", Terms: []verdict.Term{actor, verdict.String("read"), verdict.Identity("Item", visible)}}, verdict.CompileCheck)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statement.SQL, "::uuid") || strings.Contains(statement.SQL, " ~ ") {
		t.Fatal(statement.SQL)
	}
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err := tx.Exec(t.Context(), "SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	var allowed bool
	if err := tx.QueryRow(t.Context(), statement.SQL, statement.Parameters...).Scan(&allowed); err != nil || !allowed {
		t.Fatalf("authorize: %v %v", allowed, err)
	}
	nodes := explain(t, tx, statement.SQL, statement.Parameters...)
	if !slices.ContainsFunc(nodes, func(n planNode) bool {
		return n.Index == "item_shares_pkey" && strings.Contains(n.Cond, "user_id") && strings.Contains(n.Cond, "item_id")
	}) {
		t.Fatalf("missing native UUID key condition: %+v", nodes)
	}
	col, err := verdict.Column("i.id", "Item")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := compiler.SQL().IsAuthorized(actor, "read", col, verdict.SQLOptions{PhysicalType: "uuid"})
	if err != nil {
		t.Fatal(err)
	}
	sql := "SELECT i.id::text FROM items i WHERE " + fragment.SQL
	rows, err := tx.Query(t.Context(), sql, fragment.Parameters...)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(ids, []string{visible}) {
		t.Fatalf("membership: %v %v", ids, err)
	}
	nodes = explain(t, tx, sql, fragment.Parameters...)
	if !slices.ContainsFunc(nodes, func(n planNode) bool { return n.Index == "item_shares_pkey" && strings.Contains(n.Cond, "user_id") }) {
		t.Fatalf("missing membership index condition: %+v", nodes)
	}
	if !slices.ContainsFunc(nodes, func(n planNode) bool { return n.Join == "Semi" || n.Join == "Inner" && n.Unique }) {
		t.Fatalf("missing semi-join membership: %+v", nodes)
	}
}

func TestAuthorizationUsesNativeTimestamptzIndex(t *testing.T) {
	pool := testPool(t, `CREATE TABLE documents(id text PRIMARY KEY);
 CREATE TABLE leases(doc_id text, expires_at timestamptz NOT NULL);
 CREATE INDEX leases_expires_at_idx ON leases(expires_at);
 INSERT INTO documents VALUES ('doc-expired'),('doc-active');
 INSERT INTO leases VALUES ('doc-expired',to_timestamp(1700000000)),('doc-active',to_timestamp(1700007200));`)
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Authorization: true, UseSearchPath: true, Program: `@database("postgres")
 @table("leases",doc_id:"text",expires_at:"timestamptz:s") declare lease(Document,int);
 allow(user:User,"read",doc:Document) if lease(doc,expires_at) and expires_at > 1700003600;`})
	if err != nil {
		t.Fatal(err)
	}
	col, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := compiler.SQL().IsAuthorized(verdict.Identity("User", "alice"), "read", col, verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToUpper(fragment.SQL), "EXTRACT(") {
		t.Fatal(fragment.SQL)
	}
	sql := "SELECT d.id FROM documents d WHERE " + fragment.SQL
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err := tx.Exec(t.Context(), "SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(t.Context(), sql, fragment.Parameters...)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(ids, []string{"doc-active"}) {
		t.Fatalf("membership: %v %v", ids, err)
	}
	nodes := explain(t, tx, sql, fragment.Parameters...)
	if !slices.ContainsFunc(nodes, func(n planNode) bool {
		return n.Index == "leases_expires_at_idx" && strings.Contains(n.Cond, "expires_at >")
	}) {
		t.Fatalf("missing native timestamp index condition: %+v", nodes)
	}
}
