package pgx_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
)

type executionNode struct {
	Node     string  `json:"Node Type"`
	Relation string  `json:"Relation Name"`
	Parent   string  `json:"Parent Relationship"`
	Loops    int     `json:"Actual Loops"`
	Rows     float64 `json:"Actual Rows"`
	Hits     int     `json:"Shared Hit Blocks"`
	Plans    []executionNode
}

func executionPlan(t *testing.T, pool *pgxpool.Pool, sql string, args []any) []executionNode {
	t.Helper()
	var result []struct{ Plan executionNode }
	if err := pool.QueryRow(t.Context(), "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...).Scan(&result); err != nil {
		t.Fatal(err, sql)
	}
	nodes := []executionNode{result[0].Plan}
	for i := 0; i < len(nodes); i++ {
		nodes = append(nodes, nodes[i].Plans...)
		nodes[i].Plans = nil
	}
	return nodes
}

func analyzeWalk(t *testing.T, pool *pgxpool.Pool, sql string, args []any, maxHits, maxRows int) {
	t.Helper()
	nodes := executionPlan(t, pool, sql, args)
	var walks []executionNode
	for _, n := range nodes {
		if n.Node == "Recursive Union" {
			walks = append(walks, n)
			if n.Loops != 1 || n.Rows > float64(maxRows) {
				t.Errorf("unexpected walk %+v", n)
			}
		}
		if maxHits > 0 && n.Relation == "folders" && n.Node == "Seq Scan" && n.Loops > 0 {
			t.Errorf("full hierarchy scan %+v", n)
		}
	}
	t.Logf("shared hits %d, walks %+v", nodes[0].Hits, walks)
	if len(walks) == 0 || maxHits > 0 && nodes[0].Hits > maxHits {
		t.Errorf("unexpected plan cost")
	}
	if t.Failed() {
		t.Fatal(sql)
	}
}

const hierarchyProgram = `@database("postgres")
	declare $org_id: Organization;
	@table("folders", id:"uuid", parent:"uuid") @where(deleted_at == null)
	declare parent(child: Folder, folder: Folder);
	@table("shares", actor:"uuid", folder:"uuid", role:"text") @where(deleted_at == null)
	declare share(user: User, folder: Folder, role: string);
	@table("group_shares", team:"uuid", folder:"uuid", role:"text")
	declare team_share(team: Team, folder: Folder, role: string);
	@table("shares", folder:"uuid", org:"uuid") @where(deleted_at == null) declare share_org(Folder, Organization);
	@table("group_shares", folder:"uuid", org:"uuid") declare team_org(Folder, Organization);
	@table("members", actor:"uuid", team:"uuid") declare member(user: User, team: Team);
	@table("suspended", actor:"uuid") declare is_suspended(user: User);
	@table("blocked", actor:"uuid", folder:"uuid") declare blocked(user: User, folder: Folder);
	role_grants("editor","can_edit");
	role_grants("editor","can_view");
	role_grants("viewer","can_view");
	granted(u,f,a) if share(u,f,r) and share_org(f,$org_id) and role_grants(r,a);
	granted(u,f,a) if member(u,t) and team_share(t,f,r) and team_org(f,$org_id) and role_grants(r,a);
	allow(u,"can_view",f) if share(u,f,"folder_viewer") and share_org(f,$org_id);
	deny(u: User,_,_) if is_suspended(u);
	deny(u,_,f) if blocked(u,f);
`

func TestRecursiveAuthorizationPlans(t *testing.T) {
	pool := testPool(t, `
		CREATE FUNCTION key(i int) RETURNS uuid LANGUAGE sql IMMUTABLE AS 'SELECT lpad(i::text,32,''0'')::uuid';
		CREATE TABLE folders(id uuid PRIMARY KEY,parent uuid,deleted_at timestamp);
		CREATE INDEX ON folders(parent);
		INSERT INTO folders SELECT key(i),key(NULLIF(i/10,0)),CASE WHEN i=12 THEN now() END FROM generate_series(1,8000) i;
		CREATE TABLE shares(actor uuid,folder uuid,role text,org uuid,deleted_at timestamp);
		INSERT INTO shares VALUES (key(1),key(123),'editor',key(7),NULL),(key(1),key(2),'folder_viewer',key(7),NULL),
			(key(1),key(3),'editor',key(8),NULL),(key(1),key(4),'editor',key(7),now()),(key(3),key(1),'editor',key(7),NULL);
		CREATE TABLE group_shares(team uuid,folder uuid,role text,org uuid);
		INSERT INTO group_shares VALUES(key(5),key(1),'viewer',key(7));
		CREATE TABLE members(actor uuid,team uuid);
		INSERT INTO members VALUES(key(1),key(5)),(key(2),key(5));
		CREATE TABLE suspended(actor uuid);
		INSERT INTO suspended VALUES(key(2));
		CREATE TABLE blocked(actor uuid,folder uuid);
		INSERT INTO blocked VALUES(key(1),key(111));
		ANALYZE folders; ANALYZE shares; ANALYZE group_shares; ANALYZE members; ANALYZE suspended; ANALYZE blocked;`)
	ctx := t.Context()
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	key := func(i int) string { return fmt.Sprintf("00000000-0000-0000-0000-%012d", i) }
	folder := func(i int) verdict.GroundTerm { return verdict.Identity("Folder", key(i)) }
	user := func(i int) verdict.GroundTerm { return verdict.Identity("User", key(i)) }
	runtime := map[string]verdict.GroundTerm{"org_id": verdict.Identity("Organization", key(7))}
	opts := verdict.WithRuntimeBindings(runtime)
	col, err := verdict.Column("f.id", "Folder")
	if err != nil {
		t.Fatal(err)
	}
	for name, rules := range map[string]string{
		"ancestor": `
			ancestor(c,p) if parent(c,p);
			ancestor(c,r) if parent(c,p) and ancestor(p,r);
			permission(u,a,f) if granted(u,f,a);
			permission(u,a,f) if ancestor(f,p) and granted(u,p,a);
			allow(u,a,f) if permission(u,a,f);`,
		"within": `
			@table("folders", id:"uuid") @where(deleted_at == null) declare folder(id: Folder);
			is_within(f,f) if folder(f);
			is_within(c,r) if parent(c,p) and is_within(p,r);
			allow(u,a,f) if granted(u,r,a) and is_within(f,r);`,
		"access": `
			viewable(u,f) if granted(u,f,"can_view");
			viewable(u,c) if viewable(u,p) and parent(c,p);
			editable(u,f) if granted(u,f,"can_edit");
			editable(u,c) if editable(u,p) and parent(c,p);
			allow(u,"can_view",f) if viewable(u,f);
			allow(u,"can_edit",f) if editable(u,f);`,
	} {
		t.Run(name, func(t *testing.T) {
			client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: hierarchyProgram + rules})
			if err != nil {
				t.Fatal(err)
			}
			record := &recordingAdapter{Adapter: backend.Adapter()}
			for _, action := range []string{"can_view", "can_edit"} {
				var want, candidates, filtered []verdict.GroundTerm
				for i := 1; i <= 8000; i++ {
					s := fmt.Sprint(i)
					allowed := strings.HasPrefix(s, "123") || action == "can_view" && (i == 2 || strings.HasPrefix(s, "1") && !strings.HasPrefix(s, "12") && i != 111)
					if allowed {
						want = append(want, folder(i))
					}
					if i >= 100 && i < 155 {
						candidates = append(candidates, folder(i))
						if allowed {
							filtered = append(filtered, folder(i))
						}
					}
				}
				for _, i := range []int{2, 20, 3, 4, 12, 111, 1110, 1220, 1230} {
					ok, err := client.Authorize(ctx, user(1), action, folder(i), opts, verdict.WithAdapter(record))
					if err != nil || ok != slices.Contains(want, folder(i)) {
						t.Fatalf("%s %d: %v %v\n%s", action, i, ok, err, record.sql)
					}
					if i == 1230 {
						analyzeWalk(t, pool, record.sql, record.args, 100, 4)
					}
				}
				got, err := verdict.Filter(ctx, client, user(1), action, candidates, verdict.WithFilterOptions[verdict.GroundTerm](opts, verdict.WithAdapter(record)))
				if err != nil || !slices.Equal(got, filtered) {
					t.Fatalf("filter %s: %v %v", action, got, err)
				}
				analyzeWalk(t, pool, record.sql, record.args, 950, len(candidates)*3)
				mixed := []verdict.GroundTerm{verdict.Identity("Folder", strings.ReplaceAll(key(123), "-", "")), folder(123), verdict.Identity("Folder", "invalid")}
				got, err = verdict.Filter(ctx, client, user(1), action, mixed, verdict.WithFilterOptions[verdict.GroundTerm](opts))
				if err != nil || !slices.Equal(got, []verdict.GroundTerm{folder(123)}) {
					t.Fatalf("noncanonical UUIDs: %v %v", got, err)
				}
				checkEnum := func(actor, resource verdict.EnumArg, expected []verdict.GroundTerm) {
					t.Helper()
					res, err := client.Enumerate(ctx, actor, action, resource, opts, verdict.WithAdapter(record))
					if err != nil {
						t.Fatal(err, record.sql)
					}
					slices.SortFunc(res.Values, func(a, b verdict.GroundTerm) int { return strings.Compare(a.Text(), b.Text()) })
					if !slices.Equal(res.Values, expected) {
						t.Fatalf("%s enumeration got %d, want %d", action, len(res.Values), len(expected))
					}
					analyzeWalk(t, pool, record.sql, record.args, 0, max(4, len(expected)*2))
					frag, err := client.SQL().AuthorizedIDs(actor, action, resource, verdict.SQLOptions{RuntimeBindings: runtime})
					if err != nil {
						t.Fatal(err)
					}
					checkUUIDs(t, pool, "SELECT value::text FROM ("+frag.SQL+") q ORDER BY 1", frag.Parameters, expected)
				}
				checkEnum(user(1), verdict.Typed("Folder"), want)
				actors := []verdict.GroundTerm{user(3)}
				if action == "can_view" {
					actors = []verdict.GroundTerm{user(1), user(3)}
				}
				checkEnum(verdict.Typed("User"), folder(110), actors)
				for _, direction := range []verdict.TraversalDirection{verdict.TraversalAuto, verdict.TraversalFromResource, verdict.TraversalFromActor} {
					for _, u := range []int{1, 2} {
						frag, err := client.SQL().IsAuthorized(user(u), action, col, verdict.SQLOptions{RuntimeBindings: runtime, Traversal: direction})
						if err != nil {
							t.Fatal(err)
						}
						sql := "SELECT f.id::text FROM folders f WHERE " + frag.SQL + " ORDER BY 1"
						expected := want
						if u == 2 {
							expected = nil
						}
						checkUUIDs(t, pool, sql, frag.Parameters, expected)
						if direction == verdict.TraversalAuto && u == 1 {
							nodes := executionPlan(t, pool, "SELECT f.id FROM folders f WHERE "+frag.SQL+" LIMIT 50", frag.Parameters)
							if !slices.ContainsFunc(nodes, func(n executionNode) bool { return n.Relation == "suspended" && n.Parent == "InitPlan" && n.Loops == 1 }) ||
								!slices.ContainsFunc(nodes, func(n executionNode) bool { return n.Node == "Recursive Union" && n.Loops > 1 && n.Rows <= 4 }) {
								t.Fatalf("expected one suspension check and short correlated walks: %+v", nodes)
							}
						}
						if direction == verdict.TraversalFromActor && u == 1 {
							analyzeWalk(t, pool, sql, frag.Parameters, 0, len(want)*2)
						}
					}
				}
			}
		})
	}
}

func checkUUIDs(t *testing.T, pool *pgxpool.Pool, sql string, args []any, want []verdict.GroundTerm) {
	t.Helper()
	rows, err := pool.Query(t.Context(), sql, args...)
	if err != nil {
		t.Fatal(err, sql)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.EqualFunc(got, want, func(id string, v verdict.GroundTerm) bool { return id == v.Text() }) {
		t.Fatalf("got %d, want %d: %v\n%s", len(got), len(want), err, sql)
	}
}

func TestRecursiveGroupGrants(t *testing.T) {
	pool := testPool(t, `
		CREATE TABLE members(actor text, team bigint);
		INSERT INTO members SELECT i::text,i FROM generate_series(1,3000) i;
		CREATE TABLE teams(child bigint, parent bigint);
		INSERT INTO teams VALUES (1,10),(10,1),(2,20);
		CREATE TABLE shares(team bigint, folder integer);
		INSERT INTO shares VALUES (10,100),(20,200);
		CREATE TABLE folders(id integer PRIMARY KEY,parent integer);
		INSERT INTO folders VALUES (100,NULL),(101,100),(200,NULL),(201,200);`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `@database("postgres")
		@table("members", actor:"text", team:"bigint") declare member(user: User, team: int);
		@table("teams", child:"bigint", parent:"bigint") declare nested(child: int,parent: int);
		@table("shares", team:"bigint", folder:"integer") declare share(team: int, folder: int);
		@table("folders", id:"integer") declare folder(id: int);
		@table("folders", id:"integer", parent:"integer") declare parent(child: int, parent: int);
		member_of(u,g) if member(u,g);
		member_of(u: User,g: int) if member_of(u,c) and nested(c,g);
		is_within(f,f) if folder(f);
		is_within(c: int,r: int) if parent(c,p) and is_within(p,r);
		allow(u,"read",f) if is_within(f,r) and share(g,r) and member_of(u,g);`})
	if err != nil {
		t.Fatal(err)
	}
	record := &recordingAdapter{Adapter: backend.Adapter()}
	for _, u := range []int{1, 2} {
		actor := verdict.Identity("User", fmt.Sprint(u))
		want := []verdict.GroundTerm{verdict.Int(int64(u * 100)), verdict.Int(int64(u*100 + 1))}
		res, err := client.Enumerate(t.Context(), actor, "read", verdict.Typed("int"), verdict.WithAdapter(record))
		if err != nil {
			t.Fatal(err, record.sql)
		}
		slices.SortFunc(res.Values, func(a, b verdict.GroundTerm) int { return strings.Compare(a.Text(), b.Text()) })
		if !slices.Equal(res.Values, want) {
			t.Fatal(res.Values)
		}
		analyzeWalk(t, pool, record.sql, record.args, 0, 2)
		for _, extra := range []int64{300, 1 << 40} {
			got, err := verdict.Filter(t.Context(), client, actor, "read", []verdict.GroundTerm{verdict.Int(100), verdict.Int(101), verdict.Int(200), verdict.Int(201), verdict.Int(extra)})
			if err != nil || !slices.Equal(got, want) {
				t.Fatal(got, err)
			}
		}
	}
}
