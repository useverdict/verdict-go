package pgx_test

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict/sqlgen"
)

func TestRootSelfTableReviewExecution(t *testing.T) {
	pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY,parent_id text,assignee_id text,actor_id text,project_id text);
 INSERT INTO tasks VALUES ('parent',NULL,'alice','bob','parent'),('child','parent','bob','bob','parent');
 CREATE TABLE projects(id text PRIMARY KEY, assignee_id text);
 INSERT INTO projects VALUES ('parent','bob');
 CREATE TABLE projects_without_id(project_key text);
 INSERT INTO projects_without_id VALUES ('project');`)
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	tasks := pgx.Identifier{schema, "tasks"}.Sanitize()
	projects := pgx.Identifier{schema, "projects"}.Sanitize()
	projectsWithoutID := pgx.Identifier{schema, "projects_without_id"}.Sanitize()
	policy := `@database("postgres") @table("` + schema + `.tasks",id:"text",assignee_id:"text") @primary_key("id") declare assignee(Task,User);
 allow(user,"edit",task) if assignee(task,user);`
	for _, tc := range []struct{ name, query, actor, want string }{
		{"renamed key denies child assignee", `SELECT t.child_id FROM TASKS AS t(child_id,id) WHERE t.child_id='child' AND verdict.is_authorized(User($1),'edit',Task(t.id))`, "bob", ""},
		{"renamed key allows parent assignee", `SELECT t.child_id FROM TASKS t(child_id,id) WHERE t.child_id='child' AND verdict.is_authorized(User($1),'edit',Task(t.id))`, "alice", "child"},
		{"set operand outer alias", `SELECT t.id FROM PROJECTS t WHERE EXISTS(SELECT 1 WHERE verdict.is_authorized(User($1),'edit',Task(t.id)) UNION ALL SELECT 1 FROM TASKS t WHERE false)`, "bob", ""},
		{"unqualified actor", `SELECT t.id FROM TASKS t WHERE verdict.is_authorized(User(actor_id),'edit',Task(t.id))`, "", "child"},
		{"unqualified resource", `SELECT t.id FROM TASKS t WHERE verdict.is_authorized(User(t.actor_id),'edit',Task(id))`, "", "child"},
		{"both unqualified", `SELECT t.id FROM TASKS t WHERE verdict.is_authorized(User(actor_id),'edit',Task(id))`, "", "child"},
		{"nested unqualified", `SELECT t.id FROM TASKS t WHERE EXISTS(SELECT 1 FROM PROJECTS_WITHOUT_ID p WHERE verdict.is_authorized(User($1),'edit',Task(id)))`, "bob", "child"},
		{"nested unqualified correlated", `SELECT t.id FROM TASKS t WHERE EXISTS(SELECT 1 FROM PROJECTS_WITHOUT_ID p WHERE verdict.is_authorized(User($1),'edit',Task(id),correlated => true))`, "bob", "child"},
		{"nested explicit", `SELECT t.id FROM TASKS t WHERE EXISTS(SELECT 1 FROM PROJECTS_WITHOUT_ID p WHERE verdict.is_authorized(User($1),'edit',Task(t.id)))`, "bob", "child"},
		{"group lock target", `SELECT t.id FROM (TASKS t JOIN PROJECTS p ON p.id=t.project_id) WHERE verdict.is_authorized(User($1),'edit',Task(t.id)) FOR UPDATE OF t`, "bob", "child"},
		{"group lock other", `SELECT t.id FROM (TASKS t JOIN PROJECTS p ON p.id=t.project_id) WHERE verdict.is_authorized(User($1),'edit',Task(t.id)) FOR UPDATE OF p`, "bob", "child"},
		{"group lock all", `SELECT t.id FROM (TASKS t JOIN PROJECTS p ON p.id=t.project_id) WHERE verdict.is_authorized(User($1),'edit',Task(t.id)) FOR UPDATE`, "bob", "child"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := sqlgen.New(sqlgen.Config{Policy: policy, AllowWarnings: true})
			if err != nil {
				t.Fatal(err)
			}
			query := strings.NewReplacer("PROJECTS_WITHOUT_ID", projectsWithoutID, "PROJECTS", projects, "TASKS", tasks).Replace(tc.query)
			query = "-- verdict-sql: allow(self-authorizing-actor-column)\n" + query
			expanded, err := g.InlineSQL("review.sql", query)
			if err != nil {
				t.Fatal(err)
			}
			var args []any
			if tc.actor != "" {
				args = append(args, tc.actor)
			}
			rows, err := pool.Query(t.Context(), expanded, args...)
			if err != nil {
				t.Fatalf("%v\n%s", err, expanded)
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(ids, ","); got != tc.want {
				t.Fatalf("rows=%s want=%s\n%s", got, tc.want, expanded)
			}
		})
	}
}

func TestRootSelfTableCTEBodyExecution(t *testing.T) {
	pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY,assignee_id text);
 CREATE TABLE task_rows(id text,assignee_id text);
 INSERT INTO task_rows VALUES ('shared','alice'),('shared','bob');`)
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	taskRows := pgx.Identifier{schema, "task_rows"}.Sanitize()
	for _, body := range []string{`TABLE ` + taskRows, `(SELECT * FROM ` + taskRows + `)`, `VALUES ('shared'::text,'alice'::text),('shared'::text,'bob'::text)`} {
		t.Run(body, func(t *testing.T) {
			policy := `@database("postgres") @table("tasks",id:"text",assignee_id:"text") @primary_key("id") declare assignee(Task,User);
    allow(user,"edit",task) if assignee(task,user);`
			g, err := sqlgen.New(sqlgen.Config{Policy: policy, UseSearchPath: true})
			if err != nil {
				t.Fatal(err)
			}
			query, err := g.InlineSQL("cte.sql", `WITH tasks(id,assignee_id) AS (`+body+`) SELECT t.id FROM tasks t WHERE verdict.is_authorized(User($1),'edit',Task(t.id))`)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := pool.Query(t.Context(), query, "bob")
			if err != nil {
				t.Fatalf("%v\n%s", err, query)
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			if len(ids) != 2 {
				t.Fatalf("CTE rows with a shared ID must keep membership semantics: rows=%v\n%s", ids, query)
			}
		})
	}
}

func TestRootSelfTableCTELockBoundary(t *testing.T) {
	pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY,assignee_id text); INSERT INTO tasks VALUES ('task','bob');`)
	for _, innerLock := range []bool{false, true} {
		t.Run(map[bool]string{false: "outer lock", true: "inner lock"}[innerLock], func(t *testing.T) {
			inner, outer := "", " FOR UPDATE"
			if innerLock {
				inner = " FOR UPDATE"
				outer = ""
			}
			g, err := sqlgen.New(sqlgen.Config{Policy: `@database("postgres") @table("tasks",id:"text",assignee_id:"text") declare assignee(Task,User); allow(user,"edit",task) if assignee(task,user);`, UseSearchPath: true, AllowWarnings: true})
			if err != nil {
				t.Fatal(err)
			}
			query, err := g.InlineSQL("cte-lock.sql", `WITH rows AS (SELECT * FROM tasks`+inner+`) SELECT t.id FROM rows t WHERE verdict.is_authorized(User($1),'edit',Task(t.id))`+outer)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(t.Context())
			rows, err := tx.Query(t.Context(), query, "bob")
			if err != nil {
				t.Fatal(err)
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			if len(ids) != 1 {
				t.Fatal(ids)
			}
			var locked bool
			if err := tx.QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND relation='tasks'::regclass AND mode='RowShareLock')`).Scan(&locked); err != nil {
				t.Fatal(err)
			}
			if locked != innerLock {
				t.Fatalf("row-locking relation lock=%t want=%t", locked, innerLock)
			}
		})
	}
}
