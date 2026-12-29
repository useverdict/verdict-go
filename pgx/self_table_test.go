package pgx_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
	"useverdict.dev/go/verdict/sqlgen"
)

// TestRootSelfTableEvalPlanQual waits for a database-observed lock dependency
// before revoking access. Both the old scan and the outer-tuple binding must
// initially authorize Bob, so a zero result cannot pass by skipping the race.
func TestRootSelfTableEvalPlanQual(t *testing.T) {
	for _, operation := range []string{"select", "update"} {
		for _, correlated := range []bool{false, true} {
			for _, annotated := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/correlated=%t/primary_key=%t", operation, correlated, annotated), func(t *testing.T) {
					pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY, assignee_id text NOT NULL, title text NOT NULL);
      INSERT INTO tasks VALUES ('t1','bob','initial');`)
					ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
					defer cancel()
					annotation := ""
					if annotated {
						annotation = `@primary_key("id")`
					}
					generator, err := sqlgen.New(sqlgen.Config{Policy: `@database("postgres")
      @table("tasks", id:"text", assignee_id:"text") ` + annotation + ` declare assignee(Task, User);
      allow(user,"edit",task) if assignee(task,user);`, UseSearchPath: true, AllowWarnings: true})
					if err != nil {
						t.Fatal(err)
					}
					option := ""
					if correlated {
						option = ", correlated => true"
					}
					guard := `verdict.is_authorized(User($1),'edit',Task(t.id)` + option + `)`
					query := `SELECT t.id FROM tasks t WHERE t.id='t1' AND ` + guard + ` FOR NO KEY UPDATE`
					if operation == "update" {
						query = `UPDATE tasks t SET title='updated' WHERE t.id='t1' AND ` + guard + ` RETURNING t.id`
					}
					expanded, err := generator.InlineSQL("locking.sql", query)
					if err != nil {
						t.Fatal(err)
					}
					checkLockedTask(t, ctx, pool, "tasks", expanded, []any{"bob"}, annotated)
				})
			}
		}
	}
}

func TestDynamicRootTableEvalPlanQual(t *testing.T) {
	for _, operation := range []string{"select", "update"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			name := "tasks_" + randomSuffix(t)
			table := "public." + name
			pool := testPool(t, `CREATE TABLE `+table+`(id text PRIMARY KEY, assignee_id text NOT NULL, title text NOT NULL)`)
			t.Cleanup(func() {
				if _, err := pool.Exec(context.Background(), `DROP TABLE `+table); err != nil {
					t.Error(err)
				}
			})
			backend, err := adapter.NewBackend(adapter.Config{Pool: pool})
			if err != nil {
				t.Fatal(err)
			}
			client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `@database("postgres")
 @table("` + name + `", id:"text", assignee_id:"text") @primary_key("id") declare assignee(Task, User);
 allow(user,"edit",task) if assignee(task,user);`})
			if err != nil {
				t.Fatal(err)
			}
			col, err := verdict.Column("t.id", "Task")
			if err != nil {
				t.Fatal(err)
			}
			for _, elided := range []bool{false, true} {
				t.Run(fmt.Sprintf("with_table=%t", elided), func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
					defer cancel()
					if _, err := pool.Exec(ctx, `INSERT INTO `+table+` VALUES ('t1','bob','initial') ON CONFLICT (id) DO UPDATE SET assignee_id='bob', title='initial'`); err != nil {
						t.Fatal(err)
					}
					resource := col
					if elided {
						resource = col.WithTable(table)
					}
					guard, err := client.SQL().IsAuthorized(verdict.Identity("User", "bob"), "edit", resource, verdict.SQLOptions{})
					if err != nil {
						t.Fatal(err)
					}
					query := `SELECT t.id FROM ` + table + ` t WHERE t.id='t1' AND ` + guard.SQL + ` FOR NO KEY UPDATE`
					if operation == "update" {
						query = `UPDATE ` + table + ` t SET title='updated' WHERE t.id='t1' AND ` + guard.SQL + ` RETURNING t.id`
					}
					checkLockedTask(t, ctx, pool, table, query, guard.Parameters, elided)
				})
			}
		})
	}
}

func checkLockedTask(t *testing.T, ctx context.Context, pool *pgxpool.Pool, table, expanded string, parameters []any, elided bool) {
	t.Helper()
	a, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Rollback(context.Background())
	var id string
	if err := a.QueryRow(ctx, `SELECT id FROM `+table+` WHERE id='t1' FOR NO KEY UPDATE`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	b, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	// B has its own explicit READ COMMITTED transaction, independent of the
	// server's default transaction isolation setting.
	tx, err := b.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	result, stop := startLockedTaskQuery(ctx, a, tx, expanded, parameters)
	defer stop()
	waitForTaskLock(t, ctx, pool, b.Conn().PgConn().PID(), result, expanded)
	if _, err := a.Exec(ctx, `UPDATE `+table+` SET assignee_id='carol' WHERE id='t1'`); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-result:
		want := 0
		if !elided {
			want = 1
		} // Control reproduces the pre-lock snapshot bug.
		if r.err != nil || r.count != want {
			t.Fatalf("rows=%d want=%d error=%v\n%s", r.count, want, r.err, expanded)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

type lockedTaskResult struct {
	count int
	err   error
}

func startLockedTaskQuery(ctx context.Context, a, tx pgx.Tx, expanded string, parameters []any) (<-chan lockedTaskResult, func()) {
	result := make(chan lockedTaskResult, 1)
	done := make(chan struct{})
	workerCtx, cancel := context.WithCancel(ctx)
	go func() {
		defer close(done)
		rows, err := tx.Query(workerCtx, expanded, parameters...)
		count := 0
		if err == nil {
			for rows.Next() {
				count++
			}
			err = rows.Err()
			rows.Close()
		}
		result <- lockedTaskResult{count, err}
	}()
	return result, func() {
		cancel()
		// Release the blocker before joining the worker, even if polling failed.
		// The result may already have been consumed.
		_ = a.Rollback(context.Background())
		<-done
	}
}

func waitForTaskLock(t *testing.T, ctx context.Context, pool *pgxpool.Pool, pid uint32, result <-chan lockedTaskResult, expanded string) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1)) > 0`, pid).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case r := <-result:
			t.Fatalf("query finished before blocking: %+v\n%s", r, expanded)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

func TestLockedTaskQueryCleanup(t *testing.T) {
	pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY); INSERT INTO tasks VALUES ('t1')`)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	a, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Rollback(context.Background())
	const query = `SELECT id FROM tasks WHERE id='t1' FOR NO KEY UPDATE`
	if _, err := a.Exec(ctx, query); err != nil {
		t.Fatal(err)
	}
	b, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Rollback(context.Background())
	result, stop := startLockedTaskQuery(ctx, a, b, query, nil)
	defer stop()
	waitForTaskLock(t, ctx, pool, b.Conn().PgConn().PID(), result, query)
	// Simulate an early return after polling. Cleanup must finish before B is reused.
	stop()
	select {
	case <-result:
	default:
		t.Fatal("worker still running after cleanup")
	}
	_ = b.Rollback(context.Background())
	if _, err := pool.Exec(ctx, query); err != nil {
		t.Fatal(err)
	}
}

func TestRootSelfTableNullableRow(t *testing.T) {
	pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY, assignee_id text, deleted_at text);
 INSERT INTO tasks VALUES ('allowed','bob',NULL),('deleted','bob','yesterday'),('unassigned',NULL,NULL);
 CREATE TABLE projects(id text PRIMARY KEY, task_id text);
 INSERT INTO projects VALUES ('p1','allowed'),('p2','missing'),('p3','deleted'),('p4','unassigned');`)
	for _, annotation := range []string{"", `@primary_key("id")`} {
		generator, err := sqlgen.New(sqlgen.Config{UseSearchPath: true, Policy: `@database("postgres")
   @table("tasks", id:"text", assignee_id:"text") ` + annotation + ` @where(deleted_at == null) declare assignee(Task,User);
   allow(user,"edit",task) if assignee(task,user);`})
		if err != nil {
			t.Fatal(err)
		}
		query, err := generator.InlineSQL("nullable.sql", `-- verdict-sql: allow(unguarded-projection-only)
   SELECT p.id, verdict.is_authorized(User($1),'edit',Task(t.id), correlated => true)
   FROM projects p LEFT JOIN tasks t ON t.id=p.task_id ORDER BY p.id`)
		if err != nil {
			t.Fatal(err)
		}
		checkNullableTasks(t, pool, query, []any{"bob"})
	}
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `@database("postgres")
 @table("tasks", id:"text", assignee_id:"text") @primary_key("id") @where(deleted_at == null) declare assignee(Task,User);
 allow(user,"edit",task) if assignee(task,user);`})
	if err != nil {
		t.Fatal(err)
	}
	col, err := verdict.Column("t.id", "Task")
	if err != nil {
		t.Fatal(err)
	}
	guard, err := client.SQL().IsAuthorized(verdict.Identity("User", "bob"), "edit", col.WithTable("tasks"), verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	checkNullableTasks(t, pool, `SELECT p.id, `+guard.SQL+` FROM projects p LEFT JOIN tasks t ON t.id=p.task_id ORDER BY p.id`, guard.Parameters)
}

func checkNullableTasks(t *testing.T, pool *pgxpool.Pool, query string, parameters []any) {
	t.Helper()
	rows, err := pool.Query(t.Context(), query, parameters...)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var id string
		var allowed bool
		if err := rows.Scan(&id, &allowed); err != nil {
			t.Fatalf("id=%s error=%v\n%s", id, err, query)
		}
		got = append(got, fmt.Sprintf("%s:%t", id, allowed))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if strings.Join(got, ",") != "p1:true,p2:false,p3:false,p4:false" {
		t.Fatalf("rows=%v\n%s", got, query)
	}
}

func TestRootSelfTableBooleanAndTraversal(t *testing.T) {
	pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY, project_id text, assignee_id text, active boolean);
 INSERT INTO tasks VALUES ('assigned','alice-project','bob',true), ('project','bob-project','alice',true), ('inactive','bob-project','bob',false), ('denied','alice-project','alice',true);
 CREATE TABLE projects(id text PRIMARY KEY, owner_id text);
 INSERT INTO projects VALUES ('alice-project','alice'), ('bob-project','bob');`)
	for _, rule := range []string{
		`assignee(task,user) or (parent(task,project) and owner(project,user))`,
		`(parent(task,project) and owner(project,user)) or assignee(task,user)`,
		`owner(project,user) and parent(task,project)`,
		`parent(task,project) and owner(project,user)`,
		`assignee(task,user) and active(task,true)`,
	} {
		var baseline string
		for _, annotation := range []string{"", `@primary_key("id")`} {
			policy := `@database("postgres")
    @table("tasks", id:"text", assignee_id:"text") ANNOTATION declare assignee(Task,User);
    @table("tasks", id:"text", project_id:"text") ANNOTATION declare parent(Task,Project);
    @table("tasks", id:"text", active:"boolean") ANNOTATION declare active(Task,boolean);
    @table("projects", id:"text", owner_id:"text") declare owner(Project,User);
    allow(user,"edit",task) if ` + rule + `;`
			g, err := sqlgen.New(sqlgen.Config{Policy: strings.ReplaceAll(policy, "ANNOTATION", annotation), UseSearchPath: true})
			if err != nil {
				t.Fatal(err)
			}
			query, err := g.InlineSQL("boolean.sql", `SELECT t.id FROM tasks t WHERE verdict.is_authorized(User($1),'edit',Task(t.id),correlated => true) ORDER BY t.id`)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := pool.Query(t.Context(), query, "bob")
			if err != nil {
				t.Fatalf("%v\n%s", err, query)
			}
			var ids []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			rows.Close()
			got := strings.Join(ids, ",")
			if annotation == "" {
				baseline = got
			} else if got != baseline {
				t.Fatalf("rule=%s baseline=%s elided=%s\n%s", rule, baseline, got, query)
			}
		}
	}
}

func TestRootSelfTableRecursiveTraversal(t *testing.T) {
	pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY, parent_id text, assignee_id text NOT NULL);
 INSERT INTO tasks VALUES ('root',NULL,'bob'),('child','root','alice'),('leaf','child','alice'),('other',NULL,'alice');`)
	for _, recursive := range []bool{false, true} {
		var baseline string
		for _, annotation := range []string{"", `@primary_key("id")`} {
			rule := `allow(user,"edit",task) if parent(task,p) and assignee(p,user);`
			if recursive {
				rule = `allow(user,"edit",task) if assignee(task,user);
    allow(user,"edit",task) if parent(task,p) and allow(user,"edit",p);`
			}
			policy := `@database("postgres")
    @table("tasks", id:"text", assignee_id:"text") ANNOTATION declare assignee(Task,User);
    @table("tasks", id:"text", parent_id:"text") ANNOTATION declare parent(Task,Task);` + rule
			g, err := sqlgen.New(sqlgen.Config{Policy: strings.ReplaceAll(policy, "ANNOTATION", annotation), UseSearchPath: true})
			if err != nil {
				t.Fatal(err)
			}
			query, err := g.InlineSQL("recursive.sql", `SELECT t.id FROM tasks t WHERE verdict.is_authorized(User($1),'edit',Task(t.id),correlated => true) ORDER BY t.id`)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := pool.Query(t.Context(), query, "bob")
			if err != nil {
				t.Fatalf("%v\n%s", err, query)
			}
			var ids []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			rows.Close()
			got := strings.Join(ids, ",")
			want := "child"
			if recursive {
				want = "child,leaf,root"
			}
			if got != want {
				t.Fatalf("recursive=%t annotation=%q rows=%s want=%s\n%s", recursive, annotation, got, want, query)
			}
			if annotation == "" {
				baseline = got
			} else if got != baseline {
				t.Fatalf("baseline=%s elided=%s", baseline, got)
			}
		}
	}
}

func TestDynamicRootTableExecution(t *testing.T) {
	pool := testPool(t, `CREATE TABLE tasks(id text PRIMARY KEY, parent_id text, assignee_id text);
 INSERT INTO tasks VALUES ('root',NULL,'bob'),('child','root','alice'),('leaf','child','alice'),('other',NULL,'alice');`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `@database("postgres")
 @table("tasks", id:"text", assignee_id:"text") @primary_key("id") declare assignee(Task,User);
 @table("tasks", id:"text", parent_id:"text") @primary_key("id") declare parent(Task,Task);
 access(user,task) if assignee(task,user);
 access(user,task) if parent(task,p) and access(user,p);
 allow(user,"read",task) if access(user,task);
 two(u,t) if assignee(t,u) and assignee(t,u);
 four(u,t) if two(u,t) and two(u,t);
 eight(u,t) if four(u,t) and four(u,t);
 sixteen(u,t) if eight(u,t) and eight(u,t);
 thirty_two(u,t) if sixteen(u,t) and sixteen(u,t);
 sixty_four(u,t) if thirty_two(u,t) and thirty_two(u,t);
 allow(u,"edit",t) if sixty_four(u,t) and sixty_four(u,t) and assignee(t,u);`})
	if err != nil {
		t.Fatal(err)
	}
	col, err := verdict.Column("t.id", "Task")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, action string
		traversal    verdict.TraversalDirection
		want         string
	}{
		{"auto", "read", verdict.TraversalAuto, "child,leaf,root"},
		{"resource", "read", verdict.TraversalFromResource, "child,leaf,root"},
		{"actor", "read", verdict.TraversalFromActor, "child,leaf,root"},
		{"non-inline", "edit", verdict.TraversalAuto, "root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guard, err := client.SQL().IsAuthorized(verdict.Identity("User", "bob"), tc.action, col.WithTable("tasks"), verdict.SQLOptions{Traversal: tc.traversal})
			if err != nil {
				t.Fatal(err)
			}
			if tc.action == "edit" && !strings.Contains(guard.SQL, "WITH ") {
				t.Fatalf("expected non-inline SQL: %s", guard.SQL)
			}
			rows, err := pool.Query(t.Context(), `SELECT t.id FROM tasks t WHERE `+guard.SQL+` ORDER BY t.id`, guard.Parameters...)
			if err != nil {
				t.Fatalf("%v: %s", err, guard.SQL)
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || strings.Join(ids, ",") != tc.want {
				t.Fatalf("got %v, %v: %s", ids, err, guard.SQL)
			}
		})
	}
}
