package pgx_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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
					a, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
					if err != nil {
						t.Fatal(err)
					}
					defer a.Rollback(context.Background())
					var id string
					if err := a.QueryRow(ctx, `SELECT id FROM tasks WHERE id='t1' FOR NO KEY UPDATE`).Scan(&id); err != nil {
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
					result := make(chan struct {
						count int
						err   error
					}, 1)
					go func() {
						rows, err := tx.Query(ctx, expanded, "bob")
						count := 0
						if err == nil {
							for rows.Next() {
								count++
							}
							err = rows.Err()
							rows.Close()
						}
						result <- struct {
							count int
							err   error
						}{count, err}
					}()
					ticker := time.NewTicker(5 * time.Millisecond)
					defer ticker.Stop()
					for {
						var waiting bool
						err := pool.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1)) > 0`, b.Conn().PgConn().PID()).Scan(&waiting)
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
					if _, err := a.Exec(ctx, `UPDATE tasks SET assignee_id='carol' WHERE id='t1'`); err != nil {
						t.Fatal(err)
					}
					if err := a.Commit(ctx); err != nil {
						t.Fatal(err)
					}
					select {
					case r := <-result:
						want := 0
						if !annotated {
							want = 1
						} // Control reproduces the pre-lock snapshot bug.
						if r.err != nil || r.count != want {
							t.Fatalf("rows=%d want=%d error=%v\n%s", r.count, want, r.err, expanded)
						}
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
				})
			}
		}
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
		rows, err := pool.Query(t.Context(), query, "bob")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for rows.Next() {
			var id string
			var allowed bool
			if err := rows.Scan(&id, &allowed); err != nil {
				t.Fatalf("annotation=%q id=%s error=%v\n%s", annotation, id, err, query)
			}
			got = append(got, fmt.Sprintf("%s:%t", id, allowed))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		if strings.Join(got, ",") != "p1:true,p2:false,p3:false,p4:false" {
			t.Fatalf("annotation=%q rows=%v\n%s", annotation, got, query)
		}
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
