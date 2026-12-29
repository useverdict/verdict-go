package sqlgen_test

import (
	"strings"
	"testing"

	"useverdict.dev/go/verdict/sqlgen"
)

func TestRootSelfTableReviewScope(t *testing.T) {
	policy := strings.Replace(taskPolicy, `declare assignee`, `@primary_key("id") declare assignee`, 1)
	// Project also has a root mapping so choosing p.id for an unqualified nested
	// Task(id) would incorrectly elide instead of preserving SQL name resolution.
	policy += ` @table("projects", id:"text", assignee_id:"text") @primary_key("id") declare project_assignee(Task, User);
 allow(user,"edit",task) if project_assignee(task,user);`
	const guard = `verdict.is_authorized(User($1),'edit',Task(t.id))`
	for _, tc := range []struct {
		name, query string
		elide       bool
	}{
		{"column aliases as", `SELECT t.child_id FROM public.tasks AS t(child_id,id) WHERE GUARD`, false},
		{"column aliases implicit", `SELECT t.child_id FROM public.tasks t(child_id,id) WHERE GUARD`, false},
		{"union", `SELECT t.id FROM projects t WHERE EXISTS (SELECT 1 WHERE GUARD UNION ALL SELECT 1 FROM public.tasks t WHERE false)`, false},
		{"intersect", `SELECT t.id FROM projects t WHERE EXISTS (SELECT 1 WHERE GUARD INTERSECT SELECT 1 FROM public.tasks t WHERE false)`, false},
		{"except", `SELECT t.id FROM projects t WHERE EXISTS (SELECT 1 WHERE GUARD EXCEPT SELECT 1 FROM public.tasks t WHERE false)`, false},
		{"join group", `SELECT t.id FROM (public.tasks t JOIN public.projects p ON p.id=t.project_id) WHERE GUARD`, true},
		{"nested join group", `SELECT t.id FROM ((public.tasks t JOIN public.projects p ON p.id=t.project_id) JOIN users u ON true) WHERE GUARD`, true},
		{"hidden member alias", `SELECT j.id FROM (public.tasks t JOIN public.projects p ON p.id=t.project_id) AS j WHERE GUARD`, false},
		{"group alias", `SELECT j.id FROM (public.tasks t JOIN public.projects p ON p.id=t.project_id) AS j WHERE verdict.is_authorized(User($1),'edit',Task(j.id))`, false},
		{"nested unqualified", `SELECT * FROM public.tasks t WHERE EXISTS (SELECT 1 FROM public.projects p WHERE verdict.is_authorized(User($1),'edit',Task(id)))`, false},
		{"nested explicit", `SELECT * FROM public.tasks t WHERE EXISTS (SELECT 1 FROM public.projects p WHERE GUARD)`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := sqlgen.New(sqlgen.Config{Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			sql, err := g.InlineSQL("review.sql", strings.ReplaceAll(tc.query, "GUARD", guard))
			if err != nil {
				t.Fatal(err)
			}
			elided := strings.Contains(sql, `"t"."assignee_id"`) || strings.Contains(sql, `"p"."assignee_id"`)
			if elided != tc.elide {
				t.Fatalf("elide=%t want=%t\n%s", elided, tc.elide, sql)
			}
		})
	}
}

func TestRootSelfTableCTEBodyShadowing(t *testing.T) {
	for _, body := range []string{`TABLE archive.tasks`, `(SELECT * FROM archive.tasks)`, `((TABLE archive.tasks))`, `VALUES ('task','parent','alice')`, `SELECT * FROM archive.tasks`} {
		for _, materialized := range []string{"", "MATERIALIZED ", "NOT MATERIALIZED "} {
			t.Run(materialized+body, func(t *testing.T) {
				g, err := sqlgen.New(sqlgen.Config{Policy: strings.Replace(taskPolicy, `declare assignee`, `@primary_key("id") declare assignee`, 1), UseSearchPath: true})
				if err != nil {
					t.Fatal(err)
				}
				query := `WITH RECURSIVE tasks AS ` + materialized + `(` + body + `) SELECT t.id FROM tasks t WHERE verdict.is_authorized(User($1),'edit',Task(t.id))`
				sql, err := g.InlineSQL("cte.sql", query)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(sql, `"t"."assignee_id"`) {
					t.Fatalf("elided CTE\n%s", sql)
				}
			})
		}
	}
}

func TestSelfTableJoinAndCTELocks(t *testing.T) {
	for _, tc := range []struct {
		name, from, lock string
		annotated, warn  bool
	}{
		{"group target", `(public.tasks t JOIN projects p ON p.id=t.project_id)`, `FOR UPDATE OF t`, false, true},
		{"group other target", `(public.tasks t JOIN projects p ON p.id=t.project_id)`, `FOR UPDATE OF p`, false, false},
		{"group all", `(public.tasks t JOIN projects p ON p.id=t.project_id)`, `FOR UPDATE`, false, true},
		{"group elided", `(public.tasks t JOIN projects p ON p.id=t.project_id)`, `FOR UPDATE OF t`, true, false},
		{"group aliased", `(public.tasks t JOIN projects p ON p.id=t.project_id) j`, `FOR UPDATE`, false, true},
		{"cte no inherited lock", `rows t`, `FOR UPDATE`, false, false},
		{"cte own lock", `locked_rows t`, ``, false, true},
		{"derived inherited lock", `(SELECT * FROM public.tasks) t`, `FOR UPDATE`, false, true},
		{"wrapped derived lock", `((SELECT * FROM public.tasks)) t`, `FOR UPDATE`, false, true},
		{"derived group target", `((SELECT * FROM public.tasks) t JOIN projects p ON p.id=t.project_id)`, `FOR UPDATE OF t`, false, true},
		{"derived group all", `((SELECT * FROM public.tasks) t JOIN projects p ON p.id=t.project_id)`, `FOR UPDATE`, false, true},
		{"derived group other target", `((SELECT * FROM public.tasks) t JOIN projects p ON p.id=t.project_id)`, `FOR UPDATE OF p`, false, false},
		{"derived cte boundary", `(SELECT * FROM rows) t`, `FOR UPDATE`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := taskPolicy
			if tc.annotated {
				policy = strings.Replace(policy, `declare assignee`, `@primary_key("id") declare assignee`, 1)
			}
			var warnings []error
			g, err := sqlgen.New(sqlgen.Config{Policy: policy, AllowWarnings: true, OnWarning: func(err error) { warnings = append(warnings, err) }})
			if err != nil {
				t.Fatal(err)
			}
			query := `WITH rows AS (SELECT * FROM public.tasks), locked_rows AS (SELECT * FROM public.tasks FOR UPDATE) SELECT 1 FROM ` + tc.from + ` WHERE verdict.is_authorized(User($1),'edit',Task(t.id)) ` + tc.lock
			// Use only the referenced CTE: an unused locking CTE does not run.
			if tc.name != "cte own lock" {
				query = strings.Replace(query, `, locked_rows AS (SELECT * FROM public.tasks FOR UPDATE)`, "", 1)
			}
			_, err = g.InlineSQL("locks.sql", query)
			if err != nil {
				t.Fatal(err)
			}
			if (len(warnings) > 0) != tc.warn {
				t.Fatalf("warnings=%v want=%t", warnings, tc.warn)
			}
		})
	}
}

func TestRootSelfTableMixedInputs(t *testing.T) {
	const policy = `@database("postgres") @table("tasks", id:"text", assignee_id:"text") @primary_key("id") declare assignee(Task,User); allow(user,"edit",task) if assignee(task,user);`
	for _, args := range []string{`User(actor_id),'edit',Task(t.id)`, `User(t.actor_id),'edit',Task(id)`, `User(actor_id),'edit',Task(id)`} {
		t.Run(args, func(t *testing.T) {
			g, err := sqlgen.New(sqlgen.Config{Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			got, err := g.InlineSQL("mixed.sql", `-- verdict-sql: allow(self-authorizing-actor-column)
SELECT t.id FROM public.tasks t WHERE verdict.is_authorized(`+args+`)`)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(got, `verdict_outer.value`) {
				t.Fatal(got)
			}
		})
	}
}

func TestRootSelfTableAmbiguousMixedInputs(t *testing.T) {
	g, err := sqlgen.New(sqlgen.Config{Policy: taskPolicy})
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{`User(actor_id),'edit',Task(t.id)`, `User(u.actor_id),'edit',Task(id)`} {
		_, err := g.InlineSQL("mixed.sql", `SELECT t.id FROM public.tasks t JOIN users u ON true WHERE verdict.is_authorized(`+args+`)`)
		if err == nil || !strings.Contains(err.Error(), "qualify actor and resource columns") {
			t.Fatalf("expected a qualification diagnostic: %v", err)
		}
	}
	_, err = g.IsAuthorized(sqlgen.Input{Type: "User", Expr: "actor_id"}, "edit", sqlgen.Input{Type: "Task", Expr: "t.id"}, sqlgen.Options{})
	if err == nil || !strings.Contains(err.Error(), "qualify actor and resource columns") {
		t.Fatalf("programmatic mixed columns: %v", err)
	}
}

func TestRootSelfTableCTEDeclarations(t *testing.T) {
	for _, prefix := range []string{
		`EXPLAIN WITH tasks AS (TABLE archive.tasks)`,
		`WITH RECURSIVE seed(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM seed WHERE id<2) SEARCH DEPTH FIRST BY id SET position, tasks AS (TABLE archive.tasks)`,
		`WITH seed AS (VALUES(1)), tasks(id,assignee_id) AS ((SELECT * FROM archive.tasks))`,
	} {
		t.Run(prefix, func(t *testing.T) {
			g, err := sqlgen.New(sqlgen.Config{Policy: strings.Replace(taskPolicy, `declare assignee`, `@primary_key("id") declare assignee`, 1), UseSearchPath: true})
			if err != nil {
				t.Fatal(err)
			}
			sql, err := g.InlineSQL("cte.sql", prefix+` SELECT t.id FROM tasks t WHERE verdict.is_authorized(User($1),'edit',Task(t.id))`)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(sql, `"t"."assignee_id"`) {
				t.Fatalf("elided CTE\n%s", sql)
			}
		})
	}
}
