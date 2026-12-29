package sqlgen_test

import (
	"strings"
	"testing"

	"useverdict.dev/go/verdict/sqlgen"
)

const taskPolicy = `@database("postgres")
@table("tasks", id: "text", assignee_id: "text") declare assignee(Task, User);
allow(user, "edit", task) if assignee(task, user);`

func TestSelfTableLockingLint(t *testing.T) {
	const guard = `verdict.is_authorized(User($1), 'edit', Task(t.id), correlated => true)`
	for _, tc := range []struct {
		name, query string
		warn        bool
	}{
		{"update lock", "SELECT t.id FROM tasks t WHERE " + guard + " FOR UPDATE", true},
		{"no key update lock", "SELECT t.id FROM tasks t WHERE " + guard + " FOR NO KEY UPDATE", true},
		{"share lock", "SELECT t.id FROM tasks t WHERE " + guard + " FOR SHARE", true},
		{"key share lock", "SELECT t.id FROM tasks t WHERE " + guard + " FOR KEY SHARE", true},
		{"update", "UPDATE tasks t SET title='changed' WHERE " + guard, true},
		{"authorized ids", `UPDATE tasks t SET title='changed' WHERE t.id IN (verdict.authorized_ids(User($1),'edit',Task))`, true},
		{"mutation in cte", `WITH changed AS (UPDATE tasks t SET title='changed' WHERE ` + guard + ` RETURNING *) SELECT * FROM changed`, true},
		{"delete", "DELETE FROM tasks t WHERE " + guard, true},
		{"plain select", "SELECT t.id FROM tasks t WHERE " + guard, false},
		{"other table", "SELECT t.id FROM projects t WHERE " + guard + " FOR UPDATE", false},
		{"other schema", "SELECT t.id FROM archive.tasks t WHERE " + guard + " FOR UPDATE", false},
		{"lock of other alias", "SELECT t.id FROM tasks t JOIN projects p ON p.id=t.id WHERE " + guard + " FOR UPDATE OF p", false},
		{"cte", "WITH rows AS (SELECT * FROM tasks) SELECT t.id FROM rows t WHERE " + guard + " FOR UPDATE", false},
		{"derived", "SELECT t.id FROM (SELECT * FROM tasks) t WHERE " + guard + " FOR UPDATE", true},
		{"uncorrelated", "SELECT t.id FROM tasks t WHERE " + strings.ReplaceAll(guard, ", correlated => true", "") + " FOR UPDATE", true},
		{"suppressed", "-- verdict-sql: allow(self-table-in-locking-query)\nSELECT t.id FROM tasks t WHERE " + guard + " FOR UPDATE", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var warnings []error
			g, err := sqlgen.New(sqlgen.Config{Policy: taskPolicy, AllowWarnings: true, OnWarning: func(err error) { warnings = append(warnings, err) }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = g.InlineSQL("locking.sql", tc.query)
			if err != nil {
				t.Fatal(err)
			}
			if (len(warnings) > 0) != tc.warn {
				t.Fatalf("warnings=%v, want warning=%v", warnings, tc.warn)
			}
			if tc.warn && !strings.Contains(warnings[0].Error(), "warn [self-table-in-locking-query]") {
				t.Fatal(warnings)
			}
		})
	}
}

func TestSelfTableLintSeverity(t *testing.T) {
	const query = `UPDATE tasks t SET title='changed' WHERE verdict.is_authorized(User($1), 'edit', Task(t.id))`
	for _, severity := range []sqlgen.LintSeverity{sqlgen.LintError, sqlgen.LintWarn, sqlgen.LintOff} {
		t.Run(string(severity), func(t *testing.T) {
			g, err := sqlgen.New(sqlgen.Config{Policy: taskPolicy, Lint: map[string]sqlgen.LintSeverity{"self-table-in-locking-query": severity}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = g.InlineSQL("locking.sql", query)
			if severity == sqlgen.LintOff {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), string(severity)+" [self-table-in-locking-query]") {
				t.Fatalf("unexpected diagnostic: %v", err)
			}
		})
	}
}

func TestRootSelfTableElision(t *testing.T) {
	const annotated = `@database("postgres")
 @table("tasks", id: "text", assignee_id: "text") @primary_key("id") @where(deleted_at == null) declare assignee(Task, User);
 allow(user, "edit", task) if assignee(task, user);`
	for _, tc := range []struct {
		name, query string
		elide       bool
	}{
		{"select", `SELECT t.id FROM public.tasks t WHERE GUARD`, true},
		{"quoted alias", `SELECT "Task Row".id FROM public.tasks AS "Task Row" WHERE verdict.is_authorized(User($1), 'edit', Task("Task Row".id))`, true},
		{"schema column", `SELECT tasks.id FROM public.tasks WHERE verdict.is_authorized(User($1), 'edit', Task(public.tasks.id))`, true},
		{"share", `SELECT t.id FROM public.tasks t WHERE GUARD FOR SHARE`, true},
		{"key share", `SELECT t.id FROM public.tasks t WHERE GUARD FOR KEY SHARE`, true},
		{"update lock", `SELECT t.id FROM public.tasks t WHERE GUARD FOR UPDATE`, true},
		{"locking", `SELECT t.id FROM public.tasks t WHERE GUARD FOR NO KEY UPDATE`, true},
		{"update", `UPDATE public.tasks t SET title='changed' WHERE GUARD`, true},
		{"delete", `DELETE FROM public.tasks t WHERE GUARD`, true},
		{"unqualified update", `UPDATE public.tasks SET title='changed' WHERE verdict.is_authorized(User($1), 'edit', Task(id))`, true},
		{"unqualified delete", `DELETE FROM public.tasks WHERE verdict.is_authorized(User($1), 'edit', Task(id))`, true},
		{"unqualified", `SELECT id FROM public.tasks WHERE verdict.is_authorized(User($1), 'edit', Task(id))`, true},
		{"left join", `SELECT p.id FROM projects p LEFT JOIN public.tasks t ON t.id=p.task_id WHERE GUARD`, true},
		{"cte shadow", `WITH tasks AS (SELECT * FROM public.tasks) SELECT t.id FROM tasks t WHERE GUARD`, false},
		{"derived", `SELECT t.id FROM (SELECT * FROM public.tasks) t WHERE GUARD`, false},
		{"cte explicit same name", `WITH tasks AS (SELECT * FROM archive.tasks) SELECT t.id FROM public.tasks t WHERE GUARD`, true},
		{"other statement", `SELECT id FROM projects; SELECT t.id FROM public.tasks t WHERE GUARD`, true},
		{"separate alias scopes", `SELECT t.id FROM projects t; SELECT t.id FROM public.tasks t WHERE GUARD`, true},
		{"nested shadow", `SELECT p.id FROM public.tasks p WHERE EXISTS (SELECT t.id FROM projects t WHERE GUARD)`, false},
		{"comma ambiguity", `SELECT t.id FROM public.tasks t, projects p WHERE verdict.is_authorized(User($1), 'edit', Task(id))`, false},
		{"different table", `SELECT t.id FROM projects t WHERE GUARD`, false},
		{"different schema", `SELECT t.id FROM archive.tasks t WHERE GUARD`, false},
		{"non key", `SELECT t.id FROM public.tasks t WHERE verdict.is_authorized(User($1), 'edit', Task(t.parent_id))`, false},
		{"ambiguous", `SELECT t.id FROM public.tasks t JOIN projects p ON p.id=t.id WHERE verdict.is_authorized(User($1), 'edit', Task(id))`, false},
	} {
		for _, correlated := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{true: " correlated", false: " default"}[correlated], func(t *testing.T) {
				guard := `verdict.is_authorized(User($1), 'edit', Task(t.id))`
				query := strings.ReplaceAll(tc.query, "GUARD", guard)
				if correlated {
					query = strings.ReplaceAll(query, "Task(t.id))", "Task(t.id), correlated => true)")
				}
				g, err := sqlgen.New(sqlgen.Config{Policy: annotated, AllowWarnings: true})
				if err != nil {
					t.Fatal(err)
				}
				got, err := g.InlineSQL("elision.sql", query)
				if err != nil {
					t.Fatal(err)
				}
				hasScan := strings.Contains(got, `FROM "public"."tasks"`)
				if hasScan == tc.elide {
					t.Fatalf("elide=%v, SQL:\n%s", tc.elide, got)
				}
				if tc.elide && (!strings.Contains(got, `."assignee_id"`) || !strings.Contains(got, `."deleted_at"`)) {
					t.Fatal(got)
				}
			})
		}
	}
}

func TestRootSelfTableTraversal(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
		scans        bool
		column       string
	}{
		{"outgoing parent", `@table("tasks", id:"text", project_id:"text") @primary_key("id") declare parent(Task, Project);
   @table("projects", id:"text", owner_id:"text") @primary_key("id") declare owner(Project, User);
   allow(user,"edit",task) if parent(task,project) and owner(project,user);`, false, "project_id"},
		{"or", `@table("tasks", id:"text", creator_id:"text") @primary_key("id") declare creator(Task, User);
   @table("tasks", id:"text", assignee_id:"text") @primary_key("id") declare assignee(Task, User);
   allow(user,"edit",task) if creator(task,user) or assignee(task,user);`, false, "creator_id"},
		{"and", `@table("tasks", id:"text", assignee_id:"text") @primary_key("id") declare assignee(Task, User);
   @table("tasks", id:"text", active:"boolean") @primary_key("id") declare active(Task, boolean);
   allow(user,"edit",task) if assignee(task,user) and active(task,true);`, false, "active"},
		{"same table parent", `@table("tasks", id:"text", parent_id:"text") @primary_key("id") declare parent(Task, Task);
   @table("tasks", id:"text", assignee_id:"text") @primary_key("id") declare assignee(Task, User);
   allow(user,"edit",task) if parent(task,p) and assignee(p,user);`, true, "parent_id"},
		{"recursive", `@table("tasks", id:"text", parent_id:"text") @primary_key("id") declare parent(Task, Task);
   @table("tasks", id:"text", assignee_id:"text") @primary_key("id") declare assignee(Task, User);
   allow(user,"edit",task) if assignee(task,user);
   allow(user,"edit",task) if parent(task,p) and allow(user,"edit",p);`, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var warnings []error
			g, err := sqlgen.New(sqlgen.Config{Policy: `@database("postgres") ` + tc.policy, AllowWarnings: true, OnWarning: func(err error) { warnings = append(warnings, err) }})
			if err != nil {
				t.Fatal(err)
			}
			got, err := g.InlineSQL("traversal.sql", `SELECT t.id FROM public.tasks t WHERE verdict.is_authorized(User($1), 'edit', Task(t.id), correlated => true) FOR UPDATE`)
			if err != nil {
				t.Fatal(err)
			}
			scan := strings.Contains(got, `FROM "public"."tasks"`) || strings.Contains(got, `JOIN "public"."tasks"`)
			if scan != tc.scans || (len(warnings) > 0) != tc.scans {
				t.Fatalf("scans=%v warnings=%v\n%s", scan, warnings, got)
			}
			if tc.column != "" && !strings.Contains(got, `"t"."`+tc.column+`"`) {
				t.Fatalf("missing outer column\n%s", got)
			}
		})
	}
}

func TestRootSelfTableSchema(t *testing.T) {
	for _, tc := range []struct {
		name, table, host string
		search, elide     bool
	}{
		{"default public", "tasks", "public.tasks", false, true},
		{"unknown host search path", "tasks", "tasks", false, false},
		{"explicit schema", "app.tasks", "app.tasks", false, true},
		{"different explicit schema", "app.tasks", "public.tasks", false, false},
		{"search path", "tasks", "tasks", true, true},
		{"search path explicit host", "tasks", "app.tasks", true, false},
		{"qualified mapping search path", "app.tasks", "app.tasks", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := strings.Replace(taskPolicy, `"tasks"`, `"`+tc.table+`"`, 1)
			p = strings.Replace(p, `declare assignee`, `@primary_key("id") declare assignee`, 1)
			g, err := sqlgen.New(sqlgen.Config{Policy: p, UseSearchPath: tc.search})
			if err != nil {
				t.Fatal(err)
			}
			got, err := g.InlineSQL("schema.sql", `SELECT t.id FROM `+tc.host+` t WHERE verdict.is_authorized(User($1), 'edit', Task(t.id))`)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(got, `"t"."assignee_id"`) != tc.elide {
				t.Fatalf("elide=%v\n%s", tc.elide, got)
			}
		})
	}
}

func TestSelfTableSearchPathCTE(t *testing.T) {
	for _, query := range []string{
		`WITH tasks AS (SELECT * FROM archive.tasks FOR UPDATE) SELECT t.id FROM tasks t WHERE verdict.is_authorized(User($1),'edit',Task(t.id)) FOR UPDATE`,
		`WITH tasks AS (SELECT * FROM archive.tasks FOR UPDATE) SELECT t.id FROM tasks t WHERE verdict.is_authorized(User($1),'edit',Task(t.id),correlated => true) FOR SHARE`,
	} {
		var warnings []error
		g, err := sqlgen.New(sqlgen.Config{Policy: strings.Replace(taskPolicy, `declare assignee`, `@primary_key("id") declare assignee`, 1), UseSearchPath: true, AllowWarnings: true, OnWarning: func(err error) { warnings = append(warnings, err) }})
		if err != nil {
			t.Fatal(err)
		}
		_, err = g.InlineSQL("shadow.sql", query)
		if err != nil {
			t.Fatal(err)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0].Error(), "self-table-in-locking-query") {
			t.Fatal(warnings)
		}
	}
}

func TestSelfTableSuppressionStatementBoundary(t *testing.T) {
	const call = `verdict.is_authorized(User($1),'edit',Task(t.id))`
	const query = `UPDATE tasks t SET title='changed' WHERE ` + call
	g, err := sqlgen.New(sqlgen.Config{Policy: taskPolicy})
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.InlineSQL("boundary.sql", "-- verdict-sql: allow(self-table-in-locking-query)\n"+query+";\n"+query)
	if err == nil || !strings.HasPrefix(err.Error(), "boundary.sql:3:") {
		t.Fatalf("diagnostic=%v", err)
	}
}

func TestRootSelfTableNonstandardPrimaryKey(t *testing.T) {
	const p = `@database("postgres") @table("tasks", task_key:"uuid", legacy_id:"uuid", assignee_id:"uuid") @primary_key("task_key") declare row(Task,Task,User);
 allow(user,"edit",task) if row(task,legacy,user);`
	for _, column := range []string{"task_key", "legacy_id"} {
		g, err := sqlgen.New(sqlgen.Config{Policy: p})
		if err != nil {
			t.Fatal(err)
		}
		query, err := g.InlineSQL("key.sql", `SELECT t.task_key FROM public.tasks t WHERE verdict.is_authorized(User($1),'edit',Task(t.`+column+`))`)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(query, `"t"."assignee_id"`) != (column == "task_key") {
			t.Fatal(query)
		}
	}
}
