package verdict_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"useverdict.dev/go/verdict"
)

const taskRootPolicy = `@database("postgres")
 @table("tasks", id:"text", assignee_id:"text") @primary_key("id") @where(deleted_at == null) declare assignee(Task, User);
 @table("tasks", id:"text", project_id:"text") @primary_key("id") declare parent(Task, Project);
 @table("projects", id:"text", owner_id:"text") declare owner(Project, User);
 allow(user,"edit",task) if assignee(task,user);
 allow(user,"read",task) if parent(task,project) and owner(project,user);`

func rootComposer(t *testing.T, policy string, search bool) verdict.SQLComposer {
	t.Helper()
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Program: policy, Authorization: true, UseSearchPath: search})
	if err != nil {
		t.Fatal(err)
	}
	return compiler.SQL()
}

func rootColumn(t *testing.T, reference, qualifier string) verdict.SQLColumn {
	t.Helper()
	col, err := verdict.Column(reference, qualifier)
	if err != nil {
		t.Fatal(err)
	}
	return col
}

func TestSQLRootTable(t *testing.T) {
	composer := rootComposer(t, taskRootPolicy, false)
	col := rootColumn(t, "t.id", "Task")
	for _, correlated := range []bool{false, true} {
		for _, action := range []string{"edit", "read"} {
			fragment, err := composer.IsAuthorized(verdict.Identity("User", "bob"), action, col.WithTable("tasks"), verdict.SQLOptions{Correlated: correlated})
			if err != nil {
				t.Fatal(err)
			}
			sql := fragment.SQL
			expected := []string{`"t"."assignee_id"`, `"t"."deleted_at"`}
			if action == "read" {
				expected = []string{`"t"."project_id"`, `"public"."projects"`}
			}
			if strings.Contains(sql, `"public"."tasks"`) || !strings.Contains(sql, expected[0]) || !strings.Contains(sql, expected[1]) {
				t.Fatalf("correlated=%t action=%s: %s", correlated, action, sql)
			}
		}
	}
}

func TestSQLRootTableValidation(t *testing.T) {
	composer := rootComposer(t, taskRootPolicy, false)
	actor := verdict.Identity("User", "bob")
	col := rootColumn(t, "t.id", "Task")
	check := func(t *testing.T, composer verdict.SQLComposer, actor, resource verdict.EnumArg, message string) {
		t.Helper()
		_, err := composer.IsAuthorized(actor, "edit", resource, verdict.SQLOptions{})
		var classified *verdict.EngineError
		if !errors.As(err, &classified) || classified.Code != "invalid-column" || !strings.Contains(err.Error(), message) {
			t.Fatalf("expected invalid-column mentioning %q, got %v", message, err)
		}
	}
	check(t, composer, rootColumn(t, "u.id", "User").WithTable("tasks"), col, "resource column")
	check(t, composer, actor, rootColumn(t, "id", "Task").WithTable("tasks"), "qualified")
	for _, name := range []string{" ", "schema.table.extra", "tasks.", ".tasks", "two words", "tasks;SELECT", `"tasks`, `"tasks""`, `""`, "a..b", "tasks\x00"} {
		check(t, composer, actor, col.WithTable(name), "identifier")
	}
	for _, name := range []string{"unknown", "archive.tasks", "projects", `"Tasks"`} {
		check(t, composer, actor, col.WithTable(name), `@primary_key("id")`)
	}
	check(t, composer, actor, rootColumn(t, "t.assignee_id", "Task").WithTable("tasks"), `@primary_key("assignee_id")`)
	check(t, composer, actor, rootColumn(t, "t.id", "Project").WithTable("tasks"), `@primary_key("id")`)
	// A UUID mapping for the same logical type elsewhere cannot validate a text key.
	mixed := rootComposer(t, taskRootPolicy+`
 @table("archive.tasks", id:"uuid", reviewer_id:"text") @primary_key("id") declare reviewer(Task, User);
 allow(user,"review",task) if reviewer(task,user);`, false)
	check(t, mixed, actor, col.WithPhysicalType("uuid").WithTable("tasks"), `@primary_key("id")`)
	unannotated := rootComposer(t, strings.ReplaceAll(taskRootPolicy, `@primary_key("id")`, ""), false)
	check(t, unannotated, actor, col.WithTable("tasks"), `@primary_key("id")`)
	search := rootComposer(t, taskRootPolicy, true)
	check(t, search, actor, col.WithTable("public.tasks"), `@primary_key("id")`)
	fragment, err := search.IsAuthorized(actor, "edit", col.WithTable("tasks"), verdict.SQLOptions{})
	if err != nil || !strings.Contains(fragment.SQL, `"t"."assignee_id"`) {
		t.Fatalf("%v: %s", err, fragment.SQL)
	}
}

func TestSQLRootTableCache(t *testing.T) {
	policy := taskRootPolicy + `
 @table("archive.tasks", id:"text", reviewer_id:"text") @primary_key("id") declare reviewer(Task, User);
 allow(user,"edit",task) if reviewer(task,user);`
	composer := rootComposer(t, policy, false)
	col := rootColumn(t, "t.id", "Task")
	for _, tc := range []struct {
		column      verdict.SQLColumn
		outer, scan string
	}{
		{col, "", `"public"."tasks"`},
		{col.WithTable("public.tasks"), `"t"."assignee_id"`, `"archive"."tasks"`},
		{rootColumn(t, "t2.id", "Task").WithTable("tasks"), `"t2"."assignee_id"`, `"archive"."tasks"`},
		{col.WithTable("archive.tasks"), `"t"."reviewer_id"`, `"public"."tasks"`},
		{rootColumn(t, "public.tasks.id", "Task").WithTable(`"public"."tasks"`), `"public"."tasks"."assignee_id"`, `"archive"."tasks"`},
		{col.WithTable("tasks").WithTable(""), "", `"public"."tasks"`},
	} {
		var previous string
		for _, user := range []string{"bob", "alice"} {
			fragment, err := composer.IsAuthorized(verdict.Identity("User", user), "edit", tc.column, verdict.SQLOptions{StartParameter: 7})
			if err != nil {
				t.Fatal(err)
			}
			sql := fragment.SQL
			if !strings.Contains(sql, tc.outer) || !strings.Contains(sql, tc.scan) ||
				!strings.Contains(sql, "$7") || !slices.Contains(fragment.Parameters, any(user)) ||
				previous != "" && previous != sql {
				t.Fatalf("unexpected fragment for %s: %+v", user, fragment)
			}
			previous = sql
		}
	}
}

func TestSQLRootTableInputs(t *testing.T) {
	composer := rootComposer(t, `@database("postgres")
 declare $project: Project;
 @context declare eligible(User);
 @table("tasks", id:"text", assignee_id:"text", project_id:"text") @primary_key("id") declare assigned(Task,User,Project);
 allow(user,"edit",task) if assigned(task,user,$project) and eligible(user);`, false)
	actor := rootColumn(t, "u.id", "User")
	resource := rootColumn(t, "t.id", "Task").WithTable("tasks").WithPhysicalType("text")
	opts := verdict.SQLOptions{StartParameter: 5, ContextFacts: []verdict.Fact{{Name: "eligible", Terms: []verdict.GroundTerm{verdict.Identity("User", "bob")}}}}
	for _, project := range []string{"p1", "p2"} {
		opts.RuntimeBindings = map[string]verdict.GroundTerm{"project": verdict.Identity("Project", project)}
		fragment, err := composer.IsAuthorized(actor, "edit", resource, opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{`"t"."assignee_id"`, `"t"."project_id"`, `"u"."id"`, "$5"} {
			if !strings.Contains(fragment.SQL, expected) {
				t.Fatalf("missing %s: %s", expected, fragment.SQL)
			}
		}
		if strings.Contains(fragment.SQL, `"public"."tasks"`) || !slices.Contains(fragment.Parameters, any(project)) {
			t.Fatal(fragment)
		}
	}
	opts.RuntimeBindings = nil
	opts.RuntimeParameters = map[string]string{"project": "@project"}
	fragment, err := composer.IsAuthorized(actor, "edit", resource, opts)
	if err != nil || !strings.Contains(fragment.SQL, "@project") || !strings.Contains(fragment.SQL, `"t"."project_id"`) {
		t.Fatalf("%v: %s", err, fragment.SQL)
	}
}

func TestSQLRootTableHops(t *testing.T) {
	const policy = `@database("postgres")
 @table("tasks", id:"text", parent_id:"text") @primary_key("id") declare parent(Task,Task);
 @table("tasks", id:"text", assignee_id:"text") @primary_key("id") declare assignee(Task,User);
 allow(user,"edit",task) if parent(task,p) and assignee(p,user);
 allow(user,"read",task) if assignee(task,user);
 allow(user,"read",task) if parent(task,p) and allow(user,"read",p);`
	composer := rootComposer(t, policy, false)
	for _, action := range []string{"edit", "read"} {
		fragment, err := composer.IsAuthorized(verdict.Identity("User", "bob"), action, rootColumn(t, "t.id", "Task").WithTable("tasks"), verdict.SQLOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(fragment.SQL, `"public"."tasks"`) ||
			action == "edit" && !strings.Contains(fragment.SQL, `"t"."parent_id"`) ||
			action == "read" && !strings.Contains(fragment.SQL, "WITH RECURSIVE") {
			t.Fatal(fragment.SQL)
		}
	}
}

func TestSQLRootTableIdentifierCase(t *testing.T) {
	composer := rootComposer(t, `@database("postgres")
 @table("Équipe", id:"text", owner_id:"text") @primary_key("id") declare owner(Task, User);
 @table("équipe", id:"text", reader_id:"text") @primary_key("id") declare reader(Task, User);
 allow(user,"read",task) if owner(task,user) or reader(task,user);`, false)
	for _, tc := range []struct{ table, column string }{{"ÉQUIPE", "owner_id"}, {"équipe", "reader_id"}} {
		fragment, err := composer.IsAuthorized(verdict.Identity("User", "bob"), "read", rootColumn(t, "t.id", "Task").WithTable(tc.table), verdict.SQLOptions{})
		if err != nil || !strings.Contains(fragment.SQL, `"t"."`+tc.column+`"`) {
			t.Fatalf("%s: %v %s", tc.table, err, fragment.SQL)
		}
	}
}

func TestSQLRootTableQualifiedReference(t *testing.T) {
	for _, tc := range []struct {
		reference, table string
		search, valid    bool
	}{
		{"public.tasks.id", "tasks", false, true},
		{"archive.tasks.id", "public.tasks", false, false},
		{"public.projects.id", "public.tasks", false, false},
		{"public.tasks.id", "tasks", true, false},
	} {
		composer := rootComposer(t, taskRootPolicy, tc.search)
		fragment, err := composer.IsAuthorized(verdict.Identity("User", "bob"), "edit", rootColumn(t, tc.reference, "Task").WithTable(tc.table), verdict.SQLOptions{})
		if tc.valid {
			if err != nil || !strings.Contains(fragment.SQL, `"public"."tasks"."assignee_id"`) {
				t.Fatalf("%v: %s", err, fragment.SQL)
			}
		} else {
			var classified *verdict.EngineError
			if !errors.As(err, &classified) || classified.Code != "invalid-column" {
				t.Errorf("%s search=%t: expected invalid-column, got %v", tc.reference, tc.search, err)
			}
		}
	}
}
