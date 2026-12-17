package stdsql_test

import (
	"errors"
	"slices"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/stdsql"
)

func TestCombinedVarcharWhereRuntimeAndTransactionRLS(t *testing.T) {
	const (
		orgA          = "11111111-1111-1111-1111-111111111111"
		orgB          = "22222222-2222-2222-2222-222222222222"
		aliceID       = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		clientUserID  = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
		deletedUserID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
		wfActive      = "33333333-3333-3333-3333-333333333333"
		wfArchived    = "44444444-4444-4444-4444-444444444444"
		wfOtherOrg    = "55555555-5555-5555-5555-555555555555"
		taskAllowed   = "66666666-6666-6666-6666-666666666666"
		taskArchived  = "77777777-7777-7777-7777-777777777777"
		taskInactive  = "88888888-8888-8888-8888-888888888888"
		taskOtherOrg  = "99999999-9999-9999-9999-999999999999"
	)

	database, schema := testDB(t)
	ctx := t.Context()
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	role := schema + "_rls_role"
	for _, stmt := range []string{
		"CREATE ROLE " + role,
		`CREATE TABLE organisation_memberships (
			user_id uuid NOT NULL,
			organisation_id uuid NOT NULL,
			role varchar(64),
			deleted_at timestamptz
		)`,
		`CREATE TABLE workflows (
			id uuid NOT NULL,
			organisation_id uuid NOT NULL,
			archive_time timestamptz
		)`,
		`CREATE TABLE workflow_tasks (
			id uuid NOT NULL,
			workflow_correlation varchar(64) NOT NULL,
			status varchar(32) NOT NULL
		)`,
		`ALTER TABLE workflows ENABLE ROW LEVEL SECURITY`,
		`CREATE POLICY org_scope ON workflows USING (organisation_id::text = current_setting('app.org_id', true))`,
		`INSERT INTO organisation_memberships VALUES
			('` + aliceID + `', '` + orgA + `', 'org:member', NULL),
			('` + clientUserID + `', '` + orgA + `', 'org:client', NULL),
			('` + deletedUserID + `', '` + orgA + `', 'org:member', now())`,
		`INSERT INTO workflows VALUES
			('` + wfActive + `', '` + orgA + `', NULL),
			('` + wfArchived + `', '` + orgA + `', now()),
			('` + wfOtherOrg + `', '` + orgB + `', NULL)`,
		`INSERT INTO workflow_tasks VALUES
			('` + taskAllowed + `', '` + wfActive + `', 'active'),
			('` + taskArchived + `', '` + wfArchived + `', 'active'),
			('` + taskInactive + `', '` + wfActive + `', 'draft'),
			('` + taskOtherOrg + `', '` + wfOtherOrg + `', 'active')`,
		"GRANT USAGE ON SCHEMA " + schema + " TO " + role,
		"GRANT SELECT ON organisation_memberships, workflows, workflow_tasks TO " + role,
		"SET LOCAL ROLE " + role,
		"SET LOCAL app.org_id = '" + orgA + "'",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}

	backend, err := stdsql.NewBackend(stdsql.Config{DB: database, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `
			@database("postgres")
			declare $org_id: Organisation;

			@table("organisation_memberships", user_id: "uuid", organisation_id: "uuid")
			@where(deleted_at == null and role != "org:client")
			declare is_org_member(User, Organisation);

			@table("workflows", id: "uuid", organisation_id: "uuid")
			declare workflow_org(Workflow, Organisation);

			@table("workflows", id: "uuid")
			@where(archive_time != null)
			declare is_archived(Workflow);

			@table("workflow_tasks", id: "uuid", workflow_correlation: "varchar", status: "varchar")
			declare task_workflow(Task, Workflow, string);

			allow(actor, "read", task) if
				is_org_member(actor, $org_id)
				and task_workflow(task, wf, "active")
				and workflow_org(wf, $org_id)
				and not is_archived(wf);
		`,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := client.VerifyTables(ctx, stdsql.WithTx(tx)); err != nil {
		t.Fatalf("VerifyTables: %v", err)
	}

	orgBinding := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{
		"org_id": verdict.Identity("Organisation", orgA),
	})
	alice := verdict.Identity("User", aliceID)
	clientUser := verdict.Identity("User", clientUserID)
	deletedUser := verdict.Identity("User", deletedUserID)

	if err := client.Enforce(ctx, alice, "read", verdict.Identity("Task", taskAllowed), stdsql.WithTx(tx), orgBinding); err != nil {
		t.Fatalf("Enforce(allowed) = %v", err)
	}
	for _, tc := range []struct {
		name  string
		actor verdict.GroundTerm
		task  string
	}{
		{"archived workflow", alice, taskArchived},
		{"non-active status literal", alice, taskInactive},
		{"other org filtered by RLS", alice, taskOtherOrg},
		{"excluded org:client role", clientUser, taskAllowed},
		{"soft-deleted membership", deletedUser, taskAllowed},
	} {
		err := client.Enforce(ctx, tc.actor, "read", verdict.Identity("Task", tc.task), stdsql.WithTx(tx), orgBinding)
		var denied *verdict.AuthorizationDeniedError
		if !errors.As(err, &denied) {
			t.Fatalf("Enforce(%s) = %v, want AuthorizationDeniedError", tc.name, err)
		}
	}

	col, err := verdict.Column("t.id", "Task")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := client.SQL().IsAuthorized(alice, "read", col, verdict.SQLOptions{
		RuntimeBindings: map[string]verdict.GroundTerm{
			"org_id": verdict.Identity("Organisation", orgA),
		},
	})
	if err != nil {
		t.Fatalf("SQL().Exists: %v", err)
	}
	rows, err := tx.QueryContext(ctx, "SELECT t.id::text FROM workflow_tasks AS t WHERE "+fragment.SQL, fragment.Parameters...)
	if err != nil {
		t.Fatalf("query SQL().Exists: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{taskAllowed}) {
		t.Fatalf("SQL().Exists returned %v, want [%s]", got, taskAllowed)
	}
}
