package pgx_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/aot"
	aotpgx "useverdict.dev/go/verdict/aot/pgx"
	adapter "useverdict.dev/go/verdict/pgx"
)

func TestWhereWithContextArraysAndVarchar(t *testing.T) {
	pool := testPool(t, `
		CREATE TABLE documents (id varchar(32), status varchar(16), priority bigint);
		INSERT INTO documents VALUES ('visible', 'ready', 7), ('filtered', 'draft', 7),
			('wrong-priority', 'ready', 8), ('outside-context', 'ready', 7);
	`)
	const program = `
		@database("postgres")
		@table("documents", id: "varchar")
		@where(status == "ready" and priority == 7)
		declare ready(id: Document);
		@context declare eligible(actor: User, doc: Document, active: boolean);
		allow(actor, "read", doc) if ready(doc) and eligible(actor, doc, true);
	`
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: program})
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Program: program, Authorization: true, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tables := compiler.Tables()
	if len(tables) != 1 || len(tables[0].WhereColumns) != 2 || tables[0].WhereSQL == "" {
		t.Fatalf("compiler returned incomplete table metadata: %+v", tables)
	}
	if err := aot.VerifyTables(ctx, aotpgx.Wrap(pool), tables); err != nil {
		t.Fatalf("verify compiled metadata: %v", err)
	}

	actor := verdict.Identity("User", "alice")
	candidates := []verdict.GroundTerm{doc("visible"), doc("filtered"), doc("wrong-priority"), doc("outside-context")}
	var facts []verdict.Fact
	for _, candidate := range candidates[:3] {
		facts = append(facts, verdict.Fact{Name: "eligible", Terms: []verdict.GroundTerm{actor, candidate, verdict.Bool(true)}})
	}
	got, err := verdict.Filter(ctx, client, actor, "read", candidates, verdict.WithFilterOptions[verdict.GroundTerm](verdict.WithContextFacts(facts)))
	if err != nil || !slices.Equal(got, candidates[:1]) {
		t.Fatalf("Filter = %v, %v, want %v", got, err, candidates[:1])
	}

	column, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	options := verdict.SQLOptions{PhysicalType: "varchar", ContextFacts: facts}
	exists, err := client.SQL().IsAuthorized(actor, "read", column, options)
	if err != nil {
		t.Fatal(err)
	}
	enumerate, err := client.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Document"), options)
	if err != nil {
		t.Fatal(err)
	}
	exists.SQL = "SELECT d.id FROM documents AS d WHERE " + exists.SQL
	for _, fragment := range []verdict.SQLFragment{exists, enumerate} {
		if !strings.Contains(fragment.SQL, "unnest(") {
			t.Fatalf("fragment did not bind context arrays: %s", fragment.SQL)
		}
		rows, err := pool.Query(ctx, fragment.SQL, fragment.Parameters...)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || !slices.Equal(ids, []string{"visible"}) {
			t.Fatalf("fragment returned %v, %v, want [visible]", ids, err)
		}
	}
}

func TestWhereAuthorization(t *testing.T) {
	pool := testPool(t, `
		CREATE TABLE grants (actor_id text, resource_id text, deleted_at timestamptz,
			archive_time timestamptz, role varchar, visible boolean, priority bigint);
		INSERT INTO grants VALUES
			('alice', 'active', NULL, now(), 'member', true, 1),
			('alice', 'archived', NULL, now(), NULL, true, 2),
			('alice', 'null-role', NULL, now(), NULL, true, 1),
			('alice', 'deleted', now(), now(), 'member', true, 1),
			('alice', 'client', NULL, now(), 'org:client', true, 1),
			('alice', 'no-archive', NULL, NULL, 'member', true, 1),
			('alice', 'hidden', NULL, now(), 'member', false, 1),
			('alice', NULL, NULL, now(), NULL, true, 2);
		CREATE TABLE documents (id text);
		INSERT INTO documents SELECT resource_id FROM grants WHERE resource_id IS NOT NULL;
	`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `
		@database("postgres")
		@table("grants", actor_id: "text", resource_id: "text")
		@where(deleted_at == null and archive_time != null and visible == true
			and (role != "org:client" or (role == null and priority == 2)))
		declare grant(actor: User, resource: Document);
		@table("documents", id: "text") declare document(id: Document);
		allow(actor, "read", resource) if grant(actor, resource) and document(resource);
	`})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := client.VerifyTables(ctx); err != nil {
		t.Fatal(err)
	}

	actor := verdict.Identity("User", "alice")
	want := []verdict.GroundTerm{doc("active"), doc("archived")}
	candidates := append(slices.Clone(want), doc("null-role"), doc("deleted"), doc("client"), doc("no-archive"), doc("hidden"))
	for _, candidate := range candidates {
		allowed := slices.Contains(want, candidate)
		actual, err := client.Check(ctx, verdict.Query{Name: "allow", Terms: []verdict.Term{actor, verdict.String("read"), candidate}})
		if err != nil || actual != allowed {
			t.Fatalf("Check(%v) = %v, %v", candidate, actual, err)
		}
		actual, err = client.Authorize(ctx, actor, "read", candidate)
		if err != nil || actual != allowed {
			t.Fatalf("Authorize(%v) = %v, %v", candidate, actual, err)
		}
		err = client.Enforce(ctx, actor, "read", candidate)
		var denied *verdict.AuthorizationDeniedError
		if (allowed && err != nil) || (!allowed && !errors.As(err, &denied)) {
			t.Fatalf("Enforce(%v) = %v", candidate, err)
		}
	}
	bindings, err := client.Query(ctx, verdict.Query{
		Name: "allow", Terms: []verdict.Term{actor, verdict.String("read"), verdict.Var("resource")},
	})
	if err != nil {
		t.Fatal(err)
	}
	var resources []string
	for _, binding := range bindings.Bindings {
		resources = append(resources, binding["resource"].IdentityID())
	}
	slices.Sort(resources)
	if !slices.Equal(resources, []string{"active", "archived"}) {
		t.Fatalf("Query = %v", resources)
	}
	result, err := client.Enumerate(ctx, actor, "read", verdict.Typed("Document"))
	slices.SortFunc(result.Values, func(a, b verdict.GroundTerm) int { return strings.Compare(a.IdentityID(), b.IdentityID()) })
	if err != nil || !slices.Equal(result.Values, want) {
		t.Fatalf("Enumerate = %v, %v", result, err)
	}
	filtered, err := verdict.Filter(ctx, client, actor, "read", candidates)
	if err != nil || !slices.Equal(filtered, want) {
		t.Fatalf("Filter = %v, %v", filtered, err)
	}

	column, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	exists, err := client.SQL().IsAuthorized(actor, "read", column, verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	enumerate, err := client.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Document"), verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []verdict.SQLFragment{
		{SQL: "SELECT d.id FROM documents AS d WHERE " + exists.SQL, Parameters: exists.Parameters},
		enumerate,
	} {
		rows, err := pool.Query(ctx, query.SQL, query.Parameters...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		slices.Sort(got)
		if err != nil || !slices.Equal(got, []string{"active", "archived"}) {
			t.Fatalf("SQL fragment returned %v, %v", got, err)
		}
	}
}

func TestWhereRecursiveAuthorization(t *testing.T) {
	pool := testPool(t, `
		CREATE TABLE grants (actor_id text, resource_id text);
		INSERT INTO grants VALUES ('alice', 'root');
		CREATE TABLE edges (child text, parent text, hidden boolean);
		INSERT INTO edges VALUES ('visible', 'root', false), ('blocked', 'visible', true);
	`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: `
		@database("postgres")
		@table("grants", actor_id: "text", resource_id: "text") declare grant(actor: User, resource: Document);
		@table("edges", child: "text", parent: "text") @where(hidden == false)
		declare edge(child: Document, parent: Document);
		path(actor, resource) if grant(actor, resource);
		path(actor, resource) if edge(resource, parent) and path(actor, parent);
		allow(actor, "read", resource) if path(actor, resource);
	`})
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	for _, id := range []string{"visible", "blocked"} {
		got, err := client.Authorize(t.Context(), actor, "read", doc(id))
		if err != nil || got != (id == "visible") {
			t.Fatalf("Authorize(%s) = %v, %v", id, got, err)
		}
	}
	got, err := verdict.Filter(t.Context(), client, actor, "read", []verdict.GroundTerm{doc("blocked"), doc("visible")})
	if err != nil || !slices.Equal(got, []verdict.GroundTerm{doc("visible")}) {
		t.Fatalf("Filter = %v, %v", got, err)
	}
}

func TestVerifyTablesChecksWhereColumns(t *testing.T) {
	pool := testPool(t, `
		CREATE COLLATION nondeterministic (provider = icu, locale = 'und', deterministic = false);
		CREATE TABLE grants (id text, roles varchar COLLATE nondeterministic,
			deleted_at timestamptz, restricted boolean);
	`)
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	role := "verdict_role_" + randomSuffix(t)
	schema := tx.Conn().Config().RuntimeParams["search_path"]
	for _, sql := range []string{
		"CREATE ROLE " + role,
		"GRANT USAGE ON SCHEMA " + schema + " TO " + role,
		"GRANT SELECT (id, roles, deleted_at) ON grants TO " + role,
		"SET LOCAL ROLE " + role,
	} {
		if _, err := tx.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	backend, err := adapter.NewBackend(adapter.Config{Tx: tx, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{Backend: backend, Program: `
		@database("postgres")
		@table("grants", id: "text") @where(absent == null) declare missing(id: string);
		@table("grants", id: "text") @where(deleted_at == 2) declare wrong_type(id: string);
		@table("grants", id: "text") @where(roles == "member") declare collation(id: string);
		@table("grants", id: "text") @where(restricted != false) declare unreadable(id: string);
	`})
	if err != nil {
		t.Fatal(err)
	}
	var mismatch *verdict.TableVerificationError
	if err := client.VerifyTables(t.Context()); !errors.As(err, &mismatch) {
		t.Fatalf("expected table mismatches, got %v", err)
	}
	var kinds []string
	for _, issue := range mismatch.Issues {
		kinds = append(kinds, issue.Kind)
	}
	want := []string{"missing-column", "type-mismatch", "non-deterministic-collation", "unreadable-relation"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("verification returned %v, want %v", mismatch.Issues, want)
	}
}

func TestDefensiveCollationPreservesByteEquality(t *testing.T) {
	pool := testPool(t, `
		CREATE COLLATION case_insensitive (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
		CREATE TABLE grants (document text COLLATE case_insensitive, role text COLLATE case_insensitive);
		INSERT INTO grants VALUES ('exact', 'member'), ('wrong-role', 'MEMBER');
	`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	const program = `
		@database("postgres")
		@table("grants", document: "text") @where(role == "member" or role == "owner")
		declare grant(Document);
		allow(User:alice, "read", document) if grant(document);
	`
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend, Program: program, DefensiveCollation: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	for _, id := range []string{"exact", "EXACT", "wrong-role"} {
		got, err := client.Authorize(t.Context(), actor, "read", doc(id))
		if err != nil || got != (id == "exact") {
			t.Fatalf("Authorize(%s) = %v, %v", id, got, err)
		}
	}
	column, err := verdict.Column("g.document", "Document")
	if err != nil {
		t.Fatal(err)
	}
	predicate, err := client.SQL().IsAuthorized(actor, "read", column, verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(t.Context(), "SELECT g.document FROM grants AS g WHERE "+predicate.SQL, predicate.Parameters...)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(ids, []string{"exact"}) {
		t.Fatalf("defensive SQL returned %v, %v", ids, err)
	}
}
