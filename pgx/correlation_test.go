package pgx_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
)

func TestSQLComposerCorrelatesActorAndResource(t *testing.T) {
	pool := testPool(t, `
		CREATE TABLE recipients (id text PRIMARY KEY);
		INSERT INTO recipients VALUES ('alice'), ('bob'), ('inactive'), ('suspended');
		CREATE TABLE documents (id text PRIMARY KEY);
		INSERT INTO documents VALUES ('a'), ('b');
		CREATE TABLE active_users (actor text);
		INSERT INTO active_users VALUES ('alice'), ('bob'), ('suspended');
		CREATE TABLE suspended_users (actor text);
		INSERT INTO suspended_users VALUES ('suspended');
		CREATE TABLE grants (actor text, document text);
		INSERT INTO grants VALUES ('alice', 'a'), ('alice', 'b'), ('bob', 'b'),
			('inactive', 'a'), ('suspended', 'a');
		CREATE TABLE blocked (actor text, document text);
		INSERT INTO blocked VALUES ('alice', 'b');
	`)
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{
		Authorization: true, UseSearchPath: true,
		Program: `
			@database("postgres")
			@table("active_users", actor: "text") declare active(User);
			@table("suspended_users", actor: "text") declare suspended(User);
			@table("grants", actor: "text", document: "text") declare grant(User, Document);
			@table("blocked", actor: "text", document: "text") declare blocked(User, Document);
			allow(u, "read", d) if active(u) and grant(u, d);
			deny(u: User, _, _) if suspended(u);
			deny(u, "read", d) if blocked(u, d);
		`,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, actor, resource, before, after string
		want                                 []string
	}{
		{
			name:  "fan-out",
			actor: "u.id", resource: "d.id",
			before: "SELECT u.id || '/' || d.id FROM recipients u CROSS JOIN documents d WHERE ",
			after:  " ORDER BY 1",
			want:   []string{"alice/a", "bob/b"},
		},
		{
			name:  "left join on",
			actor: "u.id", resource: "d.id",
			before: "SELECT u.id || '/' || coalesce(d.id, 'none') FROM recipients u LEFT JOIN documents d ON ",
			after:  " ORDER BY 1",
			want:   []string{"alice/a", "bob/b", "inactive/none", "suspended/none"},
		},
		{
			name:  "reuse resource with a different actor alias",
			actor: "actor_gate.id", resource: "d.id",
			before: "SELECT actor_gate.id || '/' || d.id FROM recipients actor_gate CROSS JOIN documents d WHERE ",
			after:  " ORDER BY 1",
			want:   []string{"alice/a", "bob/b"},
		},
		{
			name:  "distinct aliases shadow inner scans",
			actor: "grants_row.id", resource: "blocked_row.id",
			before: "SELECT grants_row.id || '/' || blocked_row.id FROM recipients grants_row CROSS JOIN documents blocked_row WHERE ",
			after:  " ORDER BY 1",
			want:   []string{"alice/a", "bob/b"},
		},
		{
			name:  "replacement alias is also in use",
			actor: "grants_row.id", resource: "verdict_local_grants_row.id",
			before: "SELECT grants_row.id || '/' || verdict_local_grants_row.id FROM recipients grants_row CROSS JOIN documents verdict_local_grants_row WHERE ",
			after:  " ORDER BY 1",
			want:   []string{"alice/a", "bob/b"},
		},
		{
			name:  "same alias shadows inner scan",
			actor: "grants_row.actor_id", resource: "grants_row.id",
			before: `SELECT grants_row.actor_id || '/' || grants_row.id
				FROM (SELECT u.id AS actor_id, d.id FROM recipients u CROSS JOIN documents d) grants_row WHERE `,
			after: " ORDER BY 1",
			want:  []string{"alice/a", "bob/b"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor, err := verdict.Column(tc.actor, "User")
			if err != nil {
				t.Fatal(err)
			}
			resource, err := verdict.Column(tc.resource, "Document")
			if err != nil {
				t.Fatal(err)
			}
			fragment, err := compiler.SQL().IsAuthorized(actor, "read", resource, verdict.SQLOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(fragment.SQL, "EXISTS (") || strings.Contains(fragment.SQL, "verdict_outer") {
				t.Fatalf("expected direct EXISTS correlation: %s", fragment.SQL)
			}
			for _, column := range []string{tc.actor, tc.resource} {
				reference := pgx.Identifier(strings.Split(column, ".")).Sanitize()
				if !strings.Contains(fragment.SQL, reference) {
					t.Fatalf("missing outer column %s: %s", reference, fragment.SQL)
				}
			}
			query := tc.before + fragment.SQL + tc.after
			if tc.name == "fan-out" {
				var plan string
				err := pool.QueryRow(t.Context(), "EXPLAIN (FORMAT JSON) "+query, fragment.Parameters...).Scan(&plan)
				if err != nil || strings.Contains(plan, `"InitPlan"`) {
					t.Fatalf("expected row-dependent actor gates: %v\n%s\n%s", err, plan, query)
				}
			}
			rows, err := pool.Query(t.Context(), query, fragment.Parameters...)
			if err != nil {
				t.Fatalf("query: %v\n%s", err, query)
			}
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, %v, want %v\n%s", got, err, tc.want, query)
			}
		})
	}
}

func TestSQLComposerCorrelatesIndependentPhysicalTypes(t *testing.T) {
	pool := testPool(t, `
		CREATE TABLE recipients (id text PRIMARY KEY);
		INSERT INTO recipients VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1'),
			('AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAA1'), ('external-user');
		CREATE TABLE documents (id uuid PRIMARY KEY, name text);
		INSERT INTO documents VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1', 'native'),
			('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2', 'imported'),
			('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb3', 'uppercase-document');
		CREATE TABLE grants (actor uuid, document uuid);
		INSERT INTO grants VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1',
			'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1');
		CREATE TABLE imported_grants (actor varchar, document text);
		INSERT INTO imported_grants VALUES
			('AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAA1', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2'),
			('external-user', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2'),
			('external-user', 'BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBB3'),
			('external-user', 'not-a-uuid');
	`)
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{
		Authorization: true, UseSearchPath: true,
		Program: `
			@database("postgres")
			@table("grants", actor: "uuid", document: "uuid") declare native_grant(User, Document);
			@table("imported_grants", actor: "varchar", document: "text") declare imported_grant(User, Document);
			allow(u, "read", d) if native_grant(u, d);
			allow(u, "read", d) if imported_grant(u, d);
		`,
	})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := verdict.Column("u.id", "User")
	if err != nil {
		t.Fatal(err)
	}
	resource, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := compiler.SQL().IsAuthorized(actor.WithPhysicalType("text"), "read",
		resource.WithPhysicalType("uuid"), verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fragment.SQL, `"d"."id"::text`) || !strings.Contains(fragment.SQL, "::uuid") {
		t.Fatalf("expected UUID conversion on the inner branch: %s", fragment.SQL)
	}
	query := "SELECT u.id || '/' || d.name FROM recipients u CROSS JOIN documents d WHERE " + fragment.SQL
	rows, err := pool.Query(t.Context(), query, fragment.Parameters...)
	if err != nil {
		t.Fatalf("query: %v\n%s", err, query)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	slices.Sort(got)
	want := []string{
		"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAA1/imported",
		"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1/native",
		"external-user/imported",
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v, want %v\n%s", got, err, want, query)
	}
}
