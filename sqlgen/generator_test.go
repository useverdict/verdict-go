package sqlgen_test

import (
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"testing"

	"useverdict.dev/go/verdict/sqlgen"
)

const policy = `
@database("postgres")
@profile("authorization")
declare $org: Organization;
declare $correlated: Organization;
@table("grants", actor_id: "uuid", document_id: "uuid", organization_id: "uuid")
declare grant(User, Document, Organization);
@context declare session(User, Document);
allow(user, "view", document) if grant(user, document, organization);
allow(user, "edit", document) if grant(user, document, $org);
allow(user, "push", document) if grant(user, document, $correlated);
allow(user, "context", document) if session(user, document);
`

func TestInlinePolicyDependencies(t *testing.T) {
	g, err := sqlgen.New(sqlgen.Config{Policy: policy, Lint: map[string]sqlgen.LintSeverity{"unguarded-projection-only": sqlgen.LintOff}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, call, want, err string
	}{
		{"independent", "User($7), 'view', Document(d.id)", " IN (\n      SELECT DISTINCT", ""},
		{"correlated", "User($7), 'view', Document(d.id), correlated => true", "EXISTS (", ""},
		{"bound", "User($7), 'view', Document($9)", "$9::uuid", ""},
		{"global", "User($7), 'edit', Document(d.id), org => d.organization_id", `"d"."organization_id"`, ""},
		{"global and option", "User($7), 'push', Document(d.id), $correlated => $8, correlated => true", "$8::uuid", ""},
		{"typed option name", "User($7), 'push', Document(d.id), correlated => Organization(:org)", ":org::uuid", ""},
		{"missing global", "User($7), 'edit', Document(d.id)", "", "missing runtime binding $org"},
		{"context", "User($7), 'context', Document(d.id)", "", "@context relation session/2"},
		{"unknown type", "Unknown($7), 'view', Document(d.id)", "", "unknown concrete policy type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sql, err := g.InlineSQL("queries.sql", "SELECT\n  verdict.is_authorized("+tc.call+")")
			if tc.err != "" {
				if err == nil || !strings.HasPrefix(err.Error(), "queries.sql:2:3: ") || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("expected diagnostic %q, got %v", tc.err, err)
				}
				return
			}
			if err != nil || !strings.Contains(sql, tc.want) || strings.Contains(sql, "verdict_outer") ||
				!strings.Contains(sql, "$7::uuid") || strings.Contains(sql, " ~ ") || strings.Contains(sql, "$1") {
				t.Fatalf("expected native static SQL containing %q, got %s, %v", tc.want, sql, err)
			}
		})
	}
}

func TestStaticSQLUsesEscapedLiteralsAndCallerBinds(t *testing.T) {
	g, err := sqlgen.New(sqlgen.Config{Policy: `
		@database("postgres")
		@table("grants", actor: "uuid", document: "uuid", role: "text")
		declare grant(User, Document, string);
		@table("role_actions", role: "text", action: "text")
		declare role_action(string, string);
		allow(user, action, document) if grant(user, document, role) and role_action(role, action) and role = "owner's\\role $19";
	`})
	if err != nil {
		t.Fatal(err)
	}
	actor := sqlgen.Input{Type: "User", Expr: "sqlc.arg(actor)::uuid"}
	candidates := sqlgen.Input{Type: "Document", Expr: "$9::uuid[]"}
	sql, err := g.FilterIDs(actor, "it's\\valid", candidates, sqlgen.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sqlc.arg(actor)::uuid", "$9::uuid[]", "E'owner''s\\\\role $19'", "E'it''s\\\\valid'"} {
		if !strings.Contains(sql, want) {
			t.Errorf("missing %q in %s", want, sql)
		}
	}
	if strings.Contains(sql, "sqlc.arg(actor)::uuid::") || strings.Contains(sql, "$1::") {
		t.Fatalf("unexpected bind or cast in %s", sql)
	}
}

func TestMixedPhysicalTypeRequiresExplicitCast(t *testing.T) {
	g, err := sqlgen.New(sqlgen.Config{Lint: map[string]sqlgen.LintSeverity{"unguarded-projection-only": sqlgen.LintOff}, Policy: policy + `
		@table("legacy_grants", actor_id: "uuid", document_id: "text")
		declare legacy_grant(User, Document);
		allow(user, "audit", document) if legacy_grant(user, document);
		allow(user, "audit", document) if grant(user, document, organization);
	`})
	if err != nil {
		t.Fatal(err)
	}
	view := "SELECT verdict.is_authorized(User($1), 'view', Document(d.id))"
	if got, err := g.InlineSQL("view.sql", view); err != nil || !strings.Contains(got, `"d"."id" IN (`) || strings.Contains(got, "legacy_grants") {
		t.Fatalf("expected native UUID membership on the reachable mapping, got %s, %v", got, err)
	}
	sql := strings.Replace(view, "'view'", "'audit'", 1)
	if _, err := g.InlineSQL("mixed.sql", sql); err == nil || !strings.Contains(err.Error(), "mixed.sql:1:8: resource: policy type Document has mixed PostgreSQL storage") {
		t.Fatalf("expected mixed storage diagnostic, got %v", err)
	}
	got, err := g.InlineSQL("mixed.sql", strings.Replace(sql, "d.id", "d.id::uuid", 1))
	if err != nil || !strings.Contains(got, `"d"."id" IN (`) || strings.Contains(got, `"d"."id"::`) {
		t.Fatalf("expected the UUID hint to preserve the bare outer column, got %s, %v", got, err)
	}
	got, err = g.InlineSQL("mixed.sql", strings.Replace(sql, "d.id", "d.id::text", 1))
	if err != nil || !strings.Contains(got, `"d"."id"::text COLLATE "C" IN (`) {
		t.Fatalf("expected text membership, got %s, %v", got, err)
	}
}

func TestTimestamptzInlinePredicates(t *testing.T) {
	for _, physical := range []string{"timestamptz:s", "timestamptz:ms"} {
		t.Run(physical, func(t *testing.T) {
			g, err := sqlgen.New(sqlgen.Config{Policy: `
    @database("postgres")
    @table("grants", actor: "text", stamp: "` + physical + `") declare grant(User, int);
    declare $now: int;
    allow(user, "read", stamp) if grant(user, stamp) and stamp > $now;
   `})
			if err != nil {
				t.Fatal(err)
			}
			for _, suffix := range []string{"", ", correlated => true"} {
				sql, err := g.InlineSQL("query.sql", "SELECT g.stamp FROM grants g WHERE verdict.is_authorized(User($1), 'read', int(g.stamp::"+physical+"), now => $2"+suffix+")")
				if err != nil || !strings.Contains(sql, "to_timestamp(") || !strings.Contains(sql, "$2::bigint") || strings.Contains(sql, "::timestamptz:") {
					t.Fatalf("invalid timestamp predicate: %s, %v", sql, err)
				}
			}
		})
	}
}

func TestUngrantedIDsUseDeclaredUUID(t *testing.T) {
	g, err := sqlgen.New(sqlgen.Config{Policy: `@database("postgres") @table("docs", id: "uuid") declare doc(Document); @table("users", id: "uuid") declare user(User);`})
	if err != nil {
		t.Fatal(err)
	}
	got, err := g.InlineSQL("query.sql", `SELECT d.id FROM docs d JOIN verdict.authorized_ids(User($1), 'ungranted_action', Document) AS permitted(id) ON permitted.id = d.id`)
	if err != nil || !strings.Contains(got, "NULL::uuid") {
		t.Fatalf("expected empty UUID set: %s, %v", got, err)
	}
}

func TestUngrantedIDsUUIDPostgres(t *testing.T) {
	url := os.Getenv("VERDICT_PG_TEST_URL")
	if url == "" {
		t.Skip("VERDICT_PG_TEST_URL is unset")
	}
	conn, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	if _, err = conn.Exec(t.Context(), `CREATE TEMP TABLE docs (id uuid PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	g, err := sqlgen.New(sqlgen.Config{Policy: `@database("postgres") @table("docs", id: "uuid") declare doc(Document); @table("users", id: "uuid") declare user(User);`})
	if err != nil {
		t.Fatal(err)
	}
	sql, err := g.InlineSQL("query.sql", `SELECT d.id FROM docs d JOIN verdict.authorized_ids(User($1), 'ungranted_action', Document) AS permitted(id) ON permitted.id = d.id`)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(t.Context(), sql)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("expected no rows")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
