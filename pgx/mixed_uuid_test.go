package pgx_test

import (
	"fmt"
	"maps"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/postgres"
)

const mixedUUIDPolicy = `
	@database("postgres")
	@table("uuid_grants", actor_id: "text", resource_id: "uuid")
	declare uuid_grant(actor: User, resource: Document);
	@table("legacy_grants", actor_id: "text", resource_id: "%[1]s")
	declare legacy_grant(actor: User, resource: Document);
	@table("legacy_denials", actor_id: "text", resource_id: "%[1]s")
	declare legacy_denial(actor: User, resource: Document);

	visible(actor, doc) if uuid_grant(actor, doc);
	visible(actor, doc) if legacy_grant(actor, doc);
	allow(actor, "native", doc) if uuid_grant(actor, doc);
	allow(actor, "mixed", doc) if visible(actor, doc);
	deny(actor, "mixed", doc) if legacy_denial(actor, doc);
`

func TestMixedStorageKeepsOuterUUID(t *testing.T) {
	for _, legacyType := range []string{"text", "varchar"} {
		t.Run(legacyType, func(t *testing.T) {
			pool := testPool(t, fmt.Sprintf(`
				CREATE TABLE documents (id uuid PRIMARY KEY, label text UNIQUE NOT NULL);
				CREATE TABLE uuid_grants (actor_id text, resource_id uuid);
				CREATE TABLE legacy_grants (actor_id text, resource_id %[1]s);
				CREATE TABLE legacy_denials (actor_id text, resource_id %[1]s);

				INSERT INTO documents VALUES
				  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'native grant'),
				  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2', 'lowercase grant'),
				  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa3', 'uppercase grant'),
				  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa4', 'lowercase deny'),
				  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa5', 'no grant');
				INSERT INTO uuid_grants VALUES
				  ('alice', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1'),
				  ('alice', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa4');
				INSERT INTO legacy_grants VALUES
				  ('alice', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2'),
				  ('alice', 'AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAA3'),
				  ('alice', 'not-a-uuid');
				INSERT INTO legacy_denials VALUES
				  ('alice', 'AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAA1'),
				  ('alice', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa4'),
				  ('alice', 'not-a-uuid');
			`, legacyType))
			compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
				Authorization: true,
				Program:       fmt.Sprintf(mixedUUIDPolicy, legacyType),
				UseSearchPath: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			column, err := verdict.Column("n.id", "Document")
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name      string
				action    string
				options   verdict.SQLOptions
				lowering  string
				decisions map[string]bool
			}{
				{
					name:     "infer UUID from reachable mapping",
					action:   "native",
					lowering: `"n"\."id" IN \(SELECT DISTINCT`,
					decisions: map[string]bool{
						"native grant": true, "lowercase grant": false, "uppercase grant": false,
						"lowercase deny": true, "no grant": false,
					},
				},
				{
					name:     "mixed membership",
					action:   "mixed",
					options:  verdict.SQLOptions{PhysicalType: "uuid"},
					lowering: `"n"\."id" IN \(SELECT DISTINCT`,
					decisions: map[string]bool{
						"native grant": true, "lowercase grant": true, "uppercase grant": false,
						"lowercase deny": false, "no grant": false,
					},
				},
				{
					name:     "mixed direct correlation",
					action:   "mixed",
					options:  verdict.SQLOptions{PhysicalType: "uuid", Correlated: true, DirectOuterColumn: true},
					lowering: `"n"\."id" =|= "n"\."id"`,
					decisions: map[string]bool{
						"native grant": true, "lowercase grant": true, "uppercase grant": false,
						"lowercase deny": false, "no grant": false,
					},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					fragment, err := compiler.SQL().IsAuthorized(verdict.Identity("User", "alice"), tc.action, column, tc.options)
					if err != nil {
						t.Fatal(err)
					}
					if fragment.PhysicalType != "uuid" || strings.Contains(fragment.SQL, `"n"."id"::`) ||
						!regexp.MustCompile(tc.lowering).MatchString(fragment.SQL) {
						t.Fatalf("expected native UUID predicate containing %q:\n%s", tc.lowering, fragment.SQL)
					}
					if tc.action == "native" && (strings.Contains(fragment.SQL, "legacy_") || strings.Contains(fragment.SQL, `"resource_id"::text`)) {
						t.Fatalf("unreachable storage changed the native UUID branch:\n%s", fragment.SQL)
					}
					rows, err := pool.Query(t.Context(), "SELECT n.label, ("+fragment.SQL+") AS allowed FROM documents AS n", fragment.Parameters...)
					if err != nil {
						t.Fatalf("execute predicate: %v\n%s", err, fragment.SQL)
					}
					type decision struct {
						Label   string
						Allowed bool
					}
					results, err := pgx.CollectRows(rows, pgx.RowToStructByName[decision])
					if err != nil {
						t.Fatalf("read decisions: %v\n%s", err, fragment.SQL)
					}
					got := make(map[string]bool, len(results))
					for _, result := range results {
						got[result.Label] = result.Allowed
					}
					if !maps.Equal(got, tc.decisions) {
						t.Fatalf("decisions = %v, want %v\n%s", got, tc.decisions, fragment.SQL)
					}
				})
			}
		})
	}
}
