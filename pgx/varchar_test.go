package pgx_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
)

func TestVarcharColumnsEndToEnd(t *testing.T) {
	const uuidDoc = "a1234567-1234-1234-1234-123456789abc"
	pool := testPool(t, `
		CREATE TABLE grants (actor_id varchar, resource_id varchar(32), role varchar(32));
		CREATE TABLE edges (child_id varchar(64), parent_id varchar(32));
		CREATE TABLE denies (actor_id varchar(32), resource_id varchar);
		CREATE TABLE documents (id varchar(64));
		CREATE TABLE uuid_grants (actor_id varchar(32), resource_id uuid);
		CREATE TABLE uuid_labels (resource_id varchar(64), label varchar(32));

		INSERT INTO grants VALUES ('alice', 'root', 'reader'), ('alice', 'direct', 'reader');
		INSERT INTO edges VALUES ('child', 'root'), ('grandchild', 'child'), ('denied_child', 'root');
		INSERT INTO denies VALUES ('alice', 'denied_child');
		INSERT INTO documents VALUES ('root'), ('child'), ('grandchild'), ('direct'), ('denied_child'), ('other');
		INSERT INTO uuid_grants VALUES ('alice', '`+uuidDoc+`');
		INSERT INTO uuid_labels VALUES ('`+uuidDoc+`', 'public');
	`)

	for _, mappingType := range []string{"text", "varchar"} {
		t.Run("mapping="+mappingType, func(t *testing.T) {
			backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
			if err != nil {
				t.Fatal(err)
			}
			program := `@database("postgres")
				@table("grants", actor_id: "` + mappingType + `", resource_id: "` + mappingType + `")
				declare grant(actor: User, resource: Document);
				@table("edges", child_id: "` + mappingType + `", parent_id: "` + mappingType + `")
				declare parent(child: Document, parent: Document);
				@table("denies", actor_id: "` + mappingType + `", resource_id: "` + mappingType + `")
				declare blocked(actor: User, resource: Document);
				reachable(actor, doc) if grant(actor, doc);
				reachable(actor, doc) if parent(doc, p) and reachable(actor, p);
				allow(actor, "read", doc) if reachable(actor, doc);
				deny(actor, "read", doc) if blocked(actor, doc);`

			client, err := verdict.NewAuthorizationClient(verdict.Config{
				Backend: backend,
				Program: program,
			})
			if err != nil {
				t.Fatal(err)
			}

			if err := client.VerifyTables(t.Context()); err != nil {
				t.Fatalf("VerifyTables failed for %s mapping on varchar columns: %v", mappingType, err)
			}

			actor := verdict.Identity("User", "alice")

			// Authorize & Enforce
			for _, tc := range []struct {
				doc  string
				want bool
			}{
				{"root", true},
				{"child", true},
				{"grandchild", true},
				{"direct", true},
				{"denied_child", false},
				{"other", false},
			} {
				allowed, err := client.Authorize(t.Context(), actor, "read", doc(tc.doc))
				if err != nil || allowed != tc.want {
					t.Fatalf("Authorize(%s) = %t, %v; want %t", tc.doc, allowed, err, tc.want)
				}
				err = client.Enforce(t.Context(), actor, "read", doc(tc.doc))
				if tc.want && err != nil {
					t.Fatalf("Enforce(%s) unexpected error: %v", tc.doc, err)
				}
				if !tc.want {
					var denied *verdict.AuthorizationDeniedError
					if !errors.As(err, &denied) {
						t.Fatalf("Enforce(%s) = %v, want AuthorizationDeniedError", tc.doc, err)
					}
				}
			}

			// Enumerate
			enumRes, err := client.Enumerate(t.Context(), actor, "read", verdict.Typed("Document"))
			if err != nil {
				t.Fatal(err)
			}
			var gotEnum []string
			for _, v := range enumRes.Values {
				gotEnum = append(gotEnum, v.Text())
			}
			slices.Sort(gotEnum)
			wantEnum := []string{"child", "direct", "grandchild", "root"}
			if !slices.Equal(gotEnum, wantEnum) {
				t.Fatalf("Enumerate = %v, want %v", gotEnum, wantEnum)
			}

			// Filter
			candidates := []verdict.GroundTerm{doc("other"), doc("denied_child"), doc("grandchild"), doc("direct"), doc("grandchild")}
			filtered, err := verdict.Filter(t.Context(), client, actor, "read", candidates)
			if err != nil {
				t.Fatal(err)
			}
			wantFiltered := []verdict.GroundTerm{doc("grandchild"), doc("direct"), doc("grandchild")}
			if !slices.Equal(filtered, wantFiltered) {
				t.Fatalf("Filter = %v, want %v", filtered, wantFiltered)
			}

			// SQL().Exists correlated against varchar(64) outer column
			col, err := verdict.Column("d.id", "Document")
			if err != nil {
				t.Fatal(err)
			}
			existsFrag, err := client.SQL().IsAuthorized(actor, "read", col, verdict.SQLOptions{PhysicalType: mappingType})
			if err != nil {
				t.Fatal(err)
			}
			rows, err := pool.Query(t.Context(), "SELECT d.id FROM documents AS d WHERE "+existsFrag.SQL+" ORDER BY d.id", existsFrag.Parameters...)
			if err != nil {
				t.Fatal(err)
			}
			gotExists, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(gotExists, wantEnum) {
				t.Fatalf("SQL().Exists rows = %v, want %v", gotExists, wantEnum)
			}

			// SQL().Enumerate
			enumFrag, err := client.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Document"), verdict.SQLOptions{PhysicalType: mappingType})
			if err != nil {
				t.Fatal(err)
			}
			rows, err = pool.Query(t.Context(), "SELECT value FROM ("+enumFrag.SQL+") AS q ORDER BY value", enumFrag.Parameters...)
			if err != nil {
				t.Fatal(err)
			}
			gotSQLEnum, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(gotSQLEnum, wantEnum) {
				t.Fatalf("SQL().Enumerate rows = %v, want %v", gotSQLEnum, wantEnum)
			}
		})
	}

	t.Run("ResourceReachability SQL().Exists with mixed varchar lengths", func(t *testing.T) {
		backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
		if err != nil {
			t.Fatal(err)
		}
		client, err := verdict.NewAuthorizationClient(verdict.Config{
			Backend: backend,
			Program: `@database("postgres")
				@table("grants", actor_id: "varchar", resource_id: "varchar")
				declare grant(actor: User, resource: Document);
				@table("edges", child_id: "varchar", parent_id: "varchar")
				declare parent(child: Document, parent: Document);
				reachable(actor, doc) if grant(actor, doc);
				reachable(actor, doc) if parent(doc, p) and reachable(actor, p);
				allow(actor, "read", doc) if reachable(actor, doc);`,
		})
		if err != nil {
			t.Fatal(err)
		}
		col, err := verdict.Column("d.id", "Document")
		if err != nil {
			t.Fatal(err)
		}
		frag, err := client.SQL().IsAuthorized(verdict.Identity("User", "alice"), "read", col, verdict.SQLOptions{})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := pool.Query(t.Context(), "SELECT d.id FROM documents AS d WHERE "+frag.SQL+" ORDER BY d.id", frag.Parameters...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"child", "denied_child", "direct", "grandchild", "root"}
		if !slices.Equal(got, want) {
			t.Fatalf("ResourceReachability Exists rows = %v, want %v", got, want)
		}

		// Filter on allow-only recursive hierarchy exercises candidateWalk.
		actor := verdict.Identity("User", "alice")
		filtered, err := verdict.Filter(t.Context(), client, actor, "read", []verdict.GroundTerm{doc("other"), doc("grandchild"), doc("direct")})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(filtered, []verdict.GroundTerm{doc("grandchild"), doc("direct")}) {
			t.Fatalf("candidateWalk Filter = %v, want [grandchild direct]", filtered)
		}

		// GeneralClient.Prove on recursive varchar(64)/varchar(32) hierarchy exercises mappedProofPath.
		general, err := verdict.NewGeneralClient(verdict.Config{
			Backend: backend,
			Program: `@database("postgres")
				@table("grants", actor_id: "varchar", resource_id: "varchar")
				declare grant(actor: User, resource: Document);
				@table("edges", child_id: "varchar", parent_id: "varchar")
				declare parent(child: Document, parent: Document);
				reachable(actor, doc) if grant(actor, doc);
				reachable(actor, doc) if parent(doc, p) and reachable(actor, p);
				allow(actor, "read", doc) if reachable(actor, doc);`,
		})
		if err != nil {
			t.Fatal(err)
		}
		proof, err := general.Prove(t.Context(), verdict.Query{
			Name:  "allow",
			Terms: []verdict.Term{actor, verdict.String("read"), doc("grandchild")},
		})
		if err != nil || !proof.Result || proof.Evidence == nil {
			t.Fatalf("mappedProofPath Prove(grandchild) = %+v, %v; want proven with evidence", proof, err)
		}
		checked, err := general.Check(t.Context(), verdict.Query{
			Name:  "reachable",
			Terms: []verdict.Term{actor, doc("grandchild")},
		})
		if err != nil || !checked {
			t.Fatalf("mappedReachability Check(grandchild) = %t, %v; want true", checked, err)
		}
	})

	t.Run("uuid joined with varchar", func(t *testing.T) {
		backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
		if err != nil {
			t.Fatal(err)
		}
		client, err := verdict.NewAuthorizationClient(verdict.Config{
			Backend: backend,
			Program: `@database("postgres")
				@table("uuid_grants", actor_id: "varchar", resource_id: "uuid")
				declare grant(actor: User, resource: Document);
				@table("uuid_labels", resource_id: "varchar", label: "varchar")
				declare labeled(resource: Document, label: string);
				allow(actor, "read", doc) if grant(actor, doc) and labeled(doc, "public");`,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyTables(t.Context()); err != nil {
			t.Fatalf("VerifyTables failed on uuid + varchar tables: %v", err)
		}
		allowed, err := client.Authorize(t.Context(), verdict.Identity("User", "alice"), "read", doc(uuidDoc))
		if err != nil || !allowed {
			t.Fatalf("uuid <-> varchar Authorize = %t, %v; want true", allowed, err)
		}
		enumRes, err := client.Enumerate(t.Context(), verdict.Identity("User", "alice"), "read", verdict.Typed("Document"))
		if err != nil || !slices.Equal(enumRes.Values, []verdict.GroundTerm{doc(uuidDoc)}) {
			t.Fatalf("uuid <-> varchar Enumerate = %+v, %v; want [%s]", enumRes.Values, err, uuidDoc)
		}
	})
}

func TestVerifyTablesVarcharCollationAndTypeMismatches(t *testing.T) {
	pool := testPool(t, `
		CREATE COLLATION nondet (provider = icu, locale = 'und', deterministic = false);
		CREATE TYPE doc_status AS ENUM ('draft', 'published');
		CREATE TABLE checked (
			nd_vc varchar(64) COLLATE nondet,
			fixed char(10),
			status doc_status,
			num bigint
		);
	`)
	for _, mappingType := range []string{"text", "varchar"} {
		t.Run("mapping="+mappingType, func(t *testing.T) {
			backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
			if err != nil {
				t.Fatal(err)
			}
			client, err := verdict.NewGeneralClient(verdict.Config{
				Backend: backend,
				Program: `@database("postgres")
					@table("checked", nd_vc: "` + mappingType + `", fixed: "` + mappingType + `", status: "` + mappingType + `") declare checked(a: string, b: string, c: string);
					@table("checked", num: "` + mappingType + `")
					declare checked_number(d: string);`,
			})
			if err != nil {
				t.Fatal(err)
			}
			var mismatch *verdict.TableVerificationError
			if err := client.VerifyTables(t.Context()); !errors.As(err, &mismatch) {
				t.Fatalf("expected TableVerificationError, got %v", err)
			}
			got := make(map[string]string, len(mismatch.Issues))
			for _, issue := range mismatch.Issues {
				got[issue.Column] = issue.Kind
			}
			want := map[string]string{
				"nd_vc":  "non-deterministic-collation",
				"fixed":  "type-mismatch",
				"status": "type-mismatch",
				"num":    "type-mismatch",
			}
			if len(got) != len(want) {
				t.Fatalf("issues = %+v, want %v", mismatch.Issues, want)
			}
			for col, wantKind := range want {
				if got[col] != wantKind {
					t.Errorf("column %q issue = %q, want %q", col, got[col], wantKind)
				}
			}
		})
	}
}
