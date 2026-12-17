package aotfixture_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/aotscenarios/sqlc/documents"
	verdictpgx "useverdict.dev/go/verdict/pgx"
)

func TestGeneratedSQLCParity(t *testing.T) {
	conn := postgresFixture(t)
	ctx := t.Context()
	if _, err := conn.Exec(ctx, read(t, "sqlc/schema.sql")); err != nil {
		t.Fatal(err)
	}
	const (
		actor         = "11111111-1111-1111-1111-111111111111"
		otherActor    = "22222222-2222-2222-2222-222222222222"
		org           = "33333333-3333-3333-3333-333333333333"
		otherOrg      = "44444444-4444-4444-4444-444444444444"
		readable      = "55555555-5555-5555-5555-555555555555"
		otherDocument = "66666666-6666-6666-6666-666666666666"
		serviceOnly   = "77777777-7777-7777-7777-777777777777"
	)
	if _, err := conn.Exec(ctx, `
		INSERT INTO sqlc_documents VALUES
		    ('`+readable+`', NULL, 'root'),
		    ('`+otherDocument+`', '`+readable+`', 'child'),
		    ('`+serviceOnly+`', '`+readable+`', 'service document');
		INSERT INTO sqlc_document_grants VALUES
		    ('`+actor+`', '`+readable+`', '`+org+`'),
		    ('`+actor+`', '`+readable+`', '`+org+`'),
		    ('`+actor+`', '`+otherDocument+`', '`+org+`'),
		    ('`+actor+`', '`+otherDocument+`', '`+otherOrg+`'),
		    ('`+otherActor+`', '`+otherDocument+`', '`+org+`');
		INSERT INTO sqlc_document_edits VALUES ('`+actor+`', '`+readable+`', '`+org+`');
		INSERT INTO sqlc_service_grants VALUES ('`+actor+`', '`+serviceOnly+`', '`+org+`');
		INSERT INTO sqlc_users VALUES ('`+actor+`'), ('`+otherActor+`');
		INSERT INTO sqlc_legacy_grants VALUES
		    ('`+actor+`', '`+serviceOnly+`', '`+org+`'),
		    ('`+actor+`', 'legacy text ID', '`+org+`');
	`); err != nil {
		t.Fatal(err)
	}
	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend, Program: read(t, "sqlc/policy.vd"),
	})
	if err != nil {
		t.Fatal(err)
	}
	asUUID := func(id string) pgtype.UUID {
		return pgtype.UUID{Bytes: uuid.MustParse(id), Valid: true}
	}
	asStrings := func(ids []pgtype.UUID) []string {
		var values []string
		for _, id := range ids {
			values = append(values, uuid.UUID(id.Bytes).String())
		}
		return values
	}
	bindOrganization := func(id string) verdict.CallOption {
		return verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{
			"organization": verdict.Identity("Organization", id),
		})
	}
	enumerate := func(t *testing.T, actorType, actorID, orgID string) []string {
		t.Helper()
		result, err := dynamic.Enumerate(ctx, verdict.Identity(actorType, actorID), "read", verdict.Typed("Document"), bindOrganization(orgID))
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, term := range result.Values {
			ids = append(ids, term.Text())
		}
		slices.Sort(ids)
		return ids
	}
	checkRows := func(t *testing.T, got []pgtype.UUID, err error, want []string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if ids := asStrings(got); !slices.Equal(ids, want) {
			t.Errorf("IDs = %v, want %v", ids, want)
		}
	}

	generated := documents.New(conn)
	for _, tc := range []struct {
		name, actor, org string
		want             []string
	}{
		{"matching grants", actor, org, []string{readable, otherDocument}},
		{"different organization", actor, otherOrg, []string{otherDocument}},
		{"different actor", otherActor, org, []string{otherDocument}},
		{"no match", otherActor, otherOrg, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := enumerate(t, "User", tc.actor, tc.org)
			if !slices.Equal(want, tc.want) {
				t.Fatalf("dynamic result = %v, want %v", want, tc.want)
			}
			actorID, orgID := asUUID(tc.actor), asUUID(tc.org)
			for _, query := range []struct {
				name string
				list func() ([]pgtype.UUID, error)
			}{
				{"set-based", func() ([]pgtype.UUID, error) {
					return generated.ListReadable(ctx, documents.ListReadableParams{ActorID: actorID, OrganizationID: orgID})
				}},
				{"correlated", func() ([]pgtype.UUID, error) {
					return generated.ListReadableCorrelated(ctx, documents.ListReadableCorrelatedParams{ActorID: actorID, OrganizationID: orgID})
				}},
				{"IN", func() ([]pgtype.UUID, error) {
					return generated.ListReadableIn(ctx, documents.ListReadableInParams{ActorID: actorID, OrganizationID: orgID})
				}},
				{"JOIN", func() ([]pgtype.UUID, error) {
					return generated.ListReadableJoin(ctx, documents.ListReadableJoinParams{ActorID: actorID, OrganizationID: orgID})
				}},
			} {
				t.Run(query.name, func(t *testing.T) {
					got, err := query.list()
					checkRows(t, got, err, want)
				})
			}

			details, err := generated.ListReadableDetails(ctx, documents.ListReadableDetailsParams{ActorID: actorID, OrganizationID: orgID})
			if err != nil {
				t.Fatal(err)
			}
			if len(details) != len(want) {
				t.Fatalf("detail rows = %v, want IDs %v", details, want)
			}
			for i, detail := range details {
				canEdit, err := dynamic.Authorize(ctx, verdict.Identity("User", tc.actor), "edit",
					verdict.Identity("Document", want[i]), bindOrganization(tc.org))
				if err != nil {
					t.Fatal(err)
				}
				var parentID pgtype.UUID
				if want[i] == otherDocument && slices.Contains(want, readable) {
					parentID = asUUID(readable)
				}
				if detail.ID != asUUID(want[i]) || detail.CanEdit != canEdit ||
					!detail.CanDescribe || detail.ReadableParentID != parentID {
					t.Errorf("detail = %+v, want ID %s, can_edit %t, can_describe true, parent %v",
						detail, want[i], canEdit, parentID)
				}
			}

			tree, err := generated.ListReadableTree(ctx, documents.ListReadableTreeParams{ActorID: actorID, OrganizationID: orgID})
			var wantTree []string
			if slices.Contains(want, readable) {
				wantTree = want
			}
			checkRows(t, tree, err, wantTree)
		})
	}

	t.Run("service account", func(t *testing.T) {
		want := enumerate(t, "ServiceAccount", actor, org)
		if !slices.Equal(want, []string{serviceOnly}) {
			t.Fatalf("dynamic service result = %v, want %s", want, serviceOnly)
		}
		got, err := generated.ListServiceReadable(ctx, documents.ListServiceReadableParams{
			ServiceID: asUUID(actor), OrganizationID: asUUID(org),
		})
		checkRows(t, got, err, want)
	})
	t.Run("outer actor and organization", func(t *testing.T) {
		got, err := generated.ListReaders(ctx, asUUID(readable))
		checkRows(t, got, err, []string{actor})
	})

	t.Run("fan-out over actor and resource columns", func(t *testing.T) {
		var want []documents.ListReadFanoutRow
		for _, user := range []string{actor, otherActor} {
			for _, id := range enumerate(t, "User", user, org) {
				want = append(want, documents.ListReadFanoutRow{ActorID: asUUID(user), DocumentID: asUUID(id)})
			}
		}
		got, err := generated.ListReadFanout(ctx, asUUID(org))
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("fan-out got %v, %v, want %v", got, err, want)
		}
	})
	t.Run("reachable UUID and text storage", func(t *testing.T) {
		got, err := generated.ListAuditable(ctx, documents.ListAuditableParams{
			ActorID: asUUID(actor), OrganizationID: asUUID(org),
		})
		checkRows(t, got, err, []string{readable, otherDocument, serviceOnly})
		got, err = generated.ListAuditable(ctx, documents.ListAuditableParams{
			ActorID: asUUID(otherActor), OrganizationID: asUUID(otherOrg),
		})
		checkRows(t, got, err, nil)
	})

	for _, mutation := range []struct {
		name, allowedTitle string
		run                func(*documents.Queries, pgtype.UUID) (pgtype.UUID, error)
	}{
		{"UPDATE", "changed", func(q *documents.Queries, actorID pgtype.UUID) (pgtype.UUID, error) {
			return q.UpdateDocument(ctx, documents.UpdateDocumentParams{
				ID: asUUID(readable), Title: "changed", ActorID: actorID, OrganizationID: asUUID(org),
			})
		}},
		{"ON CONFLICT DO UPDATE", "replaced", func(q *documents.Queries, actorID pgtype.UUID) (pgtype.UUID, error) {
			return q.UpsertDocument(ctx, documents.UpsertDocumentParams{
				ID: asUUID(readable), Title: "replaced", ActorID: actorID, OrganizationID: asUUID(org),
			})
		}},
		{"DELETE", "", func(q *documents.Queries, actorID pgtype.UUID) (pgtype.UUID, error) {
			return q.DeleteDocument(ctx, documents.DeleteDocumentParams{
				ID: asUUID(readable), ActorID: actorID, OrganizationID: asUUID(org),
			})
		}},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			for _, actorID := range []string{otherActor, actor} {
				t.Run(actorID, func(t *testing.T) {
					want, err := dynamic.Authorize(ctx, verdict.Identity("User", actorID), "edit",
						verdict.Identity("Document", readable), bindOrganization(org))
					if err != nil {
						t.Fatal(err)
					}
					tx, err := conn.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer tx.Rollback(ctx)
					got, err := mutation.run(documents.New(tx), asUUID(actorID))
					if want && (err != nil || got != asUUID(readable)) {
						t.Fatalf("authorized mutation returned %v, %v", got, err)
					}
					if !want && !errors.Is(err, pgx.ErrNoRows) {
						t.Fatalf("denied mutation returned %v, %v", got, err)
					}
					var title string
					err = tx.QueryRow(ctx, "SELECT title FROM sqlc_documents WHERE id = $1", asUUID(readable)).Scan(&title)
					wantTitle := "root"
					if want {
						wantTitle = mutation.allowedTitle
					}
					if want && mutation.name == "DELETE" {
						if !errors.Is(err, pgx.ErrNoRows) {
							t.Fatalf("deleted document query returned %q, %v", title, err)
						}
					} else if err != nil || title != wantTitle {
						t.Fatalf("document title = %q, %v, want %q", title, err, wantTitle)
					}
				})
			}
		})
	}
}
