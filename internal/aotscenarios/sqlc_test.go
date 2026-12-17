package aotfixture_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"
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
		ungranted     = "77777777-7777-7777-7777-777777777777"
	)
	if _, err := conn.Exec(ctx, `
		INSERT INTO sqlc_documents VALUES ('`+readable+`'), ('`+otherDocument+`'), ('`+ungranted+`');
		INSERT INTO sqlc_document_grants VALUES
		    ('`+actor+`', '`+readable+`', '`+org+`'),
		    ('`+actor+`', '`+readable+`', '`+org+`'),
		    ('`+actor+`', '`+otherDocument+`', '`+otherOrg+`'),
		    ('`+otherActor+`', '`+otherDocument+`', '`+org+`');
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
	generated := documents.New(conn)
	for _, tc := range []struct {
		name, actor, org string
		want             []string
	}{
		{"matching grant", actor, org, []string{readable}},
		{"different organization", actor, otherOrg, []string{otherDocument}},
		{"different actor", otherActor, org, []string{otherDocument}},
		{"no match", otherActor, otherOrg, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{
				"organization": verdict.Identity("Organization", tc.org),
			})
			result, err := dynamic.Enumerate(ctx, verdict.Identity("User", tc.actor), "read", verdict.Typed("Document"), runtime)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, term := range result.Values {
				want = append(want, term.Text())
			}
			slices.Sort(want)
			if !slices.Equal(want, tc.want) {
				t.Fatalf("dynamic result = %v, want %v", want, tc.want)
			}
			list, err := generated.ListReadable(ctx, documents.ListReadableParams{
				ActorID: asUUID(tc.actor), OrganizationID: asUUID(tc.org),
			})
			if err != nil {
				t.Fatal(err)
			}
			correlated, err := generated.ListReadableCorrelated(ctx, documents.ListReadableCorrelatedParams{
				ActorID: asUUID(tc.actor), OrganizationID: asUUID(tc.org),
			})
			if err != nil {
				t.Fatal(err)
			}
			for name, rows := range map[string][]pgtype.UUID{"uncorrelated": list, "correlated": correlated} {
				var got []string
				for _, id := range rows {
					got = append(got, uuid.UUID(id.Bytes).String())
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s = %v, dynamic = %v", name, got, want)
				}
			}
		})
	}
}
