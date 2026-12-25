package aotfixture_test

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictcompact"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictmono"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictpolyuuid"
	verdictpgx "useverdict.dev/go/verdict/pgx"
)

func TestGeneratedPolymorphicParity(t *testing.T) {
	conn := postgresFixture(t)
	ctx := t.Context()
	const user = "11111111-1111-1111-1111-111111111111"
	const team = "22222222-2222-2222-2222-222222222222"
	const teamDoc = "33333333-3333-3333-3333-333333333333"
	const workspaceDoc = "44444444-4444-4444-4444-444444444444"
	const serviceDoc = "55555555-5555-5555-5555-555555555555"

	_, err := conn.Exec(ctx, `
		CREATE TABLE poly_team_grants (subject uuid, container uuid);
		CREATE TABLE poly_workspace_grants (subject uuid, container varchar COLLATE "POSIX");
		CREATE TABLE poly_service_grants (subject text COLLATE "C", container text COLLATE "C");
		CREATE TABLE poly_team_documents (container uuid, document uuid);
		CREATE TABLE poly_workspace_documents (container text COLLATE "POSIX", document uuid);
		INSERT INTO poly_team_grants VALUES ('`+user+`', '`+team+`'), ('`+user+`', NULL);
		INSERT INTO poly_workspace_grants VALUES ('`+user+`', 'design'), ('`+user+`', 'design');
		INSERT INTO poly_service_grants VALUES ('`+user+`', 'build');
		INSERT INTO poly_team_documents VALUES ('`+team+`', '`+teamDoc+`');
		INSERT INTO poly_workspace_documents VALUES ('design', '`+workspaceDoc+`'), ('build', '`+serviceDoc+`');
	`)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := verdict.NewAuthorizationClient(verdict.Config{Program: read(t, "polymorphic.vd"), Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	mono, compact := verdictmono.New(conn), verdictcompact.New(conn)
	if err := mono.VerifyTables(ctx); err != nil {
		t.Fatal(err)
	}
	if err := compact.VerifyTables(ctx); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		actorType    string
		monoActor    verdictmono.EntityRef
		compactActor verdictcompact.EntityRef
		want         []string
	}{
		{"User", verdictmono.User(user), verdictcompact.User(user), []string{teamDoc, workspaceDoc}},
		{"ServiceAccount", verdictmono.ServiceAccount(user), verdictcompact.ServiceAccount(user), []string{serviceDoc}},
	} {
		t.Run(tc.actorType, func(t *testing.T) {
			actor := verdict.Identity(tc.actorType, user)
			baseline, err := dynamic.Query(ctx, verdict.Query{Name: "visible", Terms: []verdict.Term{actor, verdict.Var("document")}})
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, row := range baseline.Bindings {
				ids = append(ids, row["document"].Text())
			}
			slices.Sort(ids)
			if !slices.Equal(slices.Compact(ids), tc.want) {
				t.Fatalf("dynamic documents = %v, want %v", ids, tc.want)
			}
			mDocs, err := mono.Documents(ctx, tc.monoActor)
			assertIDs(t, mDocs, err, tc.want)
			cDocs, err := compact.Documents(ctx, tc.compactActor)
			assertIDs(t, cDocs, err, tc.want)

			mList, _, err := mono.Document().Enumerate(ctx, tc.monoActor, verdictmono.DocumentView)
			assertIDs(t, mList, err, tc.want)
			cList, _, err := compact.Document().Enumerate(ctx, tc.compactActor, verdictcompact.DocumentView)
			assertIDs(t, cList, err, tc.want)

			for _, id := range []string{teamDoc, workspaceDoc, serviceDoc} {
				for _, action := range []string{"view", "edit"} {
					resource := verdict.Identity("Document", id)
					want, err := dynamic.Authorize(ctx, actor, action, resource)
					if err != nil {
						t.Fatal(err)
					}
					gotMono, monoErr := mono.Document().Authorize(ctx, tc.monoActor, verdictmono.DocumentAction(action), id)
					gotCompact, compactErr := compact.Document().Authorize(ctx, tc.compactActor, verdictcompact.DocumentAction(action), id)
					if monoErr != nil || compactErr != nil || gotMono != want || gotCompact != want {
						t.Errorf("%s %s: monomorphic %v (%v), compact %v (%v), dynamic %v", action, id, gotMono, monoErr, gotCompact, compactErr, want)
					}
				}
			}
		})
	}

	mHas, monoErr := mono.HasContainer(ctx, verdictmono.User(user), verdictmono.Team(team))
	cHas, compactErr := compact.HasContainer(ctx, verdictcompact.User(user), verdictcompact.Team(team))
	if monoErr != nil || compactErr != nil || !mHas || !cHas {
		t.Fatalf("UUID container: monomorphic %v (%v), compact %v (%v)", mHas, monoErr, cHas, compactErr)
	}
	mHas, monoErr = mono.HasContainer(ctx, verdictmono.ServiceAccount(user), verdictmono.Team(team))
	cHas, compactErr = compact.HasContainer(ctx, verdictcompact.ServiceAccount(user), verdictcompact.Team(team))
	if monoErr != nil || compactErr != nil || mHas || cHas {
		t.Fatalf("wrong actor type: monomorphic %v (%v), compact %v (%v)", mHas, monoErr, cHas, compactErr)
	}

	mGroups, err := mono.Containers(ctx, verdictmono.User(user))
	assertPolymorphicGroups(t, mGroups, err, team)
	cGroups, err := compact.Containers(ctx, verdictcompact.User(user))
	assertPolymorphicGroups(t, cGroups, err, team)
}

func assertIDs(t *testing.T, got []string, err error, want []string) {
	t.Helper()
	slices.Sort(got)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v (%v), want %v", got, err, want)
	}
}

func assertPolymorphicGroups[T interface {
	Identity() (string, string, error)
}](t *testing.T, groups []T, err error, team string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, group := range groups {
		kind, id, err := group.Identity()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, kind+":"+id)
	}
	assertIDs(t, got, nil, []string{"Team:" + team, "WorkspaceSlug:design"})
}

func TestGeneratedPolymorphicQueryAcceptsLegacyUUIDText(t *testing.T) {
	team := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	tx := scriptedTx{query: func(context.Context) (pgx.Rows, error) {
		return &scriptedRows{values: [][]any{
			{"identity:Team", "legacy-id"},
			{"identity:Team", team.String()},
		}}, nil
	}}
	groups, err := verdictpolyuuid.New(tx).Containers(t.Context(), verdictpolyuuid.User(team))
	if err != nil || len(groups) != 2 {
		t.Fatalf("Containers = %v, %v", groups, err)
	}
	for i, want := range []struct {
		text  string
		value any
	}{
		{"legacy-id", "legacy-id"},
		{team.String(), team},
	} {
		kind, text, err := groups[i].Identity()
		if kind != "Team" || text != want.text || err != nil {
			t.Errorf("Identity = %q, %q, %v", kind, text, err)
		}
		kind, id := groups[i].DecisionIdentity()
		if kind != "Team" || !id.Present() || id.Value() != want.value || id.String() != want.text {
			t.Errorf("DecisionIdentity = %q, %#v", kind, id)
		}
	}
}
