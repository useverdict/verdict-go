package aotfixture_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/aot"
	aotpgx "useverdict.dev/go/verdict/aot/pgx"
	general "useverdict.dev/go/verdict/internal/aotscenarios/general/sdk"
	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictrecursive"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictroles"
	"useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictsql"
	verdictpgx "useverdict.dev/go/verdict/pgx"
)

func TestGeneratedAuthorizationParity(t *testing.T) {
	conn := postgresFixture(t)
	ctx := t.Context()
	policy := read(t, "policy.vd")
	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := verdict.NewAuthorizationClient(verdict.Config{Program: policy, Backend: backend})
	if err != nil {
		t.Fatal(err)
	}

	root := sdk.New(conn)
	if err := root.VerifyTables(ctx); err != nil {
		t.Fatal(err)
	}
	client := root.Bind(sdk.Bindings{Org: "org"})
	doc := client.Document()
	action := sdk.DocumentRead
	user := sdk.User("alice")
	service := sdk.ServiceAccount("deploy")
	runtime := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"org": verdict.Identity("Org", "org")})
	emergency := sdk.WithEmergency([]sdk.EmergencyContextRow{{Value1: "alice", Value2: "emergency"}})
	facts := verdict.WithContextFacts([]verdict.Fact{{Name: "emergency", Terms: []verdict.GroundTerm{verdict.Identity("User", "alice"), verdict.Identity("Document", "emergency")}}})
	for _, tc := range []struct {
		name, actorType, actorID, id string
		actor                        sdk.DocumentActor
		context                      bool
		want                         bool
	}{
		{"user grant", "User", "alice", "alpha", user, false, true},
		{"service grant", "ServiceAccount", "deploy", "beta", service, false, true},
		{"scope mismatch", "User", "alice", "other", user, false, false},
		{"empty context", "User", "alice", "emergency", user, false, false},
		{"populated context", "User", "alice", "emergency", user, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []sdk.CallOption{}
			dynamicOpts := []verdict.CallOption{runtime}
			if tc.context {
				opts = append(opts, emergency)
				dynamicOpts = append(dynamicOpts, facts)
			}
			got, err := doc.Authorize(ctx, tc.actor, action, tc.id, opts...)
			if err != nil {
				t.Fatal(err)
			}
			want, err := dynamic.Authorize(ctx, verdict.Identity(tc.actorType, tc.actorID), "read", verdict.Identity("Document", tc.id), dynamicOpts...)
			if err != nil || want != tc.want || got != want {
				t.Fatalf("aot=%v dynamic=%v expected=%v err=%v", got, want, tc.want, err)
			}
		})
	}
	var denied *verdict.AuthorizationDeniedError
	if err := doc.Enforce(ctx, user, action, "other"); !errors.As(err, &denied) {
		t.Fatalf("denial: %v", err)
	}
	folder := uuid.MustParse("cd0607bd-bbfb-4780-b2aa-cbadf2612b54")
	if got, err := client.Folder().Authorize(ctx, "alice", sdk.FolderRead, folder); err != nil || !got {
		t.Fatalf("uuid authorization: %v %v", got, err)
	}
	folders, _, err := client.Folder().Enumerate(ctx, "alice", sdk.FolderRead)
	if err != nil || !slices.Equal(folders, []uuid.UUID{folder}) {
		t.Fatalf("uuid results: %v %v", folders, err)
	}
	listed, _, err := doc.Enumerate(ctx, user, action, emergency)
	slices.Sort(listed)
	if err != nil || !slices.Equal(listed, []string{"alpha", "emergency"}) {
		t.Fatalf("enumerate: %v %v", listed, err)
	}
	baselineList, err := dynamic.Enumerate(ctx, verdict.Identity("User", "alice"), "read", verdict.Typed("Document"), runtime, facts)
	if err != nil {
		t.Fatal(err)
	}
	baselineIDs := make([]string, len(baselineList.Values))
	for i, value := range baselineList.Values {
		baselineIDs[i] = value.Text()
	}
	slices.Sort(baselineIDs)
	if !slices.Equal(listed, baselineIDs) {
		t.Fatalf("enumeration differs from dynamic: %v vs %v", listed, baselineIDs)
	}
	ids := []string{"emergency", "other", "alpha", "alpha"}
	filtered, err := doc.FilterIDs(ctx, user, action, ids, emergency, sdk.WithChunkSize(2))
	if err != nil || !slices.Equal(filtered, []string{"emergency", "alpha", "alpha"}) {
		t.Fatalf("filter: %v %v", filtered, err)
	}

	baselineFilter, err := verdict.Filter(ctx, dynamic, verdict.Identity("User", "alice"), "read", ids,
		verdict.WithMapResource(func(id string) verdict.GroundTerm { return verdict.Identity("Document", id) }),
		verdict.WithFilterOptions[string](runtime, facts), verdict.WithChunkSize[string](2))
	if err != nil || !slices.Equal(filtered, baselineFilter) {
		t.Fatalf("filter differs from dynamic: %v vs %v, error=%v", filtered, baselineFilter, err)
	}

	fragment, err := doc.IsAuthorizedSQL(user, action, "d.id", 2, emergency)
	if err != nil {
		t.Fatal(err)
	}
	var exists bool
	err = conn.QueryRow(ctx, "SELECT "+fragment.SQL+" FROM (SELECT $1::text AS id) AS d", append([]any{"emergency"}, fragment.Parameters...)...).Scan(&exists)
	if err != nil || !exists {
		t.Fatalf("exists fragment: %v %v", exists, err)
	}
	list, err := doc.AuthorizedIDsSQL(user, action, 2, emergency)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(ctx, "SELECT value FROM ("+list.SQL+") AS allowed WHERE value <> $1::text ORDER BY value", append([]any{"missing"}, list.Parameters...)...)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(got, listed) {
		t.Fatalf("enumerate fragment: %v %v", got, err)
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, "INSERT INTO aot_grants(actor, document, org) VALUES ('alice','tx','org')"); err != nil {
		t.Fatal(err)
	}
	pending, err := client.WithTx(tx).Document().FilterIDs(ctx, user, action, []string{"tx", "other"}, sdk.WithChunkSize(1))
	if err != nil || !slices.Equal(pending, []string{"tx"}) {
		t.Fatalf("transaction filter: %v %v", pending, err)
	}
	if _, err := tx.Exec(ctx, "DROP TABLE aot_grants"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.WithTx(tx).Document().FilterIDs(ctx, user, action, []string{"tx"}); err == nil {
		t.Fatal("expected filter to return the missing-table error")
	}
	var intact int
	if err := tx.QueryRow(ctx, "SELECT 1").Scan(&intact); err != nil || intact != 1 {
		t.Fatalf("failed filter chunk left caller transaction unusable: %v", err)
	}

	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := doc.Authorize(ctx, user, action, "tx"); got || err != nil {
		t.Fatalf("transaction leaked: %v %v", got, err)
	}
}

func TestGeneratedMixedUUIDAndTextDenyParity(t *testing.T) {
	conn := postgresFixture(t)
	ctx := t.Context()
	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := verdict.NewAuthorizationClient(verdict.Config{Program: read(t, "policy.vd"), Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	const canonical = "cd0607bd-bbfb-4780-b2aa-cbadf2612b54"
	const malformed = "external-id"
	upper := strings.ToUpper(canonical)
	folder := uuid.MustParse(canonical)
	_, err = conn.Exec(ctx, `
		WITH text_grants AS (
			INSERT INTO aot_folders VALUES ($2::text, $1::uuid), ($3::text, $1::uuid)
		), uuid_grant AS (
			INSERT INTO aot_uuid_folders VALUES ($1::uuid, $1::uuid)
		)
		INSERT INTO aot_suspended_folder_users VALUES ($1::uuid)`, canonical, upper, malformed)
	if err != nil {
		t.Fatal(err)
	}
	client := sdk.New(conn).Bind(sdk.Bindings{Org: "org"}).Folder()
	runtime := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"org": verdict.Identity("Org", "org")})
	for _, tc := range []struct {
		actor string
		want  bool
	}{
		{canonical, false},
		{upper, true},
		{malformed, true},
		{"unknown", false},
	} {
		t.Run(tc.actor, func(t *testing.T) {
			got, err := client.Authorize(ctx, tc.actor, sdk.FolderRead, folder)
			if err != nil || got != tc.want {
				t.Fatalf("Authorize = %v, %v, want %v", got, err, tc.want)
			}
			got, err = dynamic.Authorize(ctx, verdict.Identity("User", tc.actor), "read",
				verdict.Identity("Folder", canonical), runtime)
			if err != nil || got != tc.want {
				t.Fatalf("Authorize = %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestGeneratedRecursiveUUIDFilterParity(t *testing.T) {
	trace := new(sqlTrace)
	conn := postgresFixture(t, trace)
	ctx := t.Context()
	const child = "a1234567-1234-1234-1234-123456789abc"
	const parent = "cd0607bd-bbfb-4780-b2aa-cbadf2612b54"
	if _, err := conn.Exec(ctx, "INSERT INTO aot_folder_edges VALUES ($1::uuid, $2::uuid)", child, parent); err != nil {
		t.Fatal(err)
	}
	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := verdict.NewAuthorizationClient(verdict.Config{Program: read(t, "policy.vd"), Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	client := verdictrecursive.New(conn).Bind(verdictrecursive.Bindings{Org: "org"}).Folder()
	runtime := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"org": verdict.Identity("Org", "org")})
	actor := verdict.Identity("User", "alice")

	for _, tc := range []struct {
		name      string
		ids, want []string
	}{
		{"mixed", []string{child, "external-id", strings.ToUpper(child)}, []string{child}},
		{"all invalid", []string{"external-id", strings.ToUpper(child)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trace.sql = nil
			got, err := client.FilterIDs(ctx, "alice", verdictrecursive.FolderDescend, tc.ids)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("FilterIDs = %v, %v, want %v", got, err, tc.want)
			}
			generatedSQL := trace.take(t)
			got, err = verdict.Filter(ctx, dynamic, actor, "descend", tc.ids,
				verdict.WithMapResource(func(id string) verdict.GroundTerm { return verdict.Identity("Folder", id) }),
				verdict.WithFilterOptions[string](runtime))
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("Filter = %v, %v, want %v", got, err, tc.want)
			}
			dynamicSQL := trace.take(t)
			expectCleanWireSQL(t, "recursive FilterIDs", generatedSQL)
			for _, sql := range []string{generatedSQL, dynamicSQL} {
				if !strings.Contains(sql, "WITH RECURSIVE") || !strings.Contains(sql, "::uuid[]") || strings.Contains(sql, "0-9a-f") {
					t.Fatalf("expected recursion and native UUID candidates: %s", sql)
				}
			}
		})
	}
}

type stdSQLQueryWrapper struct {
	verdictsql.DBTX
	err error
}

func (w *stdSQLQueryWrapper) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, w.err
}

func (w *stdSQLQueryWrapper) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	return nil, nil
}

func TestGeneratedStdSQLWrappedDBTX(t *testing.T) {
	queryErr := errors.New("query reached wrapper")
	handle := &stdSQLQueryWrapper{err: queryErr}
	bindings := verdictsql.Bindings{Org: "org"}
	for _, tc := range []struct {
		name   string
		client verdictsql.Client
	}{
		{"NewDBTX", verdictsql.NewDBTX(handle).Bind(bindings)},
		{"NewTx", verdictsql.NewTx(handle).Bind(bindings)},
		{"WithTx", verdictsql.New(nil).Bind(bindings).WithTx(handle)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.client.Document().FilterIDs(t.Context(), verdictsql.User("alice"), verdictsql.DocumentRead, []string{"alpha"})
			if !errors.Is(err, queryErr) {
				t.Fatalf("filter error = %v, want %v", err, queryErr)
			}
		})
	}
}

func TestGeneratedStdSQLCatalogAndFilter(t *testing.T) {
	conn := postgresFixture(t)
	ctx := t.Context()
	db := stdlib.OpenDB(*conn.Config())
	t.Cleanup(func() { _ = db.Close() })

	root := verdictsql.New(db)
	if err := root.VerifyTables(ctx); err != nil {
		t.Fatal(err)
	}
	doc := root.Bind(verdictsql.Bindings{Org: "org"}).Document()
	got, err := doc.FilterIDs(ctx, verdictsql.User("alice"), verdictsql.DocumentRead, []string{"archived", "alpha"})
	if err != nil || !slices.Equal(got, []string{"alpha"}) {
		t.Fatalf("filter: %v %v", got, err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "ALTER TABLE aot_grants DROP COLUMN archived_at"); err != nil {
		t.Fatal(err)
	}
	err = root.Bind(verdictsql.Bindings{Org: "org"}).WithTx(tx).VerifyTables(ctx)
	var mismatch *aot.TableVerificationError
	if !errors.As(err, &mismatch) || !slices.ContainsFunc(mismatch.Issues, func(issue aot.TableMismatchIssue) bool {
		return issue.Kind == "missing-column" && issue.Column == "archived_at"
	}) {
		t.Fatalf("expected missing predicate column, got %v", err)
	}
}

func TestGeneratedGeneralQueryParity(t *testing.T) {
	conn := postgresFixture(t)
	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := verdict.NewGeneralClient(verdict.Config{Program: read(t, "general/policy.vd"), Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	client := general.New(aotpgx.Wrap(conn))
	got, err := client.ImpactedServices(t.Context(), "incident")
	if err != nil {
		t.Fatal(err)
	}
	query := verdict.Query{Name: "incident", Terms: []verdict.Term{verdict.Identity("Incident", "incident"), verdict.Var("service"), verdict.Var("tier")}}
	want, err := baseline.Query(t.Context(), query)
	if err != nil || len(want.Bindings) != 1 || len(got) != 1 {
		t.Fatalf("query: %v %v %v", got, want, err)
	}
	if got[0].Service != want.Bindings[0]["service"].Text() || got[0].Tier != want.Bindings[0]["tier"].IntValue() || got[0].Tier != 9223372036854775807 {
		t.Fatalf("query: %v %v", got, want)
	}
	if ok, err := client.HasImpact(t.Context(), "incident", "api", got[0].Tier); !ok || err != nil {
		t.Fatalf("check: %v %v", ok, err)
	}
}

func TestGeneratedRoleLineageParity(t *testing.T) {
	ctx := t.Context()
	trace := new(sqlTrace)
	conn := postgresFixture(t, trace)
	if _, err := conn.Exec(ctx, read(t, "item-role-lineage/schema.sql")); err != nil {
		t.Fatal(err)
	}
	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := verdict.NewAuthorizationClient(verdict.Config{
		Program: read(t, "item-role-lineage/policy.vd"),
		Backend: backend,
	})
	if err != nil {
		t.Fatal(err)
	}
	id := func(suffix int) uuid.UUID {
		return uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-%012d", suffix))
	}
	org, user := id(98), id(91)
	generated := verdictroles.New(conn).Bind(verdictroles.Bindings{OrgID: org.String()}).Item()
	actor := verdict.Identity("User", user.String())
	bindings := map[string]verdict.GroundTerm{"org_id": verdict.Identity("Organization", org.String())}
	runtime := verdict.WithRuntimeBindings(bindings)
	ids := []uuid.UUID{id(1), id(2), id(3), id(4), id(5), id(6), id(7)}
	item := func(id uuid.UUID) verdict.GroundTerm { return verdict.Identity("Item", id.String()) }
	column, err := verdict.Column("i.id", "Item")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		action verdictroles.ItemAction
		ids    []uuid.UUID
	}{
		{verdictroles.ItemEdit, ids[2:4]},
		{verdictroles.ItemView, ids[:5]},
		{verdictroles.ItemShare, ids[2:4]},
	} {
		t.Run(string(tc.action), func(t *testing.T) {
			action := string(tc.action)
			trace.sql = nil
			allowed, err := generated.Authorize(ctx, user.String(), tc.action, id(4).String())
			if err != nil || !allowed {
				t.Fatalf("generated Authorize = %v, %v", allowed, err)
			}
			generatedCan := trace.take(t)
			allowed, err = dynamic.Authorize(ctx, actor, action, item(id(4)), runtime)
			if err != nil || !allowed {
				t.Fatalf("dynamic Authorize = %v, %v", allowed, err)
			}
			expectRoleSQL(t, "Authorize", generatedCan, trace.take(t))

			filtered, err := generated.FilterIDs(ctx, user.String(), tc.action, uuidStrings(ids))
			if err != nil || !slices.Equal(filtered, uuidStrings(tc.ids)) {
				t.Fatalf("generated FilterIDs = %v, %v, want %v", filtered, err, tc.ids)
			}
			generatedFilter := trace.take(t)
			dynamicFilter, err := verdict.Filter(ctx, dynamic, actor, action, ids,
				verdict.WithMapResource(item), verdict.WithFilterOptions[uuid.UUID](runtime))
			if err != nil || !slices.Equal(dynamicFilter, tc.ids) {
				t.Fatalf("dynamic Filter = %v, %v, want %v", dynamicFilter, err, tc.ids)
			}
			dynamicFilterSQL := trace.take(t)
			if !strings.Contains(generatedFilter, "::uuid[]") ||
				strings.Contains(generatedFilter, "::text[]::uuid[]") ||
				!strings.Contains(generatedFilter, " AS value") ||
				strings.Contains(generatedFilter, " AS t0_tag") {
				t.Fatalf("expected a native UUID array and result in generated Filter: %s", generatedFilter)
			}
			for _, sql := range []string{generatedFilter, dynamicFilterSQL} {
				if strings.Contains(sql, "filter_candidates.tag") ||
					!strings.Contains(sql, `"active_users"`) ||
					!strings.Contains(sql, `"suspended_users"`) || !strings.Contains(sql, "AND NOT EXISTS") {
					t.Fatalf("expected single-tag candidates and actor gates: %s", sql)
				}
			}

			listed, _, err := generated.Enumerate(ctx, user.String(), tc.action)
			slices.Sort(listed)
			if err != nil || !slices.Equal(listed, uuidStrings(tc.ids)) {
				t.Fatalf("generated Enumerate = %v, %v, want %v", listed, err, tc.ids)
			}
			generatedList := trace.take(t)
			list, err := dynamic.Enumerate(ctx, actor, action, verdict.Typed("Item"), runtime)
			if err != nil {
				t.Fatal(err)
			}
			dynamicList := make([]uuid.UUID, 0, len(list.Values))
			for _, value := range list.Values {
				dynamicList = append(dynamicList, uuid.MustParse(value.Text()))
			}
			sortUUIDs(dynamicList)
			if !slices.Equal(dynamicList, tc.ids) {
				t.Fatalf("dynamic Enumerate = %v, want %v", dynamicList, tc.ids)
			}
			expectRoleSQL(t, "Enumerate", generatedList, trace.take(t))

			for _, correlated := range []bool{false, true} {
				var options []verdictroles.CallOption
				if correlated {
					options = append(options, verdictroles.WithCorrelated())
				}
				fragment, err := generated.IsAuthorizedSQL(user.String(), tc.action, "i.id", 2, options...)
				if err != nil {
					t.Fatal(err)
				}
				baseline, err := dynamic.SQL().IsAuthorized(actor, action, column, verdict.SQLOptions{
					RuntimeBindings: bindings, StartParameter: 2, Correlated: correlated,
				})
				if err != nil {
					t.Fatal(err)
				}
				expectRoleSQL(t, "IsAuthorizedSQL", fragment.SQL, baseline.SQL)
				if !roleBindsMatch(fragment, user.String(), org.String()) ||
					!slices.Equal(fragment.ParameterOrigins, baseline.ParameterOrigins) ||
					!slices.Equal(fragment.Parameters, baseline.Parameters) || fragment.NextParameter != 4 {
					t.Fatalf("unexpected IsAuthorizedSQL binds: %v %v", fragment.ParameterOrigins, fragment.Parameters)
				}
				if fragment.PhysicalType != "uuid" ||
					!strings.Contains(baseline.SQL, "NOT EXISTS (SELECT 1 FROM \"public\".\"suspended_users\"") ||
					!strings.Contains(baseline.SQL, `"active_users"`) ||
					strings.Contains(baseline.SQL, "WITH ") {
					t.Fatalf("expected actor gates and native UUID probes: %s", baseline.SQL)
				}
				if correlated {
					if strings.Contains(baseline.SQL, "SELECT DISTINCT") ||
						strings.Contains(baseline.SQL, "root.t2_value = verdict_outer.value") ||
						strings.Contains(baseline.SQL, "verdict_outer.value = verdict_outer.value") ||
						strings.Count(baseline.SQL, `"descendant_id" = verdict_outer.value`) != 1 {
						t.Fatalf("expected one shared lineage lookup: %s", baseline.SQL)
					}
				} else {
					if strings.Count(baseline.SQL, "SELECT DISTINCT") != 1 ||
						!strings.Contains(baseline.SQL, ` AND "i"."id" IN (SELECT DISTINCT `) {
						t.Fatalf("expected one DISTINCT on the membership projection: %s", baseline.SQL)
					}
					if tc.action == verdictroles.ItemView {
						for _, table := range []string{"item_lineage", "item_shares", "team_shares", "group_shares"} {
							if count := strings.Count(baseline.SQL, `"`+table+`"`); count != 1 {
								t.Errorf("%s appears %d times in IsAuthorizedSQL, want one scan", table, count)
							}
						}
					}
				}
				const queryPrefix = "SELECT i.id FROM items i WHERE "
				const querySuffix = " AND i.id <> $1::uuid ORDER BY i.id"
				trace.sql = nil
				rows, err := conn.Query(ctx, queryPrefix+fragment.SQL+querySuffix,
					append([]any{id(8)}, fragment.Parameters...)...)
				if err != nil {
					t.Fatal(err)
				}
				got, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
				if err != nil || !slices.Equal(got, tc.ids) {
					t.Fatalf("correlated=%t IsAuthorizedSQL returned %v, %v, want %v", correlated, got, err, tc.ids)
				}
				expectWireSQL(t, "composed IsAuthorizedSQL", trace.take(t), queryPrefix+baseline.SQL+querySuffix)
			}

		})
	}

	t.Run("UUID bind spelling", func(t *testing.T) {
		const userID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		const orgID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
		const itemID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
		const malformed = "external-id"
		_, err := conn.Exec(ctx, `
			WITH item AS (
				INSERT INTO items VALUES ($1::uuid, $2::uuid, 'item')
			), lineage AS (
				INSERT INTO item_lineage VALUES ($1::uuid, $1::uuid)
			), grant_item AS (
				INSERT INTO item_shares VALUES ($3::uuid, 'editor', $1::uuid)
			)
			INSERT INTO active_users VALUES ($3::uuid)`, itemID, orgID, userID)
		if err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name, actor, org   string
			want               []string
			actorBind, orgBind any
		}{
			{"canonical", userID, orgID, []string{itemID}, userID, orgID},
			{"uppercase actor", strings.ToUpper(userID), orgID, nil, nil, orgID},
			{"malformed actor", malformed, orgID, nil, nil, orgID},
			{"uppercase organization", userID, strings.ToUpper(orgID), nil, userID, nil},
			{"malformed organization", userID, malformed, nil, userID, nil},
			{"suspended actor", id(92).String(), org.String(), nil, id(92).String(), org.String()},
			{"inactive actor", id(93).String(), org.String(), nil, id(93).String(), org.String()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				generated := verdictroles.New(conn).Bind(verdictroles.Bindings{OrgID: tc.org}).Item()
				actor := verdict.Identity("User", tc.actor)
				bindings := map[string]verdict.GroundTerm{"org_id": verdict.Identity("Organization", tc.org)}
				runtime := verdict.WithRuntimeBindings(bindings)
				candidate := itemID
				if tc.name == "suspended actor" || tc.name == "inactive actor" {
					candidate = id(4).String()
				}
				for _, input := range []string{candidate, strings.ToUpper(itemID), malformed} {
					want := slices.Contains(tc.want, input)
					got, err := generated.Authorize(ctx, tc.actor, verdictroles.ItemView, input)
					if err != nil || got != want {
						t.Fatalf("Authorize(%q) = %v, %v, want %v", input, got, err, want)
					}
					got, err = dynamic.Authorize(ctx, actor, "view", verdict.Identity("Item", input), runtime)
					if err != nil || got != want {
						t.Fatalf("Authorize(%q) = %v, %v, want %v", input, got, err, want)
					}
				}

				candidates := []string{candidate, malformed, strings.ToUpper(itemID)}
				filtered, err := generated.FilterIDs(ctx, tc.actor, verdictroles.ItemView, candidates)
				if err != nil || !slices.Equal(filtered, tc.want) {
					t.Fatalf("FilterIDs = %v, %v, want %v", filtered, err, tc.want)
				}
				filtered, err = verdict.Filter(ctx, dynamic, actor, "view", candidates,
					verdict.WithMapResource(func(input string) verdict.GroundTerm { return verdict.Identity("Item", input) }),
					verdict.WithFilterOptions[string](runtime))
				if err != nil || !slices.Equal(filtered, tc.want) {
					t.Fatalf("Filter = %v, %v, want %v", filtered, err, tc.want)
				}

				listed, _, err := generated.Enumerate(ctx, tc.actor, verdictroles.ItemView)
				if err != nil || !slices.Equal(listed, tc.want) {
					t.Fatalf("Enumerate = %v, %v, want %v", listed, err, tc.want)
				}
				list, err := generated.AuthorizedIDsSQL(tc.actor, verdictroles.ItemView, 1)
				if err != nil {
					t.Fatal(err)
				}
				baselineList, err := dynamic.SQL().AuthorizedIDs(actor, "view", verdict.Typed("Item"), verdict.SQLOptions{RuntimeBindings: bindings})
				if err != nil {
					t.Fatal(err)
				}
				expectRoleSQL(t, "AuthorizedIDsSQL", list.SQL, baselineList.SQL)
				if !roleBindsMatch(list, tc.actorBind, tc.orgBind) ||
					!slices.Equal(list.ParameterOrigins, baselineList.ParameterOrigins) ||
					!slices.Equal(list.Parameters, baselineList.Parameters) {
					t.Fatalf("AuthorizedIDsSQL binds %v = %v, dynamic %v, want actor %v and organization %v",
						list.ParameterOrigins, list.Parameters, baselineList.Parameters, tc.actorBind, tc.orgBind)
				}
				rows, err := conn.Query(ctx, list.SQL, list.Parameters...)
				if err != nil {
					t.Fatal(err)
				}
				listed, err = pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil || !slices.Equal(listed, tc.want) {
					t.Fatalf("AuthorizedIDsSQL = %v, %v, want %v", listed, err, tc.want)
				}

				for _, correlated := range []bool{false, true} {
					var options []verdictroles.CallOption
					if correlated {
						options = append(options, verdictroles.WithCorrelated())
					}
					fragment, err := generated.IsAuthorizedSQL(tc.actor, verdictroles.ItemView, "i.id", 1, options...)
					if err != nil {
						t.Fatal(err)
					}
					baseline, err := dynamic.SQL().IsAuthorized(actor, "view", column, verdict.SQLOptions{
						RuntimeBindings: bindings, Correlated: correlated,
					})
					if err != nil {
						t.Fatal(err)
					}
					expectRoleSQL(t, "IsAuthorizedSQL", fragment.SQL, baseline.SQL)
					if !roleBindsMatch(fragment, tc.actorBind, tc.orgBind) ||
						!slices.Equal(fragment.ParameterOrigins, baseline.ParameterOrigins) ||
						!slices.Equal(fragment.Parameters, baseline.Parameters) {
						t.Fatalf("IsAuthorizedSQL correlated=%t binds %v = %v, dynamic %v, want actor %v and organization %v",
							correlated, fragment.ParameterOrigins, fragment.Parameters, baseline.Parameters, tc.actorBind, tc.orgBind)
					}
					rows, err := conn.Query(ctx, "SELECT i.id FROM items i WHERE "+fragment.SQL, fragment.Parameters...)
					if err != nil {
						t.Fatal(err)
					}
					got, err := pgx.CollectRows(rows, pgx.RowTo[string])
					if err != nil || !slices.Equal(got, tc.want) {
						t.Fatalf("IsAuthorizedSQL correlated=%t = %v, %v, want %v", correlated, got, err, tc.want)
					}
				}
			})
		}
	})
}

func roleBindsMatch(statement verdict.SQLFragment, actor, organization any) bool {
	if len(statement.Parameters) != 2 || len(statement.ParameterOrigins) != 2 {
		return false
	}
	actorIndex := slices.Index(statement.ParameterOrigins, "query:0")
	orgIndex := slices.Index(statement.ParameterOrigins, "runtime:org_id")
	return actorIndex >= 0 && orgIndex >= 0 &&
		statement.Parameters[actorIndex] == actor && statement.Parameters[orgIndex] == organization
}

func uuidStrings(ids []uuid.UUID) []string {
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = id.String()
	}
	return values
}

func sortUUIDs(ids []uuid.UUID) {
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
}

type sqlTrace struct{ sql []string }

func (tr *sqlTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	fields := strings.Fields(data.SQL)
	if len(fields) != 0 {
		switch fields[0] {
		case "SELECT", "WITH":
			tr.sql = append(tr.sql, data.SQL)
		default:
			if strings.HasPrefix(fields[0], "--") || strings.HasPrefix(fields[0], "/*") {
				tr.sql = append(tr.sql, data.SQL)
			}
		}
	}
	return ctx
}

func (*sqlTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (tr *sqlTrace) take(t *testing.T) string {
	t.Helper()
	if len(tr.sql) != 1 {
		t.Fatalf("expected one captured statement, got %v", tr.sql)
	}
	sql := tr.sql[0]
	tr.sql = nil
	return sql
}

// Keep literals, identifiers, parameters and operator runs intact when comparing
// SQL from the compiler with the embedded, formatted templates.
var sqlToken = regexp.MustCompile(`(?i:E)'(?:\\[\s\S]|''|[^'\\])*'|'(?:''|[^'])*'|"(?:""|[^"])*"|\$[0-9]+|[\p{L}_][\p{L}\p{M}\p{N}_$]*|[0-9]+(?:\.[0-9]+)?|[-+*/<>=~!@#%^&|?` + "`" + `:]+|\S`)

func TestGeneratedSQLFiles(t *testing.T) {
	for _, dir := range []string{"internal/verdict", "internal/verdictrecursive", "internal/verdictroles", "internal/verdictsql", "internal/verdictmono", "internal/verdictcompact", "internal/verdictcontext", "internal/verdictcontextstring", "general/sdk", "invoice-approval", "item-role-lineage"} {
		t.Run(dir, func(t *testing.T) {
			files, err := filepath.Glob(filepath.Join(dir, "sql", "*.gen.sql"))
			if err != nil || len(files) == 0 {
				t.Fatalf("expected generated SQL files, got %v, %v", files, err)
			}
			goFile := read(t, filepath.Join(dir, "verdict.gen.go"))
			for _, path := range files {
				sql := read(t, path)
				header, body, found := strings.Cut(sql, "\n\n")
				if !found || !strings.HasPrefix(header, "-- Code generated by verdict-gen. DO NOT EDIT.\n-- Parameters: ") ||
					strings.Contains(header, "-- Policy SHA-256: ") || !strings.HasSuffix(body, "\n") {
					t.Errorf("%s lacks generation metadata or the final newline", path)
				}
				if strings.Contains(body, "-- "+"Via"+":") {
					t.Errorf("%s contains an obsolete provenance prefix", path)
				}
				if body = strings.TrimSpace(body); body != "SELECT FALSE AS result" && len(strings.Fields(body)) > 3 && !strings.Contains(body, "\n") {
					t.Errorf("%s contains an unformatted statement", path)
				}
				if !strings.Contains(goFile, "//go:embed sql/"+filepath.Base(path)+"\n") {
					t.Errorf("%s is not embedded by its client", path)
				}
			}
		})
	}
	roleSQL := read(t, "internal/verdictroles/sql/item_view_is_authorized_correlated.gen.sql")
	if !strings.Contains(roleSQL, "-- Outer column: ") ||
		!strings.Contains(roleSQL, "= actor (User)") || !strings.Contains(roleSQL, "= $org_id (Organization)") {
		t.Fatal("correlated SQL is missing column or bind metadata")
	}
	canSQL := read(t, "internal/verdictroles/sql/item_view_authorize.gen.sql")
	wrapper := regexp.MustCompile(`(?m)\) AS (?:root|allow_row|allowed_row|deny_row|actor_gate)\b`)
	for _, sql := range []string{canSQL, roleSQL} {
		if wrapper.MatchString(sql) {
			t.Fatalf("unexpected pass-through wrapper in gated authorization SQL:\n%s", sql)
		}
	}
	contextSQL := read(t, "internal/verdictcontext/sql/organization_access_authorize.gen.sql")
	for _, label := range []string{"has_session_role argument 1 (User) [uuid[]]", "has_session_role argument 2 (string) [text[]]"} {
		if !strings.Contains(contextSQL, label) {
			t.Errorf("missing context bind label %q", label)
		}
	}
	filterSQL := read(t, "internal/verdictroles/sql/item_view_filter.gen.sql")
	if !strings.Contains(filterSQL, "candidate IDs (uuid[])") {
		t.Error("missing native UUID candidate bind label")
	}
	projectedRole := regexp.MustCompile(`"role"::text COLLATE "C"[^\n]*\n\s*FROM "public"\."team_roles"`)
	if projectedRole.MatchString(filterSQL) {
		t.Error("shared team-role CTE projects a role used only by its scan filter")
	}

	if count := strings.Count(filterSQL, `belongs_to_row."id" = filter_candidates.native`); count != 1 {
		t.Errorf("Filter has %d candidate probes on the same mapped column, want one", count)
	}
	_, correlatedSQL, found := strings.Cut(read(t, "sqlc/queries/list.gen.sql"), "-- name: ListReadableCorrelated :many\n")
	correlatedSQL, _, _ = strings.Cut(correlatedSQL, "\n-- name:")
	if !found || strings.Contains(correlatedSQL, `."document_id" IS NOT NULL`) ||
		!strings.Contains(correlatedSQL, `."document_id" = "d"."id"`) {
		t.Error("direct correlation should replace the mapped column null guard")
	}

	mono := read(t, "internal/verdictmono/sql/query_documents_user.gen.sql")
	if !strings.Contains(mono, "poly_team_documents") || !strings.Contains(mono, "poly_workspace_documents") ||
		strings.Contains(mono, "t1_tag") || !strings.Contains(mono, "$1::uuid") {
		t.Fatalf("expected both typed container branches in the User query:\n%s", mono)
	}
	compact := read(t, "internal/verdictcompact/sql/query_documents.gen.sql")
	if !strings.Contains(compact, "t0_tag") || !strings.Contains(compact, "subject (ServiceAccount or User) type") ||
		!strings.Contains(compact, "'identity:ServiceAccount'::text = $1::text") ||
		!strings.Contains(compact, "'identity:User'::text = $1::text") {
		t.Fatalf("expected a tagged shared template:\n%s", compact)
	}
}

func TestSQLCInlinePredicates(t *testing.T) {
	// Match both symbolic binds and qualified columns so they cannot
	// reappear as tautological comparisons after static specialization.
	expression := `(sqlc\.(?:n?arg)\([a-z_]+\)(?:::[a-z]+)?|"[^"]+"\."[^"]+")`
	equality := regexp.MustCompile(expression + `[ \t]*=[ \t]*` + expression)
	for _, name := range []string{"list", "mutate"} {
		sql := read(t, "sqlc/queries/"+name+".gen.sql")
		for _, match := range equality.FindAllStringSubmatch(sql, -1) {
			if match[1] == match[2] {
				t.Errorf("%s contains redundant equality %s", name, match[0])
			}
		}
	}
	sql := read(t, "sqlc/queries/list.gen.sql")
	_, fanout, _ := strings.Cut(sql, "-- name: ListReadFanout :many\n")
	fanout, mixed, _ := strings.Cut(fanout, "-- name: ListAuditable :many\n")
	for _, want := range []string{`EXISTS (`, `."actor_id" = "u"."id"`, `."document_id" = "d"."id"`} {
		if !strings.Contains(fanout, want) {
			t.Errorf("fan-out should correlate both columns directly, missing %q", want)
		}
	}
	if !strings.Contains(mixed, `"d"."id" IN (`) ||
		!strings.Contains(mixed, `"sqlc_legacy_grants"`) ||
		strings.Contains(mixed, `"d"."id"::`) {
		t.Errorf("mixed storage should preserve UUID membership on the outer column:\n%s", mixed)
	}
}

var guardedUUIDParameter = regexp.MustCompile(`\$[0-9]+::text[) ]*(?:COLLATE "C"[) ]*)?~`)

func TestGeneratedProvenanceLandmarks(t *testing.T) {
	check := func(file string, patterns ...string) {
		t.Helper()
		sql := read(t, file)
		for _, pattern := range patterns {
			if !regexp.MustCompile(pattern).MatchString(sql) {
				t.Errorf("%s is missing provenance at %s", file, pattern)
			}
		}
	}
	const roles = "internal/verdictroles/sql/item_view_"
	check(roles+"is_authorized.gen.sql",
		`-- allow <- \(is_active and belongs_to\)\n +-- Active users[^\n]+\n +SELECT DISTINCT[^\n]+\n +FROM "public"\."active_users"`,
		`NOT EXISTS \(\n +-- deny <- is_suspended\n +-- Suspended users[^\n]+\n +SELECT 1\n +FROM "public"\."suspended_users"`,
		`OR EXISTS \(\n +-- has_role[^\n]+\[member_role: "lead" \| "member"\]\n +-- Team shares[^\n]+\n +SELECT`,
	)
	for _, file := range []string{roles + "authorize.gen.sql", roles + "is_authorized_correlated.gen.sql"} {
		check(file,
			`-- Shared: has_permission\([^\n]+ if is_within\(`,
			`OR EXISTS \(\n +-- has_role <- \(shared_with_team and has_team_role\) [^\n]+\n +-- Team shares[^\n]+\n +SELECT`,
		)
		body := read(t, file)
		if strings.Count(body, "-- Shared: allow(") != 1 || strings.Count(body, "if is_within(") != 1 {
			t.Errorf("%s repeats the shared allow or lineage rule", file)
		}
	}
	check(roles+"enumerate.gen.sql",
		`-- has_role <- \(shared_with_team and has_team_role\)[^\n]+\n +-- Team shares[^\n]+\n +SELECT 1\n +FROM [^\n]+\n +JOIN "public"\."team_roles"`,
	)
	check("internal/verdictrecursive/sql/folder_descend_filter.gen.sql",
		`(?m)^verdict_walk\(candidate, node\) AS \(\n +SELECT filter_candidates.native`,
		`-- allow\("descend"\) <- folder_access <- folder_grant\nSELECT DISTINCT[^\n]+\nFROM verdict_walk[^\n]+\nJOIN "public"\."aot_folders"`,
		`-- Recursive step: @table\("aot_folder_edges"\) declare folder_parent[^\n]+\n +SELECT`,
	)
	check("internal/verdictcontext/sql/organization_access_authorize.gen.sql",
		`-- @context declare has_session_role\(User, string, Organization\)\n +SELECT`,
	)
	check("sqlc/queries/list.gen.sql",
		`(?m)^WHERE \(\n {2}"d"\."id" IN \(\n {4}-- allow\("read"\) <- document_grant\s*\n`,
		`-- A document grant applies within its organization\.\n {4}SELECT DISTINCT`,
	)
}

func expectCleanWireSQL(t *testing.T, operation, generated string) {
	t.Helper()
	for _, token := range sqlToken.FindAllString(generated, -1) {
		if strings.HasPrefix(token, "--") || strings.HasPrefix(token, "/*") {
			t.Fatalf("%s sent generated comments to PostgreSQL", operation)
		}
	}
}

func expectWireSQL(t *testing.T, operation, generated, dynamic string) {
	t.Helper()
	expectCleanWireSQL(t, operation, generated)
	if !slices.Equal(sqlToken.FindAllString(generated, -1), sqlToken.FindAllString(dynamic, -1)) {
		t.Fatalf("%s SQL tokens differ from the dynamic client\ngenerated: %s\ndynamic: %s", operation, generated, dynamic)
	}
}

func expectRoleSQL(t *testing.T, operation, generated, dynamic string) {
	t.Helper()
	expectWireSQL(t, operation, generated, dynamic)
	if guardedUUIDParameter.MatchString(generated) ||
		strings.Contains(generated, "WITH RECURSIVE") ||
		strings.Contains(generated, "EXISTS (WITH ") ||
		!strings.Contains(generated, "::uuid") {
		t.Fatalf("%s should use native UUID joins in an acyclic policy: %s", operation, generated)
	}
}

func read(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func postgresFixture(t *testing.T, tracers ...pgx.QueryTracer) *pgx.Conn {
	t.Helper()
	url := os.Getenv("VERDICT_PG_TEST_URL")
	if url == "" {
		t.Skip("VERDICT_PG_TEST_URL is unset")
	}
	ctx := t.Context()
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	var version int
	if err := admin.QueryRow(ctx, "SELECT current_setting('server_version_num')::integer").Scan(&version); err != nil || version/10000 != 18 {
		t.Fatalf("expected PostgreSQL 18, got %d: %v", version, err)
	}
	database := pgx.Identifier{fmt.Sprintf("verdict_aot_%x", time.Now().UnixNano())}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+database); err != nil {
			t.Error(err)
		}
	})
	config, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = database[1 : len(database)-1]
	if len(tracers) != 0 {
		config.Tracer = tracers[0]
	}
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	_, err = db.Exec(ctx, `
 CREATE TABLE aot_grants(actor text, document varchar, org text, archived_at timestamptz);
 CREATE TABLE aot_service_grants(actor text, document text, org text);
 CREATE TABLE aot_folders(actor text, folder uuid);
 CREATE TABLE aot_folder_edges(child uuid, parent uuid);
 CREATE TABLE aot_uuid_folders(actor uuid, folder uuid);
 CREATE TABLE aot_suspended_folder_users(actor uuid);
 CREATE TABLE aot_incidents(incident text, service text, tier bigint);
 INSERT INTO aot_grants VALUES
   ('alice','alpha','org',NULL),('alice','other','wrong',NULL),
   ('alice','archived','org','2026-01-01T00:00:00Z');
 INSERT INTO aot_service_grants VALUES ('deploy','beta','org');
 INSERT INTO aot_folders VALUES ('alice','cd0607bd-bbfb-4780-b2aa-cbadf2612b54');
 INSERT INTO aot_incidents VALUES ('incident','api',9223372036854775807);
 `)
	if err != nil {
		t.Fatal(err)
	}
	return db
}
