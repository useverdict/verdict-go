package aotfixture_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/aot"
	aotstdsql "useverdict.dev/go/verdict/aot/stdsql"
	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictcontext"
	stringsdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictcontextstring"
	verdictpgx "useverdict.dev/go/verdict/pgx"
)

func TestGeneratedSessionContext(t *testing.T) {
	ctx := t.Context()
	trace := new(contextSQLTrace)
	conn := postgresFixture(t, trace)
	config := conn.Config()
	config.Tracer = nil
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := conn.Exec(ctx, `
CREATE TABLE users (id uuid PRIMARY KEY, suspended bool NOT NULL);
CREATE TABLE reports (id uuid PRIMARY KEY, organization_id uuid NOT NULL);
INSERT INTO users VALUES ('a0000000-0000-0000-0000-000000000002', true);
INSERT INTO reports VALUES
  ('b0000000-0000-0000-0000-000000000001', 'c0000000-0000-0000-0000-000000000001'),
  ('b0000000-0000-0000-0000-000000000002', 'c0000000-0000-0000-0000-000000000002');
`); err != nil {
		t.Fatal(err)
	}
	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := verdict.NewAuthorizationClient(verdict.Config{Program: read(t, "context/policy.vd"), Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	active := uuid.MustParse("a0000000-0000-0000-0000-000000000001")
	suspended := uuid.MustParse("a0000000-0000-0000-0000-000000000002")
	org := uuid.MustParse("c0000000-0000-0000-0000-000000000001")
	otherOrg := uuid.MustParse("c0000000-0000-0000-0000-000000000002")
	report := uuid.MustParse("b0000000-0000-0000-0000-000000000001")
	otherReport := uuid.MustParse("b0000000-0000-0000-0000-000000000002")
	generated := sdk.New(conn).Bind(sdk.Bindings{OrgID: sdk.OrganizationID(org)})
	bindings := func(id string) map[string]verdict.GroundTerm {
		return map[string]verdict.GroundTerm{"org_id": verdict.Identity("Organization", id)}
	}
	roleFact := func(actor, role, org string) verdict.Fact {
		return verdict.Fact{Name: "has_session_role", Terms: []verdict.GroundTerm{
			verdict.Identity("User", actor), verdict.String(role), verdict.Identity("Organization", org),
		}}
	}
	for _, tc := range []struct {
		name       string
		actor, org uuid.UUID
		role       string
		allowed    bool
	}{
		{"member", active, org, "org:member", true},
		{"suspended", suspended, org, "org:admin", false},
		{"outside organization", active, otherOrg, "org:admin", false},
		{"unrecognized role", active, org, "org:observer", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := sdk.WithHasSessionRole([]sdk.HasSessionRoleContextRow{{Value1: sdk.UserID(tc.actor), Value2: tc.role, Value3: sdk.OrganizationID(org)}})
			trace.sql = nil
			got, err := generated.Organization().Authorize(ctx, sdk.UserID(tc.actor), sdk.OrganizationAccess, sdk.OrganizationID(tc.org), rows)
			if err != nil || got != tc.allowed {
				t.Fatalf("generated organization Authorize = %v, %v; want %t", got, err, tc.allowed)
			}
			sql := trace.take(t)
			if !strings.HasPrefix(sql, "SELECT (NOT EXISTS") || strings.Count(sql, "::uuid[]") != 2 ||
				strings.Contains(sql, "::text[]::uuid[]") || !strings.Contains(sql, ".v1 IN") || strings.Contains(sql, "0-9a-f") || strings.Contains(sql, "t0_value") {
				t.Fatalf("expected a hoisted deny and native, filtered context probe:\n%s", sql)
			}
			got, err = aot.Check(ctx, aotstdsql.NewDB(db), aot.Template{
				SQL: sql, ParameterOrigins: make([]string, len(trace.args)),
			}, trace.args)
			if err != nil || got != tc.allowed {
				t.Fatalf("database/sql context Check = %v, %v; want %t", got, err, tc.allowed)
			}

			got, err = dynamic.Authorize(ctx, verdict.Identity("User", tc.actor.String()), "access", verdict.Identity("Organization", tc.org.String()),
				verdict.WithRuntimeBindings(bindings(org.String())),
				verdict.WithContextFacts([]verdict.Fact{roleFact(tc.actor.String(), tc.role, org.String())}))
			if err != nil || got != tc.allowed {
				t.Fatalf("dynamic organization Authorize = %v, %v; want %t", got, err, tc.allowed)
			}
			expectRoleSQL(t, "Organization.Authorize", sql, nativeContextCasts(trace.take(t)))
		})
	}

	t.Run("exact string identities", func(t *testing.T) {
		stringsClient := stringsdk.New(conn).Bind(stringsdk.Bindings{OrgID: "acme"})
		for _, actor := range []string{"admin", "ADMIN"} {
			want := actor == "admin"
			rows := stringsdk.WithHasSessionRole([]stringsdk.HasSessionRoleContextRow{{Value1: "admin", Value2: "org:admin", Value3: "acme"}})
			got, err := stringsClient.Organization().Authorize(ctx, actor, stringsdk.OrganizationAccess, "acme", rows)
			if err != nil || got != want {
				t.Fatalf("generated string Authorize(%q) = %v, %v; want %t", actor, got, err, want)
			}
			got, err = dynamic.Authorize(ctx, verdict.Identity("User", actor), "access", verdict.Identity("Organization", "acme"),
				verdict.WithRuntimeBindings(bindings("acme")),
				verdict.WithContextFacts([]verdict.Fact{roleFact("admin", "org:admin", "acme")}))
			if err != nil || got != want {
				t.Fatalf("dynamic Authorize(%q) = %v, %v; want %t", actor, got, err, want)
			}
		}
	})

	rows := sdk.WithHasSessionRole([]sdk.HasSessionRoleContextRow{{Value1: sdk.UserID(active), Value2: "org:admin", Value3: sdk.OrganizationID(org)}})
	facts := []verdict.Fact{roleFact(active.String(), "org:admin", org.String())}
	for _, id := range []uuid.UUID{report, otherReport} {
		want := id == report
		got, err := generated.Report().Authorize(ctx, sdk.UserID(active), sdk.ReportRead, sdk.ReportID(id), rows)
		if err != nil || got != want {
			t.Fatalf("generated Report.Authorize(%s) = %v, %v; want %t", id, got, err, want)
		}
		got, err = dynamic.Authorize(ctx, verdict.Identity("User", active.String()), "read", verdict.Identity("Report", id.String()),
			verdict.WithRuntimeBindings(bindings(org.String())), verdict.WithContextFacts(facts))
		if err != nil || got != want {
			t.Fatalf("dynamic report Authorize(%s) = %v, %v; want %t", id, got, err, want)
		}
	}
	column, err := verdict.Column("r.id", "Report")
	if err != nil {
		t.Fatal(err)
	}
	for _, correlated := range []bool{false, true} {
		opts := []sdk.CallOption{rows}
		if correlated {
			opts = append(opts, sdk.WithCorrelated())
		}
		fragment, err := generated.Report().IsAuthorizedSQL(sdk.UserID(active), sdk.ReportRead, "r.id", 2, opts...)
		if err != nil {
			t.Fatal(err)
		}
		baseline, err := dynamic.SQL().IsAuthorized(verdict.Identity("User", active.String()), "read", column, verdict.SQLOptions{
			ContextFacts: facts, RuntimeBindings: bindings(org.String()), StartParameter: 2, Correlated: correlated,
		})
		if err != nil {
			t.Fatal(err)
		}
		expectRoleSQL(t, "Report.IsAuthorizedSQL", fragment.SQL, nativeContextCasts(baseline.SQL))
		if strings.Count(fragment.SQL, "::uuid[]") != 2 || strings.Contains(fragment.SQL, "::text[]::uuid[]") ||
			correlated && !strings.Contains(fragment.SQL, "= verdict_outer.value") {
			t.Fatalf("unexpected Report.IsAuthorizedSQL (correlated=%t):\n%s", correlated, fragment.SQL)
		}
		for _, query := range []struct {
			sql  string
			args []any
		}{{fragment.SQL, fragment.Parameters}, {baseline.SQL, baseline.Parameters}} {
			values, err := conn.Query(ctx, "SELECT r.id::text FROM reports AS r WHERE $1::boolean AND "+query.sql, append([]any{true}, query.args...)...)
			if err != nil {
				t.Fatal(err)
			}
			ids, err := pgx.CollectRows(values, pgx.RowTo[string])
			if err != nil || !slices.Equal(ids, []string{report.String()}) {
				t.Fatalf("report fragment (correlated=%t) returned %v, %v", correlated, ids, err)
			}
		}
	}
}

// The dynamic pgx client sends context arrays as slices of strings.
func nativeContextCasts(sql string) string {
	return strings.ReplaceAll(sql, "::text[]::uuid[]", "::uuid[]")
}

type contextSQLTrace struct {
	sqlTrace
	args []any
}

func (tr *contextSQLTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	count := len(tr.sql)
	ctx = tr.sqlTrace.TraceQueryStart(ctx, conn, data)
	if len(tr.sql) > count {
		tr.args = slices.Clone(data.Args)
	}
	return ctx
}
