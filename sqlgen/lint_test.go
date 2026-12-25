package sqlgen_test

import (
	"strings"
	"testing"

	"useverdict.dev/go/verdict/sqlgen"
)

func TestInlineCompositionSafety(t *testing.T) {
	const guard = "verdict.is_authorized(User($1), 'view', Document(d.id))"
	g, err := sqlgen.New(sqlgen.Config{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, query, code string }{
		{"or", "SELECT d.id FROM documents d WHERE x OR y AND " + guard, "unparenthesized-or-guard"},
		{"nested or", "SELECT d.id FROM documents d WHERE x AND (y OR " + guard + ")", "unparenthesized-or-guard"},
		{"distinct from or", "SELECT d.id FROM documents d WHERE x IS DISTINCT FROM y OR " + guard, "unparenthesized-or-guard"},
		{"safe or", "SELECT d.id FROM documents d WHERE (x OR y) AND " + guard, ""},
		{"outer preserved", "SELECT d.id FROM documents d LEFT JOIN folders f ON f.id=d.folder_id AND " + guard, "outer-join-on-primary-entity"},
		{"outer optional", "SELECT d.id FROM documents d LEFT JOIN folders f ON f.id=d.folder_id AND " + strings.Replace(guard, "d.id", "f.id", 1), "outer-join-missing-correlated"},
		{"self", "SELECT d.id FROM documents d WHERE " + strings.Replace(guard, "$1", "d.owner_id", 1), "self-authorizing-actor-column"},
		{"fanout", "SELECT d.id FROM documents d JOIN recipients r ON " + strings.Replace(guard, "$1", "r.id", 1), ""},
		{"negated", "SELECT d.id FROM documents d WHERE NOT (" + guard + ")", "negated-authorization-filter"},
		{"false", "SELECT d.id FROM documents d WHERE " + guard + " = FALSE", "negated-authorization-filter"},
		{"projection", "SELECT " + guard + " FROM documents d", "unguarded-projection-only"},
		{"cte", "WITH allowed AS (SELECT d.id FROM documents d WHERE " + guard + ") SELECT " + guard + " FROM allowed d", ""},
		{"upsert", "INSERT INTO documents VALUES ($2) ON CONFLICT (id) DO UPDATE SET id=$2 WHERE " + guard, "partial-upsert-guard"},
		{"safe grouped guard", "SELECT d.id FROM documents d WHERE (x OR y) AND (" + guard + ")", ""},
		{"right preserved", "SELECT d.id FROM folders f RIGHT JOIN documents d ON f.id=d.folder_id AND " + guard, "outer-join-on-primary-entity"},
		{"full preserved", "SELECT d.id FROM documents d FULL JOIN folders f ON f.id=d.folder_id AND " + guard, "outer-join-on-primary-entity"},
		{"optional correlated", "SELECT d.id FROM documents d LEFT JOIN folders f ON f.id=d.folder_id AND " + strings.Replace(guard, "d.id)", "f.id), correlated => true", 1), ""},
		{"ids or", "SELECT d.id FROM documents d WHERE x OR d.id IN (verdict.authorized_ids(User($1), 'view', Document))", "unparenthesized-or-guard"},
		{"delete or", "DELETE FROM documents d WHERE x OR " + guard, "unparenthesized-or-guard"},
		{"update or", "UPDATE documents d SET title=$2 WHERE x OR " + guard, "unparenthesized-or-guard"},
		{"upsert source", "INSERT INTO documents SELECT d.id FROM documents d WHERE " + guard + " ON CONFLICT (id) DO UPDATE SET id=$2 WHERE " + guard, ""},
		{"projection guarded", "SELECT " + guard + " FROM documents d WHERE " + guard, ""},
		{"derived guard", "SELECT " + guard + " FROM (SELECT d.id FROM documents d WHERE " + guard + ") d", ""},
		{"cte column list", "WITH allowed(id) AS (SELECT d.id FROM documents d WHERE " + guard + ") SELECT " + guard + " FROM allowed d", ""},
		{"unused cte", "WITH allowed AS (SELECT d.id FROM documents d WHERE " + guard + ") SELECT " + guard + " FROM documents d", "unguarded-projection-only"},
		{"unrelated subquery", "SELECT " + guard + " FROM documents d WHERE EXISTS (SELECT 1 FROM documents x WHERE " + strings.Replace(guard, "d.id", "x.id", 1) + ")", "unguarded-projection-only"},
		{"suppression does not cross statements", "-- verdict-sql: allow(unguarded-projection-only)\nSELECT " + guard + " FROM documents d; SELECT " + guard + " FROM documents d", "unguarded-projection-only"},
		{"literal suppression ignored", "SELECT '-- verdict-sql: allow(unguarded-projection-only)', " + guard + " FROM documents d", "unguarded-projection-only"},
		{"suppressed", "-- verdict-sql: allow(unguarded-projection-only)\nSELECT " + guard + " FROM documents d", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := g.InlineSQL("query.sql", tc.query)
			if tc.code == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.code) {
				t.Fatalf("want %s, got %v", tc.code, err)
			}
		})
	}
}

func TestLintOverridesAndPositions(t *testing.T) {
	const query = "SELECT d.id FROM documents d\nWHERE x OR verdict.is_authorized(User($1), 'view', Document(d.id));"
	const code = "unparenthesized-or-guard"
	for _, tc := range []struct {
		severity sqlgen.LintSeverity
		allow    bool
		want     string
	}{
		{sqlgen.LintError, true, "error"},
		{sqlgen.LintWarn, false, "warn"},
		{sqlgen.LintWarn, true, "warn"},
		{sqlgen.LintOff, false, ""},
	} {
		var warnings []error
		g, err := sqlgen.New(sqlgen.Config{Policy: policy, Lint: map[string]sqlgen.LintSeverity{code: tc.severity}, AllowWarnings: tc.allow, OnWarning: func(err error) { warnings = append(warnings, err) }})
		if err != nil {
			t.Fatal(err)
		}
		_, err = g.InlineSQL("source.sql", query)
		if tc.want == "" {
			if err != nil || len(warnings) != 0 {
				t.Fatalf("off: %v %v", err, warnings)
			}
			continue
		}
		if tc.allow && tc.severity == sqlgen.LintWarn {
			if err != nil || len(warnings) != 1 {
				t.Fatalf("expected reported warning, got %v %v", err, warnings)
			}
			err = warnings[0]
		}
		if err == nil || !strings.HasPrefix(err.Error(), "source.sql:2:12: "+tc.want+" ["+code+"]") ||
			!strings.Contains(err.Error(), "(suppress with -- verdict-sql: allow("+code+"))") {
			t.Fatalf("unexpected diagnostic: %v", err)
		}
	}
	for _, lint := range []map[string]sqlgen.LintSeverity{{"typo": sqlgen.LintOff}, {code: "warning"}} {
		if _, err := sqlgen.New(sqlgen.Config{Policy: policy, Lint: lint}); err == nil {
			t.Fatalf("accepted invalid lint %v", lint)
		}
	}
}

func TestInlineBypassWhen(t *testing.T) {
	g, err := sqlgen.New(sqlgen.Config{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, expr, options, want string }{
		{"sqlc", "sqlc.arg(is_sudo)::boolean", "", " IN ("},
		{"positional", "$3::boolean", "", " IN ("},
		{"coalesce", "COALESCE($1, false)", "", " IN ("},
		{"complex", "(role = 'admin' OR ($3::boolean AND NOT COALESCE($4, false)))", ", correlated => true", "EXISTS ("},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := "SELECT d.id FROM documents d WHERE verdict.is_authorized(User($1), 'view', Document(d.id), bypass_when => " + tc.expr + tc.options + ") FOR NO KEY UPDATE"
			got, err := g.InlineSQL("query.sql", query)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"CASE WHEN (", "THEN TRUE ELSE (", tc.want, "END", "FOR NO KEY UPDATE"} {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q in %s", want, got)
				}
			}
			if !strings.Contains(strings.Join(strings.Fields(got), " "), strings.Join(strings.Fields(tc.expr), " ")) {
				t.Errorf("missing bypass expression %q in %s", tc.expr, got)
			}
			if strings.Index(got, "CASE WHEN") > strings.Index(got, tc.want) {
				t.Errorf("guard does not enclose authorization: %s", got)
			}
		})
	}
}

func TestBypassLintAndErrors(t *testing.T) {
	g, err := sqlgen.New(sqlgen.Config{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, query, want string }{
		{"internal or", "SELECT d.id FROM documents d WHERE verdict.is_authorized(User($1), 'view', Document(d.id), bypass_when => role = 'admin' OR $3::boolean)", ""},
		{"external or", "SELECT d.id FROM documents d WHERE x OR verdict.is_authorized(User($1), 'view', Document(d.id), bypass_when => role = 'admin' OR $3::boolean)", "unparenthesized-or-guard"},
		{"other lint", "SELECT d.id FROM documents d WHERE NOT verdict.is_authorized(User($1), 'view', Document(d.id), bypass_when => $3::boolean)", "negated-authorization-filter"},
		{"empty", "SELECT verdict.is_authorized(User($1), 'view', Document(d.id), bypass_when =>)", "bypass_when: expected a SQL boolean expression"},
		{"duplicate", "SELECT verdict.is_authorized(User($1), 'view', Document(d.id), bypass_when => true, bypass_when => false)", "duplicate bypass_when"},
		{"ids", "SELECT verdict.authorized_ids(User($1), 'view', Document, bypass_when => true)", "authorized_ids returns an ID set"},
		{"unknown", "SELECT verdict.is_authorized(User($1), 'view', Document(d.id), bypass_whenn => $3)", "undeclared runtime binding $bypass_whenn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := g.InlineSQL("query.sql", tc.query)
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestRecursiveInSubqueryLint(t *testing.T) {
	const code = "recursive-in-subquery"
	const query = "-- name: List :many\nSELECT 1 WHERE 1 NOT IN /* comment */ ((WITH RECURSIVE p AS (SELECT 1) SELECT * FROM p));"
	for _, tc := range []struct {
		name                   string
		lint                   map[string]sqlgen.LintSeverity
		allow                  bool
		input                  string
		wantError, wantWarning bool
	}{
		{"default off", nil, false, query, false, false},
		{"error", map[string]sqlgen.LintSeverity{code: sqlgen.LintError}, false, query, true, false},
		{"warning blocked", map[string]sqlgen.LintSeverity{code: sqlgen.LintWarn}, false, query, true, false},
		{"warning allowed", map[string]sqlgen.LintSeverity{code: sqlgen.LintWarn}, true, query, false, true},
		{"suppressed", map[string]sqlgen.LintSeverity{code: sqlgen.LintError}, false, "-- verdict-sql: allow(recursive-in-subquery)\n" + query, false, false},
		{"exists", map[string]sqlgen.LintSeverity{code: sqlgen.LintError}, false, "SELECT EXISTS (WITH RECURSIVE p AS (SELECT outer_id) SELECT * FROM p);", false, false},
		{"strings", map[string]sqlgen.LintSeverity{code: sqlgen.LintError}, false, "SELECT 'IN (WITH RECURSIVE p)'", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var warnings []error
			g, err := sqlgen.New(sqlgen.Config{Policy: policy, Lint: tc.lint, AllowWarnings: tc.allow, OnWarning: func(e error) { warnings = append(warnings, e) }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = g.InlineSQL("query.sql", tc.input)
			if (err != nil) != tc.wantError || (len(warnings) > 0) != tc.wantWarning {
				t.Fatalf("error %v, warnings %v", err, warnings)
			}
			if tc.wantError && (!strings.Contains(err.Error(), "query.sql:2:") || !strings.Contains(err.Error(), "query List")) {
				t.Fatal(err)
			}
		})
	}
}
