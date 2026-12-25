package sqlgen

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestRewriteTemplatePreservesSQLAndParsesTypedCall(t *testing.T) {
	const prefix = `-- verdict.missing()
SELECT 'verdict.missing()', E'verdict.missing()\'',
       $body$verdict.missing()$body$,
       /* verdict.missing() /* nested */ */ `
	const call = `"verdict"."is_authorized"(
  User(sqlc.arg(user_id)::UUID),
  'it''s ready',
  Document(App."Document Table"."quoted""id"::text),
  $correlated => Organization(:org),
  correlated => true
)`
	const suffix = " AS allowed;"
	var calls []templateCall
	got, err := rewriteTemplate("query.sql", prefix+call+suffix, func(call templateCall) (string, error) {
		calls = append(calls, call)
		return "SELECT allowed", nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := prefix + "(SELECT allowed)" + suffix; got != want {
		t.Errorf("expanded SQL = %q, want %q", got, want)
	}
	want := []templateCall{{
		operation: "is_authorized",
		actor:     templateEntity{typ: "User", expr: "sqlc.arg(user_id)", physical: "uuid"},
		resource:  templateEntity{typ: "Document", expr: `"app"."Document Table"."quoted""id"`, physical: "text", qualifier: "Document Table", column: true},
		action:    "it's ready",
		named: []templateNamed{
			{name: "correlated", explicitGlobal: true, value: templateEntity{typ: "Organization", expr: ":org"}},
			{name: "correlated", value: templateEntity{expr: "true"}},
		},
	}}
	if !reflect.DeepEqual(calls, want) {
		t.Errorf("parsed calls = %#v, want %#v", calls, want)
	}
}

func TestRewriteTemplateReportsCallPositions(t *testing.T) {
	for _, tt := range []struct {
		name string
		call string
		want string
	}{
		{"unknown operation", "verdict.missing()", "unknown Verdict SQL function"},
		{"unclosed call", "verdict.is_authorized(User($1), 'view', Document(d.id)", "missing closing parenthesis"},
		{"nonliteral action", "verdict.is_authorized(User($1), $2, Document(d.id))", "action must be a single-quoted string literal"},
		{"computed entity argument", "verdict.is_authorized(User(upper(u.id)), 'view', Document(d.id))", "expected a SQL placeholder or qualified column"},
		{"two unbound slots", "verdict.authorized_ids(User, 'view', Document)", "requires exactly one unbound entity type"},
		{"failed expansion", "verdict.authorized_ids(User(@user_id), 'view', Document)", "missing runtime global"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := rewriteTemplate("query.sql", "SELECT 1;\nSELECT "+tt.call, func(templateCall) (string, error) {
				return "", errors.New("missing runtime global")
			}, nil)
			if err == nil || !strings.HasPrefix(err.Error(), "query.sql:2:8: ") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want query.sql:2:8 with %q", err, tt.want)
			}
		})
	}
}

func TestBypassExpressionParsing(t *testing.T) {
	_, err := rewriteTemplate("query.sql", "SELECT verdict.is_authorized(User($1), 'view', Document(d.id), bypass_when => sqlc.arg(is_sudo)::boolean OR role = 'admin')", func(c templateCall) (string, error) {
		if got := c.named[0].value.expr; got != "sqlc.arg(is_sudo)::boolean OR role = 'admin'" {
			t.Errorf("expression = %q", got)
		}
		return "TRUE", nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestBypassArrayExpression(t *testing.T) {
	_, err := rewriteTemplate("query.sql", "SELECT verdict.is_authorized(User($1), 'view', Document(d.id), bypass_when => role = ANY(ARRAY['admin', 'owner']) OR flags @> ARRAY[1, 2])", func(c templateCall) (string, error) {
		if len(c.named) != 1 || !strings.Contains(c.named[0].value.expr, "ARRAY[1, 2]") {
			t.Errorf("unexpected arguments: %#v", c.named)
		}
		return "TRUE", nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
}
