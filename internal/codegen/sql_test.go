package codegen

import (
	"slices"
	"strings"
	"testing"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/sqllex"
)

func TestFormatSQLPreservesQuotedContentAndCommentBoundaries(t *testing.T) {
	const escape = `E'it\'s -- still quoted ($1)'`
	const identifier = `"WHERE  AND"."item""id"`
	const dollar = "$value$first line\n SELECT -- $99\n$value$"
	const block = "/* SELECT\n  /* WHERE */\n*/"
	sql := "SELECT " + escape + "::text COLLATE \"C\", " + dollar + ", " + identifier +
		" FROM docs " + block + " WHERE id = $1 -- keep\r\n AND name IN (SELECT name FROM available)" +
		" AND note = 'first'\n'second'"
	formatted := formatSQL(sql)
	tokens := func(sql string) []string {
		var result []string
		for token := range sqllex.Tokens(sql) {
			result = append(result, sql[token.Start:token.End])
		}
		return result
	}
	if !slices.Equal(tokens(sql), tokens(formatted)) {
		t.Fatalf("formatting changed tokens:\n%s", formatted)
	}
	for _, want := range []string{escape, identifier, dollar, block, "-- keep\n", "'first'\n'second'", "\n  SELECT name\n  FROM available\n)"} {
		if !strings.Contains(formatted, want) {
			t.Errorf("missing %q in formatted SQL:\n%s", want, formatted)
		}
	}
	if formatSQL(formatted) != formatted {
		t.Fatal("formatting the result again changed the SQL")
	}
}

func TestExpandMarkersIndentsLeadingProvenance(t *testing.T) {
	target := sqlTarget{fragments: map[string]string{
		"readable": "-- Via: readable -> grant\nm.id IN (\n  SELECT grant.id\n  FROM grant\n)",
	}}
	const template = "SELECT m.id FROM documents AS m\nWHERE /* verdict: readable */\nORDER BY m.id;"
	want := "SELECT m.id FROM documents AS m\nWHERE (\n  -- Via: readable -> grant\n  m.id IN (\n    SELECT grant.id\n    FROM grant\n  )\n)\nORDER BY m.id;"
	got, err := target.expandMarkers("list.sql.tmpl", template)
	if err != nil || got != want {
		t.Fatalf("expanded SQL = %q, %v; want %q", got, err, want)
	}
}

func TestTemplateFilesChooseStableNamesForSharedAndCollidingTemplates(t *testing.T) {
	m := &model{
		Templates: make([]aot.Template, 4),
		Queries:   []customQuery{{Name: "FindURLTargets", Variants: []queryVariant{{Call: call{Index: 3}}}}},
		Resources: []resource{{Name: "Item", Variants: []variant{
			{Actor: "User", Action: "view", Calls: map[string]call{"authorize": {Index: 1}}},
			{Actor: "Service", Action: "view", Calls: map[string]call{"authorize": {Index: 0}}},
			{Actor: "Service", Action: "archive", Calls: map[string]call{"authorize": {Index: 0}}},
			{Actor: "Worker", Action: "view", Calls: map[string]call{"authorize": {Index: 2}}},
		}}},
	}
	names := func() []string {
		var stems []string
		for _, file := range templateFiles(m) {
			stems = append(stems, file.stem)
		}
		return stems
	}
	want := []string{"item_archive_authorize", "item_view_authorize", "item_view_authorize_2", "query_find_url_targets"}
	if got := names(); !slices.Equal(got, want) {
		t.Fatalf("file stems = %v, want %v", got, want)
	}
	slices.Reverse(m.Resources[0].Variants)
	if got := names(); !slices.Equal(got, want) {
		t.Fatalf("reordering callers changed file stems to %v", got)
	}
}

func TestTemplateFilesNamePolymorphicActorTemplates(t *testing.T) {
	m := &model{
		Templates: make([]aot.Template, 4),
		Resources: []resource{
			{Name: "Document", Actors: []string{"identity:ServiceAccount", "identity:User"}, Variants: []variant{
				{Actor: "identity:ServiceAccount", Action: "read", Calls: map[string]call{"authorize": {Index: 0}}},
				{Actor: "identity:User", Action: "read", Calls: map[string]call{"authorize": {Index: 1}}},
			}},
			{Name: "Item", Actors: []string{"identity:User"}, Variants: []variant{
				{Actor: "identity:User", Action: "edit", Calls: map[string]call{"authorize": {Index: 2}}},
			}},
		},
	}
	document := &m.Resources[0]
	document.Actors = append([]string{"identity:Automation"}, document.Actors...)
	document.Variants = append([]variant{
		{Actor: "identity:Automation", Action: "read", Calls: map[string]call{"authorize": {Index: 3}}},
	}, document.Variants...)
	want := []string{"document_service_account_read_authorize", "document_user_read_authorize", "item_edit_authorize", "document_automation_read_authorize"}
	for i, file := range templateFiles(m) {
		if file.stem != want[i] {
			t.Errorf("template %d = %q, want %q", i, file.stem, want[i])
		}
	}
}
