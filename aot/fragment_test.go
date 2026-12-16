package aot

import (
	"testing"
)

func TestFragmentComposesOutsideQuotedSQL(t *testing.T) {
	const marker = `"verdict_aot_outer"."verdict_aot_input"`
	const quoted = `E'quote '' slash \\ $1 "verdict_aot_outer"."verdict_aot_input"'::text`
	template := Template{
		SQL:              `SELECT ` + quoted + `, ` + marker + `, "table$1"."column$1", $1::text, $1::text`,
		ParameterOrigins: []string{"query:0"},
	}
	fragment, err := Fragment(template, []any{"actor"}, 3, "text", marker, "t.id$1")
	if err != nil {
		t.Fatal(err)
	}
	want := `SELECT ` + quoted + `, "t"."id$1", "table$1"."column$1", $3::text, $3::text`
	if fragment.SQL != want || fragment.NextParameter != 4 {
		t.Fatalf("fragment = %+v, want SQL %s with next parameter 4", fragment, want)
	}
}

func TestFragmentLeavesCommentsAndDollarQuotesVerbatim(t *testing.T) {
	const marker = `"verdict_aot_outer"."verdict_aot_input"`
	const body = `SELECT $tag$ first $1 /* text */ $other$ $tag$, $1 -- $99 ` + marker + "\r\n" +
		`/* outer $22 /* nested $23 */ $24 */ FROM docs WHERE ` + marker + ` = $1`
	template := Template{SQL: body, ParameterOrigins: []string{"query:0"}}
	fragment, err := Fragment(template, []any{"doc"}, 4, "text", marker, "d.id")
	if err != nil {
		t.Fatal(err)
	}
	want := `SELECT $tag$ first $1 /* text */ $other$ $tag$, $4 -- $99 ` + marker + "\r\n" +
		`/* outer $22 /* nested $23 */ $24 */ FROM docs WHERE "d"."id" = $4`
	if fragment.SQL != want {
		t.Fatalf("SQL = %q, want %q", fragment.SQL, want)
	}
}

func TestCleanSQLRemovesCommentsOutsideQuotedSQL(t *testing.T) {
	const quoted = `'-- /* literal */', E'quote\'/* escape */', $tag$-- /* dollar quote */$tag$, "-- /* identifier */"`
	sql := "-- generated\n\nSELECT " + quoted + ", a/* outer /* nested */ */b, -/* separate */-1, x/* first */ /* second */\nAS y\n" +
		"FROM (\n  /* provenance */ /* another */\n  -- provenance\r\n  SELECT 1 -- inline\n) AS q -- final /* text */\n"
	want := "SELECT " + quoted + ", a b, - -1, x\nAS y\nFROM (\n  SELECT 1\n) AS q"
	if got := CleanSQL(sql); got != want {
		t.Fatalf("CleanSQL = %q, want %q", got, want)
	}
	if got := CleanSQL("SELECT '--'\n  -- provenance\nFROM docs"); got != "SELECT '--'\nFROM docs" {
		t.Fatalf("CleanSQL of line-only comments = %q", got)
	}
}
