package pg

import (
	"slices"
	"testing"
)

func TestValidatePlaceholderCasts(t *testing.T) {
	for _, token := range []string{
		"$1::uuid", ":actor::text", "@actor::bigint", "sqlc.arg(actor)::integer",
		"sqlc.narg(active)::boolean", "$65535::uuid[]", ":actor::TEXT[]", "@label::varchar",
	} {
		if err := ValidatePlaceholder(token); err != nil {
			t.Errorf("rejected %q: %v", token, err)
		}
	}
	for _, token := range []string{
		"$0::uuid", "$65536::uuid", "actor::uuid", "sqlc.arg(actor, org)::uuid",
		"@actor::", "$1::uuid::text", "$1::uuid[];", "$1::uuid--", "$1::uuid[1]",
		"$1 ::uuid", "$1::uuid ", "$1::uuid + 1", "$1::uuid/* comment */",
	} {
		if err := ValidatePlaceholder(token); err == nil {
			t.Errorf("accepted %q", token)
		}
	}
}

func TestPlaceholdersPreserveExplicitCasts(t *testing.T) {
	const sql = "SELECT $1::uuid, $2::uuid[], $3::integer, $4, $5::uuid, $1::text, $1, '$1::uuid' /* $2::uuid[] */"
	const wantSQL = "SELECT $1::uuid, sqlc.arg(ids)::UUID[], @number::int4, $2, $3::uuid, $1::uuid::text, $1::uuid, '$1::uuid' /* $2::uuid[] */"
	origins := []string{"actor", "ids", "number", "bound", "second"}
	mapping := map[string]string{"actor": "$1::uuid", "ids": "sqlc.arg(ids)::UUID[]", "number": "@number::int4"}
	wantTokens := []string{"$1::uuid", "sqlc.arg(ids)::UUID[]", "@number::int4", "$2", "$3"}
	got, tokens, next, err := Placeholders(sql, origins, 1, mapping, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != wantSQL || !slices.Equal(tokens, wantTokens) || next != 4 {
		t.Fatalf("Placeholders = %q, %v, %d; want %q, %v, 4", got, tokens, next, wantSQL, wantTokens)
	}
}
