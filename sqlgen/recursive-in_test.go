package sqlgen

import (
	"strings"
	"testing"
)

func TestValidateSQLC(t *testing.T) {
	for _, tc := range []struct {
		name, sql, query string
	}{
		{
			name:  "recursive IN with comments and parentheses",
			sql:   "-- name: ListFolders :many\nSELECT id FROM folders WHERE id in /* probe */ ((with /* walk */ recursive path AS (SELECT 1) SELECT * FROM path));",
			query: "ListFolders",
		},
		{
			name:  "recursive NOT IN in second query",
			sql:   "-- name: First :one\nSELECT 1;\n-- name: Second :many\nSELECT 1 WHERE 1 NOT IN (WITH RECURSIVE path AS (SELECT 1) SELECT * FROM path);",
			query: "Second",
		},
		{
			name: "ordinary nested WITH and separate top-level recursive CTE",
			sql:  "SELECT 1 WHERE 1 IN (WITH ids AS (SELECT 1) SELECT * FROM ids); WITH RECURSIVE path AS (SELECT 1) SELECT * FROM path;",
		},
		{
			name: "recursive EXISTS",
			sql:  "SELECT EXISTS (WITH RECURSIVE path AS (SELECT 1) SELECT * FROM path);",
		},
		{
			name: "quoted content",
			sql:  `SELECT "WITH RECURSIVE", 'IN (WITH RECURSIVE)', $$IN (WITH RECURSIVE)$$ WHERE x IN ('WITH RECURSIVE') /* IN (WITH RECURSIVE) */;`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sqlcIssue(tc.sql)
			if tc.query == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "query "+tc.query) ||
				!strings.Contains(err.Error(), "correlated => true") {
				t.Fatalf("expected a query-located diagnostic, got %v", err)
			}
		})
	}
}
