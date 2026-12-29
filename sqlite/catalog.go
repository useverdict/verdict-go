package sqlite

import (
	"context"
	"strings"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/language"
)

func verifyTables(ctx context.Context, adapter verdict.Adapter, sources []verdict.Source) error {
	if len(sources) == 0 {
		return nil
	}
	return db.WithSnapshot(ctx, adapter, func(ctx context.Context, session db.Session) error {
		var issues []verdict.TableMismatchIssue
		for _, source := range sources {
			mismatches, err := verifySource(ctx, session, source)
			if err != nil {
				return err
			}
			issues = append(issues, mismatches...)
		}
		if len(issues) > 0 {
			return &verdict.TableVerificationError{Issues: issues}
		}
		return nil
	})
}

func verifySource(ctx context.Context, session db.Session, source verdict.Source) ([]verdict.TableMismatchIssue, error) {
	relation := quote(source.Table)
	if source.Schema != "" {
		relation = quote(source.Schema) + "." + relation
	}
	columns, err := inspectColumns(ctx, session, source)
	if err != nil {
		return nil, err
	}
	if len(columns) == 0 {
		return []verdict.TableMismatchIssue{{Kind: "missing-relation", Relation: relation}}, nil
	}
	var issues []verdict.TableMismatchIssue
	var projection []string
	seen := make(map[string]bool)
	check := func(name, expected string) {
		key := identifierKey(name)
		actual, exists := columns[key]
		if !exists {
			issues = append(issues, verdict.TableMismatchIssue{Kind: "missing-column", Relation: relation, Column: name, Expected: expected})
			return
		}
		if expected != "" && actual != "" && !compatibleType(expected, actual) {
			issues = append(issues, verdict.TableMismatchIssue{Kind: "type-mismatch", Relation: relation, Column: name, Expected: expected, Actual: actual})
		}
		if !seen[key] {
			projection = append(projection, quote(name))
			seen[key] = true
		}
	}
	for _, term := range source.Terms {
		check(term.Column, term.PhysicalType)
	}
	where, err := language.DecodeWhere(source.Where, func(node verdict.WhereExpr) language.WhereMapping[verdict.WhereExpr] {
		return language.WhereMapping[verdict.WhereExpr](node)
	})
	if err != nil {
		return nil, err
	}
	checkWhere(where, check)
	if len(issues) != 0 {
		return issues, nil
	}
	rows, err := session.Query(ctx, "SELECT "+strings.Join(projection, ", ")+" FROM "+relation+" LIMIT 0")
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return []verdict.TableMismatchIssue{{Kind: "unreadable-relation", Relation: relation}}, nil
	}
	rows.Next()
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	return nil, rows.Close()
}

func inspectColumns(ctx context.Context, session db.Session, source verdict.Source) (map[string]string, error) {
	query := "SELECT name, type FROM pragma_table_xinfo(?1)"
	args := []any{source.Table}
	if source.Schema != "" {
		query = "SELECT name, type FROM pragma_table_xinfo(?1, ?2)"
		args = append(args, source.Schema)
	}
	rows, err := session.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	columns := make(map[string]string)
	for rows.Next() {
		var name, declared string
		if err := rows.Scan(&name, &declared); err != nil {
			_ = rows.Close()
			return nil, err
		}
		columns[identifierKey(name)] = declared
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	return columns, rows.Close()
}

func checkWhere(where *language.WhereExpr, check func(string, string)) {
	if where == nil {
		return
	}
	if where.Kind != "cmp" {
		checkWhere(where.Left, check)
		checkWhere(where.Right, check)
		return
	}
	var typ string
	if where.Literal != nil {
		typ = where.Literal.Kind()
		if typ == "string" {
			typ = "text"
		}
	}
	check(where.Column, typ)
}

// SQLite applies these affinity rules in order, even for compound type names.
func compatibleType(expected, declared string) bool {
	typ := strings.ToUpper(strings.TrimSpace(declared))
	switch {
	case strings.Contains(typ, "INT"):
		return expected == "integer" || expected == "boolean"
	case strings.Contains(typ, "CHAR"), strings.Contains(typ, "CLOB"), strings.Contains(typ, "TEXT"):
		return expected == "text"
	default:
		return expected == "boolean" && (typ == "BOOLEAN" || typ == "BOOL")
	}
}

// SQLite folds only ASCII letters when matching identifiers.
func identifierKey(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, name)
}

func quote(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
