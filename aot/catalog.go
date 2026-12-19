package aot

import (
	"context"
	"errors"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/db"
)

// Table describes the columns a generated client reads.
type Table struct {
	Schema  string
	Table   string
	Columns []Column

	// WhereColumns describes columns referenced by the row filter.
	WhereColumns []WhereColumn
	// WhereSQL is the generated SQL predicate used by the SELECT access check.
	WhereSQL string
}

// WhereColumn describes one comparison in a row filter.
type WhereColumn struct {
	Column string
	// AllowedTypes lists PostgreSQL catalog type names. An empty list accepts
	// any type for comparisons with null.
	AllowedTypes []string
	// Deterministic requires a deterministic collation for text comparisons.
	Deterministic bool
}

// Column names an application column and its declared PostgreSQL type.
type Column struct {
	Column       string
	PhysicalType string
}

func quote(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func relationName(schema, table string) string {
	if schema == "" {
		return quote(table)
	}
	return quote(schema) + "." + quote(table)
}

const columnQuery = `SELECT c.relkind::text, COALESCE(a.attname, ''), COALESCE(t.typname, ''),
  COALESCE(coll.collisdeterministic, TRUE),
  pg_catalog.has_schema_privilege(c.relnamespace, 'USAGE') AND
    COALESCE(pg_catalog.has_column_privilege(c.oid, a.attnum, 'SELECT'), FALSE)
FROM pg_catalog.pg_class AS c
LEFT JOIN pg_catalog.pg_attribute AS a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
LEFT JOIN pg_catalog.pg_type AS t ON t.oid = a.atttypid
LEFT JOIN pg_catalog.pg_collation AS coll ON coll.oid = a.attcollation
WHERE c.oid = pg_catalog.to_regclass($1)
ORDER BY a.attnum`

// VerifyTables checks the mapped columns and SELECT access against PostgreSQL.
func VerifyTables(ctx context.Context, adapter Adapter, tables []Table) error {
	if db.IsNil(adapter) {
		return &PostgresBackendError{Code: "invalid-connection"}
	}
	var issues []TableMismatchIssue
	for _, source := range tables {
		relation := relationName(source.Schema, source.Table)
		kind, columns, err := inspectColumns(ctx, adapter, relation)
		if err != nil {
			return err
		}
		if kind == "" || !strings.Contains("rpvmf", kind) {
			issues = append(issues, TableMismatchIssue{Kind: "missing-relation", Relation: relation, Actual: kind})
			continue
		}
		issueStart := len(issues)
		var readable []string
		seen := make(map[string]bool)
		permissionDenied := false
		checkColumn := func(name, expected string, allowed []string, deterministic bool) {
			column, exists := columns[name]
			switch {
			case !exists:
				issues = append(issues, TableMismatchIssue{Kind: "missing-column", Relation: relation, Column: name, Expected: expected})
				return
			case len(allowed) > 0 && !slices.Contains(allowed, column.typ):
				issues = append(issues, TableMismatchIssue{Kind: "type-mismatch", Relation: relation, Column: name, Expected: expected, Actual: column.typ})
			case deterministic && !column.deterministic:
				issues = append(issues, TableMismatchIssue{Kind: "non-deterministic-collation", Relation: relation, Column: name, Expected: expected, Actual: column.typ})
			}
			if !seen[name] {
				seen[name] = true
				readable = append(readable, quote(name))
			}
			permissionDenied = permissionDenied || !column.readable
		}
		for _, term := range source.Columns {
			expected := catalogType(term.PhysicalType)
			allowed := []string{expected}
			if expected == "text" {
				allowed = []string{"text", "varchar"}
			}
			checkColumn(term.Column, expected, allowed, expected == "text")
		}
		for _, column := range source.WhereColumns {
			checkColumn(column.Column, strings.Join(column.AllowedTypes, " or "), column.AllowedTypes, column.Deterministic)
		}
		if permissionDenied {
			issues = append(issues, TableMismatchIssue{Kind: "unreadable-relation", Relation: relation})
		} else if len(readable) > 0 && (source.WhereSQL == "" || len(issues) == issueStart) {
			err = verifyReadable(ctx, adapter, relation, readable, source.WhereSQL)
			var state interface{ SQLState() string }
			switch {
			case errors.As(err, &state) && state.SQLState() == "42501":
				issues = append(issues, TableMismatchIssue{Kind: "unreadable-relation", Relation: relation})
			case err != nil:
				return err
			}
		}
	}
	if len(issues) > 0 {
		return &TableVerificationError{Issues: issues}
	}
	return nil
}

type columnInfo struct {
	typ           string
	deterministic bool
	readable      bool
}

func inspectColumns(ctx context.Context, adapter Adapter, relation string) (string, map[string]columnInfo, error) {
	rows, err := adapter.Query(ctx, columnQuery, relation)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	var kind string
	columns := make(map[string]columnInfo)
	for rows.Next() {
		var name string
		var column columnInfo
		if err := rows.Scan(&kind, &name, &column.typ, &column.deterministic, &column.readable); err != nil {
			return "", nil, err
		}
		columns[name] = column
	}
	return kind, columns, rows.Err()
}

func verifyReadable(ctx context.Context, adapter Adapter, relation string, columns []string, filter string) error {
	query := "SELECT " + strings.Join(columns, ", ") + " FROM " + relation
	if filter != "" {
		query += " WHERE (" + filter + ")"
	}
	probe := func(ctx context.Context) error {
		rows, err := adapter.Query(ctx, query+" LIMIT 0")
		if err != nil {
			return err
		}
		return rows.Close()
	}
	if isolated, ok := adapter.(db.ReadabilityProber); ok {
		return isolated.WithReadabilityProbe(ctx, probe)
	}
	return probe(ctx)
}

func catalogType(physical string) string {
	switch physical {
	case "timestamptz:s", "timestamptz:ms":
		return "timestamptz"
	case "varchar":
		return "text"
	case "integer":
		return "int4"
	case "bigint":
		return "int8"
	case "boolean":
		return "bool"
	default:
		return physical
	}
}
