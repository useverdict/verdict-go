// Package postgres provides a driver-neutral PostgreSQL backend for Verdict.
package postgres

import (
	"context"
	"errors"
	"strings"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/pg"
)

// Source maps a predicate alternative to PostgreSQL columns.
type Source = verdict.Source

// Config selects mappings and a default caller-owned adapter.
type Config struct {
	Sources       []Source
	SourcesJSON   []byte
	Adapter       verdict.Adapter
	UseSearchPath bool
}

type backend struct {
	sources    []Source
	adapter    verdict.Adapter
	searchPath bool
}

// NewBackend captures mappings and requires a caller-owned database adapter.
func NewBackend(cfg Config) (verdict.Backend, error) {
	if db.IsNil(cfg.Adapter) {
		return nil, &verdict.PostgresBackendError{Code: "invalid-connection", Err: errors.New("a PostgreSQL adapter is required")}
	}
	sources, err := verdict.ResolveSources(cfg.Sources, cfg.SourcesJSON)
	if err != nil {
		return nil, err
	}
	return &backend{sources, cfg.Adapter, cfg.UseSearchPath}, nil
}

// SQLCompilerConfig supplies the inputs for connection-free PostgreSQL compilation.
type SQLCompilerConfig = verdict.SQLCompilerConfig

// NewSQLCompiler prepares PostgreSQL statements without a connection.
func NewSQLCompiler(cfg SQLCompilerConfig) (*verdict.SQLCompiler, error) {
	return verdict.NewSQLCompiler(cfg)
}

func (b *backend) DefaultSchema() string {
	if b.searchPath {
		return ""
	}
	return "public"
}

func (b *backend) Sources() []verdict.Source {
	sources, _ := verdict.CaptureSources(b.sources)
	return sources
}

func (b *backend) Adapter() verdict.Adapter { return b.adapter }

// TableMismatchIssue describes a live relation or column incompatibility.
type TableMismatchIssue = verdict.TableMismatchIssue

// TableVerificationError holds all mismatches found in the captured mappings.
type TableVerificationError = verdict.TableVerificationError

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

func (b *backend) VerifyTables(ctx context.Context, adapter verdict.Adapter, sources []verdict.Source) error {
	var issues []TableMismatchIssue
	for _, source := range sources {
		relation := pg.RelationName(source.Schema, source.Table)
		kind, columns, err := inspectColumns(ctx, adapter, relation)
		if err != nil {
			return err
		}
		if kind == "" || !strings.Contains("rpvmf", kind) {
			issues = append(issues, TableMismatchIssue{Kind: "missing-relation", Relation: relation, Actual: kind})
			continue
		}
		var readable []string
		permissionDenied := false
		for _, term := range source.Terms {
			column, exists := columns[term.Column]
			expected := catalogType(term.PhysicalType)
			switch {
			case !exists:
				issues = append(issues, TableMismatchIssue{Kind: "missing-column", Relation: relation, Column: term.Column, Expected: expected, Actual: ""})
				continue
			case !matchesCatalogType(expected, column.typ):
				issues = append(issues, TableMismatchIssue{Kind: "type-mismatch", Relation: relation, Column: term.Column, Expected: expected, Actual: column.typ})
			case (column.typ == "text" || column.typ == "varchar") && !column.deterministic:
				issues = append(issues, TableMismatchIssue{Kind: "non-deterministic-collation", Relation: relation, Column: term.Column, Expected: expected, Actual: column.typ})
			}
			readable = append(readable, pg.Quote(term.Column))
			permissionDenied = permissionDenied || !column.readable
		}
		if permissionDenied {
			issues = append(issues, TableMismatchIssue{Kind: "unreadable-relation", Relation: relation})
		} else if len(readable) > 0 {
			err = verifyReadable(ctx, adapter, relation, readable)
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

func inspectColumns(ctx context.Context, adapter verdict.Adapter, relation string) (string, map[string]columnInfo, error) {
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

func verifyReadable(ctx context.Context, adapter verdict.Adapter, relation string, columns []string) error {
	probe := func(ctx context.Context) error {
		rows, err := adapter.Query(ctx, "SELECT "+strings.Join(columns, ", ")+" FROM "+relation+" LIMIT 0")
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
	canonical := language.PhysicalType(physical)
	switch canonical {
	case "integer":
		return "int4"
	case "bigint":
		return "int8"
	case "boolean":
		return "bool"
	default:
		return canonical
	}
}

func matchesCatalogType(expected, actual string) bool {
	if expected == "text" {
		return actual == "text" || actual == "varchar"
	}
	return actual == expected
}
