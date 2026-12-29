// Package postgres provides a driver-neutral PostgreSQL backend for Verdict.
package postgres

import (
	"context"
	"errors"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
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
	cfg.Database = "postgres"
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

func (b *backend) VerifyTables(ctx context.Context, adapter verdict.Adapter, sources []verdict.Source) error {
	tables := make([]aot.Table, len(sources))
	for i, source := range sources {
		filter, err := language.DecodeWhere(source.Where, func(node verdict.WhereExpr) language.WhereMapping[verdict.WhereExpr] {
			return language.WhereMapping[verdict.WhereExpr](node)
		})
		if err != nil {
			return err
		}
		if err := engine.ValidateWhere(filter); err != nil {
			return err
		}
		columns := make([]aot.Column, len(source.Terms))
		for j, term := range source.Terms {
			columns[j] = aot.Column{Column: term.Column, PhysicalType: term.PhysicalType}
		}
		tables[i] = aot.Table{
			Schema: source.Schema, Table: source.Table, Columns: columns,
			WhereColumns: pg.WhereColumns(filter), WhereSQL: pg.RenderWhere(filter, "", false),
		}
	}
	return aot.VerifyTables(ctx, adapter, tables)
}
