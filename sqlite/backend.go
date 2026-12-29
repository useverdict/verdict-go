package sqlite

import (
	"context"
	"database/sql"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/dbstdsql"
	"useverdict.dev/go/verdict/internal/engine"
)

type backend struct {
	adapter verdict.Adapter
}

// NewBackend uses a caller-owned SQLite database.
func NewBackend(db *sql.DB) (verdict.Backend, error) {
	if db == nil {
		return nil, engine.Invalid("invalid-connection", "a SQLite database is required")
	}
	return &backend{adapter: dbstdsql.ForSQLite(dbstdsql.Wrap(db))}, nil
}

// SQLCompilerConfig supplies a program and mappings for SQLite compilation.
type SQLCompilerConfig = verdict.SQLCompilerConfig

// NewSQLCompiler prepares SQLite statements without a connection.
func NewSQLCompiler(cfg SQLCompilerConfig) (*verdict.SQLCompiler, error) {
	cfg.Database = "sqlite"
	return verdict.NewSQLCompiler(cfg)
}

func (b *backend) Database() string          { return "sqlite" }
func (b *backend) DefaultSchema() string     { return "" }
func (b *backend) Sources() []verdict.Source { return nil }
func (b *backend) Adapter() verdict.Adapter  { return b.adapter }

func (b *backend) VerifyTables(ctx context.Context, adapter verdict.Adapter, sources []verdict.Source) error {
	return verifyTables(ctx, adapter, sources)
}
