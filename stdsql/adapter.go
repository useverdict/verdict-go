// Package stdsql adapts database/sql PostgreSQL handles to Verdict.
package stdsql

import (
	"context"
	"database/sql"
	"errors"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/dbstdsql"
	"useverdict.dev/go/verdict/postgres"
)

// DBTX is the database/sql interface used by sqlc and other query wrappers.
type DBTX interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Config selects source mappings and one caller-owned database/sql handle.
type Config struct {
	SourcesJSON []byte
	Sources     []postgres.Source
	DB          *sql.DB
	Conn        *sql.Conn
	// Tx is treated as an open transaction even if it exposes BeginTx.
	// It must route queries and savepoints to the same transaction.
	Tx DBTX
	// DBTX accepts a pool, connection, or open transaction. A pool or connection
	// wrapper must expose BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
	// to open read snapshots. Without BeginTx, the handle is treated as an open
	// transaction and must route queries and savepoints to that transaction.
	DBTX          DBTX
	UseSearchPath bool
}

// NewBackend combines PostgreSQL mappings with a caller-owned database/sql handle.
func NewBackend(cfg Config) (verdict.Backend, error) {
	connection, err := newAdapter(cfg.DB, cfg.Conn, cfg.Tx, cfg.DBTX)
	if err != nil {
		return nil, err
	}
	return postgres.NewBackend(postgres.Config{SourcesJSON: cfg.SourcesJSON, Sources: cfg.Sources, Adapter: connection, UseSearchPath: cfg.UseSearchPath})
}

func newAdapter(database *sql.DB, conn *sql.Conn, tx, handle DBTX) (verdict.Adapter, error) {
	var connection verdict.Adapter
	count := 0
	for _, candidate := range []verdict.Adapter{
		dbstdsql.Wrap(database),
		dbstdsql.Wrap(conn),
		dbstdsql.WrapTx(tx),
		dbstdsql.Wrap(handle),
	} {
		if candidate != nil {
			connection = candidate
			count++
		}
	}
	if count != 1 {
		return nil, &verdict.PostgresBackendError{Code: "invalid-connection", Err: errors.New("provide exactly one non-nil DB, Conn, Tx, or DBTX handle")}
	}
	return connection, nil
}

// WithDB selects a caller-owned database for one call.
func WithDB(database *sql.DB) verdict.CallOption {
	return verdict.WithAdapter(dbstdsql.Wrap(database))
}

// WithConn selects a caller-owned connection for one call.
func WithConn(conn *sql.Conn) verdict.CallOption {
	return verdict.WithAdapter(dbstdsql.Wrap(conn))
}

// WithTx selects an open transaction for one call. The handle must route
// queries and savepoints to the same transaction, even if it exposes BeginTx.
func WithTx(tx DBTX) verdict.CallOption {
	return verdict.WithAdapter(dbstdsql.WrapTx(tx))
}

// WithDBTX selects a caller-owned handle for one call using the same
// transaction and snapshot rules as [Config.DBTX].
func WithDBTX(db DBTX) verdict.CallOption {
	return verdict.WithAdapter(dbstdsql.Wrap(db))
}
