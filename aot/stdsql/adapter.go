// Package stdsql adapts caller-owned database/sql handles for generated Verdict clients.
package stdsql

import (
	"context"
	"database/sql"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/dbstdsql"
)

// DBTX is the database/sql interface used by sqlc and other query wrappers.
type DBTX interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// NewDB adapts a database pool. The caller retains ownership of the pool.
func NewDB(database *sql.DB) aot.Adapter { return dbstdsql.Wrap(database) }

// NewConn adapts a dedicated connection. The caller retains ownership of the connection.
func NewConn(conn *sql.Conn) aot.Adapter { return dbstdsql.Wrap(conn) }

// NewTx adapts an open transaction. The handle must route queries and savepoints
// to the same transaction, even if it exposes BeginTx. The caller controls when
// to commit or roll back.
func NewTx(tx DBTX) aot.Adapter { return dbstdsql.WrapTx(tx) }

// NewDBTX adapts a caller-owned pool, connection, or open transaction.
// Pool and connection wrappers must expose
// BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error) to open read snapshots.
// Without BeginTx, the handle is treated as an open transaction and must route
// queries and savepoints to that transaction.
func NewDBTX(db DBTX) aot.Adapter { return dbstdsql.Wrap(db) }
