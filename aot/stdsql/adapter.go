// Package stdsql adapts caller-owned database/sql handles for generated Verdict clients.
package stdsql

import (
	"database/sql"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/dbstdsql"
)

// NewDB adapts a database pool. The caller retains ownership of the pool.
func NewDB(database *sql.DB) aot.Adapter { return dbstdsql.Wrap(database) }

// NewConn adapts a dedicated connection. The caller retains ownership of the connection.
func NewConn(conn *sql.Conn) aot.Adapter { return dbstdsql.Wrap(conn) }

// NewTx adapts an open transaction. The caller controls when to commit or roll it back.
func NewTx(tx *sql.Tx) aot.Adapter { return dbstdsql.Wrap(tx) }
