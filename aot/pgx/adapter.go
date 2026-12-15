// Package pgx adapts caller-owned pgx handles for generated Verdict clients.
package pgx

import (
	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/dbpgx"
)

// DBTX is implemented by pgx pools, connections, and transactions.
type DBTX = dbpgx.Queryer

// Wrap adapts the supplied handle without acquiring or closing it.
func Wrap(handle DBTX) aot.Adapter { return dbpgx.Wrap(handle) }
