package aot

import (
	"errors"

	"useverdict.dev/go/verdict/internal/db"
)

// TxRebindError reports an attempt to rebind a client that is already bound
// to a transaction. Evaluate the decision inside the owning transaction or
// create a fresh client from the pool instead.
func TxRebindError() error {
	return &PostgresBackendError{Code: "invalid-connection", Err: errors.New("cannot rebind a transaction-bound client")}
}

// IsTransaction reports whether the adapter executes on a single caller-owned
// transaction, as opposed to a pool or a dedicated connection.
func IsTransaction(adapter Adapter) bool {
	if adapter == nil || db.IsNil(adapter) {
		return false
	}
	scoped, ok := adapter.(interface{ ProofScope() string })
	return ok && scoped.ProofScope() == "transaction"
}
