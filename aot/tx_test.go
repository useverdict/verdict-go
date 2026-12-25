package aot_test

import (
	"context"
	"errors"
	"testing"

	"useverdict.dev/go/verdict/aot"
)

type scopeAdapter struct{ scope string }

func (scopeAdapter) Query(context.Context, string, ...any) (aot.Rows, error) {
	return nil, errors.New("unexpected query")
}

func (s scopeAdapter) ProofScope() string { return s.scope }

type noScopeAdapter struct{}

func (noScopeAdapter) Query(context.Context, string, ...any) (aot.Rows, error) {
	return nil, errors.New("unexpected query")
}

func TestIsTransaction(t *testing.T) {
	if aot.IsTransaction(nil) {
		t.Fatal("nil adapter reported as transaction")
	}
	if aot.IsTransaction(scopeAdapter{scope: "statement"}) {
		t.Fatal("statement adapter reported as transaction")
	}
	if !aot.IsTransaction(scopeAdapter{scope: "transaction"}) {
		t.Fatal("transaction adapter not detected")
	}
	if aot.IsTransaction(noScopeAdapter{}) {
		t.Fatal("adapter without proof scope reported as transaction")
	}
}

func TestTxRebindError(t *testing.T) {
	err := aot.TxRebindError()
	var backend *aot.PostgresBackendError
	if !errors.As(err, &backend) || backend.Code != "invalid-connection" {
		t.Fatalf("TxRebindError = %v, want invalid-connection backend error", err)
	}
	if aot.TxRebindError() == aot.TxRebindError() {
		t.Fatal("TxRebindError should construct a fresh error per call")
	}
}
