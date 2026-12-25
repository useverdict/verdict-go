// Package verdict evaluates authorization policies and Datalog programs against PostgreSQL tables and views.
package verdict

import (
	"context"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
	"useverdict.dev/go/verdict/types"
)

// Term is a ground value, variable, or runtime binding.
type Term = values.Term

// GroundTerm is an immutable identity or constant.
type GroundTerm = types.GroundTerm

// Fact is a predicate with ground arguments.
type Fact = values.Fact

// Query supplies a predicate name and positional arguments.
type Query = values.Atom

// Identity constructs a typed identity.
func Identity(typ, id string) GroundTerm { return values.Identity(typ, id) }

// String constructs a string constant.
func String(v string) GroundTerm { return values.String(v) }

// Int constructs a signed 64-bit constant.
func Int(v int64) GroundTerm { return values.Int(v) }

// Bool constructs a boolean constant.
func Bool(v bool) GroundTerm { return values.Bool(v) }

// Var constructs an unqualified query variable.
func Var(name string) Term { return values.Variable{Name: name} }

// TypedVar constructs an identity-qualified query variable.
func TypedVar(typ, name string) Term { return values.Variable{Name: name, Type: typ} }

// RuntimeTerm refers to a named per-call term.
func RuntimeTerm(name string) Term { return values.Runtime(name) }

// Rows is the readable result of a statement on a caller-owned connection.
type Rows = db.Rows

// Adapter provides queries on a caller-owned PostgreSQL connection, pool, or transaction.
type Adapter interface {
	Query(ctx context.Context, sql string, args ...any) (Rows, error)
}

// Backend supplies mappings and the default database adapter for a client.
type Backend interface {
	Sources() []Source
	Adapter() Adapter
	VerifyTables(ctx context.Context, adapter Adapter, sources []Source) error
}

// EngineError classifies compilation and invalid-input failures.
type EngineError = engine.Error

// PostgresBackendError is the error type shared with generated clients.
type PostgresBackendError = types.PostgresBackendError

// AuthorizationDeniedError is the error type shared with generated clients.
type AuthorizationDeniedError = types.AuthorizationDeniedError

// QueryLimitExceededError is the error type shared with generated clients.
type QueryLimitExceededError = types.QueryLimitExceededError

// EnumerationLimitExceededError is the error type shared with generated clients.
type EnumerationLimitExceededError = types.EnumerationLimitExceededError

// TableMismatchIssue is the error type shared with generated clients.
type TableMismatchIssue = types.TableMismatchIssue

// TableVerificationError is the error type shared with generated clients.
type TableVerificationError = types.TableVerificationError
