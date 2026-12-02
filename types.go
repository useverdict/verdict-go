// Package verdict evaluates authorization policies and Datalog programs against PostgreSQL tables and views.
package verdict

import (
	"context"
	"fmt"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

// Term is a ground value, variable, or runtime binding.
type Term = values.Term

// GroundTerm is an immutable identity or constant.
type GroundTerm = values.GroundTerm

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

// PostgresBackendError classifies connection and PostgreSQL backend failures.
type PostgresBackendError struct {
	Code string
	Err  error
}

func (e *PostgresBackendError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Err)
	}
	return e.Code
}

func (e *PostgresBackendError) Unwrap() error { return e.Err }

// AuthorizationDeniedError describes an enforced decision that evaluated to false.
type AuthorizationDeniedError struct {
	Actor    GroundTerm
	Action   string
	Resource GroundTerm
}

func (e *AuthorizationDeniedError) Error() string {
	return fmt.Sprintf("authorization denied for action %q", e.Action)
}

// QueryLimitExceededError reports a query with more distinct rows than allowed.
type QueryLimitExceededError struct{ Limit int }

func (e *QueryLimitExceededError) Error() string {
	return fmt.Sprintf("query exceeds limit %d", e.Limit)
}

// EnumerationLimitExceededError reports an enumeration with too many distinct values.
type EnumerationLimitExceededError struct{ Limit int }

func (e *EnumerationLimitExceededError) Error() string {
	return fmt.Sprintf("enumeration exceeds limit %d", e.Limit)
}

// TableMismatchIssue describes a live relation or column incompatibility.
type TableMismatchIssue struct {
	Kind     string
	Relation string
	Column   string
	Expected string
	Actual   string
}

// TableVerificationError holds all mismatches found in the captured mappings.
type TableVerificationError struct{ Issues []TableMismatchIssue }

func (e *TableVerificationError) Error() string {
	return fmt.Sprintf("PostgreSQL tables and views have %d mapping mismatches", len(e.Issues))
}
