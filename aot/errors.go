package aot

import (
	"fmt"
)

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
