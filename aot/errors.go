package aot

import "useverdict.dev/go/verdict/types"

// PostgresBackendError classifies connection and PostgreSQL backend failures.
type PostgresBackendError = types.PostgresBackendError

// AuthorizationDeniedError describes an enforced decision that evaluated to false.
type AuthorizationDeniedError = types.AuthorizationDeniedError

// QueryLimitExceededError reports a query with more distinct rows than allowed.
type QueryLimitExceededError = types.QueryLimitExceededError

// EnumerationLimitExceededError reports an enumeration with too many distinct values.
type EnumerationLimitExceededError = types.EnumerationLimitExceededError

// TableMismatchIssue describes a live relation or column incompatibility.
type TableMismatchIssue = types.TableMismatchIssue

// TableVerificationError holds all mismatches found in the captured mappings.
type TableVerificationError = types.TableVerificationError
