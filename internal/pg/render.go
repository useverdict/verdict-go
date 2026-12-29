package pg

import (
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/sqlemit"
	"useverdict.dev/go/verdict/internal/sqlite"
	"useverdict.dev/go/verdict/internal/sqlplan"
)

type (
	Mode          = sqlplan.Mode
	Request       = sqlplan.Request
	Statement     = sqlemit.Statement
	ContextIDMode = sqlplan.ContextIDMode
	TypedColumn   = sqlplan.TypedColumn
	OuterColumn   = sqlplan.OuterColumn
	RootTable     = sqlplan.RootTable
	StaticInput   = sqlplan.StaticInput
	StaticInputs  = sqlplan.StaticInputs
	ProofPath     = sqlplan.ProofPath
	ProofPathStep = sqlplan.ProofPathStep
)

const (
	Check             = sqlplan.Check
	Bindings          = sqlplan.Bindings
	Proof             = sqlplan.Proof
	RequestContextIDs = sqlplan.RequestContextIDs
	TypedContextIDs   = sqlplan.TypedContextIDs
	TextContextIDs    = sqlplan.TextContextIDs
)

var (
	ResolveRootTable       = sqlplan.ResolveRootTable
	ReachablePhysicalTypes = sqlplan.ReachablePhysicalTypes
)

func render(plan *engine.Plan, request Request, maxParameters, maxSQLBytes int) (Statement, error) {
	return renderDialect(plan, request, maxParameters, maxSQLBytes, false)
}

func renderDialect(plan *engine.Plan, request Request, maxParameters, maxSQLBytes int, useSQLite bool) (Statement, error) {
	profile := sqlplan.DialectProfile{
		NativeTypes:            map[string]bool{"uuid": true, "text": true, "integer": true, "bigint": true, "boolean": true, "timestamptz:s": true, "timestamptz:ms": true},
		LateralInRecursiveStep: true, ArrayUnnest: true, MaterializationHints: true,
	}
	if useSQLite {
		profile = sqlplan.DialectProfile{
			NativeTypes:           map[string]bool{"text": true, "integer": true, "bigint": true, "boolean": true},
			StorageEncoding:       "native",
			MaxCompoundTerms:      500,
			CaseInsensitiveNames:  true,
			CheckStorage:          true,
			PreserveTextCollation: true,
			NativeRangeScans:      true,
			UseNativeLayouts:      true,
			PruneEmpty:            true,
			CandidateMembership:   true,
			BooleanTextOutput:     true,
		}
		request.DefensiveCollation = true
	}
	emit := func(q sqlplan.SqlPlan) (Statement, error) {
		if useSQLite {
			return sqlite.Emit(q, maxParameters, maxSQLBytes)
		}
		return (emitter{maxParameters: maxParameters, maxSQLBytes: maxSQLBytes}).emit(q)
	}
	query, err := sqlplan.Build(plan, request, profile)
	if err != nil {
		return Statement{}, err
	}
	statement, err := emit(query)
	if err == nil {
		return statement, nil
	}
	query, err = sqlplan.Fallback(plan, request, profile)
	if err != nil {
		return Statement{}, err
	}
	return emit(query)
}
