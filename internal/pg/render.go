package pg

import (
	"strconv"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/sqlplan"
)

type (
	Mode          = sqlplan.Mode
	Request       = sqlplan.Request
	Statement     = sqlplan.Statement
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
	Quote                  = sqlplan.Quote
	ResolveRootTable       = sqlplan.ResolveRootTable
	RelationName           = sqlplan.RelationName
	RenderWhere            = sqlplan.ScalarSyntax{Collation: cCollation, QuoteString: stringLiteral}.RenderWhere
	ReachablePhysicalTypes = sqlplan.ReachablePhysicalTypes
)

func render(plan *engine.Plan, request Request, maxParameters, maxSQLBytes int) (Statement, error) {
	e := emitter{maxParameters: maxParameters, maxSQLBytes: maxSQLBytes}
	return sqlplan.Build(plan, request, sqlplan.DialectProfile{
		Emit:                e.emit,
		ValidateComparisons: validateComparisons,
		PathQuery:           pathQuery,
		ArrayScan:           arrayScan, CandidateRows: candidateRows, RecursiveStep: recursiveStep, EdgeProbe: edgeProbe,
		ProofEntry: proofEntry, ProofStep: proofStep,
		ProofStorage: "jsonb", ProofContains: func(a, b string) string { return a + " @> " + b }, ProofAppend: func(a, b string) string { return a + " || " + b },
		Placeholder:  func(index int) string { return "$" + strconv.Itoa(index) },
		ScalarSyntax: sqlplan.ScalarSyntax{QuoteString: stringLiteral, TextSuffix: "::text", Cast: cast, Collation: cCollation, NativeBound: nativeBound, Epoch: epochBigintExpr, TimestampBound: timestampBound},

		NativeTypes:            map[string]bool{"uuid": true, "text": true, "integer": true, "bigint": true, "boolean": true, "timestamptz:s": true, "timestamptz:ms": true},
		LateralInRecursiveStep: true, ArrayUnnest: true, MaterializationHints: true,
	})
}
