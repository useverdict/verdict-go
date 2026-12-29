package sqlplan

import "strings"

// DialectProfile describes the syntax hooks and capabilities a SQL dialect
// provides to sqlplan.Build.
type DialectProfile struct {
	ValidateComparisons func(string, []string, []string) string
	PathQuery           func(PathQuery) string
	ArrayScan           func(string, []string, []string) string
	CandidateRows       func(CandidateRows) string
	RecursiveStep       func(string, string, string, []string) string
	EdgeProbe           func(string, string, string) string
	ProofStorage        string
	ProofContains       func(string, string) string
	ProofAppend         func(string, string) string
	ProofEntry          func([]ProofTerm) string
	ProofStep           func(ProofStep) string
	ScalarSyntax
	Placeholder            func(int) string
	Emit                   func(SqlPlan) (Statement, error)
	NativeTypes            map[string]bool
	StorageEncoding        string
	MutualRecursion        bool
	LateralInRecursiveStep bool
	ArrayUnnest            bool
	MaterializationHints   bool
	MaxCompoundTerms       int
}

// ScalarSyntax formats dialect-specific scalar casts, collations, and typed
// value bounds used during SQL planning.
type ScalarSyntax struct {
	QuoteString    func(string) string
	TextSuffix     string
	Cast           func(string, string) string
	Collation      string
	NativeBound    func(string, string) string
	Epoch          func(string, string) string
	TimestampBound func(string, string, bool) string
}

func (s ScalarSyntax) collate(value string) string {
	return strings.TrimSuffix(value, s.Collation) + s.Collation
}
