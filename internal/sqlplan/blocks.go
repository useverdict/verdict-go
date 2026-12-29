package sqlplan

// SqlPlan holds the planned CTEs, root query body, and statement metadata
// handed to a dialect emitter.
type SqlPlan struct {
	CTEs       []CTE
	Recursive  bool
	Body       string
	Gates      []string
	WrapExists bool
	Offset     int
	Result     Statement
}

// CTE describes one named or preformatted common table expression in a SqlPlan.
type CTE struct {
	Name       string
	Columns    []string
	Body       string
	InlineHint bool
	Label      string
}

// ProofTerm pairs the SQL expressions for a proof step's value tag and text.
type ProofTerm struct {
	Tag, Value string
}

// ProofBinding pairs a rule variable name with its SQL proof term.
type ProofBinding struct {
	Name string
	Term ProofTerm
}

// ProofStep describes one derivation step encoded in a proof query result.
type ProofStep struct {
	Name           string
	Terms          []ProofTerm
	Rule, Children int
	Bindings       []ProofBinding
}

// CandidateRows describes the CTE name, physical type, and array expressions
// used to scan candidate input rows.
type CandidateRows struct {
	Name, Physical, Values, Tags string
}

// PathQuery holds the CTE names and column expressions needed to format a
// shortest-path proof query over a mapped edge table.
type PathQuery struct {
	Nodes, Grants, Admitted, Distances, Ranks, Recovery     string
	Node, Guard, Edge, Child, Parent, ChildText, ParentText string
	GrantRows                                               []string
}
