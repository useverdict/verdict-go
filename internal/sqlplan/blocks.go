package sqlplan

type SqlPlan struct {
	MaxCompoundTerms int
	CTEs             []CTE
	Recursive        bool
	Body, Membership Expr
	Gates            []Expr
	WrapExists       bool
	Offset           int
	Result           Statement
}

type CTE struct {
	Name                        string
	Columns                     []string
	Body                        Expr
	InlineHint, Quoted, Compact bool
	Label                       string
}

type Op uint8

const (
	Missing Op = iota
	Annotated
	StorageGuard
	Joined
	Column
	MappedColumn
	OuterMappedColumn
	External
	Literal
	Number
	Boolean
	Null
	BindSlot
	Cast
	NativeBound
	OrderedTimestamp
	Epoch
	Collate
	Group
	Alias
	Equal
	Compare
	And
	Or
	Not
	NotTrue
	IsNull
	NotNull
	In
	Exists
	Identity
	Case
	BooleanText
	Coalesce
	Star
	Select
	Compound
	Recursive
	With
	Table
	Derived
	ArrayScan
	Candidate
	Validate
	ProofEntry
	ProofStepOp
	ProofAppend
	ProofContains
	Path
)

type Expr struct {
	Op              Op
	Name, Qualifier string
	Index           int
	Data            *Operands
}

type Operands struct {
	Args           []Expr
	Block          *SelectBlock
	Arms           []Expr
	Columns, Notes []string
	CTEs           []CTE
	Step           *ProofStep
	Path           *PathQuery
}

type SelectBlock struct {
	Projection        []Expr
	From              []Join
	Tests             []Expr
	Distinct, Barrier bool
	Limit             int
}

type Join struct {
	Source Expr
	On     []Expr
	Probe  *EdgeProbe
}

type EdgeProbe struct{ Source, Value, Condition Expr }

func op(kind Op, args ...Expr) Expr                 { return Expr{Op: kind, Data: &Operands{Args: args}} }
func typed(kind Op, name string, args ...Expr) Expr { e := op(kind, args...); e.Name = name; return e }
func col(alias, name string) Expr                   { return Expr{Op: Column, Qualifier: alias, Name: name} }
func mapped(alias, name string) Expr                { return Expr{Op: MappedColumn, Qualifier: alias, Name: name} }
func external(reference string) Expr                { return Expr{Op: External, Name: reference} }
func literal(value string) Expr                     { return Expr{Op: Literal, Name: value} }
func as(x Expr, name string) Expr                   { return typed(Alias, name, x) }
func eq(x, y Expr) Expr                             { return op(Equal, x, y) }
func group(x Expr) Expr                             { return op(Group, x) }
func unwrap(x Expr, kind Op) Expr {
	if x.Op == kind {
		return x.Data.Args[0]
	}
	return x
}
func stripText(x Expr) Expr {
	if x.Op == Cast && x.Name == "text" {
		return unwrap(x, Cast)
	}
	return x
}
func (x Expr) empty() bool { return x.Op == Missing }
func (x Expr) bind() bool  { return stripText(x).Op == BindSlot }

var (
	one  = Expr{Op: Number, Index: 1}
	yes  = Expr{Op: Boolean, Index: 1}
	no   = Expr{Op: Boolean}
	null = Expr{Op: Null}
)

func table(name, alias string) Expr { return Expr{Op: Table, Name: name, Qualifier: alias} }
func relation(schema, name, alias string) Expr {
	e := table(name, alias)
	e.Data = &Operands{Columns: []string{schema}}
	return e
}
func derived(body Expr, alias string, columns ...string) Expr {
	e := typed(Derived, alias, body)
	e.Data.Columns = columns
	return e
}
func selectBlock(projection []Expr, from []Join, tests []Expr) Expr {
	return Expr{Op: Select, Data: &Operands{Block: &SelectBlock{Projection: projection, From: from, Tests: where(tests)}}}
}
func scan(projection []Expr, source Expr, tests ...Expr) Expr {
	var from []Join
	if !source.empty() {
		from = []Join{{Source: source}}
	}
	return selectBlock(projection, from, tests)
}
func probe(source Expr, tests ...Expr) Expr { return scan([]Expr{one}, source, tests...) }
func outerValue(name string) Expr           { return group(scan([]Expr{col("", "value")}, table(name, ""))) }
func compound(all bool, arms ...Expr) Expr {
	if len(arms) == 1 {
		return arms[0]
	}
	e := Expr{Op: Compound, Data: &Operands{Arms: arms}}
	if all {
		e.Index = 1
	}
	return e
}

type ProofTerm struct{ Tag, Value Expr }
type ProofBinding struct {
	Name Expr
	Term ProofTerm
}
type ProofStep struct {
	Name           Expr
	Terms          []ProofTerm
	Rule, Children int
	Bindings       []ProofBinding
}
type PathQuery struct {
	Nodes, Grants, Admitted, Distances, Ranks, Recovery     string
	Node, Guard, Edge, Child, Parent, ChildText, ParentText Expr
	GrantRows                                               []Expr
}
