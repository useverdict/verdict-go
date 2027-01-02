// Package language parses Verdict programs.
package language

import (
	"fmt"

	"useverdict.dev/go/verdict/internal/values"
)

// ArityError identifies a predicate outside the supported argument range.
type ArityError struct {
	Name  string
	Arity int
}

func (e *ArityError) Error() string {
	return fmt.Sprintf("predicate %s has arity %d, expected 1 to 3 arguments", e.Name, e.Arity)
}

// ValidateArity checks the argument count of a user-defined predicate.
func ValidateArity(name string, arity int) error {
	if arity < 1 || arity > 3 {
		return &ArityError{Name: name, Arity: arity}
	}
	return nil
}

// StatementTag identifies a rule or fact. An empty value denotes a bare key.
type StatementTag struct{ Key, Value string }

// Program is a parsed program with source-order mappings and rules.
type Program struct {
	DataInvariants    []DataInvariant
	InvariantBranches []InvariantBranch
	invariants        []invariant
	Database          string
	Profile           string
	RuntimeTypes      map[string]string
	Constants         map[string]values.GroundTerm
	Sources           []Source
	Context           []Context
	Declarations      []Context
	Rules             []Rule
	Facts             []values.Fact
	FactTags          [][]StatementTag
}

// Source maps one typed predicate alternative onto a table or view.
type Source struct {
	PrimaryKey string
	Where      *WhereExpr
	Predicate  string
	Schema     string
	Table      string
	Columns    []Column
	Provenance *DeclarationProvenance
}

// Column relates a physical column to a tagged term and optional literal restriction.
type Column struct {
	Name     string
	Physical string
	Tag      string
	Literal  *values.GroundTerm
}

// Context declares one acceptable type signature for input facts.
type Context struct {
	Predicate  string
	Terms      []SignatureTerm
	Provenance *DeclarationProvenance
}

// SignatureTerm specifies a context or declaration type and optional exact value.
type SignatureTerm struct {
	Tag     string
	Literal *values.GroundTerm
}

// Rule defines its head for each successful execution of the conjunctive body.
type Rule struct {
	Evidence     []Evidence
	DenyEvidence []Assumption
	Tags         []StatementTag
	Synthetic    bool
	Index        int
	Head         values.Atom
	Body         []Goal
	Provenance   *RuleProvenance
}

// Assumption identifies one source declaration cited by a proof.
type Assumption struct {
	ID        string `json:"id"`
	Label     string `json:"label,omitempty"`
	Rule      string `json:"rule"`
	Rationale string `json:"rationale,omitempty"`
}

// Evidence records a citation and an optional fact omitted from the scan.
type Evidence struct {
	Premises   []Goal
	Assumption Assumption
	Atom       values.Atom
}

// Goal represents a predicate call, comparison, or folded literal test.
type Goal struct {
	Synthetic    bool
	alternatives [][]Goal
	Literals     []values.GroundTerm
	Atom         values.Atom
	Negated      bool
	Comparison   string
	Left         values.Term
	Right        values.Term
}

// Tag maps program type names to the term representation used by the engine.
func Tag(name string) string {
	switch name {
	case "string", "boolean", "primitive", "any", "timestamptz":
		return name
	case "number", "int", "integer":
		return "integer"
	default:
		return "identity:" + name
	}
}

// PhysicalType returns the canonical name for a supported physical type.
func PhysicalType(name string) string {
	switch name {
	case "varchar":
		return "text"
	case "int4":
		return "integer"
	case "int8":
		return "bigint"
	case "bool":
		return "boolean"
	default:
		return name
	}
}
