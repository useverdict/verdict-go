// Package language parses PostgreSQL Verdict programs.
package language

import "useverdict.dev/go/verdict/internal/values"

// Program is a parsed program with source-order mappings and rules.
type Program struct {
	Profile      string
	RuntimeTypes map[string]string
	Constants    map[string]values.GroundTerm
	Sources      []Source
	Context      []Context
	Declarations []Context
	Rules        []Rule
	Facts        []values.Fact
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
	Index      int
	Head       values.Atom
	Body       []Goal
	Provenance *RuleProvenance
}

// Goal is either a predicate invocation or a comparison.
type Goal struct {
	Atom       values.Atom
	Negated    bool
	Comparison string
	Left       values.Term
	Right      values.Term
}

// Tag maps program type names to the term representation used by the engine.
func Tag(name string) string {
	switch name {
	case "string", "boolean", "primitive", "any":
		return name
	case "number", "int", "integer":
		return "integer"
	default:
		return "identity:" + name
	}
}

// PhysicalType returns the canonical name for a supported PostgreSQL type.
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
