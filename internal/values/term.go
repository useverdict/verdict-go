// Package values represents the scalar terms shared by programs and execution.
package values

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// GroundTerm is an immutable, comparable identity or constant.
type GroundTerm struct {
	tag  string
	text string
}

// Identity constructs a typed identity.
func Identity(typ, id string) GroundTerm { return GroundTerm{"identity:" + typ, id} }

// String constructs a string constant.
func String(value string) GroundTerm { return GroundTerm{"string", value} }

// Int constructs a signed 64-bit constant.
func Int(value int64) GroundTerm { return GroundTerm{"integer", strconv.FormatInt(value, 10)} }

// Bool constructs a boolean constant.
func Bool(value bool) GroundTerm { return GroundTerm{"boolean", strconv.FormatBool(value)} }

// Kind identifies the logical term kind.
func (t GroundTerm) Kind() string {
	if strings.HasPrefix(t.tag, "identity:") {
		return "identity"
	}
	return t.tag
}

// IdentityType returns the qualifier of an identity.
func (t GroundTerm) IdentityType() string { return strings.TrimPrefix(t.tag, "identity:") }

// IdentityID returns the identifier of an identity.
func (t GroundTerm) IdentityID() string { return t.text }

// StringValue returns the value of a string constant.
func (t GroundTerm) StringValue() string { return t.text }

// IntValue returns the value of an integer constant.
func (t GroundTerm) IntValue() int64 {
	value, _ := strconv.ParseInt(t.text, 10, 64)
	return value
}

// BoolValue returns the value of a boolean constant.
func (t GroundTerm) BoolValue() bool { return t.text == "true" }

// Key returns a comparable value that includes the term's qualifier.
func (t GroundTerm) Key() GroundTerm { return t }

// Tag returns the type discriminator used by PostgreSQL result columns.
func (t GroundTerm) Tag() string { return t.tag }

// Text returns the canonical database representation of the term value.
func (t GroundTerm) Text() string { return t.text }

// Validate checks the term's representation and PostgreSQL text limits.
func (t GroundTerm) Validate() error {
	if t.tag == "" {
		return fmt.Errorf("invalid zero-value term")
	}
	if !utf8.ValidString(t.text) || len(t.text) > 65535 || strings.ContainsRune(t.text, 0) {
		return fmt.Errorf("invalid term value")
	}
	if t.Kind() == "identity" {
		return Identifier(t.IdentityType())
	}
	return nil
}

// Identifier checks the byte limits and encoding of names used in mappings.
func Identifier(name string) error {
	if name == "" || len(name) > 63 || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return fmt.Errorf("invalid identifier %q", name)
	}
	return nil
}

// Decode reconstructs a term from its tag and exact text representation.
func Decode(tag, text string) (GroundTerm, error) {
	var term GroundTerm
	switch {
	case strings.HasPrefix(tag, "identity:"):
		term = Identity(strings.TrimPrefix(tag, "identity:"), text)
	case tag == "string":
		term = String(text)
	case tag == "integer":
		value, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return term, err
		}
		term = Int(value)
	case tag == "boolean":
		if text != "true" && text != "false" {
			return term, fmt.Errorf("invalid boolean %q", text)
		}
		term = Bool(text == "true")
	default:
		return term, fmt.Errorf("unknown term encoding %q", tag)
	}
	return term, term.Validate()
}

// Term is a program literal, variable, or runtime binding.
type Term interface{ term() }

func (GroundTerm) term() {}

// Variable is a clause-scoped variable with an optional identity qualifier.
type Variable struct {
	Name string
	Type string
}

func (Variable) term() {}

// Runtime is a per-call binding name.
type Runtime string

func (Runtime) term() {}

// Parameter identifies a typed bind supplied by an SQL consumer.
type Parameter struct {
	qualifier string
	token     string
}

func (Parameter) term() {}

func NewParameter(qualifier, token string) Parameter { return Parameter{qualifier, token} }
func (p Parameter) Qualifier() string                { return p.qualifier }
func (p Parameter) Placeholder() string              { return p.token }

// Sample supplies the storage planner with a representative of a logical type.
// It is used only with parameterized inputs or bindings.
func Sample(tag string) GroundTerm {
	switch tag {
	case "integer":
		return Int(0)
	case "boolean":
		return Bool(false)
	case "string":
		return String("")
	default:
		return Identity(strings.TrimPrefix(tag, "identity:"), "00000000-0000-0000-0000-000000000001")
	}
}

// Atom is a predicate invocation.
type Atom struct {
	Name  string
	Terms []Term
}

// Fact is a grounded predicate invocation.
type Fact struct {
	Name  string
	Terms []GroundTerm
}
