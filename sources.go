package verdict

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// SourceProvenance identifies a one-based position in the program.
type SourceProvenance struct {
	Line   int `json:"line"`
	Column int `json:"column"`
}

// Source maps a predicate alternative to a PostgreSQL table or view.
type Source struct {
	Predicate  string            `json:"predicate"`
	Schema     string            `json:"schema,omitempty"`
	Table      string            `json:"table"`
	Terms      []SourceTerm      `json:"terms"`
	Provenance *SourceProvenance `json:"provenance,omitempty"`
	Where      *WhereExpr        `json:"where,omitempty"`
}

// WhereExpr describes a row filter with "and", "or", or "cmp" nodes.
// An "and" or "or" node combines Left and Right. A "cmp" node uses Column and
// Op ("==", "!=", "<", "<=", ">", or ">=") with either Null or Value. Value accepts a JSON string,
// boolean, integer, or an object with an "integer" string field.
type WhereExpr struct {
	Kind   string          `json:"kind"`
	Left   *WhereExpr      `json:"left,omitempty"`
	Right  *WhereExpr      `json:"right,omitempty"`
	Column string          `json:"column,omitempty"`
	Op     string          `json:"op,omitempty"`
	Null   bool            `json:"null,omitempty"`
	Value  json.RawMessage `json:"value,omitempty"`
}

// SourceTerm binds a typed term to a physical column.
type SourceTerm struct {
	Column       string            `json:"column"`
	Type         TermType          `json:"type"`
	PhysicalType string            `json:"physicalType"`
	Provenance   *SourceProvenance `json:"provenance,omitempty"`
}

// TermType specifies an identity or constant type with an optional literal restriction.
type TermType struct {
	Kind      string          `json:"kind"`
	Type      string          `json:"type,omitempty"`
	ValueType string          `json:"valueType,omitempty"`
	Literal   json.RawMessage `json:"literal,omitempty"`
}

// CaptureSources validates PostgreSQL mappings and copies caller-owned memory.
func CaptureSources(sources []Source) ([]Source, error) {
	captured := make([]Source, len(sources))
	copy(captured, sources)
	for i := range captured {
		source := &captured[i]
		source.Provenance = copyProvenance(source.Provenance)
		source.Terms = append([]SourceTerm{}, source.Terms...)
		for j := range source.Terms {
			term := &source.Terms[j]
			term.Type.Literal = append(json.RawMessage(nil), term.Type.Literal...)
			term.Provenance = copyProvenance(term.Provenance)
		}
		mapping, err := source.mapping()
		if err != nil {
			return nil, err
		}
		if err := engine.ValidateSource(mapping); err != nil {
			return nil, err
		}
		source.Where = copyWhere(source.Where)
	}
	return captured, nil
}

func copyWhere(expr *WhereExpr) *WhereExpr {
	if expr == nil {
		return nil
	}
	copied := *expr
	copied.Left = copyWhere(expr.Left)
	copied.Right = copyWhere(expr.Right)
	copied.Value = append(json.RawMessage(nil), expr.Value...)
	return &copied
}

func copyProvenance(p *SourceProvenance) *SourceProvenance {
	if p == nil {
		return nil
	}
	copied := *p
	return &copied
}

// ResolveSources captures Go mappings or decodes their JSON representation.
func ResolveSources(sources []Source, data []byte) ([]Source, error) {
	if data == nil {
		return CaptureSources(sources)
	}
	if sources != nil {
		return nil, &PostgresBackendError{Code: "invalid-source-config", Err: errors.New("supply either Sources or SourcesJSON")}
	}
	return ParseSources(data)
}

// ParseSources decodes a JSON array of PostgreSQL mappings.
func ParseSources(data []byte) ([]Source, error) {
	var sources []Source
	if err := json.Unmarshal(data, &sources); err != nil {
		return nil, engine.Invalid("invalid-sources", "%v", err)
	}
	if sources == nil {
		return nil, engine.Invalid("invalid-sources", "expected a JSON array of sources")
	}
	return CaptureSources(sources)
}

func (s Source) mapping() (language.Source, error) {
	mapping := language.Source{Predicate: s.Predicate, Schema: s.Schema, Table: s.Table}
	where, err := language.DecodeWhere(s.Where, func(node WhereExpr) language.WhereMapping[WhereExpr] {
		return language.WhereMapping[WhereExpr](node)
	})
	if err != nil {
		return mapping, engine.Invalid("invalid-source", "%s: %v", s.Table, err)
	}
	mapping.Where = where
	for _, term := range s.Terms {
		tag, err := term.Type.tag()
		if err != nil {
			return mapping, err
		}
		column := language.Column{Name: term.Column, Physical: term.PhysicalType, Tag: tag}
		if len(term.Type.Literal) != 0 {
			value, err := term.Type.literal(tag)
			if err != nil {
				return mapping, engine.Invalid("invalid-sources", "%s.%s: %v", s.Table, term.Column, err)
			}
			column.Literal = &value
		}
		mapping.Columns = append(mapping.Columns, column)
	}
	return mapping, nil
}

func (t TermType) tag() (string, error) {
	switch t.Kind {
	case "identity":
		if err := values.Identifier(t.Type); err != nil {
			return "", err
		}
		return "identity:" + t.Type, nil
	case "constant":
		switch t.ValueType {
		case "string", "boolean":
			return t.ValueType, nil
		case "number":
			return "integer", nil
		}
	}
	return "", engine.Invalid("invalid-sources", "invalid term type %q", t.Kind)
}

func (t TermType) literal(tag string) (GroundTerm, error) {
	switch tag {
	case "integer":
		var wrapped struct {
			Integer string `json:"integer"`
		}
		if err := json.Unmarshal(t.Literal, &wrapped); err == nil && wrapped.Integer != "" {
			return values.Decode(tag, wrapped.Integer)
		}
	case "boolean":
		var b bool
		if err := json.Unmarshal(t.Literal, &b); err == nil && string(t.Literal) != "null" {
			return values.Decode(tag, strconv.FormatBool(b))
		}
	default:
		var text string
		if err := json.Unmarshal(t.Literal, &text); err == nil && string(t.Literal) != "null" {
			return values.Decode(tag, text)
		}
	}
	return GroundTerm{}, fmt.Errorf("invalid literal for %s", tag)
}

func sourceFromMapping(mapping language.Source) Source {
	where := language.EncodeWhere(mapping.Where, func(node language.WhereMapping[WhereExpr]) WhereExpr {
		return WhereExpr(node)
	})
	source := Source{Predicate: mapping.Predicate, Schema: mapping.Schema, Table: mapping.Table, Where: where}
	for _, column := range mapping.Columns {
		typ := TermType{Kind: "constant", ValueType: column.Tag}
		switch column.Tag {
		case "integer":
			typ.ValueType = "number"
		case "string", "boolean":
		default:
			if entityType, ok := strings.CutPrefix(column.Tag, "identity:"); ok {
				typ = TermType{Kind: "identity", Type: entityType}
			}
		}
		if column.Literal != nil {
			var literal any = column.Literal.Text()
			switch column.Tag {
			case "integer":
				literal = map[string]string{"integer": column.Literal.Text()}
			case "boolean":
				literal = column.Literal.Text() == "true"
			}
			typ.Literal, _ = json.Marshal(literal)
		}
		source.Terms = append(source.Terms, SourceTerm{Column: column.Name, Type: typ, PhysicalType: column.Physical})
	}
	return source
}
