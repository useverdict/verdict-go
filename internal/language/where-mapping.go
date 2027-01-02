package language

import (
	"bytes"
	"encoding/json"
	"fmt"

	"useverdict.dev/go/verdict/internal/values"
)

// WhereMapping describes a mapped row filter. An "and" or "or" node has Left
// and Right operands. A "cmp" node has a Column, an Op ("==", "!=", "<", "<=", ">", or ">="), and
// either Null or a scalar Value. Value accepts a JSON string, boolean,
// integer, or an object with an "integer" string field.
type WhereMapping[T any] struct {
	Kind   string          `json:"kind"`
	Left   *T              `json:"left,omitempty"`
	Right  *T              `json:"right,omitempty"`
	Column string          `json:"column,omitempty"`
	Op     string          `json:"op,omitempty"`
	Null   bool            `json:"null,omitempty"`
	Value  json.RawMessage `json:"value,omitempty"`
}

// DecodeWhere converts a filter to the compiler's typed representation.
func DecodeWhere[T any](w *T, mapping func(T) WhereMapping[T]) (*WhereExpr, error) {
	if w == nil {
		return nil, nil
	}
	return decodeWhere(w, mapping, make(map[*T]bool))
}

func decodeWhere[T any](w *T, mapping func(T) WhereMapping[T], path map[*T]bool) (*WhereExpr, error) {
	if w == nil {
		return nil, nil
	}
	if path[w] {
		return nil, fmt.Errorf("cyclic row filter")
	}
	path[w] = true
	defer delete(path, w)

	node := mapping(*w)
	left, err := decodeWhere(node.Left, mapping, path)
	if err != nil {
		return nil, err
	}
	right, err := decodeWhere(node.Right, mapping, path)
	if err != nil {
		return nil, err
	}
	expr := &WhereExpr{Kind: node.Kind, Left: left, Right: right, Column: node.Column, Op: node.Op, Null: node.Null}
	if len(node.Value) != 0 {
		value, err := decodeWhereValue(node.Value)
		if err != nil {
			return nil, err
		}
		expr.Literal = &value
	}
	return expr, nil
}

func decodeWhereValue(data json.RawMessage) (values.GroundTerm, error) {
	data = bytes.TrimSpace(data)
	if !json.Valid(data) {
		return values.GroundTerm{}, fmt.Errorf("invalid row filter value")
	}
	switch data[0] {
	case '"':
		var value string
		if err := json.Unmarshal(data, &value); err != nil {
			return values.GroundTerm{}, err
		}
		return values.String(value), nil
	case 't', 'f':
		return values.Bool(data[0] == 't'), nil
	case '{':
		var value map[string]string
		if err := json.Unmarshal(data, &value); err == nil && len(value) == 1 && value["integer"] != "" {
			return values.Decode("integer", value["integer"])
		}
	default:
		if data[0] != 'n' {
			var value int64
			if err := json.Unmarshal(data, &value); err == nil {
				return values.Int(value), nil
			}
		}
	}
	return values.GroundTerm{}, fmt.Errorf("row filter value must be a string, boolean, or integer")
}

// EncodeWhere preserves integers without depending on JSON number precision.
func EncodeWhere[T any](expr *WhereExpr, mapping func(WhereMapping[T]) T) *T {
	if expr == nil {
		return nil
	}
	result := WhereMapping[T]{Kind: expr.Kind, Left: EncodeWhere(expr.Left, mapping), Right: EncodeWhere(expr.Right, mapping), Column: expr.Column, Op: expr.Op, Null: expr.Null}
	if expr.Literal != nil {
		var value any = expr.Literal.Text()
		switch expr.Literal.Kind() {
		case "boolean":
			value = expr.Literal.Text() == "true"
		case "integer":
			value = map[string]string{"integer": expr.Literal.Text()}
		}
		result.Value, _ = json.Marshal(value)
	}
	node := mapping(result)
	return &node
}
