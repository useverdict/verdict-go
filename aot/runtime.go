// Package aot executes SQL templates emitted by Verdict SDK generation.
package aot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/values"
	"useverdict.dev/go/verdict/types"
)

// Rows is the readable result of a PostgreSQL statement.
type Rows = db.Rows

// Adapter executes statements on a caller-owned PostgreSQL handle.
type Adapter = db.Session

// GroundTerm is a typed identity or scalar decoded from a binding result.
type GroundTerm = types.GroundTerm

// Snapshotter runs filter chunks in one consistent read transaction.
type Snapshotter = db.Snapshotter

// Template contains a compiled statement and its ordered parameter origins.
// Generated packages share templates across clients and keep them immutable.
type Template struct {
	SQL                  string
	ParameterOrigins     []string
	ComparisonValidation bool
}

// Check executes a template that returns exactly one PostgreSQL boolean.
func Check(ctx context.Context, adapter Adapter, template Template, args []any) (bool, error) {
	var result bool
	seen := false
	err := eachRow(ctx, adapter, template, args, func(rows Rows) error {
		if seen {
			return errors.New("boolean statement returned multiple rows")
		}
		if err := rows.Scan(&result); err != nil {
			return err
		}
		seen = true
		return nil
	})
	if err != nil {
		return false, err
	}
	if !seen && !template.ComparisonValidation {
		return false, errors.New("boolean statement returned no rows")
	}
	return result, nil
}

// Read decodes a statement result up to limit rows. A zero limit reads all rows.
// The overflow flag reports whether the result contains additional rows.
func Read[T any](ctx context.Context, adapter Adapter, template Template, args []any, limit int, decode func(Rows) (T, error)) ([]T, bool, error) {
	if limit < 0 {
		return nil, false, errors.New("limit cannot be negative")
	}
	result := make([]T, 0)
	overflow := false
	err := eachRow(ctx, adapter, template, args, func(rows Rows) error {
		value, err := decode(rows)
		if err != nil {
			return err
		}
		if limit > 0 && len(result) == limit {
			overflow = true
			return errStopReading
		}
		result = append(result, value)
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return result, overflow, nil
}

// DecodeTerms reads the paired type and value columns in a bindings template.
func DecodeTerms(rows Rows, count int) ([]GroundTerm, error) {
	if count <= 0 {
		return nil, errors.New("expected at least one binding column")
	}
	encoded := make([]string, 2*count)
	destinations := make([]any, len(encoded))
	for i := range encoded {
		destinations[i] = &encoded[i]
	}
	if err := rows.Scan(destinations...); err != nil {
		return nil, err
	}
	terms := make([]GroundTerm, count)
	for i := range terms {
		term, err := values.Decode(encoded[2*i], encoded[2*i+1])
		if err != nil {
			return nil, fmt.Errorf("result column %d: %w", i+1, err)
		}
		terms[i] = term
	}
	return terms, nil
}

// Denied constructs the shared error used when an authorization check denies access.
func Denied(actorType, actorID, action, resourceType, resourceID string) error {
	return &AuthorizationDeniedError{
		Actor:    values.Identity(actorType, actorID),
		Action:   action,
		Resource: values.Identity(resourceType, resourceID),
	}
}

// Filter executes each unique candidate ID in a chunk and preserves input order and duplicates.
// The adapter must supply a consistent snapshot and isolate each chunk with a savepoint.
func Filter[ID comparable](ctx context.Context, adapter Adapter, ids []ID, chunkSize int, query func(context.Context, Adapter, []ID) ([]ID, error)) ([]ID, error) {
	result := make([]ID, 0, len(ids))
	if chunkSize <= 0 {
		return nil, errors.New("filter chunk size must be positive")
	}
	if len(ids) == 0 {
		return result, nil
	}
	snapshot, ok := adapter.(Snapshotter)
	if !ok || db.IsNil(snapshot) {
		return nil, errors.New("filter requires an adapter with snapshot support")
	}
	candidates := make([]ID, 0, len(ids))
	seen := make(map[ID]bool, len(ids))
	for _, id := range ids {
		if !seen[id] {
			candidates = append(candidates, id)
			seen[id] = true
		}
	}
	allowed := make(map[ID]bool)
	err := snapshot.WithSnapshot(ctx, func(ctx context.Context, session Adapter) error {
		chunk, ok := session.(interface {
			WithChunk(context.Context, func(context.Context) error) error
		})
		if !ok || db.IsNil(chunk) {
			return errors.New("filter snapshot requires savepoint support")
		}
		for start := 0; start < len(candidates); {
			end := start + min(chunkSize, len(candidates)-start)
			if err := chunk.WithChunk(ctx, func(ctx context.Context) error {
				matches, err := query(ctx, session, candidates[start:end])
				if err != nil {
					return err
				}
				for _, id := range matches {
					allowed[id] = true
				}
				return nil
			}); err != nil {
				return err
			}
			start = end
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if allowed[id] {
			result = append(result, id)
		}
	}
	return result, nil
}

var (
	errStopReading = errors.New("result limit reached")
	errNoDataRow   = errors.New("no data row after comparison validation")
)

func eachRow(ctx context.Context, adapter Adapter, template Template, args []any, visit func(Rows) error) (err error) {
	if db.IsNil(adapter) {
		return &PostgresBackendError{Code: "invalid-connection"}
	}
	if len(args) != len(template.ParameterOrigins) {
		return fmt.Errorf("template requires %d arguments, got %d", len(template.ParameterOrigins), len(args))
	}
	rows, err := adapter.Query(ctx, template.SQL, args...)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); err == nil {
			err = closeErr
		}
	}()
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	var current Rows = rows
	if template.ComparisonValidation {
		current = comparisonRows{Rows: rows}
	} else if len(columns) == 2 && columns[0] == "invalid_identity_operand" && columns[1] == "verdict_row" {
		current = guardedRows{Rows: rows}
	}
	for rows.Next() {
		err := visit(current)
		if err == errStopReading {
			break
		}
		if err != nil && !errors.Is(err, errNoDataRow) {
			return err
		}
	}
	return rows.Err()
}

type comparisonRows struct{ Rows }

func (r comparisonRows) Scan(dest ...any) error {
	var invalid, found bool
	if err := r.Rows.Scan(append([]any{&invalid, &found}, dest...)...); err != nil {
		return err
	}
	if invalid {
		return errors.New("ordering comparisons cannot use an identity operand")
	}
	if !found {
		return errNoDataRow
	}
	return nil
}

// guardedRows unwraps statements that check identity operand types before
// evaluating an ordering comparison.
type guardedRows struct{ Rows }

func (r guardedRows) Scan(dest ...any) error {
	var invalid bool
	var data []byte
	if err := r.Rows.Scan(&invalid, &data); err != nil {
		return err
	}
	if invalid {
		return errors.New("ordering comparisons cannot use an identity operand")
	}
	fields := make(map[string]json.RawMessage)
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for i, target := range dest {
		name := "result"
		if len(dest) > 1 {
			part := "tag"
			if i%2 != 0 {
				part = "value"
			}
			name = fmt.Sprintf("t%d_%s", i/2, part)
		}
		field, ok := fields[name]
		if !ok || string(field) == "null" {
			return fmt.Errorf("missing result column %s", name)
		}
		if err := json.Unmarshal(field, target); err != nil {
			return fmt.Errorf("result column %s: %w", name, err)
		}
	}
	return nil
}
