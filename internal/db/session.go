package db

import (
	"context"
	"reflect"
)

// Rows is the readable result of a statement on a caller-owned connection.
type Rows interface {
	Next() bool
	Columns() ([]string, error)
	Scan(dest ...any) error
	Err() error
	Close() error
}

// Session submits statements through the connection selected for an operation.
type Session interface {
	Query(context.Context, string, ...any) (Rows, error)
}

// Snapshotter binds a read session to a consistent snapshot.
type Snapshotter interface {
	WithSnapshot(context.Context, func(context.Context, Session) error) error
}

// ReadabilityProber isolates a read probe from the caller's transaction.
type ReadabilityProber interface {
	WithReadabilityProbe(context.Context, func(context.Context) error) error
}

// WithSnapshot uses consistent reads when the selected adapter supports them.
func WithSnapshot(ctx context.Context, session Session, run func(context.Context, Session) error) error {
	if snapshot, ok := session.(Snapshotter); ok {
		return snapshot.WithSnapshot(ctx, run)
	}
	return run(ctx, session)
}

// WithChunk isolates a filter chunk when the snapshot supports savepoints.
func WithChunk(ctx context.Context, session Session, run func(context.Context) error) error {
	if chunk, ok := session.(interface {
		WithChunk(context.Context, func(context.Context) error) error
	}); ok {
		return chunk.WithChunk(ctx, run)
	}
	return run(ctx)
}

// IsNil also detects typed nil values supplied through an interface.
func IsNil(handle any) bool {
	value := reflect.ValueOf(handle)
	switch value.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
