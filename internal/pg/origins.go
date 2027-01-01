package pg

import "context"

type observerKey struct{}

// WithObserver records statements submitted for execution.
func WithObserver(ctx context.Context, observe func(Statement)) context.Context {
	return context.WithValue(ctx, observerKey{}, observe)
}

// Observe reports a statement before it is submitted to PostgreSQL.
func Observe(ctx context.Context, statement Statement) {
	if observe, ok := ctx.Value(observerKey{}).(func(Statement)); ok {
		observe(statement)
	}
}

type captureKey struct{}

// WithCapture observes offline preparation and suppresses statement execution.
func WithCapture(ctx context.Context, capture func(Statement)) context.Context {
	return context.WithValue(ctx, captureKey{}, capture)
}

// Capture reports whether a caller requested an offline statement.
func Capture(ctx context.Context, statement Statement) bool {
	capture, _ := ctx.Value(captureKey{}).(func(Statement))
	if capture == nil {
		return false
	}
	capture(statement)
	return true
}

type setBindingsKey struct{}

// WithSetBindings requests relational set results for internal query consumers.
func WithSetBindings(ctx context.Context) context.Context {
	return context.WithValue(ctx, setBindingsKey{}, true)
}

func SetBindings(ctx context.Context) bool {
	return ctx.Value(setBindingsKey{}) == true
}
