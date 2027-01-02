package verdict

import (
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
)

// Overflow selects the result when a positive limit excludes additional matches.
type Overflow uint8

const (
	overflowDefault Overflow = iota
	OverflowTruncate
	OverflowThrow
)

type options struct {
	contextModes ContextModes
	templateOnly bool
	hooks        []DecisionHook
	guards       []DecisionGuard
	context      []Fact
	runtime      map[string]GroundTerm
	sqlRuntime   map[string]string
	adapters     []Adapter
	limit        int
	overflow     Overflow
	enforceError func(GroundTerm, string, GroundTerm) error
}

type applyOption interface{ apply(*options) }

// CallOption sets inputs shared by client operations.
type CallOption = applyOption

// QueryOption sets request inputs or query bounds.
type QueryOption = applyOption

// EnumerateOption sets request inputs or enumeration bounds.
type EnumerateOption = applyOption

// EnforceOption sets request inputs or the denied decision error.
type EnforceOption = applyOption

type optionFunc func(*options)

func (f optionFunc) apply(o *options) { f(o) }

// WithContextFacts supplies facts declared as request context by the program.
func WithContextFacts(facts []Fact) CallOption {
	return optionFunc(func(o *options) { o.context = facts })
}

// WithRuntimeBindings supplies named variables used by the program.
func WithRuntimeBindings(bindings map[string]GroundTerm) CallOption {
	return optionFunc(func(o *options) { o.runtime = bindings })
}

// WithAdapter selects a caller-owned adapter for one call.
func WithAdapter(adapter Adapter) CallOption {
	return optionFunc(func(o *options) { o.adapters = append(o.adapters, adapter) })
}

// WithLimit caps the returned distinct rows or values when n is positive.
func WithLimit(n int) QueryOption { return optionFunc(func(o *options) { o.limit = n }) }

// WithOverflow specifies overflow handling for a call with a positive limit.
func WithOverflow(mode Overflow) QueryOption {
	return optionFunc(func(o *options) { o.overflow = mode })
}

// WithEnforceError supplies the error returned by a denied enforcement call.
func WithEnforceError(err error) EnforceOption {
	return WithEnforceErrorFactory(func(GroundTerm, string, GroundTerm) error { return err })
}

// WithEnforceErrorFactory supplies the error lazily after a denied decision.
func WithEnforceErrorFactory(factory func(GroundTerm, string, GroundTerm) error) EnforceOption {
	return optionFunc(func(o *options) { o.enforceError = factory })
}

// FilterOption sets candidate mapping or forwards options to a filter call.
type FilterOption[T any] struct{ apply func(*filterOptions[T]) }

type filterOptions[T any] struct {
	options
	mapResource func(T) GroundTerm
	chunkSize   int
}

// WithMapResource converts an application item to its program identity or constant.
func WithMapResource[T any](mapper func(T) GroundTerm) FilterOption[T] {
	return FilterOption[T]{func(o *filterOptions[T]) { o.mapResource = mapper }}
}

// WithFilterOptions passes call options, including decision hooks and guards, to Filter.
func WithFilterOptions[T any](opts ...CallOption) FilterOption[T] {
	return FilterOption[T]{func(o *filterOptions[T]) {
		for _, opt := range opts {
			opt.apply(&o.options)
		}
	}}
}

// WithChunkSize sets the maximum initial number of distinct candidates per chunk.
func WithChunkSize[T any](size int) FilterOption[T] {
	return FilterOption[T]{func(o *filterOptions[T]) { o.chunkSize = size }}
}

func collect(opts []applyOption) options {
	var result options
	for _, opt := range opts {
		opt.apply(&result)
	}
	return result
}

// WithDecisionHook adds a hook to one authorization call.
func WithDecisionHook(hook DecisionHook) CallOption {
	return optionFunc(func(o *options) {
		if !db.IsNil(hook) {
			o.hooks = append(o.hooks, hook)
		}
	})
}

// WithDecisionObserver adds an observer to one authorization call.
func WithDecisionObserver(observer DecisionObserver) CallOption {
	if observer == nil {
		return optionFunc(func(*options) {})
	}
	return WithDecisionHook(observer)
}

// ContextModes maps predicate names or name/arity pairs to dynamic, present or absent.
type ContextModes = engine.ContextModes

// WithContextModes declares the expected availability of request facts.
func WithContextModes(modes ContextModes) CallOption {
	return optionFunc(func(o *options) { o.contextModes = modes })
}

// WithTemplateOnly prepares SQL for later binding without requiring present facts.
func WithTemplateOnly() CallOption {
	return optionFunc(func(o *options) { o.templateOnly = true })
}
