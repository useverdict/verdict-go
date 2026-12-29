package sqlplan

import (
	"useverdict.dev/go/verdict/internal/values"
)

// StaticInput is a validated SQL expression supplied by a template caller.
type StaticInput struct {
	SQL, Physical, Qualifier string
}

// StaticInputs identifies SQL expressions by compiler bind origin.
type StaticInputs map[string]StaticInput

func (r *planner) staticInput(origin string, value values.GroundTerm) (termSQL, bool) {
	input, ok := r.request.StaticInputs[origin]
	if !ok {
		return termSQL{}, false
	}
	term := r.physicalTerm(r.literal(value.Tag()), external(input.SQL), input.Physical)
	term.staticOrigin = origin
	return term, true
}

// checkDependencies validates the specialized plan before rendering can

func (inputs StaticInputs) qualifiers() map[string]bool {
	result := make(map[string]bool, len(inputs)+2)
	for _, input := range inputs {
		if input.Qualifier != "" {
			result[input.Qualifier] = true
		}
	}
	return result
}

// StaticCompiler prepares SQL for build-time callers using the same policy
