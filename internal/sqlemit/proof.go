package sqlemit

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func (r Renderer) jsonFunction(name string) string {
	if r.SQLite {
		return "json_" + name
	}
	return "jsonb_build_" + name
}

func (r Renderer) tuple(terms []sqlplan.ProofTerm) string {
	array := r.jsonFunction("array")
	pairs := make([]string, len(terms))
	for i, term := range terms {
		pairs[i] = array + "(" + r.Expr(term.Tag) + ", " + r.Expr(term.Value) + ")"
	}
	return array + "(" + strings.Join(pairs, ", ") + ")"
}

func (r Renderer) proofStep(step *sqlplan.ProofStep) string {
	var bindings []string
	for _, binding := range step.Bindings {
		bindings = append(bindings, r.Expr(binding.Name), r.tuple([]sqlplan.ProofTerm{binding.Term}))
	}
	array := r.jsonFunction("array")
	if step.Assumption != (sqlplan.Expr{}) {
		premise := r.Expr(step.Assumption)
		if len(step.Terms) > 0 {
			fields := []string{r.Expr(step.Name)}
			for _, term := range step.Terms {
				fields = append(fields, r.Expr(term.Tag), r.Expr(term.Value))
			}
			premise += ", " + array + "(" + strings.Join(fields, ", ") + ")"
		}
		return array + "(" + array + "('', " + premise + "))"
	}
	return fmt.Sprintf("%s(%s(%s, %s, %d, %d, %s(%s)))", array, array,
		r.Expr(step.Name), r.tuple(step.Terms), step.Rule, step.Children, r.jsonFunction("object"), strings.Join(bindings, ", "))
}

func (r Renderer) appendProof(args []sqlplan.Expr) string {
	if !r.SQLite {
		return r.list(args, " || ")
	}
	// Each operand is an array. Keep child steps in postorder and preserve
	// the nested arrays of the witness.
	parts := make([]string, len(args))
	for i, arg := range args {
		parts[i] = "json(" + r.Expr(arg) + ")"
	}
	return "(SELECT json_group_array(CASE WHEN item.type = 'array' THEN json(item.value) ELSE item.value END) FROM json_each(json_array(" + strings.Join(parts, ", ") + ")) AS child CROSS JOIN json_each(child.value) AS item)"
}
