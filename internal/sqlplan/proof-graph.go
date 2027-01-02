package sqlplan

import (
	"encoding/json"
	"slices"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// proofEdge replays a rule against the completed fixed point. The recursive
// projection itself contains only the native relation columns.
func (r *planner) proofEdge(arm *sqlArm) {
	block := arm.sql.Data.Block
	last := len(block.Projection) - 1
	trace := block.Projection[last]
	block.Projection = block.Projection[:last]
	from := slices.Clone(block.From)
	tests := append(slices.Clone(block.Tests), op(Exists, probe(table(r.proofGoals, ""))))
	r.proofEdges = append(r.proofEdges, selectBlock([]Expr{as(trace, "witness")}, from, tests))
}

// Recursive premises refer to a grounded tuple in the shared edge set.
func (r *planner) witness(id engine.Relation, alias string) Expr {
	terms := make([]termSQL, id.Arity)
	for i := range terms {
		terms[i] = r.relationTerm(id, alias, i)
	}
	return Expr{Op: ProofStepOp, Data: &Operands{Step: &ProofStep{Name: r.literal(id.Name), Terms: proofTerms(terms), Rule: -2}}}
}

// assumed emits a citation alone or a citation with a grounded premise.
func (d *decisionPlan) assumed(item language.Evidence, bound map[string]termSQL) Expr {
	data, _ := json.Marshal(item.Assumption)
	step := ProofStep{Assumption: d.literal(string(data))}
	if item.Atom.Name != "" {
		step.Name = d.literal(item.Atom.Name)
		for _, term := range item.Atom.Terms {
			if v, ok := term.(values.Variable); ok && bound[v.Name].value.empty() {
				d.err = engine.Invalid("invalid-proof", "unbound assumption premise %s", v.Name)
				return Expr{}
			}
			step.Terms = append(step.Terms, proofTerm(d.expression(term, bound, "program")))
		}
	}
	return Expr{Op: ProofStepOp, Data: &Operands{Step: &step}}
}
