package sqlplan

import "useverdict.dev/go/verdict/internal/engine"

// audit lowers violation arms against the original mappings and stops at the
// first counterexample. The synthetic head has no projected logical terms.
func (d *decisionPlan) audit(root engine.Relation) Expr {
	var arms []Expr
	for _, row := range d.relation(root, nil) {
		arm := d.selectRow(row, []Expr{as(one, "v0")})
		arms = append(arms, arm.render(""))
	}
	if len(arms) == 0 {
		d.output.StaticFalse = true
		return scan([]Expr{as(one, "v0")}, Expr{}, no)
	}
	body := arms[0]
	if len(arms) > 1 {
		body = scan([]Expr{as(one, "v0")}, derived(compound(true, arms...), "violations"))
	}
	for body.Op == Annotated {
		body = body.Data.Args[0]
	}
	body.Data.Block.Limit = 1
	return body
}
