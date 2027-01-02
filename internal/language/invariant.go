package language

import "fmt"

// DataInvariant describes one source assumption, independent of its typed branches.
type DataInvariant struct {
	ID                string   `json:"id"`
	Label             string   `json:"label,omitempty"`
	Rule              string   `json:"rule"`
	Rationale         string   `json:"rationale,omitempty"`
	Predicates        []string `json:"predicates"`
	ContextPredicates []string `json:"contextPredicates"`
}

// InvariantBranch preserves one resolved premise and its logical types.
type InvariantBranch struct {
	Source              DataInvariant
	Premise, Conclusion []Goal
	Negated             bool
}

type invariant struct {
	negated    bool
	source     DataInvariant
	conclusion []Goal
	premises   [][]Goal
}

// dataInvariant records the canonical rule before resolving constants or types.
func (p *parser) dataInvariant(program *Program) {
	var item invariant
	if p.take("(") {
		item.source.Rationale = p.quoted()
		p.require(")")
	}
	item.source.Label = p.statementLabel()
	item.source.ID = item.source.Label
	if item.source.ID == "" {
		item.source.ID = fmt.Sprintf("#assume_%d", p.assumptions)
	}
	p.require("assume")
	p.inBody, p.formula = true, invariantFormula
	defer func() { p.inBody, p.formula = false, ruleFormula }()
	negated := p.negation()
	item.negated = negated
	conclusions := p.invariantCondition()
	if p.err != nil {
		return
	}
	if len(conclusions) != 1 || !negated && len(conclusions[0]) != 1 {
		p.fail("invalid invariant conclusion")
		return
	}
	item.conclusion = conclusions[0]
	for _, goal := range item.conclusion {
		if goal.Negated {
			p.fail("nested negation in invariant conclusion")
			return
		}
	}
	item.premises = [][]Goal{nil}
	if p.take("if") {
		item.premises = p.invariantCondition()
	} else if !negated {
		p.fail("expected invariant premise")
	}
	p.require(";")
	if p.err != nil {
		return
	}
	conclusion := renderCondition(conclusions)
	if negated {
		if len(item.conclusion) > 1 {
			conclusion = "(" + conclusion + ")"
		}
		conclusion = "not " + conclusion
	}
	item.source.Rule = "assume " + conclusion
	if len(item.premises[0]) > 0 {
		item.source.Rule += " if " + renderCondition(item.premises)
	}
	program.invariants = append(program.invariants, item)
}

// invariantCondition expands alternatives in source order without SQL helpers.
func (p *parser) invariantCondition() [][]Goal {
	branches := p.disjunction(0)
	if p.err != nil {
		return nil
	}
	return p.expandCondition(branches)
}

func (p *parser) expandCondition(branches [][]Goal) [][]Goal {
	var result [][]Goal
	for _, branch := range branches {
		product := [][]Goal{nil}
		for _, goal := range branch {
			if goal.alternatives == nil {
				for i := range product {
					product[i] = append(product[i], goal)
				}
				continue
			}
			alternatives := p.expandCondition(goal.alternatives)
			if p.err != nil {
				return nil
			}
			if len(product)*len(alternatives) > 4096 {
				p.fail("too many invariant alternatives")
				return nil
			}
			var next [][]Goal
			for _, left := range product {
				for _, right := range alternatives {
					next = append(next, append(append([]Goal(nil), left...), right...))
				}
			}
			product = next
		}
		if len(result)+len(product) > 4096 {
			p.fail("too many invariant alternatives")
			return nil
		}
		result = append(result, product...)
	}
	return result
}
