package language

import (
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/values"
)

// RuleProvenance records the source description for one conjunctive rule arm.
type RuleProvenance struct {
	Doc  string
	head string
	body string
}

func ruleProvenance(doc, head string, body []Goal) *RuleProvenance {
	goals := make([]string, len(body))
	for i, goal := range body {
		name := goal.Atom.Name
		if goal.Comparison != "" {
			name = DescribeTerm(goal.Left) + " " + goal.Comparison + " " + DescribeTerm(goal.Right)
		}
		if goal.Negated {
			name = "not " + name
		}
		goals[i] = name
	}
	return &RuleProvenance{Doc: doc, head: head, body: strings.Join(goals, ", ")}
}

// Summary describes the source rule with the arguments of the emitted arm.
func (p *RuleProvenance) Summary(head []values.Term) string {
	args := make([]string, len(head))
	for i, term := range head {
		args[i] = DescribeTerm(term)
	}
	return p.head + "(" + strings.Join(args, ", ") + ") <- " + p.body
}

// DescribeTerm renders an argument for a human-readable rule summary.
func DescribeTerm(term values.Term) string {
	switch term := term.(type) {
	case values.Variable:
		if strings.HasPrefix(term.Name, "#") {
			return "_"
		}
		return term.Name
	case values.GroundTerm:
		switch term.Kind() {
		case "identity":
			return term.IdentityType() + ":" + strconv.Quote(term.Text())
		case "string":
			return strconv.Quote(term.Text())
		default:
			return term.Text()
		}
	case values.Runtime:
		return "$" + string(term)
	default:
		return "_"
	}
}
