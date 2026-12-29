package language

import (
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/values"
)

// DeclarationProvenance describes a mapped or context producer.
type DeclarationProvenance struct {
	Doc, Signature, Source string
}

// RuleProvenance records the source description for one conjunctive rule arm.
type RuleProvenance struct {
	Doc  string
	head string
	body string
}

func ruleProvenance(doc, head string, body []Goal) *RuleProvenance {
	goals := make([]string, len(body))
	for i, goal := range body {
		name := describeCall(goal.Atom.Name, goal.Atom.Terms)
		if len(goal.Literals) != 0 {
			choices := make([]string, len(goal.Literals))
			for i, lit := range goal.Literals {
				choices[i] = DescribeTerm(goal.Left) + " = " + DescribeTerm(lit)
			}
			name = "(" + strings.Join(choices, " or ") + ")"
		}
		if goal.Comparison != "" {
			name = DescribeTerm(goal.Left) + " " + goal.Comparison + " " + DescribeTerm(goal.Right)
		}
		if goal.Negated {
			name = "not " + name
		}
		goals[i] = name
	}
	return &RuleProvenance{Doc: doc, head: head, body: strings.Join(goals, " and ")}
}

// WithBody keeps the source documentation and describes the remaining goals.
func (p *RuleProvenance) WithBody(body []Goal) *RuleProvenance {
	return ruleProvenance(p.Doc, p.head, body)
}

// Summary describes the source rule with the arguments of the emitted arm.
func (p *RuleProvenance) Summary(head []values.Term) string {
	return describeCall(p.head, head) + " if " + p.body
}

// Call includes the arguments that distinguish a specialized predicate.
func (p *RuleProvenance) Call(head []values.Term) string {
	var args []string
	for _, term := range head {
		if _, variable := term.(values.Variable); !variable {
			args = append(args, DescribeTerm(term))
		}
	}
	if len(args) == 0 {
		return p.head
	}
	return p.head + "(" + strings.Join(args, ", ") + ")"
}

func describeCall(name string, head []values.Term) string {
	args := make([]string, len(head))
	for i, term := range head {
		args[i] = DescribeTerm(term)
	}
	return name + "(" + strings.Join(args, ", ") + ")"
}

// DescribeTerm renders an argument for a human-readable rule summary.
func DescribeTerm(term values.Term) string {
	switch term := term.(type) {
	case values.Variable:
		if strings.HasPrefix(term.Name, "#") {
			return "_"
		}
		if term.Type != "" {
			return term.Name + ": " + term.Type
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
