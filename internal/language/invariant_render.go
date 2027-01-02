package language

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/values"
)

// renderCondition restores dot paths from the fresh lookups in each branch.
func renderCondition(branches [][]Goal) string {
	arms := make([]string, 0, len(branches))
	for _, branch := range branches {
		attributes := map[string]string{}
		var atoms []string
		for _, goal := range branch {
			if goal.Comparison != "" {
				atoms = append(atoms, renderTerm(goal.Left, attributes)+" "+goal.Comparison+" "+renderTerm(goal.Right, attributes))
				continue
			}
			atom := goal.Atom
			if atom.Name == "has_attribute" && len(atom.Terms) == 3 && !goal.Negated {
				property, lit := atom.Terms[1].(values.GroundTerm)
				result, variable := atom.Terms[2].(values.Variable)
				if lit && property.Kind() == "string" && variable && strings.HasPrefix(result.Name, "#attribute") {
					attributes[result.Name] = renderTerm(atom.Terms[0], attributes) + "." + property.Text()
					continue
				}
			}
			args := make([]string, len(atom.Terms))
			for i, term := range atom.Terms {
				args[i] = renderTerm(term, attributes)
			}
			text := atom.Name + "(" + strings.Join(args, ", ") + ")"
			if goal.Negated {
				text = "not " + text
			}
			atoms = append(atoms, text)
		}
		arms = append(arms, strings.Join(atoms, " and "))
	}
	return strings.Join(arms, " or ")
}

func renderTerm(term values.Term, attributes map[string]string) string {
	switch t := term.(type) {
	case values.Runtime:
		return "$" + string(t)
	case values.Variable:
		if path, ok := attributes[t.Name]; ok {
			return path
		}
		name := t.Name
		if strings.HasPrefix(name, "#") {
			name = "_"
		}
		if t.Type != "" {
			name += ":" + t.Type
		}
		return name
	case values.GroundTerm:
		switch t.Kind() {
		case "string":
			return quoteInvariant(t.Text())
		case "identity":
			id := t.IdentityID()
			if !plainIdentity(id) {
				id = quoteInvariant(id)
			}
			return t.IdentityType() + ":" + id
		default:
			return t.Text()
		}
	}
	return ""
}

func plainIdentity(id string) bool {
	if id == "" {
		return false
	}
	if digit(id[0]) || id[0] == '-' {
		digits := strings.TrimPrefix(id, "-")
		if digits == "" {
			return false
		}
		for i := range digits {
			if !digit(digits[i]) {
				return false
			}
		}
		return true
	}
	for i := range id {
		if !nameByte(id[i]) {
			return false
		}
	}
	return true
}

// quoteInvariant uses the language's escapes, including four-digit control codes.
func quoteInvariant(text string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range text {
		switch r {
		case '"', '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		case '\n':
			out.WriteString("\\n")
		case '\r':
			out.WriteString("\\r")
		case '\t':
			out.WriteString("\\t")
		default:
			if r < 32 {
				fmt.Fprintf(&out, "\\u%04x", r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
	return out.String()
}
