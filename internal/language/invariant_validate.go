package language

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/values"
)

// validateInvariants checks each premise independently against declared inputs,
// before the compiler can synthesize predicates or split rule variants.
func (program *Program) validateInvariants() error {
	program.DataInvariants = []DataInvariant{}
	if len(program.invariants) == 0 {
		return nil
	}
	signatures := map[relation][][]string{}
	for _, decl := range program.Declarations {
		id := relation{decl.Predicate, len(decl.Terms)}
		tags := make([]string, id.arity)
		for i, term := range decl.Terms {
			tags[i] = term.Tag
		}
		if !slices.ContainsFunc(signatures[id], func(other []string) bool { return slices.Equal(tags, other) }) {
			signatures[id] = append(signatures[id], tags)
		}
	}
	derived := map[relation]bool{}
	for _, rule := range program.Rules {
		derived[key(rule.Head)] = true
	}
	for _, item := range program.invariants {
		predicates, contextNames := map[string]bool{}, map[string]bool{}
		for _, premise := range item.premises {
			atoms := append(slices.Clone(premise), item.conclusion...)
			for i := range atoms {
				atoms[i].Atom.Terms = slices.Clone(atoms[i].Atom.Terms)
			}
			bindings := premise
			if len(bindings) == 0 {
				bindings = atoms
			}
			bound := boundNames(bindings)
			qualifiers := map[string]string{}
			for i := range atoms {
				goal := &atoms[i]
				if goal.Comparison == "" {
					id := key(goal.Atom)
					if program.Profile != "general" && (id.name == "allow" || id.name == "deny" || id.name == "authorize") {
						return fmt.Errorf("terminal predicate in invariant")
					}
					if derived[id] {
						return fmt.Errorf("derived predicate in invariant")
					}
					predicates[id.name] = true

				} else if goal.Negated {
					return fmt.Errorf("negated comparison in invariant")
				}
				for _, term := range goalTerms(goal) {
					switch t := (*term).(type) {
					case values.Runtime:
						value, ok := program.Constants[string(t)]
						if !ok {
							return fmt.Errorf("expected invariant constant $%s", t)
						}
						*term = value
					case values.Variable:
						if !bound[t.Name] && (!strings.HasPrefix(t.Name, "#") || strings.HasPrefix(t.Name, "#attribute")) {
							return fmt.Errorf("unbound invariant variable %s", t.Name)
						}
						if strings.HasPrefix(t.Name, "_") {
							return fmt.Errorf("invalid invariant variable %s", t.Name)
						}
						if t.Type != "" {
							tag := Tag(t.Type)
							if existing := qualifiers[t.Name]; existing != "" && existing != tag {
								return fmt.Errorf("conflicting invariant qualifiers")
							}
							qualifiers[t.Name] = tag
						}
					}
				}
			}
			matches, err := matchInvariant(atoms, signatures, qualifiers)
			if err != nil {
				return err
			}
			for _, vars := range matches {
				typed := slices.Clone(atoms)
				for i := range typed {
					typed[i].Atom.Terms = slices.Clone(typed[i].Atom.Terms)
					for _, term := range goalTerms(&typed[i]) {
						if v, ok := (*term).(values.Variable); ok {
							v.Type = strings.TrimPrefix(vars[v.Name], "identity:")
							*term = v
						}
					}
				}
				for _, g := range typed {
					for _, ctx := range program.Context {
						if ctx.Predicate != g.Atom.Name || len(ctx.Terms) != len(g.Atom.Terms) {
							continue
						}
						matches := true
						for i, t := range g.Atom.Terms {
							if invariantType(t, vars) != ctx.Terms[i].Tag {
								matches = false
								break
							}
						}
						if matches {
							contextNames[ctx.Predicate] = true
						}
					}
				}
				program.InvariantBranches = append(program.InvariantBranches, InvariantBranch{item.source, typed[:len(premise)], typed[len(premise):], item.negated})
			}
		}
		item.source.Predicates = append([]string{}, slices.Sorted(maps.Keys(predicates))...)
		item.source.ContextPredicates = append([]string{}, slices.Sorted(maps.Keys(contextNames))...)
		program.DataInvariants = append(program.DataInvariants, item.source)
	}
	program.invariants = nil
	return nil
}

// goalTerms exposes the operands for constant substitution.
func goalTerms(goal *Goal) []*values.Term {
	if goal.Comparison != "" {
		return []*values.Term{&goal.Left, &goal.Right}
	}
	terms := make([]*values.Term, len(goal.Atom.Terms))
	for i := range terms {
		terms[i] = &goal.Atom.Terms[i]
	}
	return terms
}

// matchInvariant carries whole signatures through joins so overloaded columns
// cannot be combined across unrelated declarations.
func matchInvariant(atoms []Goal, signatures map[relation][][]string, qualifiers map[string]string) ([]map[string]string, error) {
	branches := []map[string]string{qualifiers}
	for _, goal := range atoms {
		if goal.Comparison != "" {
			continue
		}
		var next []map[string]string
		for _, branch := range branches {
			for _, signature := range signatures[key(goal.Atom)] {
				candidate := maps.Clone(branch)
				if matchSignature(goal.Atom, signature, candidate) {
					next = append(next, candidate)
					if len(next) > 4096 {
						return nil, fmt.Errorf("too many typed invariant alternatives")
					}
				}
			}
		}
		branches = next
	}
	var matched []map[string]string
	for _, branch := range branches {
		if compatibleComparisons(atoms, branch) {
			matched = append(matched, branch)
		}
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("no matching invariant declaration")
	}
	return matched, nil
}

func matchSignature(atom values.Atom, signature []string, vars map[string]string) bool {
	for i, term := range atom.Terms {
		tag := invariantType(term, vars)
		if tag != "" && tag != signature[i] {
			return false
		}
		if variable, ok := term.(values.Variable); ok {
			vars[variable.Name] = signature[i]
		}
	}
	return true
}

func invariantType(term values.Term, vars map[string]string) string {
	switch t := term.(type) {
	case values.GroundTerm:
		return t.Tag()
	case values.Variable:
		return vars[t.Name]
	}
	return ""
}

// compatibleComparisons propagates equality types before checking orderability.
func compatibleComparisons(atoms []Goal, vars map[string]string) bool {
	for changed := true; changed; {
		changed = false
		for _, goal := range atoms {
			if goal.Comparison != "=" {
				continue
			}
			for _, pair := range [][2]values.Term{{goal.Left, goal.Right}, {goal.Right, goal.Left}} {
				variable, ok := pair[0].(values.Variable)
				tag := invariantType(pair[1], vars)
				if ok && tag != "" && vars[variable.Name] == "" {
					vars[variable.Name] = tag
					changed = true
				}
			}
		}
	}
	for _, goal := range atoms {
		if goal.Comparison == "" {
			continue
		}
		tag := invariantType(goal.Left, vars)
		if tag == "" || tag != invariantType(goal.Right, vars) {
			return false
		}
		if strings.HasPrefix(tag, "identity:") && goal.Comparison != "=" && goal.Comparison != "!=" {
			return false
		}
	}
	return true
}
