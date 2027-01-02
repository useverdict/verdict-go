package language

import (
	"fmt"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/values"
)

func covered(program Program, decl Context) bool {
	equal := func(a, b SignatureTerm) bool {
		return a.Tag == b.Tag && (a.Literal == b.Literal || a.Literal != nil && b.Literal != nil && *a.Literal == *b.Literal)
	}
	for _, ctx := range program.Context {
		if ctx.Predicate == decl.Predicate && slices.EqualFunc(ctx.Terms, decl.Terms, equal) {
			return true
		}
	}
	for _, src := range program.Sources {
		if src.Predicate != decl.Predicate || len(src.Columns) != len(decl.Terms) {
			continue
		}
		match := true
		for i, col := range src.Columns {
			match = match && equal(SignatureTerm{col.Tag, col.Literal}, decl.Terms[i])
		}
		if match {
			return true
		}
	}
	return false
}

type relation struct {
	name  string
	arity int
}

func key(atom values.Atom) relation { return relation{atom.Name, len(atom.Terms)} }

// validateProgram registers all producers before checking forward references.
func validateProgram(program *Program, options ParseOptions) error {
	if program.Profile == "" {
		program.Profile = "authorization"
	}
	if program.Profile != "general" && program.Profile != "authorization" {
		return fmt.Errorf("unknown profile")
	}
	auth := program.Profile == "authorization"
	graph := map[relation][]relation{}
	derived := map[relation]bool{}
	for _, decl := range program.Declarations {
		for _, term := range decl.Terms {
			if term.Tag == "any" || term.Tag == "primitive" {
				return fmt.Errorf("invalid declaration")
			}
		}
		graph[relation{decl.Predicate, len(decl.Terms)}] = nil
	}
	for _, src := range program.Sources {
		for _, c := range src.Columns {
			if program.Database == "sqlite" && !SQLitePhysicalType(c.Physical) {
				return fmt.Errorf("SQLite column %s has unsupported type %q", c.Name, c.Physical)
			}
			valid := false
			switch c.Tag {
			case "integer":
				valid = slices.Contains([]string{"integer", "bigint", "timestamptz:s", "timestamptz:ms"}, c.Physical)
			case "boolean", "timestamptz":
				valid = c.Physical == c.Tag
			default:
				valid = slices.Contains([]string{"text", "varchar", "uuid"}, c.Physical)
			}
			if !valid {
				return fmt.Errorf("invalid mapping for %s", c.Name)
			}
		}
	}
	type factKey struct {
		name  string
		terms [3]values.GroundTerm
	}
	seen := map[factKey]bool{}
	for _, fact := range program.Facts {
		id := relation{fact.Name, len(fact.Terms)}
		k := factKey{name: fact.Name}
		copy(k.terms[:], fact.Terms)
		if seen[k] {
			return fmt.Errorf("duplicate fact")
		}
		seen[k] = true
		graph[id] = nil
	}
	for _, rule := range program.Rules {
		head := key(rule.Head)
		derived[head] = true
		if _, ok := graph[head]; !ok {
			graph[head] = nil
		}
		for _, goal := range rule.Body {
			if goal.Atom.Name != "" {
				graph[head] = append(graph[head], key(goal.Atom))
			}
		}
	}
	for id := range graph {
		if auth && id.name == "authorize" {
			return fmt.Errorf("reserved authorize")
		}
	}
	for _, rule := range program.Rules {
		if err := checkBindings(rule, auth); err != nil {
			return err
		}
		for _, goal := range rule.Body {
			id := key(goal.Atom)
			if id.name == "" {
				continue
			}
			if auth && (id.name == "allow" || id.name == "deny" || id.name == "authorize") {
				return fmt.Errorf("terminal predicate %s", id.name)
			}
			if _, ok := graph[id]; !ok {
				if !options.SynthesizeUndeclaredFacts {
					return fmt.Errorf("unknown predicate %s/%d", id.name, id.arity)
				}
				graph[id] = nil
				program.Declarations = append(program.Declarations, Context{Predicate: id.name, Terms: make([]SignatureTerm, id.arity)})
			}
			if goal.Negated && (auth && derived[id] || reaches(graph, id, key(rule.Head))) {
				return fmt.Errorf("invalid negation of %s", id.name)
			}
		}
	}
	return nil
}

// reaches checks whether a negative edge closes a dependency cycle.
func reaches(graph map[relation][]relation, start, target relation) bool {
	seen := map[relation]bool{}
	todo := []relation{start}
	for len(todo) > 0 {
		id := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if id == target {
			return true
		}
		if !seen[id] {
			seen[id] = true
			todo = append(todo, graph[id]...)
		}
	}
	return false
}

// boundNames follows positive calls and equality chains within a branch.
func boundNames(body []Goal) map[string]bool {
	bound := map[string]bool{}
	for _, goal := range body {
		if !goal.Negated {
			for name := range variables(goal.Atom.Terms) {
				bound[name] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, goal := range body {
			if goal.Comparison != "=" {
				continue
			}
			for _, pair := range [][2]values.Term{{goal.Left, goal.Right}, {goal.Right, goal.Left}} {
				v, ok := pair[0].(values.Variable)
				other, isVar := pair[1].(values.Variable)
				if ok && !bound[v.Name] && (!isVar || bound[other.Name]) {
					bound[v.Name] = true
					changed = true
				}
			}
		}
	}
	return bound
}

// checkBindings propagates equality bindings independently in each rule arm.
func checkBindings(rule Rule, auth bool) error {
	bound := boundNames(rule.Body)
	types := map[string]string{}
	terms := slices.Clone(rule.Head.Terms)
	for _, goal := range rule.Body {
		terms = append(terms, goal.Atom.Terms...)
		if goal.Comparison != "" {
			if goal.Negated {
				return fmt.Errorf("negated comparison")
			}
			if goal.Comparison != "=" && goal.Comparison != "!=" {
				for _, operand := range []values.Term{goal.Left, goal.Right} {
					if lit, ok := operand.(values.GroundTerm); ok && lit.Kind() == "identity" {
						return fmt.Errorf("identity ordering")
					}
				}
			}
			terms = append(terms, goal.Left, goal.Right)
		}
	}
	for i, term := range terms {
		v, ok := term.(values.Variable)
		if !ok || strings.HasPrefix(v.Name, "#") {
			continue
		}
		if strings.HasPrefix(v.Name, "_") {
			return fmt.Errorf("invalid variable %s", v.Name)
		}
		if v.Type != "" {
			if types[v.Name] != "" && types[v.Name] != v.Type {
				return fmt.Errorf("conflicting qualifiers")
			}
			types[v.Name] = v.Type
		}
		terminal := auth && i < len(rule.Head.Terms) && len(rule.Head.Terms) == 3 && (rule.Head.Name == "allow" || rule.Head.Name == "deny") && v.Type != ""
		if !bound[v.Name] && !terminal {
			return fmt.Errorf("unbound variable %s", v.Name)
		}
	}
	return nil
}

// SQLitePhysicalType reports whether a physical column type is supported by SQLite.
func SQLitePhysicalType(name string) bool {
	return name == "text" || name == "integer" || name == "boolean"
}
