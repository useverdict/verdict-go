package language

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"useverdict.dev/go/verdict/internal/values"
)

// UndeclaredRuntimeVariable identifies a runtime reference without a policy definition.
type UndeclaredRuntimeVariable struct{ Name string }

func (e *UndeclaredRuntimeVariable) Error() string {
	return fmt.Sprintf("undeclared-runtime-variable: $%s", e.Name)
}

// UnsupportedWhereRuntime identifies a row filter that uses a request variable.
type UnsupportedWhereRuntime struct{ Name string }

func (e *UnsupportedWhereRuntime) Error() string {
	return fmt.Sprintf("@where cannot use runtime variable $%s", e.Name)
}

// runtimeStatement distinguishes scalar statements from predicates named const or let.
func (p *parser) runtimeStatement(keyword string) bool {
	return p.peek() == keyword && p.index+1 < len(p.tokens) && strings.HasPrefix(p.tokens[p.index+1].text, "$")
}

// runtimeName consumes a scalar definition and checks the shared declaration namespace.
func (p *parser) runtimeName(program *Program) string {
	p.next()
	token := p.next()
	name := strings.TrimPrefix(token, "$")
	r, _ := utf8.DecodeRuneInString(name)
	if !unicode.IsLetter(r) && r != '_' {
		p.fail("expected a runtime variable name, got %q", token)
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			p.fail("expected a runtime variable name, got %q", token)
		}
	}
	_, isConst := program.Constants[name]
	if isConst || program.RuntimeTypes[name] != "" {
		p.fail("duplicate-runtime-variable: $%s is already defined", name)
	}
	return name
}

// runtimeDeclaration records a typed input whose value arrives with a request.
func (p *parser) runtimeDeclaration(program *Program) {
	name := p.runtimeName(program)
	p.require(":")
	typ := p.name()
	switch typ {
	case "int", "string", "boolean", "timestamptz":
	default:
		r, _ := utf8.DecodeRuneInString(typ)
		if !unicode.IsUpper(r) {
			p.fail("expected a runtime variable type, got %q", typ)
		}
		p.checkRuntimeIdentityType(typ)
	}
	p.require(";")
	if program.RuntimeTypes == nil {
		program.RuntimeTypes = make(map[string]string)
	}
	program.RuntimeTypes[name] = Tag(typ)
}

// constantDeclaration records a literal for substitution after parsing the file.
func (p *parser) constantDeclaration(program *Program) {
	name := p.runtimeName(program)
	p.require("=")
	start := p.index
	term, ok := p.term(false).(values.GroundTerm)
	if !ok {
		p.fail("expected a ground literal for $%s", name)
		return
	}
	if term.Kind() == "identity" {
		p.checkRuntimeIdentityType(term.IdentityType())
		if p.index == start+3 {
			id := p.tokens[start+2].text
			r, _ := utf8.DecodeRuneInString(id)
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '"' && !numeric(id) {
				p.fail("expected identity id, got %q", id)
			}
		}
	}
	if err := term.Validate(); err != nil {
		p.fail("invalid literal for $%s: %v", name, err)
	}
	p.require(";")
	if program.Constants == nil {
		program.Constants = make(map[string]values.GroundTerm)
	}
	program.Constants[name] = term
}

// checkRuntimeIdentityType applies the language's reserved primitive spellings.
func (p *parser) checkRuntimeIdentityType(name string) {
	switch strings.ToLower(name) {
	case "int", "integer", "number", "string", "bool", "boolean":
		p.fail("reserved-type-name: %q cannot be an identity type", name)
	}
}

// resolveRuntimeTerms resolves forward references and grounds facts before engine lowering.
func (program *Program) resolveRuntimeTerms(facts []values.Atom) error {
	for _, source := range program.Sources {
		if err := program.resolveWhere(source.Where); err != nil {
			return err
		}
	}
	var err error
	resolve := func(term values.Term) values.Term {
		if runtime, ok := term.(values.Runtime); ok {
			name := string(runtime)
			if constant, exists := program.Constants[name]; exists {
				return constant
			}
			if program.RuntimeTypes[name] == "" && err == nil {
				err = &UndeclaredRuntimeVariable{Name: name}
			}
		}
		return term
	}
	resolveAtom := func(atom values.Atom) {
		for i, term := range atom.Terms {
			atom.Terms[i] = resolve(term)
		}
	}
	for _, atom := range facts {
		resolveAtom(atom)
		if err != nil {
			return err
		}
		fact := values.Fact{Name: atom.Name}
		for _, term := range atom.Terms {
			ground, ok := term.(values.GroundTerm)
			if !ok {
				return fmt.Errorf("fact %q must be grounded", atom.Name)
			}
			fact.Terms = append(fact.Terms, ground)
		}
		program.Facts = append(program.Facts, fact)
	}
	var resolveBody func([]Goal)
	resolveBody = func(body []Goal) {
		for i := range body {
			goal := &body[i]
			for _, branch := range goal.alternatives {
				resolveBody(branch)
			}
			resolveAtom(goal.Atom)
			goal.Left, goal.Right = resolve(goal.Left), resolve(goal.Right)
		}
	}
	for _, rule := range program.Rules {
		resolveAtom(rule.Head)
		resolveBody(rule.Body)
	}
	return err
}
