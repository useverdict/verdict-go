package language

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"useverdict.dev/go/verdict/internal/values"
)

type parser struct {
	tokens         []token
	index          int
	rules          int
	lookups        []Goal
	attributeIndex int
	inBody         bool
	facts          []values.Atom
	err            error
}

var literalUnescaper = strings.NewReplacer(`\\`, `\`, `\"`, `"`)

// Parse captures program rules and inline relation declarations.
func Parse(text string) (Program, error) {
	tokens, err := lex(text)
	if err != nil {
		return Program{}, err
	}
	p := parser{tokens: tokens}
	var program Program
	p.header(&program)
	for p.peek() != "" && p.err == nil {
		switch {
		case p.peek() == "@where":
			p.fail("@where must follow @table and precede declare")
		case p.peek() == "@profile" || p.peek() == "@database":
			p.fail("%s must appear once before declarations", p.peek())
		case p.runtimeStatement("declare"):
			p.runtimeDeclaration(&program)
		case p.runtimeStatement("const"):
			p.constantDeclaration(&program)
		case p.runtimeStatement("let"):
			p.fail("let is only supported in scripts, tests, and query blocks")
		case p.peek() == "@table" || p.peek() == "@context" || p.peek() == "declare":
			p.declaration(&program)
		case p.peek() == "test":
			p.skipTest()
		default:
			p.rule(&program)
		}
	}
	if p.err != nil {
		return Program{}, p.err
	}
	if err := program.resolveRuntimeTerms(p.facts); err != nil {
		return Program{}, err
	}
	return program, nil
}

// ParseAtom reads one query or grounded fixture literal in program syntax.
func ParseAtom(text string) (values.Atom, error) {
	tokens, err := lex(text)
	if err != nil {
		return values.Atom{}, err
	}
	p := parser{tokens: tokens}
	atom := p.atom()
	p.take(";")
	if p.peek() != "" {
		p.fail("unexpected token %q", p.peek())
	}
	return atom, p.err
}

// header reads file-wide directives before the first declaration or rule.
func (p *parser) header(program *Program) {
	hasDatabase := false
	for p.err == nil && (p.peek() == "@database" || p.peek() == "@profile") {
		directive := p.next()
		p.require("(")
		switch directive {
		case "@database":
			if hasDatabase {
				p.fail("@database must appear once before declarations")
			}
			p.require(`"postgres"`)
			hasDatabase = true
		case "@profile":
			if program.Profile != "" {
				p.fail("@profile must appear once before declarations")
			}
			profile := p.quoted()
			if profile != "authorization" && profile != "general" {
				p.fail("unknown validation profile %q", profile)
			}
			program.Profile = profile
		}
		p.require(")")
		p.take(";")
	}
	if !hasDatabase {
		p.fail("expected @database before declarations")
	}
}

func (p *parser) declaration(program *Program) {
	var source Source
	mapped := p.take("@table")
	context := !mapped && p.take("@context")
	if mapped {
		p.require("(")
		source.Table = p.quoted()
		if schema, table, qualified := strings.Cut(source.Table, "."); qualified {
			if schema == "" || table == "" || strings.ContainsRune(table, '.') {
				p.fail("invalid qualified table name")
			}
			source.Schema, source.Table = schema, table
		}
		for p.take(",") {
			name := ""
			if strings.HasPrefix(p.peek(), `"`) {
				name = p.quoted()
			} else {
				name = p.name()
			}
			p.require(":")
			source.Columns = append(source.Columns, Column{Name: name, Physical: p.quoted()})
		}
		p.require(")")
		if p.take("@where") {
			p.require("(")
			source.Where = p.whereOr()
			p.require(")")
		}
	}
	p.require("declare")
	name := p.predicateName()
	p.require("(")
	var terms []SignatureTerm
	if p.peek() != ")" {
		for {
			terms = append(terms, p.declarationTerm())
			if !p.take(",") {
				break
			}
		}
	}
	p.require(")")
	p.require(";")
	program.Declarations = append(program.Declarations, Context{name, terms})
	if mapped {
		source.Predicate = name
		if len(source.Columns) != len(terms) {
			p.fail("mapping of %q has %d columns for %d terms", name, len(source.Columns), len(terms))
			return
		}
		for i, term := range terms {
			source.Columns[i].Tag = term.Tag
			source.Columns[i].Literal = term.Literal
		}
		program.Sources = append(program.Sources, source)
	}
	if context {
		program.Context = append(program.Context, Context{name, terms})
	}
}

func (p *parser) declarationTerm() SignatureTerm {
	text := p.peek()
	r, _ := utf8.DecodeRuneInString(text)
	colon := p.index+1 < len(p.tokens) && p.tokens[p.index+1].text == ":"
	identity := unicode.IsUpper(r)
	if strings.HasPrefix(text, `"`) || numeric(text) || text == "true" || text == "false" || identity && colon {
		if term, ok := p.term(false).(values.GroundTerm); ok {
			return SignatureTerm{Tag: term.Tag(), Literal: &term}
		}
		p.fail("expected a declaration literal")
		return SignatureTerm{}
	}
	if !identity && colon {
		p.index += 2
		return p.declarationTerm()
	}
	p.next()
	if identity {
		return SignatureTerm{Tag: Tag(text)}
	}
	switch text {
	case "int", "string", "boolean", "primitive":
		return SignatureTerm{Tag: Tag(text)}
	case "":
		p.fail("expected declaration type")
	}
	return SignatureTerm{Tag: "any"}
}

func (p *parser) rule(program *Program) {
	index := p.rules
	p.rules++
	if p.index+1 < len(p.tokens) && p.tokens[p.index+1].text == ":" {
		p.name()
		p.require(":")
	}
	head := p.atom()
	if !p.take("if") {
		p.facts = append(p.facts, head)
		p.take(";")
		return
	}
	p.inBody = true
	for _, body := range p.disjunction() {
		program.Rules = append(program.Rules, Rule{Index: index, Head: head, Body: body})
	}
	p.inBody = false
	p.take(";")
}

func (p *parser) disjunction() [][]Goal {
	var alternatives [][]Goal
	for {
		conjunction := [][]Goal{nil}
		for {
			var next [][]Goal
			if p.take("(") {
				next = p.disjunction()
				p.require(")")
			} else {
				p.lookups = nil
				goal := p.goal()
				if len(p.lookups) != 0 && goal.Negated {
					p.fail("attribute access under negation requires an explicit helper predicate")
				}
				next = [][]Goal{append(p.lookups, goal)}
			}
			var product [][]Goal
			for _, left := range conjunction {
				for _, right := range next {
					product = append(product, append(append([]Goal(nil), left...), right...))
				}
			}
			conjunction = product
			if !p.take("and") {
				break
			}
		}
		alternatives = append(alternatives, conjunction...)
		if !p.take("or") {
			return alternatives
		}
	}
}

func (p *parser) goal() Goal {
	negated := p.take("not")
	if p.index+1 < len(p.tokens) && p.tokens[p.index+1].text == "(" {
		return Goal{Atom: p.atom(), Negated: negated}
	}
	left := p.term(false)
	op := p.next()
	switch op {
	case "=", "==", "!=", "<", "<=", ">", ">=":
	default:
		p.fail("expected comparison, got %q", op)
	}
	right := p.term(false)
	for _, operand := range []values.Term{left, right} {
		if variable, ok := operand.(values.Variable); ok && variable.Type != "" {
			p.fail("qualified variables are only supported in predicate arguments")
		}
	}
	return Goal{Negated: negated, Comparison: op, Left: left, Right: right}
}

func (p *parser) atom() values.Atom {
	atom := values.Atom{Name: p.predicateName()}
	p.require("(")
	if p.peek() != ")" {
		for {
			atom.Terms = append(atom.Terms, p.term(true))
			if !p.take(",") {
				break
			}
		}
	}
	p.require(")")
	return atom
}

func (p *parser) term(allowWildcard bool) values.Term {
	text := p.next()
	switch {
	case strings.HasPrefix(text, `"`):
		return values.String(literalUnescaper.Replace(text[1 : len(text)-1]))
	case strings.HasPrefix(text, "$"):
		return values.Runtime(text[1:])
	case text == "true", text == "false":
		return values.Bool(text == "true")
	case numeric(text):
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			p.fail("invalid integer %q", text)
		}
		return values.Int(n)
	case text == "":
		p.fail("expected term")
	case text == "_":
		if !allowWildcard || p.peek() == "." {
			p.fail("wildcards require a predicate argument")
		}
		variable := values.Variable{Name: fmt.Sprintf("#%d", p.index)}
		if p.take(":") {
			variable.Type = p.name()
			r, _ := utf8.DecodeRuneInString(variable.Type)
			if !unicode.IsUpper(r) && variable.Type != "int" && variable.Type != "string" && variable.Type != "boolean" {
				p.fail("expected an identity or primitive qualifier, got %q", variable.Type)
			}
		}
		return variable
	case p.take(":"):
		r, _ := utf8.DecodeRuneInString(text)
		if !unicode.IsUpper(r) {
			return values.Variable{Name: text, Type: p.name()}
		}
		id := p.next()
		if strings.HasPrefix(id, `"`) {
			id = literalUnescaper.Replace(id[1 : len(id)-1])
		}
		if id == "" {
			p.fail("expected identity id")
		}
		return values.Identity(text, id)
	case p.take("."):
		if !p.inBody {
			p.fail("attribute access is available only in rule bodies")
		}
		property := p.name()
		p.attributeIndex++
		value := values.Variable{Name: fmt.Sprintf("#attribute%d", p.attributeIndex)}
		p.lookups = append(p.lookups, Goal{Atom: values.Atom{Name: "has_attribute", Terms: []values.Term{
			values.Variable{Name: text}, values.String(property), value,
		}}})
		return value
	default:
		return values.Variable{Name: text}
	}
	return values.GroundTerm{}
}

func (p *parser) skipTest() {
	p.require("test")
	p.quoted()
	p.require("{")
	for depth := 1; depth > 0 && p.err == nil; {
		switch p.next() {
		case "{":
			depth++
		case "}":
			depth--
		case "@profile":
			p.fail("@profile must appear once before declarations")
		case "":
			p.fail("unterminated test block")
		}
	}
}
func numeric(text string) bool {
	text = strings.TrimPrefix(text, "-")
	return text != "" && text[0] >= '0' && text[0] <= '9'
}

func (p *parser) predicateName() string {
	name := p.name()
	if strings.HasPrefix(name, "_") {
		p.fail("predicate names cannot begin with an underscore")
	}
	return name
}

func (p *parser) name() string {
	text := p.next()
	r, _ := utf8.DecodeRuneInString(text)
	if !unicode.IsLetter(r) && r != '_' {
		p.fail("expected name, got %q", text)
	}
	return text
}

func (p *parser) decodeString(text string) string {
	var value string
	if !strings.HasPrefix(text, `"`) || json.Unmarshal([]byte(text), &value) != nil {
		p.fail("invalid string %q", text)
	}
	return value
}

func (p *parser) quoted() string { return p.decodeString(p.next()) }

func (p *parser) peek() string {
	if p.index >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.index].text
}

func (p *parser) next() string {
	text := p.peek()
	if text != "" {
		p.index++
	}
	return text
}

func (p *parser) take(text string) bool {
	if p.peek() != text {
		return false
	}
	p.index++
	return true
}

func (p *parser) require(text string) {
	if !p.take(text) {
		p.fail("expected %q, got %q", text, p.peek())
	}
}

func (p *parser) fail(format string, args ...any) {
	if p.err != nil {
		return
	}
	if p.index < len(p.tokens) {
		p.err = fmt.Errorf("byte %d: %s", p.tokens[p.index].at, fmt.Sprintf(format, args...))
	} else {
		p.err = fmt.Errorf("end of program: %s", fmt.Sprintf(format, args...))
	}
}
