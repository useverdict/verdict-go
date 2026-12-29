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
	captureDocs    bool
	facts          []values.Atom
	err            error
}

var literalUnescaper = strings.NewReplacer(`\\`, `\`, `\"`, `"`)

// Parse captures program rules and inline relation declarations.
func Parse(text string) (Program, error) {
	return parse(text, false)
}

// ParseWithRuleDocs captures source descriptions for generated SQL.
func ParseWithRuleDocs(text string) (Program, error) {
	return parse(text, true)
}

func parse(text string, captureDocs bool) (Program, error) {
	tokens, err := lex(text, captureDocs)
	if err != nil {
		return Program{}, err
	}
	p := parser{tokens: tokens, captureDocs: captureDocs}
	var program Program
	for p.peek() != "" && p.err == nil {
		switch {
		case p.peek() == "@where":
			p.fail("@where must follow @table and precede declare")
		case p.take("@database"):
			if program.Database != "" {
				p.fail("@database must appear only once")
			}
			p.require("(")
			program.Database = p.quoted()
			if program.Database != "postgres" && program.Database != "sqlite" {
				p.fail("unknown database %q", program.Database)
			}
			p.require(")")
			p.take(";")
		case p.take("@profile"):
			if program.Profile != "" {
				p.fail("@profile must appear only once")
			}
			p.require("(")
			profile := p.quoted()
			if profile != "authorization" && profile != "general" {
				p.fail("unknown validation profile %q", profile)
			}
			program.Profile = profile
			p.require(")")
			p.take(";")
		case p.runtimeStatement("declare"):
			p.runtimeDeclaration(&program)
		case p.runtimeStatement("const"):
			p.constantDeclaration(&program)
		case p.runtimeStatement("let"):
			p.fail("let is only supported in scripts, tests, and query blocks")
		case p.peek() == "@table" || p.peek() == "@context" || p.peek() == "declare":
			p.declaration(&program)
		case p.peek() == "test":
			p.skipBlock("test")
		case p.peek() == "invariant" && p.isInvariantBlock():
			p.skipBlock("invariant")
		case p.peek() == "assume" && p.isAssumption():
			p.skipAssume()
		default:
			p.rule(&program)
		}
	}
	if p.err == nil && program.Database == "" {
		p.fail("expected @database at root scope")
	}
	if p.err != nil {
		return Program{}, p.err
	}
	if err := program.resolveRuntimeTerms(p.facts); err != nil {
		return Program{}, err
	}
	return normalize(program), nil
}

// ParseAtom reads one query or grounded fixture literal in program syntax.
func ParseAtom(text string) (values.Atom, error) {
	tokens, err := lex(text, false)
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

func (p *parser) declaration(program *Program) {
	doc := p.tokens[p.index].doc
	var source Source
	var annotation string
	mapped := p.take("@table")
	context := !mapped && p.take("@context")
	if mapped {
		p.require("(")
		source.Table = p.quoted()
		annotation = "@table(" + strconv.Quote(source.Table) + ")"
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

		primaryKey, filtered := false, false
		for p.peek() == "@where" || p.peek() == "@primary_key" {
			if p.take("@primary_key") {
				if primaryKey {
					p.fail("duplicate @primary_key")
					return
				}
				primaryKey = true
				p.require("(")
				source.PrimaryKey = p.quoted()
				p.require(")")
				found := false
				for _, column := range source.Columns {
					found = found || column.Name == source.PrimaryKey
				}
				if !found || source.PrimaryKey == "" {
					p.fail("@primary_key must name a column declared in @table")
					return
				}
			} else {
				p.require("@where")
				if filtered {
					p.fail("duplicate @where")
					return
				}
				filtered = true
				p.require("(")
				source.Where = p.whereOr()
				p.require(")")
			}
		}
	}
	p.require("declare")
	name := p.predicateName()
	p.require("(")
	var terms []SignatureTerm
	var signature []string
	if p.peek() != ")" {
		for {
			start := p.index
			terms = append(terms, p.declarationTerm())
			if p.captureDocs {
				tokens := p.tokens[start:p.index]
				var term strings.Builder
				for i, tok := range tokens {
					term.WriteString(tok.text)
					if i == 1 && tok.text == ":" {
						initial, _ := utf8.DecodeRuneInString(tokens[0].text)
						if !unicode.IsUpper(initial) {
							term.WriteByte(' ')
						}
					}
				}
				signature = append(signature, term.String())
			}
			if !p.take(",") {
				break
			}
		}
	}
	p.require(")")
	p.require(";")
	p.checkArity(name, len(terms))
	declaration := Context{Predicate: name, Terms: terms}
	program.Declarations = append(program.Declarations, declaration)
	if context {
		annotation = "@context"
	}
	if p.captureDocs && annotation != "" {
		declaration.Provenance = &DeclarationProvenance{Doc: doc, Signature: name + "(" + strings.Join(signature, ", ") + ")", Source: annotation}
	}
	if mapped {
		source.Predicate = name
		source.Provenance = declaration.Provenance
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
		program.Context = append(program.Context, declaration)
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
	doc := p.tokens[p.index].doc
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
	rule := Rule{Index: index, Head: head, Body: []Goal{{alternatives: p.disjunction()}}}
	if p.captureDocs {
		rule.Provenance = &RuleProvenance{Doc: doc, head: head.Name}
	}
	program.Rules = append(program.Rules, rule)
	p.inBody = false
	p.take(";")
}

func (p *parser) disjunction() [][]Goal {
	var alternatives [][]Goal
	for {
		var conjunction []Goal
		for {
			if p.take("(") {
				conjunction = append(conjunction, Goal{alternatives: p.disjunction()})
				p.require(")")
			} else {
				p.lookups = nil
				goal := p.goal()
				if len(p.lookups) != 0 && goal.Negated {
					p.fail("attribute access under negation requires an explicit helper predicate")
				}
				conjunction = append(conjunction, p.lookups...)
				conjunction = append(conjunction, goal)
			}
			if !p.take("and") {
				break
			}
		}
		alternatives = append(alternatives, conjunction)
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
	case "=", "!=", "<", "<=", ">", ">=":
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
	p.checkArity(atom.Name, len(atom.Terms))
	return atom
}

func (p *parser) checkArity(name string, arity int) {
	if p.err == nil {
		p.err = ValidateArity(name, arity)
	}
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

// skipBlock skips a test or invariant block without interpreting its body.
func (p *parser) skipBlock(kind string) {
	p.require(kind)
	p.quoted()
	p.require("{")
	for depth := 1; depth > 0 && p.err == nil; {
		switch text := p.next(); text {
		case "{":
			depth++
		case "}":
			depth--
		case "@database", "@profile":
			p.fail("%s is only allowed at root scope", text)
		case "":
			p.fail("unterminated %s block", kind)
		}
	}
}

// isInvariantBlock reports whether the invariant token at the cursor opens an
// invariant block rather than naming a predicate or labeled rule.
func (p *parser) isInvariantBlock() bool {
	return p.index+1 < len(p.tokens) && strings.HasPrefix(p.tokens[p.index+1].text, `"`)
}

// isAssumption reports whether the assume token at the cursor opens a skipped
// assumption statement rather than a labeled rule or predicate clause named
// assume. When assume is followed by "(", a valid trial assume(...) atom
// counts as a clause head unless the next token continues an assumption
// formula or comparison, so semicolon-optional facts such as
// `assume(User:alice)` are clauses while parenthesized assumptions such as
// `assume (a = b) if pair(a, b);` are skipped. The trial atom parse leaves
// no side effects: the parser cursor and error state are restored.
func (p *parser) isAssumption() bool {
	if p.index+1 >= len(p.tokens) {
		return true
	}
	switch p.tokens[p.index+1].text {
	case ":":
		return false
	case "(":
		index, err, lookups, attributes := p.index, p.err, p.lookups, p.attributeIndex
		p.atom()
		head := p.err == nil && !assumptionContinuation(p.peek())
		p.index, p.err, p.lookups, p.attributeIndex = index, err, lookups, attributes
		return !head
	}
	return true
}

// assumptionContinuation reports whether the token following a trial
// assume(...) atom continues an assumption formula or comparison, so the atom
// names a skipped statement instead of a clause head.
func assumptionContinuation(text string) bool {
	switch text {
	case "and", "or", "=", "==", "!=", "<", "<=", ">", ">=":
		return true
	}
	return false
}

// skipAssume skips a top-level assume statement without interpreting it.
func (p *parser) skipAssume() {
	p.require("assume")
	for p.err == nil {
		switch text := p.next(); text {
		case ";":
			return
		case "@database", "@profile":
			p.fail("%s is only allowed at root scope", text)
		case "":
			p.fail("unterminated assume statement")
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
