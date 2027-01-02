package language

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"useverdict.dev/go/verdict/internal/values"
)

type formulaKind int

const (
	ruleFormula formulaKind = iota
	invariantFormula
	discardedFormula
)

type parser struct {
	labels         map[string]bool
	assumptions    int
	formula        formulaKind
	tokens         []token
	index          int
	rules          int
	lookups        []Goal
	attributeIndex int
	inBody         bool
	captureDocs    bool
	facts          []values.Atom
	scopes         [][]StatementTag
	mappingTerms   []Context
	bare           []Context
	err            error
}

// Parse captures program rules and inline relation declarations.
func Parse(text string) (Program, error) {
	return ParseMapped(text, "")
}

// ParseMapped uses the caller's profile when the policy omits @profile.
func ParseMapped(text, defaultProfile string) (Program, error) {
	return parse(text, false, ParseOptions{HostMode: "mapped", defaultProfile: defaultProfile})
}

// ParseWithRuleDocs captures source descriptions for generated SQL.
func ParseWithRuleDocs(text string) (Program, error) {
	return parse(text, true, ParseOptions{HostMode: "mapped"})
}

// ParseOptions selects the host's policy validation rules.
type ParseOptions struct {
	defaultProfile            string
	HostMode, Profile         string
	IgnoreDatabaseDirectives  bool `json:"ignoreDatabaseDirectives"`
	SynthesizeUndeclaredFacts bool
}

// ParseWithOptions validates a policy for a specific host.
func ParseWithOptions(text string, options ParseOptions) (Program, error) {
	program, err := parse(text, false, options)
	if err != nil {
		return Program{}, err
	}
	if err := validateProgram(&program, options); err != nil {
		return Program{}, err
	}
	return program, nil
}

func parse(text string, captureDocs bool, options ParseOptions) (Program, error) {
	tokens, err := lex(text, captureDocs)
	if err != nil {
		return Program{}, err
	}
	p := parser{tokens: tokens, captureDocs: captureDocs, labels: map[string]bool{}}
	var program Program
	for p.peek() != "" && p.err == nil {
		doc := p.tokens[p.index].doc
		label := p.statementLabel()
		if label != "" && (strings.HasPrefix(p.peek(), "@") || p.peek() == "}") {
			p.fail("label must follow annotations")
			break
		}
		if p.err != nil || p.peek() == "" {
			p.fail("expected statement")
			break
		}
		switch {
		case p.take("@data_invariant"):
			if len(p.scopes) > 0 {
				p.fail("invariant inside tag block")
				break
			}
			p.assumptions++
			p.dataInvariant(&program)
		case p.take("@tag"):
			p.require("(")
			var tags []StatementTag
			for {
				tags = append(tags, p.statementTag())
				if !p.take(",") {
					break
				}
			}
			p.require(")")
			p.require("{")
			p.scopes = append(p.scopes, tags)
		case p.take("}"):
			if len(p.scopes) == 0 {
				p.fail("unexpected }")
				break
			}
			p.scopes = p.scopes[:len(p.scopes)-1]
			p.take(";")
		case len(p.scopes) > 0 && (p.peek() == "@database" || p.peek() == "@profile" || p.peek() == "test" || p.peek() == "verify") && !p.clauseName():
			p.fail("%s is only allowed at root scope", p.peek())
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
		case !p.clauseName() && (p.peek() == "commit" || p.peek() == "delete" || p.peek() == "query" || p.peek() == "assert"):
			p.fail("script statement %s is not allowed in a policy", p.peek())
		case p.peek() == "let" && !p.clauseName():
			p.fail("let is only supported in scripts, tests, and query blocks")
		case p.peek() == "@table" || p.peek() == "@context" || p.peek() == "declare" && !p.clauseName():
			p.declaration(&program)
		case p.peek() == "test" && !p.clauseName():
			p.skipBlock(p.peek())
		case p.peek() == "verify" && !p.clauseName():
			p.skipBlock("verify")
		case p.peek() == "assume" && p.isAssumption():
			if len(p.scopes) > 0 {
				p.fail("assumption inside tag block")
				break
			}

			p.assumptions++
			p.skipAssume()
		default:
			p.rule(&program, doc)
		}
	}
	if len(p.scopes) > 0 {
		p.fail("unclosed tag block")
	}
	if p.err != nil {
		return Program{}, p.err
	}
	if err := p.validateHost(&program, options); err != nil {
		return Program{}, err
	}
	if err := program.resolveRuntimeTerms(p.facts); err != nil {
		return Program{}, err
	}
	if program.Profile == "" {
		program.Profile = options.defaultProfile
	}
	if err := program.validateInvariants(); err != nil {
		return Program{}, err
	}
	return normalize(program), nil
}

// validateHost applies physical mapping requirements after all scopes are parsed.
func (p *parser) validateHost(program *Program, options ParseOptions) error {
	if options.Profile != "" && program.Profile != "" && program.Profile != options.Profile {
		return fmt.Errorf("profile mismatch")
	}
	if program.Profile == "" {
		program.Profile = options.Profile
	}
	switch options.HostMode {
	case "", "test":
	case "managed":
		if !options.IgnoreDatabaseDirectives && (program.Database != "" || len(program.Sources) > 0) {
			return fmt.Errorf("managed mode requires ignoreDatabaseDirectives for physical mappings")
		}
	case "mapped":
		if program.Database == "" {
			p.fail("expected @database at root scope")
		}
	default:
		return fmt.Errorf("unknown host mode %q", options.HostMode)
	}
	if options.HostMode == "test" || options.HostMode == "managed" {
		program.Sources = nil
	} else {
		for i, src := range program.Sources {
			terms := p.mappingTerms[i].Terms
			if len(src.Columns) != len(terms) {
				return fmt.Errorf("mapping of %q has %d columns for %d terms", src.Predicate, len(src.Columns), len(terms))
			}
			if src.PrimaryKey != "" && !slices.ContainsFunc(src.Columns, func(c Column) bool { return c.Name == src.PrimaryKey }) {
				return fmt.Errorf("@primary_key must name a column declared in @table")
			}
			for j, term := range terms {
				src.Columns[j].Tag = term.Tag
				src.Columns[j].Literal = term.Literal
			}
		}
	}
	if options.HostMode == "mapped" {
		for _, decl := range p.bare {
			if !covered(*program, decl) {
				p.fail("unmapped-fact: declaration %s/%d has no table mapping or context source", decl.Predicate, len(decl.Terms))
			}
		}
	}
	if p.err != nil {
		return p.err
	}
	return nil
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
		if source.Table == "" {
			p.fail("empty table name")
		}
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
				if source.PrimaryKey == "" {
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
	if mapped || context {
		p.statementLabel()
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
	p.take(";")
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
		p.mappingTerms = append(p.mappingTerms, declaration)
		program.Sources = append(program.Sources, source)
	}
	if !context && !mapped {
		p.bare = append(p.bare, declaration)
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
		if !identifier(text) && text != "_" {
			p.fail("invalid declaration name %q", text)
		}
		p.index += 2
		return p.declarationTerm()
	}
	p.next()
	if identity {
		p.checkRuntimeIdentityType(text)
		return SignatureTerm{Tag: Tag(text)}
	}
	switch text {
	case "integer", "number", "bool":
		p.fail("reserved-type-name: %q", text)
	case "int", "string", "boolean", "primitive", "timestamptz":
		return SignatureTerm{Tag: Tag(text)}
	case "", "if", "and", "or", "not":
		p.fail("expected declaration type")
	}
	return SignatureTerm{Tag: "any"}
}

func (p *parser) rule(program *Program, doc string) {
	index := p.rules
	p.rules++
	head := p.atom()
	if p.peek() == "?" {
		p.fail("query is not allowed in a policy")
	}
	if !p.take("if") {
		program.FactTags = append(program.FactTags, p.statementTags())
		p.facts = append(p.facts, head)
		p.take(";")
		return
	}
	p.inBody = true
	rule := Rule{Index: index, Head: head, Body: []Goal{{alternatives: p.disjunction(0)}}}
	rule.Tags = p.statementTags()
	if p.captureDocs {
		rule.Provenance = &RuleProvenance{Doc: doc, head: head.Name}
	}
	program.Rules = append(program.Rules, rule)
	p.inBody = false
	p.take(";")
}

func (p *parser) disjunction(depth int) [][]Goal {
	if depth > 64 {
		p.fail("excess nesting")
		return nil
	}
	var alternatives [][]Goal
	for {
		var conjunction []Goal
		for {
			negated := p.negation()
			if p.take("(") {
				if negated && p.formula != discardedFormula {
					p.fail("negated compound")
				}
				conjunction = append(conjunction, Goal{alternatives: p.disjunction(depth + 1)})
				p.require(")")
			} else {
				p.lookups = nil
				goal := p.goal(negated)
				if p.formula == ruleFormula && len(p.lookups) != 0 && goal.Negated {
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

func (p *parser) negation() bool {
	negated := false
	for p.take("not") {
		negated = !negated
	}
	return negated
}

func (p *parser) goal(negated bool) Goal {
	if p.index+1 < len(p.tokens) && p.tokens[p.index+1].text == "(" {
		atom := p.atom()
		switch atom.Name {
		case "eq", "neq", "lt", "lte", "gt", "gte":
			if len(atom.Terms) != 2 || negated && p.formula != discardedFormula {
				p.fail("invalid comparison")
				return Goal{}
			}
			op := map[string]string{"eq": "=", "neq": "!=", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}[atom.Name]
			return Goal{Comparison: op, Left: atom.Terms[0], Right: atom.Terms[1]}
		}
		return Goal{Atom: atom, Negated: negated}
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
		if variable, ok := operand.(values.Variable); p.formula == ruleFormula && ok && variable.Type != "" {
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
		return values.String(p.decodeString(text))
	case strings.HasPrefix(text, "$"):
		if !identifier(text[1:]) {
			p.fail("invalid global %q", text)
		}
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
			variable.Type = p.qualifier()
			r, _ := utf8.DecodeRuneInString(variable.Type)
			if !unicode.IsUpper(r) && variable.Type != "int" && variable.Type != "string" && variable.Type != "boolean" && variable.Type != "timestamptz" {
				p.fail("expected an identity or primitive qualifier, got %q", variable.Type)
			}
		}
		return variable
	case !identifier(text) && !strings.HasPrefix(text, "_") && !unicode.IsUpper(rune(text[0])) || text == "integer" || text == "number" || text == "bool":
		p.fail("invalid term %q", text)
	case p.take(":"):
		r, _ := utf8.DecodeRuneInString(text)
		if !unicode.IsUpper(r) {
			variable := values.Variable{Name: text, Type: p.qualifier()}
			if p.formula != ruleFormula && p.take(".") {
				return p.attribute(variable)
			}
			return variable
		}
		p.checkRuntimeIdentityType(text)
		id := p.next()
		if strings.HasPrefix(id, `"`) {
			return values.Identity(text, p.decodeString(id))
		}
		if id == "" || id == "-" || !nameByte(id[0]) && id[0] != '-' {
			p.fail("expected identity id")
		}
		return values.Identity(text, id)
	case p.take("."):
		return p.attribute(values.Variable{Name: text})
	default:
		if !identifier(text) && !strings.HasPrefix(text, "_") {
			p.fail("invalid variable %q", text)
		}
		return values.Variable{Name: text}
	}
	return values.GroundTerm{}
}

// attribute lowers a property access into a fresh lookup in the current branch.
func (p *parser) attribute(base values.Variable) values.Term {
	if !p.inBody || !identifier(base.Name) {
		p.fail("attribute access is available only in rule bodies")
	}
	property := p.name()
	if !identifier(property) {
		p.fail("invalid attribute")
	}
	p.attributeIndex++
	value := values.Variable{Name: fmt.Sprintf("#attribute%d", p.attributeIndex)}
	p.lookups = append(p.lookups, Goal{Atom: values.Atom{Name: "has_attribute", Terms: []values.Term{base, values.String(property), value}}})
	return value
}

// statementLabel reserves labels across the entire file, including nested tag blocks.
func (p *parser) statementLabel() string {
	if p.index+1 >= len(p.tokens) || p.tokens[p.index+1].text != ":" {
		return ""
	}
	label := p.next()
	if !identifier(label) || p.labels[label] {
		p.fail("invalid or duplicate label %q", label)
	}
	p.labels[label] = true
	p.require(":")
	return label
}

// skipBlock skips a test or verify block without interpreting its body.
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

// isAssumption distinguishes a grouped formula from a predicate named assume.
func (p *parser) isAssumption() bool {
	if p.index+1 >= len(p.tokens) || p.tokens[p.index+1].text != "(" {
		return true
	}
	for i, tok := range p.tokens[p.index+2:] {
		switch tok.text {
		case ")":
			next := p.index + 3 + i
			return next < len(p.tokens) && isComparison(p.tokens[next].text)
		case ",", ";":
			return false
		case "(", "not", "and", "or", "=", "!=", "<", ">", "<=", ">=":
			return true
		}
	}
	return false
}

// skipAssume parses discarded formulas without distributing their alternatives.
func (p *parser) skipAssume() {
	p.require("assume")
	p.inBody = true
	p.formula = discardedFormula
	if p.peek() == "(" && p.index+3 < len(p.tokens) && p.tokens[p.index+2].text == ")" && isComparison(p.tokens[p.index+3].text) {
		p.require("(")
		p.term(false)
		p.require(")")
		p.next()
		p.term(false)
	} else {
		p.disjunction(0)
	}
	if p.take("if") {
		p.disjunction(0)
	}
	p.inBody, p.formula = false, ruleFormula
	if !p.take(";") && p.peek() == "" {
		p.fail("unterminated assume statement")
	}
}

func isComparison(op string) bool {
	return slices.Contains([]string{"=", "!=", "<", "<=", ">", ">="}, op)
}

func numeric(text string) bool {
	text = strings.TrimPrefix(text, "-")
	return text != "" && text[0] >= '0' && text[0] <= '9'
}

func (p *parser) predicateName() string {
	name := p.name()
	if !identifier(name) {
		p.fail("invalid predicate name %q", name)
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

func identifier(s string) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	switch s {
	case "if", "and", "or", "not", "true", "false":
		return false
	}
	for i := 1; i < len(s); i++ {
		if !nameByte(s[i]) {
			return false
		}
	}
	return true
}

func (p *parser) clauseName() bool {
	return p.index+1 < len(p.tokens) && (p.tokens[p.index+1].text == "(" || p.tokens[p.index+1].text == ":")
}

func (p *parser) qualifier() string {
	typ := p.name()
	switch typ {
	case "int", "string", "boolean", "timestamptz":
	default:
		if typ == "" || typ[0] < 'A' || typ[0] > 'Z' {
			p.fail("invalid qualifier %q", typ)
		}
		p.checkRuntimeIdentityType(typ)
	}
	return typ
}
