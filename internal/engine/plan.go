// Package engine owns program validation, dependency planning, and authorization composition.
package engine

import (
	"fmt"
	"slices"
	"strconv"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// Error reports an invalid or unsupported program or request.
type Error struct {
	Category string
	Code     string
	Message  string
}

func (e *Error) Error() string { return e.Message }

// Invalid creates an error for a program or request outside the compiler contract.
func Invalid(code, format string, args ...any) error {
	return &Error{Category: "invalid-input", Code: code, Message: fmt.Sprintf(format, args...)}
}

// Relation identifies a predicate and arity. Overloads with different arities
// have separate definitions and dependency edges. A variant identifies a
// specialized definition within a single query plan.
type Relation struct {
	Name    string
	Arity   int
	variant int
}

// Of identifies the relation referenced by an atom.
func Of(atom values.Atom) Relation { return Relation{Name: atom.Name, Arity: len(atom.Terms)} }

// Definition gathers all producers for a relation in program order.
type Definition struct {
	Relation
	Sources   []language.Source
	Rules     []language.Rule
	Clauses   []Clause
	Facts     []values.Fact
	Context   []language.Context
	Recursive bool
}

// Plan retains immutable, dependency-ordered definitions for one captured program.
type Plan struct {
	runtimeTypes    map[string]string
	programLiterals map[values.GroundTerm]bool
	authorization   bool
	constants       map[values.GroundTerm]struct{}
	definitions     map[Relation]*Definition
	order           []*Definition
	types           map[Relation][]tagSet
	reachable       *Cache[[]*Definition]
}

// IsPolicyConstant reports whether a ground value belongs to the policy's declared constants.
func (p *Plan) IsPolicyConstant(value values.GroundTerm) bool {
	_, exists := p.constants[value]
	return exists
}

// Sources returns the table mappings captured by the plan.
func (p *Plan) Sources() []language.Source {
	var sources []language.Source
	for _, definition := range p.order {
		sources = append(sources, definition.Sources...)
	}
	return sources
}

// Build validates a parsed program and composes the authorization profile.
func Build(program language.Program, authorization bool, cacheEntries int) (*Plan, error) {
	plan := &Plan{
		authorization:   authorization,
		runtimeTypes:    program.RuntimeTypes,
		programLiterals: programLiterals(program),
		definitions:     make(map[Relation]*Definition),
		reachable:       NewCache[[]*Definition](cacheEntries, 0),
	}
	if len(program.Constants) != 0 {
		plan.constants = make(map[values.GroundTerm]struct{}, len(program.Constants))
		for _, value := range program.Constants {
			plan.constants[value] = struct{}{}
		}
	}
	var declared []*Definition
	declare := func(id Relation) *Definition {
		if definition := plan.definitions[id]; definition != nil {
			return definition
		}
		definition := &Definition{Relation: id}
		plan.definitions[id] = definition
		declared = append(declared, definition)
		return definition
	}
	for _, source := range program.Sources {
		if err := ValidateSource(source); err != nil {
			return nil, err
		}
		definition := declare(Relation{Name: source.Predicate, Arity: len(source.Columns)})
		definition.Sources = append(definition.Sources, source)
	}
	for _, context := range program.Context {
		definition := declare(Relation{Name: context.Predicate, Arity: len(context.Terms)})
		definition.Context = append(definition.Context, context)
	}
	for _, rule := range program.Rules {
		if authorization {
			for _, goal := range rule.Body {
				switch goal.Atom.Name {
				case "authorize", "allow", "deny":
					return nil, Invalid("reserved-predicate", "%s cannot be used in an authorization rule body", goal.Atom.Name)
				}
			}
		}
		definition := declare(Of(rule.Head))
		definition.Rules = append(definition.Rules, rule)
	}
	for _, fact := range program.Facts {
		if err := validateFact(fact); err != nil {
			return nil, err
		}
		definition := declare(Relation{Name: fact.Name, Arity: len(fact.Terms)})
		definition.Facts = append(definition.Facts, fact)
	}
	for _, declaration := range program.Declarations {
		id := Relation{Name: declaration.Predicate, Arity: len(declaration.Terms)}
		definition := plan.definitions[id]
		if definition == nil || !coveredDeclaration(definition, declaration) {
			return nil, Invalid("unmapped-fact", "declaration %s/%d has no table mapping or context source", id.Name, id.Arity)
		}
	}
	for _, definition := range declared {
		for _, rule := range definition.Rules {
			for _, goal := range rule.Body {
				if goal.Comparison == "" && plan.definitions[Of(goal.Atom)] == nil {
					return nil, Invalid("undefined-predicate", "undefined predicate %s/%d", goal.Atom.Name, len(goal.Atom.Terms))
				}
			}
		}
	}
	if authorization {
		for _, definition := range declared {
			if definition.Name == "authorize" {
				return nil, Invalid("reserved-predicate", "authorize is reserved by the authorization profile")
			}
			if (definition.Name == "allow" || definition.Name == "deny") && definition.Arity != 3 {
				return nil, Invalid("invalid-authorization-rule", "%s requires actor, action, and resource", definition.Name)
			}
		}
		terms := []values.Term{values.Variable{Name: "actor"}, values.Variable{Name: "action"}, values.Variable{Name: "resource"}}
		head := values.Atom{Name: "authorize", Terms: terms}
		declare(Relation{Name: "allow", Arity: 3})
		declare(Relation{Name: "deny", Arity: 3})
		declare(Of(head)).Rules = []language.Rule{{Index: -1, Head: head, Body: []language.Goal{
			{Atom: values.Atom{Name: "allow", Terms: terms}},
			{Atom: values.Atom{Name: "deny", Terms: terms}, Negated: true},
		}}}
	}

	for _, definition := range declared {
		for _, rule := range definition.Rules {
			clause, err := LowerClause(rule)
			if err != nil {
				return nil, err
			}
			definition.Clauses = append(definition.Clauses, clause)
		}
	}
	state := make(map[Relation]uint8)
	for _, definition := range declared {
		if err := plan.visit(definition, state); err != nil {
			return nil, err
		}
	}
	plan.inferTypes()
	return plan, nil
}

// Reachable returns only definitions required by the requested relation.
func (p *Plan) Reachable(root Relation) []*Definition {
	key := root.Name + "/" + strconv.Itoa(root.Arity)
	if ordered, found := p.reachable.Get(key); found {
		return ordered
	}
	seen := make(map[Relation]bool)
	var selectDependencies func(Relation)
	selectDependencies = func(id Relation) {
		if seen[id] {
			return
		}
		seen[id] = true
		if definition := p.definitions[id]; definition != nil {
			for _, rule := range definition.Rules {
				for _, goal := range rule.Body {
					if goal.Comparison == "" {
						selectDependencies(Of(goal.Atom))
					}
				}
			}
		}
	}
	selectDependencies(root)
	var ordered []*Definition
	for _, definition := range p.order {
		if seen[definition.Relation] {
			ordered = append(ordered, definition)
		}
	}
	p.reachable.Put(key, ordered, 0)
	return ordered
}

// MappedNames returns unqualified table names that SQL CTEs must not shadow.
func (p *Plan) MappedNames() map[string]bool {
	names := make(map[string]bool)
	for _, definition := range p.order {
		for _, source := range definition.Sources {
			if source.Schema == "" {
				names[source.Table] = true
			}
		}
	}
	return names
}

// ValidateContext verifies that per-call facts use declared signatures.
func (p *Plan) ValidateContext(facts []values.Fact, authorization bool) error {
	for _, fact := range facts {
		if authorization && fact.Name == "authorize" {
			return Invalid("reserved-predicate", "authorize is reserved by the authorization profile")
		}
		if err := validateFact(fact); err != nil {
			return err
		}
		definition := p.definitions[Relation{Name: fact.Name, Arity: len(fact.Terms)}]
		if definition == nil || !matchesContext(definition.Context, fact) {
			return Invalid("invalid-context-fact", "undeclared context signature for %s/%d", fact.Name, len(fact.Terms))
		}
	}
	return nil
}

// ValidateSource checks identifier and physical storage restrictions.
func ValidateSource(source language.Source) error {
	names := []string{source.Predicate, source.Table}
	if source.Schema != "" {
		names = append(names, source.Schema)
	}
	if len(source.Columns) == 0 {
		return Invalid("invalid-source", "%s requires at least one mapped column", source.Predicate)
	}
	for _, column := range source.Columns {
		names = append(names, column.Name)
		placeholder, err := values.Decode(column.Tag, sample(column.Tag))
		if err != nil {
			return Invalid("invalid-source", "%s has invalid term type %q", column.Name, column.Tag)
		}
		physical := language.PhysicalType(column.Physical)
		switch placeholder.Kind() {
		case "identity", "string":
			if physical != "text" && physical != "uuid" {
				return Invalid("invalid-source", "%s requires text, varchar, or uuid", column.Name)
			}
		case "integer":
			if physical != "integer" && physical != "bigint" {
				return Invalid("invalid-source", "%s requires integer or bigint", column.Name)
			}
		case "boolean":
			if physical != "boolean" {
				return Invalid("invalid-source", "%s requires boolean", column.Name)
			}
		}
		if column.Literal != nil {
			if column.Literal.Tag() != column.Tag {
				return Invalid("invalid-source", "%s has a literal of the wrong type", column.Name)
			}
			if err := column.Literal.Validate(); err != nil {
				return Invalid("invalid-source", "%s: %v", column.Name, err)
			}
		}
	}
	for _, name := range names {
		if err := values.Identifier(name); err != nil {
			return Invalid("invalid-source", "%v", err)
		}
	}
	return ValidateWhere(source.Where)
}

// ValidateWhere checks the structure and operands of a resolved row filter.
func ValidateWhere(expr *language.WhereExpr) error {
	if expr == nil {
		return nil
	}
	switch expr.Kind {
	case "and", "or":
		if expr.Left == nil || expr.Right == nil || expr.Column != "" || expr.Op != "" ||
			expr.Null || expr.Literal != nil || expr.Runtime != "" {
			return Invalid("invalid-source", "invalid %s row filter", expr.Kind)
		}
		if err := ValidateWhere(expr.Left); err != nil {
			return err
		}
		return ValidateWhere(expr.Right)
	case "cmp":
		if expr.Left != nil || expr.Right != nil || expr.Runtime != "" ||
			(expr.Op != "==" && expr.Op != "!=") || expr.Null == (expr.Literal != nil) {
			return Invalid("invalid-source", "invalid row filter comparison on %q", expr.Column)
		}
		if err := values.Identifier(expr.Column); err != nil {
			return Invalid("invalid-source", "%v", err)
		}
		if expr.Literal != nil {
			if !language.WhereScalar(*expr.Literal) {
				return Invalid("invalid-source", "row filter requires a scalar literal")
			}
			if err := expr.Literal.Validate(); err != nil {
				return Invalid("invalid-source", "row filter on %s: %v", expr.Column, err)
			}
		}
		return nil
	default:
		return Invalid("invalid-source", "invalid row filter kind %q", expr.Kind)
	}
}

func coveredDeclaration(definition *Definition, declaration language.Context) bool {
	for _, context := range definition.Context {
		if slices.EqualFunc(context.Terms, declaration.Terms, equalSignature) {
			return true
		}
	}
	for _, source := range definition.Sources {
		match := true
		for i, column := range source.Columns {
			match = match && equalSignature(language.SignatureTerm{Tag: column.Tag, Literal: column.Literal}, declaration.Terms[i])
		}
		if match {
			return true
		}
	}
	return false
}

func equalSignature(a, b language.SignatureTerm) bool {
	if a.Tag != b.Tag {
		return false
	}
	if a.Literal == nil || b.Literal == nil {
		return a.Literal == b.Literal
	}
	return *a.Literal == *b.Literal
}

func (p *Plan) visit(definition *Definition, state map[Relation]uint8) error {
	if state[definition.Relation] == 2 {
		return nil
	}
	state[definition.Relation] = 1
	for _, rule := range definition.Rules {
		recursiveCalls := 0
		for _, goal := range rule.Body {
			if goal.Comparison != "" {
				continue
			}
			id := Of(goal.Atom)
			switch {
			case id == definition.Relation:
				if goal.Negated {
					return Invalid("recursive-negation", "recursive negation of %s", id.Name)
				}
				recursiveCalls++
				definition.Recursive = true
			case state[id] == 1:
				code := "unsupported"
				if goal.Negated {
					code = "recursive-negation"
				}
				return Invalid(code, "mutually recursive predicate %s", id.Name)
			default:
				if err := p.visit(p.definitions[id], state); err != nil {
					return err
				}
			}
		}
		if recursiveCalls > 1 {
			return Invalid("unsupported", "nonlinear recursion of %s", definition.Name)
		}
	}
	state[definition.Relation] = 2
	p.order = append(p.order, definition)
	return nil
}

func isBound(term values.Term, bound map[string]bool) bool {
	if variable, ok := term.(values.Variable); ok {
		return bound[variable.Name]
	}
	return term != nil
}

func validateFact(fact values.Fact) error {
	for _, term := range fact.Terms {
		if err := term.Validate(); err != nil {
			return Invalid("invalid-term", "%s: %v", fact.Name, err)
		}
	}
	return nil
}

func matchesContext(contexts []language.Context, fact values.Fact) bool {
	for _, signature := range contexts {
		match := true
		for i, term := range signature.Terms {
			factTerm := fact.Terms[i]
			typeMatches := term.Tag == "any" || term.Tag == factTerm.Tag() ||
				term.Tag == "primitive" && factTerm.Kind() != "identity"
			match = match && typeMatches && (term.Literal == nil || *term.Literal == factTerm)
		}
		if match {
			return true
		}
	}
	return false
}

func sample(tag string) string {
	switch tag {
	case "integer":
		return "0"
	case "boolean":
		return "false"
	default:
		return ""
	}
}

// Impossible reports that no positive seed exists for the selected predicate.
func Impossible(definitions []*Definition, root Relation, context []values.Fact) bool {
	nonempty := make(map[Relation]bool, len(definitions))
	for _, definition := range definitions {
		id := definition.Relation
		if len(definition.Sources) != 0 || len(definition.Facts) != 0 {
			nonempty[id] = true
			continue
		}
		for _, fact := range context {
			if fact.Name == id.Name && len(fact.Terms) == id.Arity {
				nonempty[id] = true
				break
			}
		}
		for _, clause := range definition.Clauses {
			possible := true
			for _, join := range clause.Joins {
				if !nonempty[join.Relation] {
					possible = false
					break
				}
			}
			if possible {
				nonempty[id] = true
				break
			}
		}
	}
	return !nonempty[root]
}

// PositiveProof reports whether all reachable clauses can yield positive evidence.
func (p *Plan) PositiveProof(root Relation) bool {
	for _, definition := range p.Reachable(root) {
		for _, rule := range definition.Rules {
			for _, goal := range rule.Body {
				if goal.Negated || goal.Comparison != "" {
					return false
				}
			}
		}
	}
	return true
}
