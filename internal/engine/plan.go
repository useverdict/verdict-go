// Package engine owns program validation, dependency planning, and authorization composition.
package engine

import (
	"fmt"
	"iter"
	"maps"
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
	stratum int
}

// IsStratum reports whether the relation contains a subset of a predicate's rules.
func (r Relation) IsStratum() bool { return r.stratum != 0 }

// Of identifies the relation referenced by an atom.
func Of(atom values.Atom) Relation { return Relation{Name: atom.Name, Arity: len(atom.Terms)} }

// Definition gathers all producers for a relation in program order.
type Definition struct {
	Relation
	Sources   []language.Source
	Rules     []language.Rule
	Clauses   []Clause
	unfolded  []Clause
	Logical   Signature
	Facts     []values.Fact
	Context   []language.Context
	Recursive bool
	// Component identifies a mutually recursive group in dependency order.
	Component []Relation
}

// inputs walks the resolved calls of every rule in the definition.
func (d *Definition) inputs() iter.Seq[*Relation] {
	return func(yield func(*Relation) bool) {
		for i := range d.Clauses {
			for input := range d.Clauses[i].calls {
				if !yield(input) {
					return
				}
			}
		}
	}
}

// Plan retains immutable, dependency-ordered definitions for one captured program.
type Plan struct {
	program         language.Program
	Optimizations   []Optimization
	DenyEvidence    []language.Assumption
	dependencies    []dependency
	runtimeTypes    map[string]string
	programLiterals map[values.GroundTerm]bool
	authorization   bool
	definitions     map[Relation]*Definition
	order           []*Definition
	types           map[Relation][]tagSet
	signatures      map[Relation][]termConstraint
	reachable       *Cache[[]*Definition]
}

// Sources returns the table mappings captured by the plan.
func (p *Plan) Sources() []language.Source {
	var sources []language.Source
	for _, definition := range p.order {
		if !definition.IsStratum() {
			sources = append(sources, definition.Sources...)
		}
	}
	return sources
}

// Literals iterates the fixed values used by the policy.
func (p *Plan) Literals() iter.Seq[values.GroundTerm] { return maps.Keys(p.programLiterals) }

// Build validates a parsed program and composes the authorization profile.
func Build(program language.Program, authorization bool, cacheEntries int) (*Plan, error) {
	return build(program, authorization, cacheEntries, nil)
}

func build(program language.Program, authorization bool, cacheEntries int, modes ContextModes) (*Plan, error) {
	plan := &Plan{
		program:         program,
		authorization:   authorization,
		runtimeTypes:    program.RuntimeTypes,
		programLiterals: programLiterals(program),
		definitions:     make(map[Relation]*Definition),
		reachable:       NewCache[[]*Definition](cacheEntries, 0),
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
		if program.Database == "sqlite" {
			if err := validateSQLiteSource(source); err != nil {
				return nil, err
			}
		}
		if err := ValidateSource(source); err != nil {
			return nil, err
		}
		definition := declare(Relation{Name: source.Predicate, Arity: len(source.Columns)})
		definition.Sources = append(definition.Sources, source)
	}
	for _, context := range program.Context {
		if err := ValidateArity(context.Predicate, len(context.Terms)); err != nil {
			return nil, err
		}
		definition := declare(Relation{Name: context.Predicate, Arity: len(context.Terms)})
		if modes[contextKey(context)] != "absent" {
			definition.Context = append(definition.Context, context)
		}
	}
	for _, rule := range program.Rules {
		if !rule.Synthetic {
			if err := ValidateArity(rule.Head.Name, len(rule.Head.Terms)); err != nil {
				return nil, err
			}
		}
		if authorization && slices.ContainsFunc(rule.Body, func(goal language.Goal) bool { return goal.Atom.Name == "authorize" }) {
			return nil, Invalid("reserved-predicate", "authorize cannot be used in an authorization rule body")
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
		if err := ValidateArity(declaration.Predicate, len(declaration.Terms)); err != nil {
			return nil, err
		}
		id := Relation{Name: declaration.Predicate, Arity: len(declaration.Terms)}
		definition := plan.definitions[id]
		if definition == nil || modes[contextKey(declaration)] != "absent" && !coveredDeclaration(definition, declaration) {
			return nil, Invalid("unmapped-fact", "declaration %s/%d has no table mapping or context source", id.Name, id.Arity)
		}
	}
	for _, definition := range declared {
		for _, rule := range definition.Rules {
			for _, goal := range rule.Body {
				if len(goal.Literals) != 0 {
					continue
				}
				if goal.Comparison == "" && !goal.Synthetic {
					if err := ValidateArity(goal.Atom.Name, len(goal.Atom.Terms)); err != nil {
						return nil, err
					}
				}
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
			clause, err := lowerClause(rule)
			if err != nil {
				return nil, err
			}
			if rule.Synthetic && len(clause.Unbound) != 0 {
				return nil, Invalid("unbound-output", "disjunction in rule %d requires a bound variable", rule.Index)
			}
			definition.Clauses = append(definition.Clauses, clause)
		}
	}
	if authorization {
		for _, rule := range program.Rules {
			for _, goal := range rule.Body {
				id := Of(goal.Atom)
				if id.Name != "allow" && id.Name != "deny" {
					continue
				}
				// Only the generated authorization rule supplies implicit bindings.
				if slices.ContainsFunc(plan.definitions[id].Clauses, func(c Clause) bool { return len(c.Unbound) != 0 }) {
					return nil, Invalid("unsupported", "%s cannot be called from a rule body when it has unbound head arguments", id.Name)
				}
			}
		}
	}
	plan.removeForwardingCycles(declared)
	declared = plan.stratify(declared)
	for _, group := range orderedComponents(declared, plan.definitions, true, true) {
		if err := plan.addComponent(group); err != nil {
			return nil, err
		}
	}
	for _, definition := range plan.order {
		definition.unfolded = definition.Clauses
		if len(definition.Clauses) > 1 {
			definition.unfolded = foldChoices(definition.Clauses)
		}
		if !definition.Recursive && len(definition.Clauses) > 1 {
			definition.Clauses = foldInlineLiterals(definition.Clauses)
		}
	}
	plan.inferTypes()
	plan.signatures = plan.inferSignatures(plan.order)
	return plan, nil
}

// HasPositiveProducer identifies predicates with at least one derivation
// that can include evidence. Other rules may still establish the decision.
func (p *Plan) HasPositiveProducer(root Relation) bool {
	def := p.definitions[root]
	if def == nil {
		return false
	}
	if p.HasInvariants() || len(def.Sources)+len(def.Context)+len(def.Facts) > 0 {
		return true
	}
	return slices.ContainsFunc(def.Clauses, func(c Clause) bool { return len(c.Tests)+len(c.LiteralFilters) == 0 })
}

// Reachable returns only definitions required by the requested relation.
func (p *Plan) Reachable(root Relation) []*Definition {
	key := root.Name + "/" + strconv.Itoa(root.Arity) + "/" + strconv.Itoa(root.stratum)
	if ordered, found := p.reachable.Get(key); found {
		return ordered
	}
	ordered := dependencies(p.order, p.definitions, root)
	p.reachable.Put(key, ordered, 0)
	return ordered
}

// dependencies retains the original order after action pruning or root selection.
func dependencies(order []*Definition, definitions map[Relation]*Definition, root Relation) []*Definition {
	seen := make(map[Relation]bool)
	var visit func(Relation)
	visit = func(id Relation) {
		if seen[id] {
			return
		}
		seen[id] = true
		if def := definitions[id]; def != nil {
			for input := range def.inputs() {
				visit(*input)
			}
		}
	}
	visit(root)
	var ordered []*Definition
	for _, def := range order {
		if seen[def.Relation] {
			ordered = append(ordered, definitions[def.Relation])
		}
	}
	return ordered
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

// ValidateArity reports invalid argument counts for programmatic inputs.
func ValidateArity(name string, arity int) error {
	if err := language.ValidateArity(name, arity); err != nil {
		return Invalid("invalid-arity", "%v", err)
	}
	return nil
}

// SQLite stores signed 64-bit integers and booleans in integer cells.
func validateSQLiteSource(source language.Source) error {
	if source.Schema != "" && source.Schema != "main" {
		return Invalid("invalid-source", "SQLite table %s has unsupported schema %q", source.Table, source.Schema)
	}
	for _, column := range source.Columns {
		if !language.SQLitePhysicalType(column.Physical) {
			return Invalid("invalid-source", "SQLite column %s has unsupported type %q", column.Name, column.Physical)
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
	if err := ValidateArity(source.Predicate, len(source.Columns)); err != nil {
		return err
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
			switch physical {
			case "integer", "bigint", "timestamptz:s", "timestamptz:ms":
			default:
				return Invalid("invalid-source", "%s requires integer, bigint, timestamptz:s, or timestamptz:ms", column.Name)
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
			expr.Null == (expr.Literal != nil) || (expr.Null && expr.Op != "==" && expr.Op != "!=") {
			return Invalid("invalid-source", "invalid row filter comparison on %q", expr.Column)
		}
		if err := values.Identifier(expr.Column); err != nil {
			return Invalid("invalid-source", "%v", err)
		}
		if expr.Literal != nil {
			if !language.WhereScalar(expr.Op, *expr.Literal) {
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

// addComponent validates recursive inputs before publishing the group's
// original definitions together. A step can read one working row.
func (p *Plan) addComponent(group []*Definition) error {
	members := make([]Relation, len(group))
	for i, def := range group {
		members[i] = def.Relation
	}
	for _, def := range group {
		if len(group) > 1 {
			def.Component = members
		}
		for i := range def.Clauses {
			clause := &def.Clauses[i]
			for input, call := range clause.calls {
				if !slices.Contains(members, *input) {
					continue
				}
				if call.negated {
					return Invalid("recursive-negation", "recursive negation of %s", input.Name)
				}
				if clause.Recursive {
					return Invalid("unsupported", "nonlinear recursion of %s", input.Name)
				}
				clause.Recursive = true
				def.Recursive = true
			}
			if len(group) > 1 && len(clause.Unbound) != 0 {
				return Invalid("unsupported", "unbound output in recursive predicate %s", def.Name)
			}
			for j := range clause.Joins {
				join := &clause.Joins[j]
				join.Self = slices.Contains(members, join.Relation)
			}
		}
	}
	p.order = append(p.order, group...)
	return nil
}

func isBound(term values.Term, bound map[string]bool) bool {
	if variable, ok := term.(values.Variable); ok {
		return bound[variable.Name]
	}
	return term != nil
}

func validateFact(fact values.Fact) error {
	if err := ValidateArity(fact.Name, len(fact.Terms)); err != nil {
		return err
	}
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
func Impossible(definitions []*Definition, root Relation) bool {
	nonempty := make(map[Relation]bool, len(definitions))
	for _, def := range definitions {
		// A later member can supply a seed to an earlier member.
		if len(def.Component) > 0 || len(def.Context) > 0 {
			return false
		}
		nonempty[def.Relation] = len(def.Sources)+len(def.Facts) > 0 || slices.ContainsFunc(def.Clauses, func(c Clause) bool {
			return !slices.ContainsFunc(c.Joins, func(j Join) bool { return !nonempty[j.Relation] })
		})
	}
	return !nonempty[root]
}

// HasInvariants reports whether the program declares data assumptions.
func (p *Plan) HasInvariants() bool { return len(p.program.InvariantBranches) > 0 }

// PositiveProof reports whether all reachable clauses can yield positive evidence.
func (p *Plan) PositiveProof(root Relation) bool {
	for _, definition := range p.Reachable(root) {
		for _, rule := range definition.Rules {
			for _, goal := range rule.Body {
				if goal.Negated || goal.Comparison != "" || len(goal.Literals) != 0 {
					return false
				}
			}
		}
	}
	return true
}

// HasMappedInputs reports whether the reachable policy reads physical tables.
func HasMappedInputs(defs []*Definition) bool {
	return slices.ContainsFunc(defs, func(def *Definition) bool { return len(def.Sources) > 0 })
}

// HasFactJoins identifies finite relations eligible for substitution before
// traversal, including action tables with a single varying role.
func HasFactJoins(defs []*Definition) bool {
	facts := map[Relation]bool{}
	for _, def := range defs {
		if len(def.Facts) > 0 && len(def.Sources)+len(def.Clauses)+len(def.Context) == 0 && slices.ContainsFunc(def.Facts[0].Terms, func(t values.GroundTerm) bool { return t.Kind() == "string" }) {
			facts[def.Relation] = true
		}
		for _, c := range def.Clauses {
			if slices.ContainsFunc(c.Joins, func(j Join) bool { return facts[j.Relation] }) {
				return true
			}
		}
	}
	return false
}
