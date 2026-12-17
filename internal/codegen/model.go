package codegen

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/pg"
	"useverdict.dev/go/verdict/internal/values"
)

const outerColumn = `"verdict_aot_outer"."verdict_aot_input"`

type parameter struct {
	Name     string
	Tag      string
	Entities []string
}

type contextOption struct {
	Name  string
	Terms []language.SignatureTerm
}

type call struct {
	Index            int
	Args             []string
	ParameterLabels  []string
	UUIDParameters   []int
	NativeProjection bool
}

type variant struct {
	Actor, Action    string
	Calls            map[string]call
	CorrelatedExists call
}

type resource struct {
	Name, Tag                   string
	Actors, Actions, Operations []string
	Variants                    []variant
}

const entityUnion = "entity-union"

type queryVariant struct {
	Tags []string
	Call call
}

type customQuery struct {
	Name            string
	Inputs, Outputs []parameter
	Check           bool
	Variants        []queryVariant
}

type model struct {
	Config    goConfig
	Bindings  []parameter
	Context   map[string]contextOption
	Resources []resource
	Queries   []customQuery
	Templates []aot.Template
	Tables    []aot.Table
	Sources   []language.Source
}

type builder struct {
	*model
	program  language.Program
	plan     *engine.Plan
	compiler *pg.Compiler
	runtime  map[string]values.GroundTerm
	interned map[string]int
}

func buildModel(cfg goConfig, source string) (*model, error) {
	parse := language.Parse
	if cfg.SQLComments {
		parse = language.ParseWithRuleDocs
	}
	program, err := parse(source)
	if err != nil {
		return nil, err
	}
	auth := program.Profile == "authorization" || (program.Profile == "" && len(cfg.Authorize) != 0)
	if !auth && len(cfg.Authorize) != 0 {
		return nil, fmt.Errorf("authorization resources require an authorization policy")
	}
	for i := range program.Sources {
		if program.Sources[i].Schema == "" && !cfg.UseSearchPath {
			program.Sources[i].Schema = "public"
		}
	}
	plan, err := engine.Build(program, auth, 64)
	if err != nil {
		return nil, err
	}
	b := &builder{
		model:   &model{Config: cfg, Sources: plan.Sources(), Context: make(map[string]contextOption)},
		program: program, plan: plan,
		compiler: pg.NewCompiler(plan, 0, 0, 65535, 32*1024*1024),
		runtime:  make(map[string]values.GroundTerm), interned: make(map[string]int),
	}
	for name, tag := range program.RuntimeTypes {
		b.runtime[name] = b.sample(tag)
	}
	for _, source := range b.Sources {
		table := aot.Table{Schema: source.Schema, Table: source.Table, WhereSQL: pg.RenderWhere(source.Where, "", cfg.DefensiveCollation), WhereColumns: pg.WhereColumns(source.Where)}
		for _, col := range source.Columns {
			table.Columns = append(table.Columns, aot.Column{Column: col.Name, PhysicalType: language.PhysicalType(col.Physical)})
		}
		b.Tables = append(b.Tables, table)
	}
	for _, sig := range program.Context {
		key := signatureKey(sig.Predicate, len(sig.Terms))
		option := contextOption{Name: goName(sig.Predicate), Terms: sig.Terms}
		if other, exists := b.Context[key]; exists && !slices.EqualFunc(other.Terms, option.Terms, func(a, c language.SignatureTerm) bool {
			return a.Tag == c.Tag && a.Literal == nil && c.Literal == nil
		}) {
			return nil, fmt.Errorf("context predicate %s requires a single concrete type signature", sig.Predicate)
		}
		for _, term := range sig.Terms {
			if term.Tag == "" || term.Tag == "any" || term.Tag == "primitive" || term.Literal != nil {
				return nil, fmt.Errorf("context predicate %s requires concrete column types", sig.Predicate)
			}
		}
		b.Context[key] = option
	}

	queryAtoms := make([]values.Atom, len(cfg.Queries))
	shared := make(map[string]bool)
	if len(cfg.Authorize) != 0 {
		for name := range b.runtimeDependencies(values.Atom{Name: "authorize", Terms: make([]values.Term, 3)}) {
			shared[name] = true
		}
	}
	counts := make(map[string]int)
	for i, entry := range cfg.Queries {
		atom, err := language.ParseAtom(entry.Query)
		if err != nil {
			return nil, fmt.Errorf("query %s: %w", entry.Name, err)
		}
		for i, term := range atom.Terms {
			if name, ok := term.(values.Runtime); ok {
				if literal, defined := program.Constants[string(name)]; defined {
					atom.Terms[i] = literal
				} else if program.RuntimeTypes[string(name)] == "" {
					return nil, fmt.Errorf("query %s references undeclared runtime variable $%s", entry.Name, name)
				}
			}
		}
		queryAtoms[i] = atom
		for name := range b.runtimeDependencies(atom) {
			counts[name]++
			shared[name] = shared[name] || counts[name] > 1
		}
	}
	for _, name := range sortedKeys(shared) {
		if shared[name] {
			b.Bindings = append(b.Bindings, parameter{Name: goName(name), Tag: program.RuntimeTypes[name]})
		}
	}
	for _, name := range sortedKeys(cfg.Authorize) {
		resource, err := b.resource(name, cfg.Authorize[name])
		if err != nil {
			return nil, err
		}
		b.Resources = append(b.Resources, resource)
	}
	names := []string{"WithTx", "VerifyTables", "Bind"}
	for _, resource := range b.Resources {
		names = append(names, resource.Name)
	}
	for i, entry := range cfg.Queries {
		query, err := b.query(entry, queryAtoms[i], shared)
		if err != nil {
			return nil, fmt.Errorf("query %s: %w", entry.Name, err)
		}
		b.Queries = append(b.Queries, query)
		names = append(names, query.Name)
	}
	if err := unique(names, "client method"); err != nil {
		return nil, err
	}
	if cfg.sqlOuter == "" {
		if err := b.validateNames(); err != nil {
			return nil, err
		}
	}
	return b.model, nil
}

func (b *builder) runtimeDependencies(atom values.Atom) map[string]bool {
	names := make(map[string]bool)
	record := func(terms ...values.Term) {
		for _, term := range terms {
			if name, ok := term.(values.Runtime); ok {
				names[string(name)] = true
			}
		}
	}
	record(atom.Terms...)
	for _, def := range b.plan.Reachable(engine.Of(atom)) {
		for _, rule := range def.Rules {
			record(rule.Head.Terms...)
			for _, goal := range rule.Body {
				record(goal.Atom.Terms...)
				record(goal.Left, goal.Right)
			}
		}
	}
	return names
}

func (b *builder) resource(name string, cfg resourceConfig) (resource, error) {
	r := resource{Name: goName(name), Tag: "identity:" + name, Operations: cfg.Operations, Actions: cfg.Actions.Explicit}
	finite, actors := map[string]bool{}, map[string]bool{}
	open := false
	for _, predicate := range []string{"allow", "deny"} {
		id := engine.Relation{Name: predicate, Arity: 3}
		for _, def := range b.plan.Reachable(id) {
			if def.Relation != id {
				continue
			}
			record := func(resourceTags, actorTags []string, domain actionSet) {
				if len(resourceTags) != 0 && !slices.Contains(resourceTags, r.Tag) && !slices.Contains(resourceTags, "any") {
					return
				}
				if predicate == "allow" || !cfg.Actions.All {
					maps.Copy(finite, domain.Literals)
					open = open || domain.Open
				}
				if cfg.Actions.All || domain.Open || slices.ContainsFunc(r.Actions, func(a string) bool { return domain.Literals[a] }) {
					for _, tag := range actorTags {
						if strings.HasPrefix(tag, "identity:") {
							actors[tag] = true
						}
					}
				}
			}
			for _, clause := range def.Clauses {
				domain := b.actionDomain(clause.Head.Terms[1], def.Rules, clause.Index, make(map[actionPosition]bool))
				record(b.plan.ClauseTags(clause, 2), b.plan.ClauseTags(clause, 0), domain)
			}
			for _, fact := range def.Facts {
				record([]string{fact.Terms[2].Tag()}, []string{fact.Terms[0].Tag()}, literalAction(fact.Terms[1]))
			}
			for _, source := range def.Sources {
				record([]string{source.Columns[2].Tag}, []string{source.Columns[0].Tag}, mappedAction(source.Columns[1].Literal))
			}
			for _, context := range def.Context {
				record([]string{context.Terms[2].Tag}, []string{context.Terms[0].Tag}, mappedAction(context.Terms[1].Literal))
			}
		}
	}
	if cfg.Actions.All {
		r.Actions = sortedKeys(finite)
		if open || len(r.Actions) == 0 {
			return r, fmt.Errorf("cannot discover a finite set of allowed actions for %s; list actions explicitly", name)
		}
	}
	if len(actors) == 0 {
		return r, fmt.Errorf("unknown authorization resource %s or no actor type for the selected actions", name)
	}
	r.Actors = sortedKeys(actors)
	var identifiers []string
	for _, action := range r.Actions {
		if !finite[action] && !open {
			return r, fmt.Errorf("unknown action %s.%s", name, action)
		}
		identifiers = append(identifiers, goName(action))
	}
	if err := unique(identifiers, name+" action name"); err != nil {
		return r, err
	}
	limit := b.Config.storageVariantLimit()
	if limit != 0 && len(r.Actors) > limit/len(r.Actions) {
		return r, b.variantLimitError(name)
	}
	for _, actor := range r.Actors {
		for _, action := range r.Actions {
			v := variant{Actor: actor, Action: action, Calls: make(map[string]call)}
			for _, op := range r.Operations {
				if op == "enforce" {
					op = "authorize"
				}
				if _, exists := v.Calls[op]; exists {
					continue
				}
				c, err := b.resourceCall(r, v, op, false)
				if err != nil {
					return r, fmt.Errorf("%s %s %s: %w", name, action, op, err)
				}
				v.Calls[op] = c
				if op == "sql.is_authorized" {
					v.CorrelatedExists, err = b.resourceCall(r, v, op, true)
					if err != nil {
						return r, fmt.Errorf("%s %s correlated %s: %w", name, action, op, err)
					}
				}
			}
			r.Variants = append(r.Variants, v)
			if limit == 0 {
				return r, nil
			}
		}
	}
	return r, nil
}

func (b *builder) resourceCall(r resource, v variant, op string, correlated bool) (call, error) {
	tag := r.Tag
	physical := b.physical(tag)
	inputs := map[int]string{0: "actorID", 1: "string(action)"}
	req := pg.Request{DefensiveCollation: b.Config.DefensiveCollation,
		MaxStorageVariants: b.Config.storageVariantLimit(),
		Query: values.Atom{Name: "authorize", Terms: []values.Term{
			b.sample(v.Actor), values.String(v.Action), values.Variable{Name: "value", Type: entity(tag)},
		}},
		Mode: pg.Bindings, Distinct: true, Runtime: b.runtime, Parameterized: []int{0},
		ContextIDs: b.contextIDMode(), NativeArrayBinds: b.Config.sqlOuter != "",
	}
	queryTags := make(map[int]string)
	if b.Config.SQLVariants == "shared" {
		req.Parameterized = append(req.Parameterized, 1)
		if len(r.Actors) > 1 {
			req.PolymorphicInputs = []int{0}
			queryTags[0] = `"identity:" + kind`
		}
	}
	column := pg.TypedColumn{Position: 2, Tag: tag, Physical: physical}
	switch op {
	case "authorize":
		req.Mode = pg.Check
		req.Query.Terms[2] = b.sample(tag)
		req.Parameterized = append(req.Parameterized, 2)
		inputs[2] = "resourceID"
	case "filter":
		req.Query.Terms[2] = values.Variable{Name: "candidate", Type: entity(tag)}
		req.Candidates = []values.GroundTerm{b.sample(tag)}
		if physical == "uuid" && b.Config.storageVariantLimit() > 0 {
			req.NativeArrayBinds = true
			req.Projection = &column
		}
	case "sql.is_authorized":
		req.Fragment = true
		req.Distinct = false
		outer := outerColumn
		if b.Config.sqlOuter != "" {
			outer = b.Config.sqlOuter
		}
		req.Outer = &pg.OuterColumn{Reference: outer, Direct: b.Config.sqlOuter != "" && correlated, TypedColumn: column}
		req.Correlated = correlated
	case "sql.authorized_ids":
		req.Fragment = true
		req.Projection = &column
	}
	stmt, err := b.compiler.Prepare(req)
	if err != nil {
		return call{}, err
	}
	switch op {
	case "sql.is_authorized":
		if stmt.StaticFalse {
			stmt.SQL = "FALSE"
		} else if !stmt.Predicate {
			stmt.SQL = "EXISTS (" + stmt.SQL + ")"
		}
	case "sql.authorized_ids":
		if stmt.StaticFalse {
			stmt.SQL = "SELECT NULL::" + physical + ` AS "value" WHERE FALSE`
		} else {
			stmt.SQL = pg.Projection(stmt, physical, `"value"`)
		}
	}
	labels := map[int]string{0: typedLabel("actor", v.Actor), 1: "action (string)", 2: typedLabel("resource", tag)}
	if len(req.PolymorphicInputs) != 0 {
		labels[0] = "actor (" + strings.Join(r.Actors, " or ") + ")"
		labels[0] = strings.ReplaceAll(labels[0], "identity:", "")
	}
	return b.intern(stmt, op, inputs, queryTags, nil, labels)
}

func (b *builder) query(cfg queryConfig, atom values.Atom, shared map[string]bool) (customQuery, error) {
	q := customQuery{Name: cfg.Name, Check: cfg.Mode == "check"}
	id := engine.Of(atom)
	if !slices.ContainsFunc(b.plan.Reachable(id), func(d *engine.Definition) bool { return d.Relation == id }) {
		return q, fmt.Errorf("unknown predicate %s/%d", id.Name, id.Arity)
	}
	variables := make(map[string]parameter)
	domains := make(map[string][]string)
	var order []string
	for i, term := range atom.Terms {
		v, ok := term.(values.Variable)
		if !ok {
			continue
		}
		var tags []string
		switch v.Type {
		case "", "any":
			tags = b.plan.PositionTags(id, i)
			if v.Type == "any" {
				v.Type = ""
				atom.Terms[i] = v
			}
		default:
			tags = []string{language.Tag(v.Type)}
		}
		if len(tags) == 0 || slices.Contains(tags, "any") || slices.Contains(tags, "primitive") {
			return q, fmt.Errorf("variable %s requires a concrete type qualifier", v.Name)
		}
		if prior, found := domains[v.Name]; found {
			tags = slices.DeleteFunc(slices.Clone(tags), func(tag string) bool { return !slices.Contains(prior, tag) })
			if len(tags) == 0 {
				return q, fmt.Errorf("incompatible types for variable %s", v.Name)
			}
		} else {
			order = append(order, v.Name)
		}
		domains[v.Name] = tags
	}
	for _, name := range order {
		tags := domains[name]
		field := parameter{Name: goName(name), Tag: tags[0]}
		if len(tags) > 1 {
			for _, tag := range tags {
				if !strings.HasPrefix(tag, "identity:") {
					return q, fmt.Errorf("variable %s requires a concrete type qualifier or a finite set of entity types", name)
				}
			}
			field.Tag, field.Entities = entityUnion, tags
		}
		variables[name] = field
	}
	inputs := cfg.Inputs
	if q.Check && inputs == nil {
		inputs = order
	}
	var polymorphic []string
	for _, name := range inputs {
		field, found := variables[name]
		if !found {
			return q, fmt.Errorf("unknown input %q", name)
		}
		q.Inputs = append(q.Inputs, field)
		if field.Tag == entityUnion {
			polymorphic = append(polymorphic, name)
		}
	}
	runtimeInputs := make(map[string]string)
	for _, name := range sortedKeys(b.runtimeDependencies(atom)) {
		if !shared[name] {
			field := "Runtime" + goName(name)
			runtimeInputs[name] = "value" + field
			q.Inputs = append(q.Inputs, parameter{Name: field, Tag: b.program.RuntimeTypes[name]})
		}
	}
	if err := unique(parameterNames(q.Inputs), "query input"); err != nil {
		return q, err
	}
	mode := pg.Bindings
	if q.Check {
		mode = pg.Check
		for _, name := range order {
			if !slices.Contains(inputs, name) {
				return q, fmt.Errorf("check requires input %q", name)
			}
		}
	}
	limit := b.Config.storageVariantLimit()
	combinations := [][]string{nil}
	if limit != 0 {
		for _, name := range polymorphic {
			tags := domains[name]
			if len(combinations) > limit/len(tags) {
				return q, b.variantLimitError(q.Name)
			}
			var next [][]string
			for _, prefix := range combinations {
				for _, tag := range tags {
					next = append(next, append(slices.Clone(prefix), tag))
				}
			}
			combinations = next
		}
	}
	for _, combination := range combinations {
		req := pg.Request{
			Query: values.Atom{Name: atom.Name, Terms: slices.Clone(atom.Terms)}, Mode: mode,
			Distinct: true, Runtime: b.runtime, DefensiveCollation: b.Config.DefensiveCollation,
			MaxStorageVariants: limit, ContextIDs: b.contextIDMode(),
			NativeArrayBinds: b.Config.sqlOuter != "",
		}
		positions, queryTags := make(map[int]string), make(map[int]string)
		labels := make(map[int]string)
		for i, term := range atom.Terms {
			switch term := term.(type) {
			case values.Variable:
				field := variables[term.Name]
				if !slices.Contains(inputs, term.Name) {
					continue
				}
				tag := field.Tag
				if field.Tag == entityUnion {
					if limit == 0 {
						req.PolymorphicInputs = append(req.PolymorphicInputs, i)
						queryTags[i] = "kind" + field.Name
						tag = field.Entities[0]
					} else {
						tag = combination[slices.Index(polymorphic, term.Name)]
					}
				}
				req.Query.Terms[i] = b.sample(tag)
				req.Parameterized = append(req.Parameterized, i)
				positions[i] = "value" + field.Name
				labels[i] = typedLabel(term.Name, tag)
				if field.Tag == entityUnion && limit == 0 {
					labels[i] = strings.ReplaceAll(typedLabel(term.Name, strings.Join(field.Entities, " or ")), "identity:", "")
				}
			case values.GroundTerm:
				req.PolicyLiterals = append(req.PolicyLiterals, i)
			}
		}
		stmt, err := b.compiler.Prepare(req)
		if err != nil {
			return q, err
		}
		if len(q.Variants) == 0 {
			for _, name := range stmt.Bindings {
				q.Outputs = append(q.Outputs, variables[name])
			}
			if !q.Check && len(q.Outputs) == 0 {
				return q, fmt.Errorf("query requires an output variable")
			}
			if err := unique(parameterNames(q.Outputs), "query output field"); err != nil {
				return q, err
			}
		}
		if stmt.StaticFalse && len(combination) != 0 {
			q.Variants = append(q.Variants, queryVariant{Tags: combination, Call: call{Index: -1}})
			continue
		}
		call, err := b.intern(stmt, cfg.Mode, positions, queryTags, runtimeInputs, labels)
		if err != nil {
			return q, err
		}
		q.Variants = append(q.Variants, queryVariant{Tags: combination, Call: call})
	}
	return q, nil
}

func (b *builder) variantLimitError(name string) error {
	target := "go"
	if b.Config.sqlOuter != "" {
		target = "sql"
	}
	return fmt.Errorf("%s exceeds %s.max_variants (%d), increase the limit or use sql_variants: shared", name, target, b.Config.storageVariantLimit())
}

func parameterNames(params []parameter) []string {
	names := make([]string, len(params))
	for i, p := range params {
		names[i] = p.Name
	}
	return names
}

func (b *builder) contextIDMode() pg.ContextIDMode {
	if b.Config.UUIDType == "string" {
		return pg.TextContextIDs
	}
	return pg.TypedContextIDs
}

func (b *builder) intern(stmt pg.Statement, mode string, queryArgs, queryTags map[int]string, runtimeInputs map[string]string, queryLabels map[int]string) (call, error) {
	origins := stmt.Origins
	args := make([]string, len(origins))
	labels := make([]string, len(origins))
	for i, origin := range origins {
		kind, key, _ := strings.Cut(origin, ":")
		switch kind {
		case "query-tag":
			position, _ := strconv.Atoi(key)
			labels[i] = queryLabels[position] + " type"
			if args[i] = queryTags[position]; args[i] != "" {
				continue
			}
		case "query":
			position, _ := strconv.Atoi(key)
			labels[i] = queryLabels[position]
			if args[i] = queryArgs[position]; args[i] != "" {
				continue
			}
		case "runtime":
			labels[i] = typedLabel("$"+key, b.program.RuntimeTypes[key])
			args[i] = runtimeInputs[key]
			if args[i] == "" {
				args[i] = "value" + goName(key)
			}
			continue
		case "candidate-array":
			if key != "value" {
				return call{}, fmt.Errorf("unsupported candidate parameter %s", origin)
			}
			labels[i] = "candidate IDs (text[])"
			args[i] = "aot.EncodeArray(candidates)"
			if stmt.UUIDCandidates {
				labels[i] = "candidate IDs (uuid[])"
				args[i] = "aot.EncodeUUIDArray(candidates)"
			}
			continue
		case "context-array":
			name, rest, _ := strings.Cut(key, ":")
			arity, rest, _ := strings.Cut(rest, ":")
			position, encoding, _ := strings.Cut(rest, ":")
			option := b.Context[name+"/"+arity]
			if option.Name == "" {
				return call{}, fmt.Errorf("unrecognized context parameter %s", origin)
			}
			index, _ := strconv.Atoi(position)
			if encoding == "unit" {
				labels[i] = name + " presence"
			} else {
				label := fmt.Sprintf("%s argument %d", name, index+1)
				labels[i] = typedLabel(label, option.Terms[index].Tag) + " [" + encoding + "[]]"
			}
			encoder := "aot.EncodeArray"
			if encoding == "uuid" {
				encoder = "aot.EncodeUUIDArray"
			}
			args[i] = encoder + "(call." + option.Name + "[" + position + "])"
			continue
		}
		return call{}, fmt.Errorf("unsupported compiled parameter %s", origin)
	}
	// JSON preserves the boundaries between SQL, origins, and result modes.
	key, _ := json.Marshal([]any{stmt.SQL, origins, mode})
	index, ok := b.interned[string(key)]
	if !ok {
		index = len(b.Templates)
		b.interned[string(key)] = index
		b.Templates = append(b.Templates, aot.Template{SQL: stmt.SQL, ParameterOrigins: origins, ComparisonValidation: stmt.ComparisonValidation})
	}
	return call{Index: index, Args: args, ParameterLabels: labels, UUIDParameters: stmt.UUIDParameters, NativeProjection: stmt.NativeProjection}, nil
}

func (m *model) physical(tag string) string {
	switch tag {
	case "integer":
		return "bigint"
	case "boolean":
		return "boolean"
	}
	hasUUID := false
	for _, source := range m.Sources {
		for _, column := range source.Columns {
			if column.Tag != tag {
				continue
			}
			if column.Physical != "uuid" {
				return "text"
			}
			hasUUID = true
		}
	}
	if hasUUID {
		return "uuid"
	}
	return "text"
}

func (m *model) sample(tag string) values.GroundTerm {
	switch tag {
	case "integer":
		return values.Int(0)
	case "boolean":
		return values.Bool(false)
	case "string":
		return values.String("verdict-gen")
	default:
		id := "verdict-gen"
		if m.physical(tag) == "uuid" {
			id = "00000000-0000-0000-0000-000000000001"
		}
		return values.Identity(entity(tag), id)
	}
}

func entity(tag string) string { return strings.TrimPrefix(tag, "identity:") }

func signatureKey(name string, arity int) string { return fmt.Sprintf("%s/%d", name, arity) }
