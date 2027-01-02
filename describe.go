package verdict

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

// DescribeOptions selects the dialect, profile, and host validation rules.
// An empty host mode accepts policies with or without a database directive.
type DescribeOptions struct {
	Dialect, Profile, HostMode string
	IgnoreDatabaseDirectives   bool `json:"ignoreDatabaseDirectives"`
	SynthesizeUndeclaredFacts  bool
}

// DataInvariant describes one source assumption and the predicates it references.
type DataInvariant = language.DataInvariant

// Description contains the policy metadata returned by Describe.
type Description struct {
	DataInvariants      []DataInvariant            `json:"dataInvariants"`
	ProtocolVersion     int                        `json:"protocolVersion"`
	Dialect             string                     `json:"dialect"`
	Profile             string                     `json:"profile"`
	Tables              []TableDescription         `json:"tables"`
	ContextPredicates   []ContextDescription       `json:"contextPredicates"`
	Globals             []GlobalDescription        `json:"globals"`
	Predicates          []string                   `json:"predicates"`
	EntityTypes         []string                   `json:"entityTypes"`
	Actions             []string                   `json:"actions"`
	PredicateSignatures []SignatureGroup           `json:"predicateSignatures"`
	Authorizations      []AuthorizationDescription `json:"authorizations"`
}

// TableDescription identifies the columns mapped to a predicate.
type TableDescription struct {
	TableName  string              `json:"tableName"`
	Predicate  string              `json:"predicate"`
	Columns    []ColumnDescription `json:"columns"`
	PrimaryKey string              `json:"primaryKey,omitempty"`
}

// ColumnDescription names a mapped column and its SQL type.
type ColumnDescription struct {
	Name    string `json:"name"`
	SQLType string `json:"sqlType"`
}

// ContextDescription describes a request-supplied predicate.
type ContextDescription struct {
	Predicate     string   `json:"predicate"`
	ArgumentTypes []string `json:"argumentTypes"`
}

// GlobalDescription names a runtime input and its logical type.
type GlobalDescription struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// SignatureGroup lists the supported signatures for a predicate and arity.
type SignatureGroup struct {
	Predicate  string     `json:"predicate"`
	Arity      int        `json:"arity"`
	Signatures [][]string `json:"signatures"`
}

// AuthorizationDescription describes actions for an actor and resource type pair.
type AuthorizationDescription struct {
	ActorType    string   `json:"actorType"`
	ResourceType string   `json:"resourceType"`
	Actions      []string `json:"actions"`
	OpenAction   bool     `json:"openAction"`
}

// Describe validates a policy and returns its metadata without opening a database.
func Describe(source string, options DescribeOptions) (*Description, error) {
	if options.Dialect == "" {
		options.Dialect = "postgres"
	}
	if options.Dialect != "sqlite" && options.Dialect != "postgres" {
		return nil, fmt.Errorf("unknown dialect")
	}
	program, err := language.ParseWithOptions(source, language.ParseOptions{
		HostMode: options.HostMode, Profile: options.Profile,
		IgnoreDatabaseDirectives:  options.IgnoreDatabaseDirectives,
		SynthesizeUndeclaredFacts: options.SynthesizeUndeclaredFacts,
	})
	if err != nil {
		return nil, err
	}
	d := &Description{
		DataInvariants: program.DataInvariants, ProtocolVersion: 1, Dialect: options.Dialect, Profile: program.Profile,
		Tables: []TableDescription{}, ContextPredicates: []ContextDescription{},
		Globals: []GlobalDescription{}, Actions: []string{},
		PredicateSignatures: []SignatureGroup{}, Authorizations: []AuthorizationDescription{},
	}
	names := map[string]bool{}
	entities := map[string]bool{}
	relations := map[engine.Relation]bool{}
	collect := func(tag string) {
		if strings.HasPrefix(tag, "identity:") {
			entities[publicType(tag)] = true
		}
	}
	runtime := map[string]values.GroundTerm{}
	for _, name := range slices.Sorted(maps.Keys(program.RuntimeTypes)) {
		tag := program.RuntimeTypes[name]
		collect(tag)
		runtime[name] = values.Sample(tag)
		d.Globals = append(d.Globals, GlobalDescription{name, publicType(tag)})
	}
	for _, value := range program.Constants {
		collect(value.Tag())
	}
	for _, src := range program.Sources {
		name := src.Table
		if src.Schema != "" {
			name = src.Schema + "." + name
		}
		table := TableDescription{TableName: name, Predicate: src.Predicate, PrimaryKey: src.PrimaryKey}
		for _, col := range src.Columns {
			table.Columns = append(table.Columns, ColumnDescription{col.Name, col.Physical})
		}
		d.Tables = append(d.Tables, table)
	}
	for _, ctx := range program.Context {
		item := ContextDescription{Predicate: ctx.Predicate}
		for _, term := range ctx.Terms {
			item.ArgumentTypes = append(item.ArgumentTypes, publicType(term.Tag))
		}
		d.ContextPredicates = append(d.ContextPredicates, item)
	}
	if options.HostMode == "" {
		d.defaultTables(program)
	}
	sortMetadata(d.Tables)
	sortMetadata(d.ContextPredicates)
	sortMetadata(d.Globals)
	for _, decl := range program.Declarations {
		names[decl.Predicate] = true
		relations[engine.Relation{Name: decl.Predicate, Arity: len(decl.Terms)}] = true
		for _, term := range decl.Terms {
			collect(term.Tag)
		}
	}
	for _, fact := range program.Facts {
		names[fact.Name] = true
		relations[engine.Relation{Name: fact.Name, Arity: len(fact.Terms)}] = true
		for _, term := range fact.Terms {
			collect(term.Tag())
		}
	}
	collectTerms := func(terms ...values.Term) {
		for _, term := range terms {
			switch v := term.(type) {
			case values.GroundTerm:
				collect(v.Tag())
			case values.Variable:
				if v.Type != "" {
					collect(language.Tag(v.Type))
				}
			}
		}
	}
	for _, rule := range program.Rules {
		if !rule.Synthetic {
			names[rule.Head.Name] = true
			relations[engine.Of(rule.Head)] = true
		}
		collectTerms(rule.Head.Terms...)
		for _, goal := range rule.Body {
			collectTerms(goal.Atom.Terms...)
			collectTerms(goal.Left, goal.Right)
		}
	}
	auth := program.Profile == "authorization"
	if auth {
		names["authorize"] = true
		relations[engine.Relation{Name: "authorize", Arity: 3}] = true
	}
	d.Predicates = append([]string{}, slices.Sorted(maps.Keys(names))...)
	d.EntityTypes = append([]string{}, slices.Sorted(maps.Keys(entities))...)
	// The same logical signatures apply to tables, contexts and managed facts.
	logical := program
	logical.Sources = nil
	logical.Context = program.Declarations
	plan, err := engine.Build(logical, false, 0)
	if err != nil {
		return nil, err
	}
	var defs []*engine.Definition
	seen := map[*engine.Definition]bool{}
	for id := range relations {
		for _, def := range plan.Reachable(id) {
			if !seen[def] {
				defs = append(defs, def)
				seen[def] = true
			}
		}
	}
	signatures := engine.Signatures(defs, runtime)
	for _, name := range d.Predicates {
		for arity := 1; arity <= 3; arity++ {
			id := engine.Relation{Name: name, Arity: arity}
			if !relations[id] {
				continue
			}
			if auth && name == "authorize" {
				id.Name = "allow"
			}
			group := SignatureGroup{Predicate: name, Arity: arity, Signatures: [][]string{}}
			for _, sig := range signatures[id] {
				types := make([]string, len(sig))
				for i, tag := range sig {
					types[i] = publicType(tag)
				}
				group.Signatures = append(group.Signatures, types)
			}
			slices.SortFunc(group.Signatures, slices.Compare[[]string])
			d.PredicateSignatures = append(d.PredicateSignatures, group)
		}
	}
	if auth {
		d.describeActions(program, defs, runtime)
	}
	return d, nil
}

func publicType(tag string) string {
	switch tag {
	case "":
		return "any"
	case "integer":
		return "int"
	}
	return strings.TrimPrefix(tag, "identity:")
}

// sortMetadata follows the encoded field order of the protocol.
func sortMetadata[T any](items []T) {
	slices.SortFunc(items, func(a, b T) int {
		left, _ := json.Marshal(a)
		right, _ := json.Marshal(b)
		return slices.Compare(left, right)
	})
}

// defaultTables supplies logical declarations with the default physical layout.
func (d *Description) defaultTables(program language.Program) {
	for _, decl := range program.Declarations {
		if slices.ContainsFunc(program.Context, func(ctx language.Context) bool {
			return ctx.Predicate == decl.Predicate && slices.Equal(ctx.Terms, decl.Terms)
		}) || slices.ContainsFunc(program.Sources, func(src language.Source) bool {
			return src.Predicate == decl.Predicate && len(src.Columns) == len(decl.Terms)
		}) {
			continue
		}
		table := TableDescription{TableName: decl.Predicate, Predicate: decl.Predicate}
		for i, term := range decl.Terms {
			typ := "text"
			switch term.Tag {
			case "integer":
				typ = "bigint"
			case "boolean", "timestamptz":
				typ = term.Tag
			}
			table.Columns = append(table.Columns, ColumnDescription{fmt.Sprintf("c%d", i), typ})
		}
		d.Tables = append(d.Tables, table)
	}
}
