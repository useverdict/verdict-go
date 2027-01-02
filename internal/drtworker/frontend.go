package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type frontendRequest struct {
	ID, Op, PolicyVd, Dialect, Profile, HostMode        string
	IgnoreDatabaseDirectives, SynthesizeUndeclaredFacts bool
}

type frontendResponse struct {
	ID           string         `json:"id"`
	OK           bool           `json:"ok"`
	Accepted     bool           `json:"accepted"`
	ErrorMessage string         `json:"errorMessage,omitempty"`
	Describe     map[string]any `json:"describe,omitempty"`
}

// serveFrontend handles independent requests without a database connection.
func serveFrontend(in io.Reader, out io.Writer) error {
	decoder, encoder := json.NewDecoder(in), json.NewEncoder(out)
	for {
		var request frontendRequest
		if err := decoder.Decode(&request); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		result, err := request.describe()
		response := frontendResponse{ID: request.ID, OK: true, Accepted: err == nil, Describe: result}
		if err != nil {
			response.ErrorMessage = err.Error()
		}
		if err := encoder.Encode(response); err != nil {
			return err
		}
	}
}

// describe exposes the mapped compiler's existing metadata. Unsupported host
// options are reported as rejected requests rather than simulated by the worker.
func (req frontendRequest) describe() (result map[string]any, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = fmt.Errorf("compiler failed to describe program")
		}
	}()
	if req.Op != "frontend" || req.HostMode != "" && req.HostMode != "mapped" || req.IgnoreDatabaseDirectives || req.SynthesizeUndeclaredFacts {
		return nil, fmt.Errorf("unsupported frontend request")
	}
	program, err := language.Parse(req.PolicyVd)
	if err != nil {
		return nil, err
	}
	profile := req.Profile
	if profile == "" {
		profile = program.Profile
	}
	if profile == "" {
		profile = "authorization"
	}
	if profile != "authorization" && profile != "general" || program.Profile != "" && program.Profile != profile {
		return nil, fmt.Errorf("invalid profile")
	}
	plan, err := engine.Build(program, profile == "authorization", 0)
	if err != nil {
		return nil, err
	}
	if req.Dialect == "" {
		req.Dialect = program.Database
	}
	if req.Dialect != "postgres" && req.Dialect != "sqlite" {
		return nil, fmt.Errorf("unknown dialect")
	}
	globals := []any{}
	runtime := map[string]values.GroundTerm{}
	tables, contexts, groups := []any{}, []any{}, []any{}
	names, entities := map[string]bool{}, map[string]bool{}
	relations := map[engine.Relation]bool{}
	logical := func(tag string) string {
		if tag == "integer" {
			return "int"
		}
		if strings.HasPrefix(tag, "identity:") {
			entities[strings.TrimPrefix(tag, "identity:")] = true
		}
		return strings.TrimPrefix(tag, "identity:")
	}
	for _, name := range slices.Sorted(maps.Keys(program.RuntimeTypes)) {
		tag := program.RuntimeTypes[name]
		runtime[name] = values.Sample(tag)
		globals = append(globals, map[string]string{"name": name, "type": logical(tag)})
	}
	for _, rule := range program.Rules {
		if !rule.Synthetic {
			relations[engine.Of(rule.Head)] = true
		}
	}
	if profile == "authorization" {
		relations[engine.Relation{Name: "authorize", Arity: 3}] = true
	}
	for _, src := range program.Sources {
		columns := []any{}
		for _, col := range src.Columns {
			columns = append(columns, map[string]string{"name": col.Name, "sqlType": col.Physical})
		}
		name := src.Table
		if src.Schema != "" {
			name = src.Schema + "." + name
		}
		table := map[string]any{"tableName": name, "predicate": src.Predicate, "columns": columns}
		if src.PrimaryKey != "" {
			table["primaryKey"] = src.PrimaryKey
		}
		tables = append(tables, table)
	}
	for _, ctx := range program.Context {
		types := []string{}
		for _, term := range ctx.Terms {
			types = append(types, logical(term.Tag))
		}
		contexts = append(contexts, map[string]any{"predicate": ctx.Predicate, "argumentTypes": types})
	}
	for _, decl := range program.Declarations {
		relations[engine.Relation{Name: decl.Predicate, Arity: len(decl.Terms)}] = true
	}
	for _, fact := range program.Facts {
		relations[engine.Relation{Name: fact.Name, Arity: len(fact.Terms)}] = true
	}
	if profile == "authorization" {
		for id := range relations {
			if id.Name == "allow" || id.Name == "deny" {
				return nil, fmt.Errorf("unsupported authorization action metadata")
			}
		}
	}
	for id := range relations {
		names[id.Name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		for arity := 1; arity <= 3; arity++ {
			id := engine.Relation{Name: name, Arity: arity}
			if !relations[id] {
				continue
			}
			signatures := [][]string{}
			if id.Name == "authorize" && profile == "authorization" {
				groups = append(groups, map[string]any{"predicate": name, "arity": arity, "signatures": signatures})
				continue
			}
			for _, sig := range engine.Signatures(plan.Reachable(id), runtime)[id] {
				types := []string{}
				for _, tag := range sig {
					types = append(types, logical(tag))
				}
				signatures = append(signatures, types)
			}
			slices.SortFunc(signatures, slices.Compare[[]string])
			groups = append(groups, map[string]any{"predicate": name, "arity": arity, "signatures": signatures})
		}
	}
	return map[string]any{
		"protocolVersion": 1, "dialect": req.Dialect, "profile": profile,
		"tables": tables, "contextPredicates": contexts, "globals": globals,
		"predicates":  append([]string{}, slices.Sorted(maps.Keys(names))...),
		"entityTypes": append([]string{}, slices.Sorted(maps.Keys(entities))...),
		"actions":     []any{}, "predicateSignatures": groups, "authorizations": []any{},
		"dataInvariants": []any{},
	}, nil
}
