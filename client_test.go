package verdict_test

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/postgres"
	"useverdict.dev/go/verdict/sqlgen"
)

func TestConcurrentTemplateBindsCurrentInt64(t *testing.T) {
	backend, err := postgres.NewBackend(postgres.Config{Adapter: echoAdapter{}})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@context declare number(value: int);
			projected(value) if number(value);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []int64{math.MinInt64, 0, math.MaxInt64} {
		t.Run(strconv.FormatInt(value, 10), func(t *testing.T) {
			t.Parallel()
			want := verdict.Int(value)
			facts := verdict.WithContextFacts([]verdict.Fact{{Name: "number", Terms: []verdict.GroundTerm{want}}})
			for range 32 {
				result, err := client.Query(t.Context(), verdict.Query{Name: "projected", Terms: []verdict.Term{verdict.Var("value")}}, facts)
				if err != nil {
					t.Fatal(err)
				}
				if len(result.Bindings) != 1 || result.Bindings[0]["value"] != want {
					t.Fatalf("cached template bound wrong request value: %+v", result)
				}
			}
		})
	}
}

func TestFilterFallbackAndDenialErrors(t *testing.T) {
	adapter := rejectAdapter{}
	backend, err := postgres.NewBackend(postgres.Config{Adapter: adapter})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			@table("grants", actor_id: "text", resource_id: "text")
			declare grant(actor: User, resource: Document);
			allow(actor, "read", resource) if grant(actor, resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	actor, resource := verdict.Identity("User", "alice"), verdict.Identity("Document", "a")
	_, err = verdict.Filter(t.Context(), client, actor, "read", []verdict.GroundTerm{resource})
	if !errors.Is(err, rejected) {
		t.Fatalf("filter must propagate adapter failures, got %v", err)
	}
	if err := client.Enforce(t.Context(), actor, "read", resource); !errors.Is(err, rejected) {
		t.Fatalf("enforce must propagate adapter failures, got %v", err)
	}
	_, err = verdict.Filter(t.Context(), client, actor, "read", []verdict.GroundTerm{},
		verdict.WithFilterOptions[verdict.GroundTerm](verdict.WithContextFacts([]verdict.Fact{{Name: "authorize"}})))
	var invalid *verdict.EngineError
	if !errors.As(err, &invalid) || invalid.Code != "reserved-predicate" {
		t.Fatalf("empty filter must reject reserved context facts, got %v", err)
	}
}

type echoAdapter struct{}

func (echoAdapter) Query(_ context.Context, _ string, args ...any) (verdict.Rows, error) {
	if len(args) != 1 {
		return nil, errors.New("expected exactly one bound context parameter")
	}
	switch value := args[0].(type) {
	case string:
		return &echoRows{value: value}, nil
	case []int64:
		if len(value) == 1 {
			return &echoRows{value: strconv.FormatInt(value[0], 10)}, nil
		}
	}
	return nil, errors.New("expected one bound integer")
}

type echoRows struct {
	value string
	done  bool
}

func (r *echoRows) Next() bool {
	next := !r.done
	r.done = true
	return next
}
func (r *echoRows) Columns() ([]string, error) { return []string{"t0_tag", "t0_value"}, nil }
func (r *echoRows) Scan(dest ...any) error {
	*dest[0].(*string), *dest[1].(*string) = "integer", r.value
	return nil
}
func (r *echoRows) Err() error   { return nil }
func (r *echoRows) Close() error { return nil }

var rejected = errors.New("adapter rejected query")

type rejectAdapter struct{}

func (rejectAdapter) Query(context.Context, string, ...any) (verdict.Rows, error) {
	return nil, rejected
}

func TestUnresolvedSourcesFailPolicyConstruction(t *testing.T) {
	backend, err := postgres.NewBackend(postgres.Config{Adapter: rejectAdapter{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range []string{"", "declare suspended(actor: User);"} {
		t.Run("suspended "+declaration, func(t *testing.T) {
			_, err := verdict.NewAuthorizationClient(verdict.Config{
				Backend: backend,
				Program: `@database("postgres")
					@table("grants", actor_id: "text", resource_id: "text")
					declare grant(actor: User, resource: Document);` + declaration + `
					allow(actor, "read", resource) if grant(actor, resource) and not suspended(actor);`,
			})
			if err == nil {
				t.Fatal("policy with no suspension source compiled")
			}
		})
	}
}

func TestContextSupportsWildcardAndExactLiteral(t *testing.T) {
	backend, err := postgres.NewBackend(postgres.Config{Adapter: rejectAdapter{}})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{
		Backend: backend, Program: `@database("postgres")
			@context declare input(actor, flag: primitive, limit: 9223372036854775807);
			matched(true) if input(actor, flag, limit);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := verdict.Query{Name: "matched", Terms: []verdict.Term{verdict.Bool(true)}}
	actor := verdict.Identity("User", "alice")
	leaf := []verdict.GroundTerm{actor, verdict.Bool(false), verdict.Int(math.MaxInt64)}
	_, err = client.Check(t.Context(), request, verdict.WithContextFacts([]verdict.Fact{{Name: "input", Terms: leaf}}))
	if !errors.Is(err, rejected) {
		t.Fatalf("valid wildcard context did not reach execution: %v", err)
	}
	for _, invalid := range [][]verdict.GroundTerm{
		{actor, actor, verdict.Int(math.MaxInt64)},
		{actor, verdict.Bool(false), verdict.Int(math.MaxInt64 - 1)},
	} {
		_, err = client.Check(t.Context(), request, verdict.WithContextFacts([]verdict.Fact{{Name: "input", Terms: invalid}}))
		var mismatch *verdict.EngineError
		if !errors.As(err, &mismatch) || mismatch.Code != "invalid-context-fact" {
			t.Fatalf("invalid context accepted: %v", err)
		}
	}
}

func TestFragmentsRejectDynamicComparisonAndFinalBindOverflow(t *testing.T) {
	actor := verdict.Identity("User", "alice")
	client, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{
		Authorization: true,
		Program: `@database("postgres")
			@table("grants", id: "text") declare visible(resource: Document);
			@context declare signal(value);
			allow(User:alice, "read", resource) if visible(resource) and signal(value) and value > 0;`,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Document"), verdict.SQLOptions{
		ContextFacts: []verdict.Fact{{Name: "signal", Terms: []verdict.GroundTerm{actor}}},
	})
	var classified *verdict.EngineError
	if !errors.As(err, &classified) || classified.Code != "unsupported-subquery-comparison" {
		t.Fatalf("dynamic ordering was not rejected: %v", err)
	}

	client, err = verdict.NewSQLCompiler(verdict.SQLCompilerConfig{
		Authorization:  true,
		RuntimeOptions: &verdict.RuntimeOptions{MaxParameters: 4},
		Program: `@database("postgres")
			@table("grants", id: "text") declare visible(resource: Document);
			allow(User:alice, "read", resource) if visible(resource);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	column, err := verdict.Column("documents.élève$1", "")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := client.SQL().IsAuthorized(actor, "read", column, verdict.SQLOptions{})
	if err != nil || fragment.PhysicalType != "text" {
		t.Fatalf("unique output qualifier was not inferred: %v, %v", fragment.PhysicalType, err)
	}
	_, err = client.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Document"), verdict.SQLOptions{StartParameter: 5})
	if !errors.As(err, &classified) || classified.Code != "parameter-limit-exceeded" {
		t.Fatalf("final shifted bind limit enforced incorrectly: %v", err)
	}
}

func TestConstructorsRequireMatchingProfile(t *testing.T) {
	backend, err := postgres.NewBackend(postgres.Config{Adapter: echoAdapter{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, requested := range []string{"authorization", "general"} {
		for _, declared := range []string{"authorization", "general", ""} {
			t.Run(requested+"/header="+declared, func(t *testing.T) {
				source := `@database("postgres") @context declare number(value: int);`
				if declared != "" {
					source = "@profile(" + strconv.Quote(declared) + ") " + source
				}
				cfg := verdict.Config{Backend: backend, Program: source}
				authorization := requested == "authorization"
				var clientErr error
				if authorization {
					_, clientErr = verdict.NewAuthorizationClient(cfg)
				} else {
					_, clientErr = verdict.NewGeneralClient(cfg)
				}
				_, compilerErr := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
					Program: source, Authorization: authorization,
				})
				for entry, err := range map[string]error{"client": clientErr, "compiler": compilerErr} {
					if declared == "" || declared == requested {
						if err != nil {
							t.Errorf("%s rejected compatible profile: %v", entry, err)
						}
						continue
					}
					var invalid *verdict.EngineError
					want := "File declares @profile(" + strconv.Quote(declared) +
						"), which conflicts with the requested '" + requested + "' profile"
					if !errors.As(err, &invalid) || invalid.Code != "profile-mismatch" || invalid.Error() != want {
						t.Errorf("%s error = %v, want profile-mismatch: %s", entry, err, want)
					}
				}
			})
		}
	}
}

func TestClientRejectsExplicitConstantOverride(t *testing.T) {
	backend, err := postgres.NewBackend(postgres.Config{Adapter: echoAdapter{}})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			const $current_unix_time = 42;
			@context declare seed(int);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Check(t.Context(), verdict.Query{Name: "seed", Terms: []verdict.Term{verdict.Int(1)}},
		verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"current_unix_time": verdict.Int(42)}))
	assertConstOverride(t, err)
}

func TestClientRequiresExplicitCurrentUnixTime(t *testing.T) {
	backend, err := postgres.NewBackend(postgres.Config{Adapter: echoAdapter{}})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{
		Backend: backend,
		Program: `@database("postgres")
			declare $current_unix_time: int;
			@context declare seed(int);
			ready(true);
			clock($current_unix_time) if ready(true);`,
	})
	if err != nil {
		t.Fatal(err)
	}

	query := verdict.Query{Name: "clock", Terms: []verdict.Term{verdict.Var("value")}}
	_, err = client.Query(t.Context(), query)
	var invalid *verdict.EngineError
	if !errors.As(err, &invalid) || invalid.Category != "invalid-input" || invalid.Code != "missing-runtime-bindings" {
		t.Fatalf("missing clock binding error = %v; want invalid input with missing-runtime-bindings", err)
	}

	result, err := client.Query(t.Context(), query,
		verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"current_unix_time": verdict.Int(42)}))
	if err != nil || len(result.Bindings) != 1 || result.Bindings[0]["value"] != verdict.Int(42) {
		t.Fatalf("runtime query = %+v, %v; want 42", result, err)
	}
}

func TestTimestamptzMappingsRequireIntegerTerms(t *testing.T) {
	for _, physical := range []string{"timestamptz:s", "timestamptz:ms", "timestamp", "timestamptz"} {
		for _, logical := range []string{"int", "string", "boolean", "Document"} {
			t.Run(physical+"/"+logical, func(t *testing.T) {
				_, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Program: `@database("postgres")
					@table("events", stamp: "` + physical + `") declare event(stamp: ` + logical + `);`})
				if logical == "int" && strings.HasPrefix(physical, "timestamptz:") {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				var invalid *verdict.EngineError
				if !errors.As(err, &invalid) || invalid.Code != "invalid-source" {
					t.Fatalf("expected invalid-source, got %v", err)
				}
			})
		}
	}
}

func TestInvalidInlineTableDeclaration(t *testing.T) {
	backend, err := postgres.NewBackend(postgres.Config{Adapter: echoAdapter{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, term := range []string{"foo", "primitive"} {
		program := `@database("postgres") @table("t", a: "text") declare p(` + term + `);`
		for _, name := range []string{"authorization", "general", "postgres", "sqlgen"} {
			t.Run(term+"/"+name, func(t *testing.T) {
				var err error
				switch name {
				case "authorization":
					_, err = verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: program})
				case "general":
					_, err = verdict.NewGeneralClient(verdict.Config{Backend: backend, Program: program})
				case "postgres":
					_, err = postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Program: program})
				case "sqlgen":
					_, err = sqlgen.New(sqlgen.Config{Policy: program})
				}
				var invalid *verdict.EngineError
				if !errors.As(err, &invalid) || invalid.Code != "invalid-source" {
					t.Fatalf("expected invalid-source, got %v", err)
				}
			})
		}
	}
}
