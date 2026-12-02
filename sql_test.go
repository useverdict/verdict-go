package verdict_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/postgres"
)

func TestExistsCorrelatesMappedUUIDBeforeProjection(t *testing.T) {
	client := newDirectUUIDGrantClient(t)
	column, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := client.SQL().Exists(verdict.Identity("User", "alice"), "read", column, verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fragment.SQL, `"resource" = `) {
		t.Fatalf("expected native UUID correlation in the mapped scan:\n%s", fragment.SQL)
	}
}

func TestEnumerateProjectsMappedUUIDWithoutTextRoundTrip(t *testing.T) {
	client := newDirectUUIDGrantClient(t)
	fragment, err := client.SQL().Enumerate(verdict.Identity("User", "alice"), "read", verdict.Typed("Document"), verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fragment.SQL, "::uuid") || strings.Contains(fragment.SQL, " ~ ") {
		t.Fatalf("expected native UUID projection without conversion:\n%s", fragment.SQL)
	}
}

func TestFragmentsValidateInputsBeforeFoldingEmptyResults(t *testing.T) {
	client := newDirectUUIDGrantClient(t)
	actor := verdict.Identity("User", "alice")
	for _, test := range []struct {
		name   string
		action string
		opts   verdict.SQLOptions
	}{
		{name: "invalid runtime binding", action: "write", opts: verdict.SQLOptions{
			RuntimeBindings: map[string]verdict.GroundTerm{"bad": {}},
		}},
		{name: "invalid action shorthand", action: "read\x00"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := client.SQL().Enumerate(actor, test.action, verdict.Typed("Document"), test.opts)
			var classified *verdict.EngineError
			if !errors.As(err, &classified) || classified.Code != "invalid-term" {
				t.Fatalf("expected invalid-term before folding, got %v", err)
			}
		})
	}
}

func TestFragmentsFoldMissingContextWithoutAllocatingBinds(t *testing.T) {
	client, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Authorization: true, Program: `
		@database("postgres")
		@context declare eligible(actor: User, resource: Document);
		allow(actor, "read", resource) if eligible(actor, resource);
	`})
	if err != nil {
		t.Fatal(err)
	}
	composer := client.SQL()
	actor := verdict.Identity("User", "alice")
	column, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	options := verdict.SQLOptions{PhysicalType: "uuid", StartParameter: 65534}
	for _, test := range []struct {
		sql     string
		compile func() (verdict.SQLFragment, error)
	}{
		{`SELECT NULL::uuid AS "value" WHERE FALSE`, func() (verdict.SQLFragment, error) {
			return composer.Enumerate(actor, "read", verdict.Typed("Document"), options)
		}},
		{"FALSE", func() (verdict.SQLFragment, error) {
			return composer.Exists(actor, "read", column, options)
		}},
	} {
		t.Run(test.sql, func(t *testing.T) {
			fragment, err := test.compile()
			if err != nil {
				t.Fatal(err)
			}
			if fragment.SQL != test.sql || len(fragment.Parameters) != 0 || fragment.NextParameter != options.StartParameter {
				t.Fatalf("expected empty fragment with unchanged bind offset, got %+v", fragment)
			}
		})
	}
}

func TestCompileBindsMappedQueriesWithoutConnection(t *testing.T) {
	compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
		Program: `@database("postgres")
			visible(actor, resource) if grant(actor, resource);`,
		SourcesJSON: []byte(`[{
			"predicate": "grant",
			"schema": "public",
			"table": "grants",
			"provenance": {"line": 1, "column": 1},
			"terms": [
				{"column": "actor", "physicalType": "text", "type": {"kind": "identity", "type": "User"}},
				{"column": "resource", "physicalType": "text", "type": {"kind": "identity", "type": "Document"}}
			]
		}]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	resource := verdict.Identity("Document", "doc")
	for _, test := range []struct {
		mode verdict.CompileMode
		term verdict.Term
	}{
		{verdict.CompileCheck, resource},
		{verdict.CompileBindings, verdict.TypedVar("Document", "resource")},
		{verdict.CompileProof, resource},
	} {
		t.Run(string(test.mode), func(t *testing.T) {
			query := verdict.Query{Name: "visible", Terms: []verdict.Term{actor, test.term}}
			statement, err := compiler.Compile(query, test.mode)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(statement.SQL, `"public"."grants"`) || strings.Contains(statement.SQL, "alice") ||
				!slices.Contains(statement.Parameters, any("alice")) ||
				!slices.Contains(statement.ParameterOrigins, "query:0") {
				t.Fatalf("expected a mapped statement with a bound actor, got %+v", statement)
			}
		})
	}
}

func newDirectUUIDGrantClient(t *testing.T) *verdict.SQLCompiler {
	t.Helper()
	client, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Authorization: true, Program: `
		@database("postgres")
		@table("grants", actor: "text", resource: "uuid")
		declare grant(actor: User, resource: Document);
		eligible(actor, resource) if grant(actor, resource);
		allow(actor, "read", resource) if eligible(actor, resource);
	`})
	if err != nil {
		t.Fatal(err)
	}
	return client
}
