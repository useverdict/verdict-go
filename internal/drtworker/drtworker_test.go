package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict/internal/codegen"
)

func TestResolveModuleRoot(t *testing.T) {
	realRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	t.Run("env override", func(t *testing.T) {
		t.Setenv("VERDICT_GO_MODULE_DIR", realRoot)
		got, err := resolveModuleRoot()
		if err != nil {
			t.Fatalf("resolveModuleRoot() failed: %v", err)
		}
		if got != realRoot {
			t.Fatalf("got %q, want %q", got, realRoot)
		}
	})

	t.Run("invalid env override fails", func(t *testing.T) {
		emptyDir := t.TempDir()
		t.Setenv("VERDICT_GO_MODULE_DIR", emptyDir)
		if _, err := resolveModuleRoot(); err == nil {
			t.Fatal("expected error for VERDICT_GO_MODULE_DIR without useverdict.dev/go/verdict go.mod")
		}
	})

	t.Run("walks upward from working directory", func(t *testing.T) {
		t.Setenv("VERDICT_GO_MODULE_DIR", "")
		got, err := resolveModuleRoot()
		if err != nil {
			t.Fatalf("resolveModuleRoot() failed: %v", err)
		}
		if got != realRoot {
			t.Fatalf("got %q, want %q", got, realRoot)
		}
	})
}

func TestWriteTempModuleFiles(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	srcMod := strings.Join([]string{
		"module useverdict.dev/go/verdict",
		"",
		"go 1.25.0",
		"",
		"require (",
		"\tgithub.com/jackc/pgx/v5 v5.7.6",
		")",
		"",
		"require (",
		"\tgolang.org/x/sync v0.13.0 // indirect",
		")",
		"",
	}, "\n")
	srcSum := "github.com/jackc/pgx/v5 v5.7.6 h1:example=\n"

	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(srcMod), 0o644); err != nil {
		t.Fatalf("write src go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.sum"), []byte(srcSum), 0o644); err != nil {
		t.Fatalf("write src go.sum: %v", err)
	}

	if err := writeTempModuleFiles(srcDir, dstDir); err != nil {
		t.Fatalf("writeTempModuleFiles() failed: %v", err)
	}

	gotModBytes, err := os.ReadFile(filepath.Join(dstDir, "go.mod"))
	if err != nil {
		t.Fatalf("read dst go.mod: %v", err)
	}
	gotMod := string(gotModBytes)
	absSrcDir, err := filepath.Abs(srcDir)
	if err != nil {
		t.Fatalf("abs srcDir: %v", err)
	}
	wantSubstrings := []string{
		"module verdict_aot_batch",
		"go 1.25.0",
		"require useverdict.dev/go/verdict v0.0.0",
		"github.com/jackc/pgx/v5 v5.7.6",
		"golang.org/x/sync v0.13.0 // indirect",
		"replace useverdict.dev/go/verdict => " + absSrcDir,
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(gotMod, want) {
			t.Errorf("generated go.mod missing %q\n--- go.mod ---\n%s", want, gotMod)
		}
	}

	gotSumBytes, err := os.ReadFile(filepath.Join(dstDir, "go.sum"))
	if err != nil {
		t.Fatalf("read dst go.sum: %v", err)
	}
	if string(gotSumBytes) != srcSum {
		t.Fatalf("copied go.sum = %q, want %q", string(gotSumBytes), srcSum)
	}
}

func TestNegativeStdioRejectsMalformedInputs(t *testing.T) {
	cases := []NegativeRequest{
		{
			ID:       "malformed-vd-declare",
			PolicyVd: "declare p(foo);",
		},
		{
			ID:       "untyped-table-arg",
			PolicyVd: "@database(\"postgres\")\n@table(\"tbl_neg_probe\", c0: \"text\") declare neg_probe(foo);\n",
		},
		{
			ID:        "malformed-host-sql",
			PolicyVd:  "@database(\"postgres\")\n@table(\"permissions\", actor: \"text\", resource: \"text\") declare direct(User, Document);\nallow(u, \"read\", d) if direct(u, d);\n",
			InlineSQL: "SELECT verdict.is_authorized(User($1::text), 'read', Document(c.id::text)",
		},
	}

	var input bytes.Buffer
	for _, req := range cases {
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal request %s: %v", req.ID, err)
		}
		input.Write(raw)
		input.WriteByte('\n')
	}

	var output bytes.Buffer
	if err := ServeNegativeStdio(&input, &output); err != nil {
		t.Fatalf("ServeNegativeStdio() failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != len(cases) {
		t.Fatalf("got %d responses, want %d:\n%s", len(lines), len(cases), output.String())
	}

	for i, line := range lines {
		var resp NegativeResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("unmarshal response %d (%q): %v", i, line, err)
		}
		if resp.ID != cases[i].ID {
			t.Errorf("response %d ID = %q, want %q", i, resp.ID, cases[i].ID)
		}
		if !resp.OK {
			t.Errorf("response %d (%s) not ok: %+v", i, resp.ID, resp.Error)
		}
		if resp.Rejected == nil || !*resp.Rejected {
			t.Errorf("response %d (%s) expected rejected=true, got %v", i, resp.ID, resp.Rejected)
		}
	}
}

func TestBuildAOTBundleSpecClosedVariableActionDomain(t *testing.T) {
	bundle := SemanticBundle{Rules: Rules{Allows: []RuleAst{{Head: RuleHead{Terms: []RuleTerm{{Kind: "var", TypeName: "User"}, {Kind: "var", TypeName: "string"}, {Kind: "var", TypeName: "Document"}}}}}}, Requests: []BundleRequest{{Operations: []BundleOperation{{Action: "read"}, {Action: "write"}}}}}
	cases := []struct {
		name, policy string
		actions      []string
	}{
		{"closed", `@table("owners", u: "text", d: "text") declare is_owner(User, Document); allow(u: User, act: string, d: Document) if is_owner(u, d) and act = "read";`, []string{"read"}},
		{"open", `@table("perms", u: "text", act: "text", d: "text") declare perm(User, string, Document); allow(u: User, act: string, d: Document) if perm(u, act, d);`, []string{"read", "write"}},
		{"contradiction", `@table("owners", u: "text", d: "text") declare is_owner(User, Document); allow(u: User, act: string, d: Document) if is_owner(u, d) and act = "read" and act = "write";`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.policy = `@database("postgres")` + "\n" + tc.policy
			spec, err := buildAOTBundleSpec(bundle, tc.policy)
			if err != nil {
				t.Fatal(err)
			}
			if got := spec.Resources["Document"].Actions; !slices.Equal(got, tc.actions) {
				t.Fatalf("actions = %v, want %v", got, tc.actions)
			}
			if tc.actions == nil {
				if _, ok := spec.Resources["Document"]; ok {
					t.Fatal("contradictory resource was included")
				}
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "policy.vd"), []byte(tc.policy), 0600); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(dir, "verdict.gen.yaml")
			if err := os.WriteFile(config, []byte(renderVerdictGenYAML("generated", "generated", "specialized", "pgx/v5", spec)), 0600); err != nil {
				t.Fatal(err)
			}
			err = codegen.Generate(config, false)
			if tc.name == "contradiction" {
				if err == nil || !strings.Contains(err.Error(), "declare at least one authorization resource or query") {
					t.Fatalf("empty config error = %v", err)
				}
				response, wErr := evaluateEmptyAOTBundle(WorkerRequest{ID: "bundle", Bundle: SemanticBundle{Requests: []BundleRequest{{ID: "request", Operations: []BundleOperation{{ID: "a", Kind: "authorize"}, {ID: "e", Kind: "enumerate"}, {ID: "f", Kind: "filter"}}}}}})
				if wErr != nil || !response.OK || response.ID != "bundle" || len(response.Requests) != 1 || response.Requests[0].ID != "request" {
					t.Fatalf("empty response = %+v, error = %+v", response, wErr)
				}
				ops := response.Requests[0].Operations
				for _, op := range ops {
					raw, err := json.Marshal(op.Telemetry)
					if err != nil || string(raw) != `{"sql":[],"paramCount":0}` {
						t.Fatalf("empty operation telemetry = %s, error = %v", raw, err)
					}
				}
				if len(ops) != 3 || ops[0].ID != "a" || ops[0].Result.Value == nil || *ops[0].Result.Value || ops[1].ID != "e" || ops[1].Result.Kind != "values" || ops[1].Result.Values == nil || len(ops[1].Result.Values) != 0 || ops[2].ID != "f" || ops[2].Result.Kind != "values" || ops[2].Result.Values == nil || len(ops[2].Result.Values) != 0 {
					t.Fatalf("empty operations = %+v", ops)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOperationTelemetry(t *testing.T) {
	ctx, trace := beginTrace(context.Background(), nil)
	tracer := queryTracer{}
	for _, sql := range []string{"CREATE TABLE t (id int)", "INSERT INTO t VALUES ($1)", "SELECT $1", "WITH q AS (SELECT $1, $2) SELECT * FROM q"} {
		tracer.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: sql, Args: append([]any{pgx.QueryResultFormatsByOID{}}, make([]any, strings.Count(sql, "$"))...)})
	}
	tracer.TraceQueryStart(context.Background(), nil, pgx.TraceQueryStartData{SQL: "SELECT 1"})
	if !slices.Equal(trace.SQL, []string{"SELECT $1", "WITH q AS (SELECT $1, $2) SELECT * FROM q"}) || trace.ParamCount != 3 {
		t.Fatalf("unexpected telemetry: %+v", trace)
	}
}

func TestExplainBeforeCandidateTableReplacement(t *testing.T) {
	dsn := os.Getenv("VERDICT_PG_TEST_URL")
	if dsn == "" {
		t.Skip("VERDICT_PG_TEST_URL is unset")
	}
	ctx := context.Background()
	w, err := NewWorker(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close(ctx)
	var bundle SemanticBundle
	if err := json.Unmarshal([]byte(`{
 "level":"physical-sql","renderedPolicyVd":"@database(\"postgres\")",
 "physicalTables":[{"tableName":"owners","columns":[{"name":"id","sqlType":"uuid"}],
 "indexes":[{"name":"owner_lookup","method":"btree","columns":["id"]}]}]
 }`), &bundle); err != nil {
		t.Fatal(err)
	}
	prepared, workerErr := PrepareLevel2(bundle)
	if workerErr != nil {
		t.Fatal(workerErr)
	}
	if err := provisionLevel2Tables(ctx, w.exec, w.schema, prepared.DDL, bundle.PhysicalTables); err != nil {
		t.Fatal(err)
	}
	var before, after string
	if err := w.pool.QueryRow(ctx, "SHOW enable_seqscan").Scan(&before); err != nil {
		t.Fatal(err)
	}
	opCtx, trace := beginTrace(ctx, w.pool)
	for _, typ := range []string{"uuid", "text"} {
		if err := populateCandidateTable(opCtx, w.exec, "candidates", typ, nil); err != nil {
			t.Fatal(err)
		}
		sqlText := "SELECT id FROM candidates"
		if typ == "uuid" {
			sqlText = "SELECT id FROM owners WHERE id IN (SELECT id FROM candidates)"
		}
		if _, err := queryTypedColumnValues(opCtx, w.exec, "User", sqlText); err != nil {
			t.Fatal(err)
		}
	}
	if err := explainPending(opCtx); err != nil {
		t.Fatal(err)
	}
	if len(trace.Explain) != 2 || !bytes.Contains(trace.Explain[0], []byte("owner_lookup")) || len(trace.SQL) != 2 {
		t.Fatalf("unexpected plans: %s", trace.Explain)
	}
	if err := w.pool.QueryRow(ctx, "SHOW enable_seqscan").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("enable_seqscan changed from %s to %s", before, after)
	}
}

func TestGeneralProfile(t *testing.T) {
	dsn := os.Getenv("VERDICT_PG_TEST_URL")
	if dsn == "" {
		t.Skip("VERDICT_PG_TEST_URL is unset")
	}
	ctx := context.Background()
	for _, tc := range []struct{ name, profile, predicate string }{
		{"explicit", `@profile("general")`, "owner"},
		{"ordinary allow", "", "allow"},
		{"query only", "", "owner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b SemanticBundle
			if err := json.Unmarshal([]byte(`{"level":"physical-sql","physicalTables":[{"tableName":"owners","columns":[{"name":"u","sqlType":"text"},{"name":"d","sqlType":"text"}],"rows":[{"u":{"kind":"identity","entityType":"User","id":"u"},"d":{"kind":"identity","entityType":"Document","id":"d"}}]}],"requests":[{"id":"r","operations":[{"id":"q","kind":"query","args":[{"free":"u","typeName":"User"},{"free":"d","typeName":"Document"}]}]}]}`), &b); err != nil {
				t.Fatal(err)
			}
			b.RenderedPolicyVd = tc.profile + "\n" + `@database("postgres") @table("owners", u: "text", d: "text") declare ` + tc.predicate + "(User, Document);"
			b.Declarations.Predicates = []PredicateDecl{{Name: tc.predicate, ArgTypes: []string{"User", "Document"}, Kind: "fact"}}
			b.Requests[0].Operations[0].Predicate = tc.predicate
			for _, adapter := range []string{AdapterPGX, AdapterStdSQL} {
				w, err := NewWorkerWithOptions(ctx, WorkerOptions{DSN: dsn, Adapter: adapter})
				if err != nil {
					t.Fatal(err)
				}
				defer w.Close(ctx)
				results, workerErr := w.EvaluateBundle(ctx, b)
				if workerErr != nil {
					t.Fatal(workerErr)
				}
				op := results[0].Operations[0]
				if len(op.Result.Tuples) != 1 || op.Telemetry == nil || len(op.Telemetry.SQL) != 1 || len(op.Telemetry.Explain) != 1 {
					t.Fatalf("unexpected result: %+v", op)
				}
			}
			w, err := NewWorkerWithOptions(ctx, WorkerOptions{DSN: dsn, SQLGenInline: true})
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close(ctx)
			if _, workerErr := w.EvaluateBundle(ctx, b); workerErr == nil || workerErr.Code != "UNSUPPORTED_CAPABILITY" {
				t.Fatalf("inline result: %+v", workerErr)
			}
		})
	}
}

func TestAOTQueryAlternatives(t *testing.T) {
	b := SemanticBundle{Declarations: Declarations{Predicates: []PredicateDecl{
		{Name: "allow", ArgTypes: []string{"User", "Document"}},
		{Name: "allow__1", SourceName: "allow", ArgTypes: []string{"ServiceAccount", "Document"}},
	}}}
	var ops []BundleOperation
	for _, actor := range []string{"User", "ServiceAccount"} {
		ops = append(ops, BundleOperation{Kind: "query", Predicate: "allow", Args: []QueryArg{
			{Bound: &GroundValue{Kind: "identity", EntityType: actor, ID: "reviewer"}},
			{Bound: &GroundValue{Kind: "identity", EntityType: "Document", ID: "draft"}},
		}})
	}
	b.Requests = []BundleRequest{{Operations: ops}}
	spec, err := buildAOTBundleSpec(b, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.OrderedQueries) != 2 || spec.OrderedQueries[1].Inputs[0].TypeName != "ServiceAccount" {
		t.Fatalf("query variants = %+v", spec.OrderedQueries)
	}
}
