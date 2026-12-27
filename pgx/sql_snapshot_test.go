package pgx_test

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/sqllex"
	adapter "useverdict.dev/go/verdict/pgx"
)

var updateSQLSnapshots = flag.Bool("update-sql-snapshots", false, "update SQL snapshot files")

func TestSQLSnapshots(t *testing.T) {
	id := verdict.Identity
	str := verdict.String
	v := verdict.Var
	alice := id("User", "alice")
	doc := func(s string) verdict.GroundTerm { return id("Document", s) }
	invoiceUser := id("User", "00000000-0000-0000-0000-000000000001")
	itemID := func(n int) string { return fmt.Sprintf("00000000-0000-0000-0000-%012d", n) }
	itemUser := id("User", itemID(91))
	runtime := verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"org_id": id("Organization", itemID(98))})
	type scenario struct {
		suite, name, predicate string
		terms                  []verdict.Term
		mode                   verdict.CompileMode
		want                   []string
		options                []verdict.CallOption
		recursive              *bool
	}
	check := func(suite, name, predicate string, want bool, terms ...verdict.Term) scenario {
		return scenario{suite, name, predicate, terms, verdict.CompileCheck, []string{fmt.Sprint(want)}, nil, nil}
	}
	bindings := func(suite, name, predicate string, want []string, terms ...verdict.Term) scenario {
		return scenario{suite, name, predicate, terms, verdict.CompileBindings, want, nil, nil}
	}
	authenticated := check("document-context", "authenticated", "allow", true, alice, doc("draft"))
	authenticated.options = []verdict.CallOption{verdict.WithContextFacts([]verdict.Fact{{Name: "authenticated", Terms: []verdict.GroundTerm{alice}}})}
	cases := []scenario{
		check("authorization-client", "allow", "authorize", true, alice, str("read"), doc("leaf")),
		check("authorization-client", "deny-precedence", "authorize", false, alice, str("read"), doc("blocked")),
		bindings("authorization-client", "enumerate-distinct", "authorize", []string{"identity:Document/leaf", "identity:Document/root"}, alice, str("read"), v("document")),
		authenticated,
		check("document-context", "anonymous", "allow", false, alice, doc("draft")),
		check("folder-access", "inherited", "allow", true, str("alice"), str("child")),
		check("folder-access", "disconnected", "allow", false, str("alice"), str("orphan")),
		check("indexed-memberships", "view-check", "allow", true, alice, id("Team", "infra")),
		bindings("indexed-memberships", "view-memberships", "allow", []string{"identity:Team/infra"}, alice, v("team")),
		check("invoice-approval", "matches-bigint", "approval_amount", true, invoiceUser, id("Invoice", "open"), verdict.Int(9223372036854775807)),
		check("invoice-approval", "closed-invoice", "approval_amount", false, invoiceUser, id("Invoice", "closed"), verdict.Int(17)),
		bindings("invoice-approval", "returns-bigint", "approval_amount", []string{"integer/9223372036854775807"}, invoiceUser, id("Invoice", "open"), v("amount")),
		check("principal-alternatives", "user-grant", "allow", true, id("User", "reviewer"), doc("draft")),
		check("principal-alternatives", "service-grant", "allow", true, id("ServiceAccount", "reviewer"), doc("status")),
		check("principal-alternatives", "same-id-wrong-type", "allow", false, id("ServiceAccount", "reviewer"), doc("draft")),
		bindings("principal-alternatives", "list-grantees", "allow", []string{"identity:User/reviewer"}, v("actor"), doc("draft")),
		check("project-roles", "viewer-reads", "allow", true, alice, str("read"), doc("overview")),
		check("project-roles", "viewer-cannot-write", "allow", false, alice, str("write"), doc("overview")),
		check("project-roles", "editor-writes", "allow", true, id("User", "bob"), str("write"), doc("overview")),
		check("project-roles", "blocked-editor", "allow", false, id("User", "bob"), str("read"), doc("draft")),
		bindings("project-roles", "documents-for-editor", "allow", []string{"identity:Document/overview"}, id("User", "bob"), str("read"), v("document")),
		bindings("project-roles", "documents-for-both-roles", "allow", []string{"identity:Document/roadmap", "identity:Document/roadmap"}, id("User", "dana"), str("read"), v("document")),
		check("inline-literals", "check", "authorize", true, id("Item", "one"), str("edit"), doc("a")),
		bindings("inline-literals", "enumerate", "authorize", []string{"identity:Document/a", "identity:Document/b"}, id("Item", "one"), str("edit"), v("document")),
		bindings("inline-literals", "role-specific-negation", "authorize", []string{"identity:Document/b"}, id("Item", "one"), str("review"), v("document")),
		bindings("inline-literals", "correlated-roles", "authorize", []string{"identity:Document/a"}, id("Item", "one"), str("archive"), v("document")),
		bindings("rule-body-wildcard", "requires-non-null-wildcard-column", "visible", []string{"identity:Secret/assigned"}, v("secret_id")),
		check("rule-body-wildcard", "supplies-head-wildcards", "blocked", true, id("Secret", "assigned"), str("edit"), id("Environment", "other")),
	}
	cases = append(cases, check("item-role-lineage", "same-key-folder", "known_folder", true, id("Item", itemID(1))), check("item-role-lineage", "same-key-distinct-rows", "shared_with_both_roles", true, id("Item", itemID(6))))
	for _, action := range []string{"view", "edit"} {
		tc := check("item-role-lineage", action+"-authorize", "authorize", true, itemUser, str(action), id("Item", itemID(4)))
		tc.options = []verdict.CallOption{runtime}
		cases = append(cases, tc)
	}
	// Stratified permission delegation: acyclic cross-entity and same-entity
	// cross-action delegation compile to flat SQL, while the cyclic folder
	// ancestry on the same has_permission predicate requires WITH RECURSIVE.
	delegation := func(tc scenario, recursive bool) scenario {
		tc.recursive = &recursive
		return tc
	}
	cases = append(cases,
		delegation(check("permission-delegation", "task-read", "authorize", true, alice, str("read"), id("Task", "agenda")), false),
		delegation(check("permission-delegation", "task-read-denied", "authorize", false, id("User", "carol"), str("read"), id("Task", "agenda")), false),
		delegation(bindings("permission-delegation", "task-enumerate", "authorize", []string{"identity:Task/agenda", "identity:Task/minutes"}, alice, str("read"), verdict.TypedVar("Task", "task")), false),
		delegation(check("permission-delegation", "folder-write-from-admin", "authorize", true, alice, str("write"), id("Folder", "team")), false),
		delegation(check("permission-delegation", "folder-write-without-admin", "authorize", false, id("User", "bob"), str("write"), id("Folder", "team")), false),
		delegation(check("permission-delegation", "folder-inherited-read", "authorize", true, id("User", "bob"), str("read"), id("Folder", "grandchild")), true),
	)
	for _, tc := range cases {
		t.Run(tc.suite+"/"+tc.name, func(t *testing.T) {
			compiler, ddl := snapshotCompiler(t, tc.suite)
			statement, err := compiler.Compile(verdict.Query{Name: tc.predicate, Terms: tc.terms}, tc.mode, tc.options...)
			if err != nil {
				t.Fatal(err)
			}
			if tc.recursive != nil && strings.Contains(statement.SQL, "WITH RECURSIVE") != *tc.recursive {
				t.Fatalf("WITH RECURSIVE present = %t, want %t\n%s", !*tc.recursive, *tc.recursive, statement.SQL)
			}
			assertSQLSnapshot(t, tc.suite, tc.name, statement.SQL, statement.Parameters)
			t.Run("postgres", func(t *testing.T) { assertSnapshotRows(t, ddl, statement.SQL, statement.Parameters, tc.want) })
		})
	}
}

func snapshotFixture(t *testing.T, suite string) (string, string) {
	t.Helper()
	dir := filepath.Join("testdata", "sql-snapshots", suite)
	if suite == "item-role-lineage" {
		dir = filepath.Join("..", "internal", "aotscenarios", suite)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return read("policy.vd"), read("schema.sql")
}

func snapshotCompiler(t *testing.T, suite string) (*verdict.SQLCompiler, string) {
	t.Helper()
	policy, ddl := snapshotFixture(t, suite)
	config := verdict.SQLCompilerConfig{Program: policy, UseSearchPath: true}
	switch suite {
	case "authorization-client", "item-role-lineage", "permission-delegation", "sql-composition", "inline-literals":
		config.Authorization = true
	}
	compiler, err := verdict.NewSQLCompiler(config)
	if err != nil {
		t.Fatal(err)
	}
	return compiler, ddl
}

func assertSQLSnapshot(t *testing.T, suite, name, sql string, args []any) {
	t.Helper()
	parameters, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	got := "-- Parameters: " + string(parameters) + "\n\n" + sqllex.Format(sql)
	path := filepath.Join("testdata", "sql-snapshots", suite, name+".sql")
	if *updateSQLSnapshots {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("SQL changed; run go test ./pgx -run TestSQLSnapshots -update-sql-snapshots to update %s\n%s", path, got)
	}
}

func assertSnapshotRows(t *testing.T, ddl, sql string, args []any, want []string) {
	t.Helper()
	pool := testPool(t, ddl)
	rows, err := pool.Query(t.Context(), sql, args...)
	if err != nil {
		t.Fatal(err, sql)
	}
	got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		values, err := row.Values()
		if err != nil {
			return "", err
		}
		parts := make([]string, len(values))
		for i, value := range values {
			parts[i] = fmt.Sprint(value)
		}
		return strings.Join(parts, "/"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v\n%s", got, want, sql)
	}
}

func TestSQLSnapshotFragments(t *testing.T) {
	alice := verdict.Identity("User", "alice")
	column := func(ref, typ string) verdict.SQLColumn {
		c, err := verdict.Column(ref, typ)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	run := func(t *testing.T, suite, name, ddl string, fragment verdict.SQLFragment, err error, wrap func(string) string, args []any, want []string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if args == nil {
			args = fragment.Parameters
		}
		sql := wrap(fragment.SQL)
		assertSQLSnapshot(t, suite, name, sql, args)
		t.Run("postgres", func(t *testing.T) { assertSnapshotRows(t, ddl, sql, args, want) })
	}
	t.Run("sql-composition", func(t *testing.T) {
		compiler, ddl := snapshotCompiler(t, "sql-composition")
		list, err := compiler.SQL().AuthorizedIDs(alice, "read", verdict.Typed("Document"), verdict.SQLOptions{StartParameter: 2, Column: "document_id"})
		if err != nil {
			t.Fatal(err)
		}
		run(t, "sql-composition", "enumerate", ddl, list, nil, func(sql string) string {
			return fmt.Sprintf("SELECT d.id FROM documents d JOIN (%s) allowed ON allowed.document_id = d.id WHERE d.rank >= $1 ORDER BY d.rank DESC LIMIT $%d", sql, list.NextParameter)
		}, append(append([]any{1}, list.Parameters...), 3), []string{"leaf", "root"})
		exists, err := compiler.SQL().IsAuthorized(alice, "read", column("d.id", "Document"), verdict.SQLOptions{StartParameter: 2})
		if err != nil {
			t.Fatal(err)
		}
		run(t, "sql-composition", "exists", ddl, exists, nil, func(sql string) string {
			return fmt.Sprintf("SELECT d.id FROM documents d WHERE d.rank >= $1 AND %s ORDER BY d.rank DESC LIMIT $%d", sql, exists.NextParameter)
		}, append(append([]any{1}, exists.Parameters...), 1), []string{"leaf"})
	})
	filter := func(t *testing.T, suite, name, ddl string, c *verdict.SQLCompiler, actor verdict.GroundTerm, action, typ string, opts verdict.SQLOptions, ids, want []string) {
		p, err := verdict.Param(typ)
		if err != nil {
			t.Fatal(err)
		}
		f, err := c.SQL().Filter(actor, action, p, opts)
		if err != nil {
			t.Fatal(err)
		}
		for i, origin := range f.ParameterOrigins {
			if origin == "candidate-array:value" {
				f.Parameters[i] = ids
			}
		}
		run(t, suite, name, ddl, f, nil, func(sql string) string { return "SELECT value::text FROM (" + sql + ") AS filtered" }, nil, want)
	}
	t.Run("authorization-client/filter-candidates", func(t *testing.T) {
		c, ddl := snapshotCompiler(t, "authorization-client")
		filter(t, "authorization-client", "filter-candidates", ddl, c, alice, "read", "Document", verdict.SQLOptions{}, []string{"leaf", "blocked", "root", "leaf", "missing"}, []string{"leaf", "root"})
	})
	t.Run("inline-literals", func(t *testing.T) {
		const suite = "inline-literals"
		c, ddl := snapshotCompiler(t, suite)
		actor := verdict.Identity("Item", "one")
		want := []string{"a", "b"}
		f, err := c.SQL().AuthorizedIDs(actor, "edit", verdict.Typed("Document"), verdict.SQLOptions{})
		run(t, suite, "authorized-ids", ddl, f, err, func(sql string) string { return sql }, nil, want)
		filter(t, suite, "filter", ddl, c, actor, "edit", "Document", verdict.SQLOptions{}, []string{"a", "b", "c", "missing"}, want)
	})
	t.Run("item-role-lineage", func(t *testing.T) {
		c, ddl := snapshotCompiler(t, "item-role-lineage")
		id := func(n int) string { return fmt.Sprintf("00000000-0000-0000-0000-%012d", n) }
		actor := verdict.Identity("User", id(91))
		item := verdict.Identity("Item", id(4))
		opts := verdict.SQLOptions{RuntimeBindings: map[string]verdict.GroundTerm{"org_id": verdict.Identity("Organization", id(98))}, PhysicalType: "uuid"}
		ids := []string{id(1), id(2), id(3), id(4), id(5), id(6), id(7)}
		for _, action := range []string{"view", "edit"} {
			t.Run(action, func(t *testing.T) {
				want := ids[:5]
				if action == "edit" {
					want = ids[2:4]
				}
				f, err := c.SQL().AuthorizedIDs(actor, action, verdict.Typed("Item"), opts)
				run(t, "item-role-lineage", action+"-enumerate", ddl, f, err, func(sql string) string { return "SELECT value::text FROM (" + sql + ") AS allowed" }, nil, want)
				f, err = c.SQL().AuthorizedIDs(verdict.Typed("User"), action, item, opts)
				run(t, "item-role-lineage", action+"-enumerate-users", ddl, f, err, func(sql string) string { return "SELECT value::text FROM (" + sql + ") AS allowed" }, nil, []string{id(91)})
				f, err = c.SQL().IsAuthorized(actor, action, column("i.id", "Item"), opts)
				run(t, "item-role-lineage", action+"-exists", ddl, f, err, func(sql string) string { return "SELECT i.id::text FROM items i WHERE " + sql }, nil, want)
				filter(t, "item-role-lineage", action+"-filter", ddl, c, actor, action, "Item", opts, ids, want)
			})
		}
	})
}

func TestSQLSnapshotProof(t *testing.T) {
	const suite = "authorization-client"
	compiler, ddl := snapshotCompiler(t, suite)
	q := verdict.Query{Name: "allow", Terms: []verdict.Term{verdict.Identity("User", "alice"), verdict.String("read"), verdict.Identity("Document", "leaf")}}
	statement, err := compiler.Compile(q, verdict.CompileProof)
	if err != nil {
		t.Fatal(err)
	}
	assertSQLSnapshot(t, suite, "prove-inherited-grant", statement.SQL, statement.Parameters)
	t.Run("postgres", func(t *testing.T) {
		pool := testPool(t, ddl)
		backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
		if err != nil {
			t.Fatal(err)
		}
		program, err := os.ReadFile(filepath.Join("testdata", "sql-snapshots", suite, "policy.vd"))
		if err != nil {
			t.Fatal(err)
		}
		client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: string(program)})
		if err != nil {
			t.Fatal(err)
		}
		record := &recordingAdapter{Adapter: backend.Adapter()}
		result, err := client.Prove(t.Context(), q, verdict.WithAdapter(record))
		if err != nil || !result.Result || result.Evidence == nil {
			t.Fatalf("proof: %+v, %v", result, err)
		}
		if record.sql != statement.SQL || !reflect.DeepEqual(record.args, statement.Parameters) {
			t.Fatalf("proof execution differs from compiled statement: %s %v", record.sql, record.args)
		}
	})
}
