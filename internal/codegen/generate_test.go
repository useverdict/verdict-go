package codegen

import (
	"bytes"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	verdict "useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/aot"
	"useverdict.dev/go/verdict/internal/sqllex"
)

func TestGenerateDetectsPolicyDriftAndRemovesStaleFake(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(dir, "verdict.gen.yaml")
	const policy = `@database("postgres")
@table("grants", actor: "text", document: "text")
declare grant(User, Document);
allow(actor, "read", document) if grant(actor, document);
`
	const config = `version: 1
policy: policy.vd
go:
  emit_test_fake: %t
  authorize:
    Document:
      actions: "*"
      operations: [authorize, enforce, enumerate, filter, sql.is_authorized, sql.authorized_ids]
`
	write("go.mod", "module example.test/documents\n\ngo 1.25.0\n")
	write("policy.vd", policy)
	write("verdict.gen.yaml", fmt.Sprintf(config, true))
	if err := Generate(configPath, true); err == nil {
		t.Fatal("check accepted missing output")
	}
	if _, err := os.Stat(filepath.Join(dir, "internal")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("check touched output directory: %v", err)
	}
	if err := Generate(configPath, false); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(dir, "internal", "verdict", "fakeverdict", fileName)
	before, err := os.ReadFile(fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := Generate(configPath, true); err != nil {
		t.Fatal(err)
	}
	write("policy.vd", policy+"\n")
	if err := Generate(configPath, true); err == nil {
		t.Fatal("check accepted a changed policy")
	}
	after, err := os.ReadFile(fake)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("check rewrote fake: %v", err)
	}
	write("verdict.gen.yaml", fmt.Sprintf(config, false))
	if err := Generate(configPath, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fake); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale fake was left in place: %v", err)
	}
}

func TestGeneratedSQLIgnoresUnrelatedPolicyEdits(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "verdict.gen.yaml")
	policyPath := filepath.Join(dir, "policy.vd")
	const policy = `@database("postgres")
@table("folders", child: "uuid", parent: "uuid")
declare parent(Folder, Folder);
@table("readers", actor: "text") declare reader(User);
ancestor(child, root) if parent(child, root);
ancestor(child, root) if parent(child, middle) and ancestor(middle, root);
allow(actor: User, "read", folder: Folder) if reader(actor) and ancestor(folder, Folder:00000000-0000-0000-0000-000000000001);
`
	const extraRule = `// Archived documents have separate access rules.
archivist(User:alice);
allow(actor, "archive", Document:archived) if archivist(actor);
`
	const extraTest = `
test "Archive is independent" {
  assert allow(User:alice, "archive", Document:archived);
}
`
	const yaml = `version: 1
policy: policy.vd
go:
  authorize:
    Folder:
      actions: "*"
      operations: [authorize, sql.is_authorized, sql.authorized_ids]
sql:
  inline:
    - src: folders.sql
      out: queries/
`
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	readSQL := func() map[string][]byte {
		t.Helper()
		files := make(map[string][]byte)
		for _, subdir := range []string{"internal/verdict/sql", "queries"} {
			paths, err := filepath.Glob(filepath.Join(dir, subdir, "*.gen.sql"))
			if err != nil || len(paths) == 0 {
				t.Fatalf("no SQL files in %s: %v", subdir, err)
			}
			for _, path := range paths {
				files[path], err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		return files
	}
	write(config, yaml)
	write(policyPath, policy)
	write(filepath.Join(dir, "folders.sql"), `SELECT f.id FROM folders AS f WHERE verdict.is_authorized(User($1), 'read', Folder(f.id));`)
	if err := Generate(config, false); err != nil {
		t.Fatal(err)
	}
	before := readSQL()
	first, rest, _ := strings.Cut(policy, "\n")
	write(policyPath, first+"\n"+extraRule+rest+extraTest)
	if err := Generate(config, true); err == nil || !strings.Contains(err.Error(), "generated Go source differs") ||
		strings.Contains(err.Error(), "generated SQL differs") {
		t.Errorf("expected only Go policy drift: %v", err)
	}
	if err := Generate(config, false); err != nil {
		t.Fatal(err)
	}
	after := readSQL()
	if len(before) != len(after) {
		t.Fatalf("SQL file count changed from %d to %d", len(before), len(after))
	}
	for path, content := range before {
		if !bytes.Equal(content, after[path]) {
			t.Errorf("%s changed after an unrelated policy edit\nBefore:\n%s\nAfter:\n%s", filepath.Base(path), content, after[path])
		}
	}
}

func TestGeneratedExistsSpecializesSharedRoleRules(t *testing.T) {
	var policy strings.Builder
	policy.WriteString(`@database("postgres")
@table("documents", id: "uuid") @where(kind == "folder") declare is_folder(Document);
@table("lineage", child: "uuid", parent: "uuid") declare is_within(Document, Document);
@table("shares", actor: "text", role: "text", document: "uuid") declare has_role(User, string, Document);
@table("suspended", actor: "text") declare is_suspended(User);

propagating_role_grants("viewer", "view");
propagating_role_grants("editor", "view");
propagating_role_grants("editor", "edit");

allow(user: User, action: string, document: Document) if
	is_within(document, parent) and
	has_role(user, role, parent) and
	propagating_role_grants(role, action);
allow(user, "view", folder) if is_folder(folder) and has_role(user, "folder_viewer", folder);
deny(user: User, _, _) if is_suspended(user);
`)
	var tables []string
	for _, role := range []string{"viewer", "editor", "folder_viewer"} {
		for i := range 5 {
			table := fmt.Sprintf("%s_grants_%d", role, i)
			tables = append(tables, table)
			fmt.Fprintf(&policy, "@table(%q, actor: \"text\", document: \"uuid\") declare %s(User, Document);\n", table, table)
			fmt.Fprintf(&policy, "has_role(user, %q, document) if %s(user, document);\n", role, table)
		}
	}
	m, err := buildModel(goConfig{
		Authorize: map[string]resourceConfig{
			"Document": {Actions: actions{All: true}, Operations: []string{"sql.is_authorized"}},
		},
	}, policy.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range m.Resources[0].Variants {
		if variant.Action != "view" {
			continue
		}
		template := m.Templates[variant.Calls["sql.is_authorized"].Index]
		if !strings.Contains(template.SQL, "NOT EXISTS (") ||
			!strings.Contains(template.SQL, outerColumn+" IN (SELECT ") ||
			strings.Contains(template.SQL, "WITH ") {
			t.Fatalf("expected a deny gate and a flat membership query: %s", template.SQL)
		}
		for _, table := range tables {
			if count := strings.Count(template.SQL, "FROM "+quote("public")+"."+quote(table)); count != 1 {
				t.Errorf("%s occurs %d times, want once", table, count)
			}
		}
		return
	}
	t.Fatal("wildcard actions did not discover view")
}

func TestGenerateSQLFilesChecksDriftAndRemovesStaleOutput(t *testing.T) {
	dir := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		t.Helper()
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	const policy = `@database("postgres")
@table("items", actor: "text", id: "text") declare item(User, Item);
allow(u, "view", i) if item(u, i);
`
	config := filepath.Join(dir, "verdict.gen.yaml")
	const yaml = `version: 1
policy: policy.vd
go:
  out: sdk
  authorize:
    Item:
      actions: ["view"]
      operations: [%s]
`
	write(filepath.Join(dir, "policy.vd"), policy)
	write(config, fmt.Sprintf(yaml, "authorize, sql.is_authorized"))
	if err := Generate(config, false); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "sdk")
	correlated := filepath.Join(out, "sql", "item_view_is_authorized_correlated.gen.sql")
	can := filepath.Join(out, "sql", "item_view_authorize.gen.sql")
	sql := read(correlated)
	for _, want := range []string{
		sqlHeader,
		"\n-- Parameters: $1 = actor (User)\n",
		"\n-- Outer column: " + outerColumn + "\n\n",
		"\n  FROM ",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("missing %q in %s", want, sql)
		}
	}
	if !strings.HasSuffix(sql, "\n") ||
		!strings.Contains(read(filepath.Join(out, fileName)), "//go:embed sql/item_view_is_authorized_correlated.gen.sql") {
		t.Fatal("missing final newline or embed directive")
	}
	if err := os.Remove(can); err != nil {
		t.Fatal(err)
	}
	write(correlated, sql+"\n")
	if err := Generate(config, true); err == nil || !strings.Contains(err.Error(), "item_view_authorize.gen.sql") ||
		!strings.Contains(err.Error(), "item_view_is_authorized_correlated.gen.sql") {
		t.Fatalf("check did not report missing and modified SQL: %v", err)
	}
	if read(correlated) != sql+"\n" {
		t.Fatal("check rewrote modified SQL")
	}
	write(config, fmt.Sprintf(yaml, "authorize"))
	unowned := filepath.Join(out, "sql", "handwritten.gen.sql")
	write(unowned, "SELECT 42;\n")
	if err := Generate(config, true); err == nil || !strings.Contains(err.Error(), "item_view_is_authorized_correlated.gen.sql") {
		t.Fatalf("check did not report stale SQL: %v", err)
	}
	if err := Generate(config, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(correlated); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale generated SQL remains: %v", err)
	}
	if read(unowned) != "SELECT 42;\n" {
		t.Fatal("generator changed a hand-written file")
	}
	if err := Generate(config, true); err != nil {
		t.Fatal(err)
	}
}

func TestGeneratePolymorphicQueryModes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/documents\n\ngo 1.25.0\n")
	write("policy.vd", `@database("postgres")
@table("team_grants", actor: "uuid", team: "uuid") declare team_grant(User, Team);
@table("slug_grants", actor: "text", workspace: "text") declare slug_grant(ServiceAccount, WorkspaceSlug);
@table("team_documents", container: "uuid", document: "uuid") declare team_document(Team, Document);
@table("workspace_documents", container: "text", document: "uuid") declare workspace_document(WorkspaceSlug, Document);
container(actor, group) if team_grant(actor, group);
container(actor, group) if slug_grant(actor, group);
membership(actor, document) if container(actor, group) and team_document(group, document);
membership(actor, document) if container(actor, group) and workspace_document(group, document);
`)
	config := func(mode string, cap int) string {
		return fmt.Sprintf(`version: 1
policy: policy.vd
go:
  sql_variants: %s
  max_variants: %d
  queries:
    - name: Documents
      query: membership(actor, document)
      inputs: [actor]
      mode: query
`, mode, cap)
	}
	configPath := filepath.Join(dir, "verdict.gen.yaml")
	write("verdict.gen.yaml", config("specialized", 1))
	if err := Generate(configPath, false); err == nil || !strings.Contains(err.Error(), "max_variants") {
		t.Fatalf("expected a variant limit error, got %v", err)
	}
	write("verdict.gen.yaml", config("specialized", 64))
	if err := Generate(configPath, false); err != nil {
		t.Fatal(err)
	}
	sqlDir := filepath.Join(dir, "internal", "verdict", "sql")
	for _, variant := range []struct{ name, bind, absent string }{
		{"user", "$1::uuid", "slug_grants"},
		{"service_account", "$1::text", "team_grants"},
	} {
		file := filepath.Join(sqlDir, "query_documents_"+variant.name+".gen.sql")
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(body, []byte(variant.bind)) || bytes.Contains(body, []byte(variant.absent)) {
			t.Fatalf("%s has unexpected SQL:\n%s", file, body)
		}
	}
	if err := Generate(configPath, true); err != nil {
		t.Fatal(err)
	}
	write("verdict.gen.yaml", config("shared", 1))
	if err := Generate(configPath, true); err == nil {
		t.Fatal("check accepted the previous mode's output")
	}
	if err := Generate(configPath, false); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(sqlDir)
	if err != nil || len(files) != 1 || files[0].Name() != "query_documents.gen.sql" {
		t.Fatalf("shared SQL files: %v, %v", files, err)
	}
	if err := Generate(configPath, true); err != nil {
		t.Fatal(err)
	}
}

func TestSQLInlineOutputOwnership(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("policy.vd", `@database("postgres")
declare $org: Organization;
@table("grants", actor: "uuid", document: "uuid", org: "uuid") declare grant(User, Document, Organization);
allow(u, "read", d) if grant(u, d, $org);
`)
	write("list.sql", `-- name: ListDocuments :many
SELECT m.id FROM documents AS m
WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(m.id),
                            org => sqlc.narg(org_id), correlated => true);
`)
	const yaml = `version: 1
policy: policy.vd
sql:
  inline:
    - src: "*.sql"
      out: "./"
`
	configPath := filepath.Join(dir, "verdict.gen.yaml")
	write("verdict.gen.yaml", yaml)
	if err := Generate(configPath, false); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(dir, "list.gen.sql")
	list, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{sqlHeader, `-- Verdict config: "verdict.gen.yaml"`, "-- name: ListDocuments :many", "WHERE (", "sqlc.arg(actor_id)::uuid", "sqlc.narg(org_id)::uuid", `"m"."id"`} {
		if !bytes.Contains(list, []byte(expected)) {
			t.Errorf("missing %q in %s", expected, list)
		}
	}
	if err := Generate(configPath, true); err != nil {
		t.Fatal(err)
	}
	write("other.gen.yaml", yaml)
	if err := Generate(filepath.Join(dir, "other.gen.yaml"), false); err == nil || !strings.Contains(err.Error(), "owned by a different target") {
		t.Fatalf("expected an output ownership error, got %v", err)
	}
	write("list.sql", "SELECT 1\nWHERE verdict.unknown();\n")
	if err := Generate(configPath, false); err == nil || !strings.HasPrefix(err.Error(), filepath.Join(dir, "list.sql")+":2:7:") {
		t.Fatalf("expected a call error with file, line, and column, got %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "list.sql")); err != nil {
		t.Fatal(err)
	}
	write("other.gen.sql", sqlHeader+sqlOwnerPrefix+`"other.gen.yaml"`+"\n\nSELECT 2;\n")
	if err := Generate(configPath, true); err == nil || !strings.Contains(err.Error(), "list.gen.sql: generated SQL differs") {
		t.Fatalf("check accepted stale SQL: %v", err)
	}
	if err := Generate(configPath, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(outputPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale SQL remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "other.gen.sql")); err != nil {
		t.Fatalf("output belonging to another config was removed: %v", err)
	}
}

func TestGenerateRuleProvenance(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	write("policy.vd", strings.ReplaceAll(`@database("postgres")
// Direct document grant rows.
@table("grants", actor: "uuid", document: "uuid") declare granted(User, Document);
@table("owners", actor: "uuid", document: "uuid") declare owns(User, Document);
@table("suspended", actor: "uuid") declare suspended(User);
// Owners may read. */ /*/ "$99"{control}Still a comment.
granted(u, d) if owns(u, d);
// The grant authorizes reading.
allow(u, "read", d) if granted(u, d);
// Suspended users cannot read.
deny(u: User, _, _) if suspended(u);
`, "{control}", "\r\x00\u2028"))
	write("list.sql", `-- name: List :many
SELECT m.id FROM documents AS m
WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(m.id), correlated => true);
`)
	const yaml = `version: 1
policy: policy.vd
go:
  out: sdk
  authorize:
    Document:
      actions: [read]
      operations: [authorize, sql.is_authorized]
sql:
  inline:
    - src: list.sql
      out: list.gen.sql
`
	generate := func(yaml string) {
		t.Helper()
		path := filepath.Join(dir, "verdict.gen.yaml")
		write("verdict.gen.yaml", yaml)
		if err := Generate(path, false); err != nil {
			t.Fatal(err)
		}
	}
	const can = "sdk/sql/document_read_authorize.gen.sql"
	const exists = "sdk/sql/document_read_is_authorized.gen.sql"
	generate(yaml)
	plainCan, plainExists := read(can), read(exists)
	if !strings.Contains(plainCan, "\nSELECT (NOT EXISTS") {
		t.Fatalf("expected a top-level deny gate in Authorize SQL:\n%s", plainCan)
	}
	generate(strings.Replace(yaml, "go:\n", "go:\n  sql_comments: true\n", 1))
	for path, plain := range map[string]string{can: plainCan, exists: plainExists} {
		annotated := read(path)
		if !strings.Contains(annotated, "-- Direct document grant rows.") ||
			!strings.Contains(annotated, `-- Owners may read. */ /*/ "$99" Still a comment.`) ||
			!strings.Contains(annotated, "-- granted <- owns") || strings.Count(annotated, "-- The grant authorizes reading.") != 1 {
			t.Errorf("missing sanitized provenance in %s:\n%s", path, annotated)
		}
		if !slices.Equal(sqlTokens(aot.CleanSQL(annotated)), sqlTokens(aot.CleanSQL(plain))) {
			t.Errorf("provenance changed the wire SQL for %s:\n%s\n%s", path, aot.CleanSQL(annotated), aot.CleanSQL(plain))
		}
	}
	if strings.Contains(read("list.gen.sql"), "Direct document grant rows.") {
		t.Fatal("go.sql_comments also annotated the SQL target")
	}
	generate(strings.Replace(yaml, "sql:\n", "sql:\n  sql_comments: true\n", 1))
	if read(can) != plainCan {
		t.Fatal("sql.sql_comments also annotated the Go target")
	}
	if body := read("list.gen.sql"); !strings.Contains(body, "Suspended users cannot read.") || !strings.Contains(body, "sqlc.arg(actor_id)") {
		t.Errorf("missing gate provenance or sqlc parameter in inlined SQL:\n%s", body)
	}
}

func TestGenerateContextUUIDArrayStorage(t *testing.T) {
	const policy = `@database("postgres")
@context declare grant(User, Document);
@table("users", id: "uuid") declare suspended(User);
@table("documents", id: "uuid") declare document(Document);
allow(user, "read", doc) if grant(user, doc);
deny(user: User, _, _) if suspended(user);
`
	for _, tc := range []struct {
		name, uuidType, extraPolicy string
		uuidArrays                  int
	}{
		{name: "google UUID", uuidType: "google/uuid", uuidArrays: 2},
		{name: "pgtype UUID", uuidType: "pgtype", uuidArrays: 2},
		{name: "string identities", uuidType: "string"},
		{name: "mixed table storage", uuidType: "google/uuid", extraPolicy: `@table("external_users", id: "text") declare external(User);`, uuidArrays: 1},
		{name: "noncanonical policy fact", uuidType: "google/uuid", extraPolicy: `external(User:admin);`, uuidArrays: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := goConfig{
				UUIDType: tc.uuidType, SQLVariants: "specialized", MaxVariants: defaultMaxVariants,
				Authorize: map[string]resourceConfig{"Document": {
					Actions: actions{Explicit: []string{"read"}}, Operations: []string{"authorize"},
				}},
			}
			model, err := buildModel(cfg, policy+tc.extraPolicy)
			if err != nil {
				t.Fatal(err)
			}
			call := model.Resources[0].Variants[0].Calls["authorize"]
			sql := model.Templates[call.Index].SQL
			if strings.Count(sql, "::uuid[]") != tc.uuidArrays || strings.Contains(sql, "::text[]::uuid[]") ||
				strings.Count(strings.Join(call.Args, " "), "aot.EncodeUUIDArray") != tc.uuidArrays {
				t.Fatalf("expected %d UUID context arrays, got arguments %v and SQL:\n%s", tc.uuidArrays, call.Args, sql)
			}
		})
	}
}

func sqlTokens(sql string) []string {
	var tokens []string
	for token := range sqllex.Tokens(sql) {
		tokens = append(tokens, sql[token.Start:token.End])
	}
	return tokens
}

func TestDriverNoneRejectsDatabaseOperations(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"  authorize:\n    Item:\n      actions: [view]\n      operations: [sql.is_authorized, enforce]\n", "does not support operation \"enforce\""},
		{"  queries:\n    - name: Find\n      mode: check\n      query: item(X)\n", "does not support queries"},
	} {
		_, err := readConfig([]byte("version: 1\npolicy: policy.vd\ngo:\n  driver: none\n" + tc.body))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("readConfig error = %v; want %q", err, tc.want)
		}
	}
}

func TestGeneratedTimestampPredicates(t *testing.T) {
	for _, physical := range []string{"timestamptz:s", "timestamptz:ms"} {
		t.Run(physical, func(t *testing.T) {
			m, err := buildModel(goConfig{Authorize: map[string]resourceConfig{
				"Document": {Actions: actions{All: true}, Operations: []string{"authorize", "filter", "sql.is_authorized", "sql.authorized_ids"}},
			}}, `@database("postgres")
    @table("grants", actor: "text", doc: "text", expires: "`+physical+`") declare grant(User, Document, int);
    declare $now: int;
    allow(user, "read", doc) if grant(user, doc, expires) and expires > $now;`)
			if err != nil {
				t.Fatal(err)
			}
			for _, template := range m.Templates {
				if !strings.Contains(template.SQL, "to_timestamp(") || strings.Contains(template.SQL, "::timestamptz:") {
					t.Fatalf("expected timestamp predicate: %s", template.SQL)
				}
			}
		})
	}
}

func TestGeneratedTimestampBindings(t *testing.T) {
	for _, mode := range []string{"specialized", "shared"} {
		for _, physical := range []string{"timestamptz:s", "timestamptz:ms"} {
			t.Run(mode+"/"+physical, func(t *testing.T) {
				m, err := buildModel(goConfig{
					SQLVariants: mode,
					Queries:     []queryConfig{{Name: "Attributes", Query: "attr(doc, stamp)", Mode: "query"}},
				}, `@database("postgres")
@table("attributes", doc: "uuid", stamp: "`+physical+`") declare attr(Document, int);`)
				if err != nil {
					t.Fatal(err)
				}
				sql := m.Templates[m.Queries[0].Variants[0].Call.Index].SQL
				scale := ""
				if physical == "timestamptz:ms" {
					scale = " * 1000"
				}
				if !strings.Contains(sql, "FLOOR(EXTRACT(EPOCH FROM ") || !strings.Contains(sql, `."stamp")`+scale+")::bigint AS t1_value") {
					t.Fatalf("expected native epoch integer: %s", sql)
				}
			})
		}
	}
}

func TestSQLInlineLintConfiguration(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("policy.vd", `@database("postgres")
@table("grants", actor: "uuid", document: "uuid") declare grant(User, Document);
allow(u, "read", d) if grant(u, d);
`)
	write("list.sql", "SELECT d.id FROM documents d\nWHERE x OR verdict.is_authorized(User($1), 'read', Document(d.id));")
	const config = `version: 1
policy: policy.vd
sql:
  inline:
    - src: list.sql
      out: list.gen.sql
`
	path := filepath.Join(dir, "verdict.gen.yaml")
	write("verdict.gen.yaml", config)
	for _, check := range []bool{false, true} {
		err := Generate(path, check)
		if err == nil || !strings.Contains(err.Error(), "list.sql:2:12: error [unparenthesized-or-guard]") {
			t.Fatalf("check=%v: %v", check, err)
		}
	}
	write("verdict.gen.yaml", config+"  lint:\n    unparenthesized-or-guard: warn\n")
	var warnings []error
	report := func(err error) { warnings = append(warnings, err) }
	for _, check := range []bool{false, true} {
		if err := GenerateWithWarnings(path, check, report); err != nil {
			t.Fatal(err)
		}
	}
	if len(warnings) != 2 || !strings.Contains(warnings[0].Error(), "list.sql:2:12: warn") {
		t.Fatalf("warnings: %v", warnings)
	}
	write("verdict.gen.yaml", config+"  lint:\n    unparenthesized-or-guard: off\n")
	if err := Generate(path, true); err != nil {
		t.Fatal(err)
	}
	write("verdict.gen.yaml", config+"  lint:\n    unparenthesized-or-guard: invalid\n")
	if err := Generate(path, false); err == nil || !strings.Contains(err.Error(), "expected error, warn, or off") {
		t.Fatalf("invalid severity: %v", err)
	}
}

func TestUnifiedConfigDefaultsAndTargets(t *testing.T) {
	cfg, err := readConfig([]byte(`version: 1
policy: policy.vd
queries:
  - name: impacted_services
    query: impacted
    mode: query
go:
  - out: first
  - out: second
catalog: catalog.json
typescript: {out: ignored}
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.GoTargets) != 2 || cfg.GoTargets[0].Queries[0].Name != "ImpactedServices" || len(cfg.Catalog) != 1 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestCatalogGenerationAndSelection(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("policy.vd", `@database("postgres")
@table("documents", id: "varchar") declare document(User);`)
	write("verdict.gen.yaml", "version: 1\npolicy: policy.vd\ncatalog: [catalog.json, {out: copy.json}]\n")
	path := filepath.Join(dir, "verdict.gen.yaml")
	if err := GenerateTargets(path, false, nil, []string{"catalog"}, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"schema": "public"`) || !strings.Contains(string(data), `"physicalType": "text"`) {
		t.Fatalf("catalog: %s", data)
	}
	if err := GenerateTargets(path, true, nil, []string{"catalog"}, nil); err != nil {
		t.Fatal(err)
	}
	write("catalog.json", `{"name":"package"}`)
	if err := Generate(path, false); err == nil || !strings.Contains(err.Error(), "refusing to overwrite non-catalog") {
		t.Fatalf("overwrite error: %v", err)
	}
	if err := GenerateTargets(path, false, nil, []string{"go"}, nil); err == nil {
		t.Fatal("unconfigured target accepted")
	}
}

func TestUnifiedConfigValidation(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"duplicate output", "go: [{out: same}, {out: ./same}]\n", "duplicate Go output"},
		{"foreign only", "golang: {}\n", "golang"},
		{"nested unknown", "catalog: {out: x, typo: true}\n", "typo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readConfig([]byte("version: 1\npolicy: p.vd\n" + tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestMultiTargetOutputCollisions(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/test\n\ngo 1.25.0\n")
	write("policy.vd", `@database("postgres")
@table("grants", actor: "text", document: "text") declare grant(User, Document);
allow(actor, "read", document) if grant(actor, document);`)
	prefix := "version: 1\npolicy: policy.vd\nauthorize:\n  Document:\n    actions: '*'\n    operations: [authorize]\ngo:\n"
	path := filepath.Join(dir, "verdict.gen.yaml")
	for _, tc := range []struct{ name, targets string }{
		{"relative and absolute", fmt.Sprintf("  - out: generated\n  - out: %q\n", filepath.Join(dir, "generated"))},
		{"fake and target", "  - out: generated\n    emit_test_fake: true\n  - out: generated/fakeverdict\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write("verdict.gen.yaml", prefix+tc.targets)
			if err := Generate(path, false); err == nil {
				t.Fatal("expected output collision")
			}
		})
	}
}

func TestCatalogRejectsNonConcreteMapping(t *testing.T) {
	_, err := renderCatalog([]byte(`@database("postgres")
@table("docs", id: "text") declare doc(primitive);`))
	if err == nil {
		t.Fatal("expected invalid mapping error")
	}
}

func TestCatalogPropertyAndSortOrder(t *testing.T) {
	data, err := renderCatalog([]byte(`@database("postgres")
@table("z", id: "text") declare doc(User);
@table("a", id: "text") declare doc(User);`))
	if err != nil {
		t.Fatal(err)
	}
	want := `[
  {
    "predicate": "doc",
    "schema": "public",
    "table": "a",
    "terms": [
      {
        "column": "id",
        "physicalType": "text",
        "type": {
          "kind": "identity",
          "type": "User"
        }
      }
    ]
  },
  {
    "predicate": "doc",
    "schema": "public",
    "table": "z",
    "terms": [
      {
        "column": "id",
        "physicalType": "text",
        "type": {
          "kind": "identity",
          "type": "User"
        }
      }
    ]
  }
]
`
	if string(data) != want {
		t.Fatalf("catalog = %s", data)
	}
	if _, err := verdict.ParseSources(data); err != nil {
		t.Fatalf("round trip: %v", err)
	}
}

func TestActiveNestedTargetSurvivesStaleFakeCollection(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/test\n\ngo 1.25.0\n")
	write("policy.vd", `@database("postgres")
@table("grants", actor: "text", document: "text") declare grant(User, Document);
allow(actor, "read", document) if grant(actor, document);`)
	prefix := "version: 1\npolicy: policy.vd\nauthorize:\n  Document:\n    actions: '*'\n    operations: [authorize]\ngo:\n"
	path := filepath.Join(dir, "verdict.gen.yaml")
	write("verdict.gen.yaml", prefix+"  - out: generated\n    emit_test_fake: true\n")
	if err := Generate(path, false); err != nil {
		t.Fatal(err)
	}
	write("verdict.gen.yaml", prefix+"  - out: generated\n  - out: generated/fakeverdict\n")
	if err := Generate(path, false); err != nil {
		t.Fatal(err)
	}
	if err := Generate(path, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "generated", "fakeverdict", fileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(fakeMarker)) {
		t.Fatal("stale fake was not replaced by active target")
	}
}

func TestWildcardActionsFromRuleEquality(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.test/documents\n\ngo 1.25.0\n",
		"policy.vd": `@database("postgres")
@table("owners", actor: "text", document: "text") declare is_owner(User, Document);
allow(user: User, action: string, doc: Document) if is_owner(user, doc) and action = "read";`,
		"verdict.gen.yaml": `version: 1
policy: policy.vd
go:
  authorize:
    Document:
      actions: "*"
      operations: [authorize]
`,
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Generate(filepath.Join(dir, "verdict.gen.yaml"), false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "internal", "verdict", fileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"read"`) {
		t.Fatalf("generated code does not contain read action:\n%s", data)
	}
}

func TestWildcardActionsFromFoldedEqualityGroups(t *testing.T) {
	m, err := buildModel(goConfig{
		Authorize: map[string]resourceConfig{
			"Document": {Actions: actions{All: true}, Operations: []string{"authorize"}},
		},
	}, `@database("postgres")
@table("grants", actor: "text", action: "text", doc: "text") declare grant(User, string, Document);
allow(u,a,d) if grant(u,a,d) and (a = "read" or a = "edit") and (d = Document:x or d = Document:y);
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Resources[0].Actions; !slices.Equal(got, []string{"edit", "read"}) {
		t.Fatalf("wildcard actions = %v, want edit and read", got)
	}
}

func TestRecursiveInSubqueryLintConfiguration(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "verdict.gen.yaml")
	for name, body := range map[string]string{
		"verdict.gen.yaml": `version: 1
policy: policy.vd
sql:
  lint:
    recursive-in-subquery: error
  inline:
    - src: list.sql
      out: list.gen.sql
`,
		"policy.vd": `@database("postgres")
@table("grants", actor: "uuid", folder: "uuid") declare grant(User, Folder);
@table("parents", child: "uuid", parent: "uuid") declare parent(Folder, Folder);
@table("teams", actor: "uuid", team: "uuid") declare member(User, Team);
@table("folders", id: "uuid", team: "uuid") declare folder(Folder, Team);
access(u, f) if grant(u, f);
access(u, f) if parent(f, p) and access(u, p);
allow(u, "read", f) if access(u, f);
allow(u, "edit", f) if folder(f, t) and member(u, t);
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, action := range []string{"edit", "read"} {
		template := fmt.Sprintf("-- name: ListFolders :many\nSELECT f.id FROM folders f\nWHERE verdict.is_authorized(User($1), '%s', Folder(f.id));", action)
		if err := os.WriteFile(filepath.Join(dir, "list.sql"), []byte(template), 0600); err != nil {
			t.Fatal(err)
		}
		err := Generate(configPath, false)
		if action == "edit" {
			if err != nil {
				t.Fatal(err)
			}
			sql, err := os.ReadFile(filepath.Join(dir, "list.gen.sql"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(sql), "WITH RECURSIVE") || !strings.Contains(string(sql), `"teams"`) {
				t.Fatalf("expected non-recursive SQL, got %s", sql)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "list.sql:3:7: error [recursive-in-subquery]: query ListFolders") ||
			!strings.Contains(err.Error(), "WITH RECURSIVE") || !strings.Contains(err.Error(), "IN") {
			t.Fatalf("expected named recursive-in-subquery lint error, got %v", err)
		}
	}
}

func TestGenerateFakeWithCustomQueries(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test/documents\n\ngo 1.25.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy.vd"), []byte(`@database("postgres")
@table("aot_incidents", incident: "text", service: "text", tier: "bigint")
declare incident(incident: Incident, service: Service, tier: int);
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "verdict.gen.yaml"), []byte(`version: 1
policy: policy.vd
go:
  emit_test_fake: true
  queries:
    - name: ImpactedServices
      query: "incident(incident: Incident, service: Service, tier: int)"
      inputs: [incident]
      mode: query
    - name: HasImpact
      query: "incident(incident: Incident, service: Service, tier: int)"
      mode: check
`), 0600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "verdict.gen.yaml")
	if err := Generate(configPath, false); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{
		filepath.Join(dir, "internal", "verdict", fileName),
		filepath.Join(dir, "internal", "verdict", "fakeverdict", fileName),
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parser.ParseFile(token.NewFileSet(), file, data, 0); err != nil {
			t.Fatalf("%s does not parse: %v\n%s", file, err, data)
		}
	}
	fake, err := os.ReadFile(filepath.Join(dir, "internal", "verdict", "fakeverdict", fileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, wrapper := range []string{
		"return nil, v.txErr",
		"return false, v.txErr",
	} {
		if !strings.Contains(string(fake), wrapper) {
			t.Fatalf("fake query wrapper missing %q:\n%s", wrapper, fake)
		}
	}
	if err := Generate(configPath, true); err != nil {
		t.Fatal(err)
	}
}

func TestSharedAuthorizationPartitionsActionDependencies(t *testing.T) {
	m, err := buildModel(goConfig{
		SQLVariants: "shared",
		Authorize: map[string]resourceConfig{
			"Document": {Actions: actions{Explicit: []string{"read", "edit", "print", "share"}}, Operations: []string{"authorize"}},
		},
	}, `@database("postgres")
@table("readers", actor: "text", doc: "text") declare reader(User, Document);
@table("editors", actor: "text", doc: "text") declare editor(User, Document);
@table("grants", actor: "text", action: "text", doc: "text") declare grant(User, string, Document);
allow(u, "read", d) if reader(u, d);
allow(u, "edit", d) if editor(u, d);
allow(u, a, d) if grant(u, a, d);
`)
	if err != nil {
		t.Fatal(err)
	}
	variants := m.Resources[0].Variants
	if len(variants) != 3 {
		t.Fatalf("expected two literal routes and one shared route, got %d", len(variants))
	}
	for i, table := range []string{"readers", "editors"} {
		sql := m.Templates[variants[i].Calls["authorize"].Index].SQL
		if !strings.Contains(sql, table) || strings.Contains(sql, []string{"editors", "readers"}[i]) {
			t.Fatalf("unexpected %s route: %s", table, sql)
		}
	}
	open := variants[2].Calls["authorize"]
	shared := m.Templates[open.Index]
	slot := slices.Index(shared.ParameterOrigins, "query:1")
	if slot < 0 || open.Args[slot] != "string(action)" || !slices.Equal(variants[2].SharedActions, []string{"print", "share"}) ||
		!strings.Contains(shared.SQL, fmt.Sprintf("$%d", slot+1)) || strings.Contains(shared.SQL, "'print'") || strings.Contains(shared.SQL, "'share'") {
		t.Fatalf("expected a parameterized action for both open routes: %+v, %+v", variants[2], shared)
	}
	if strings.Contains(shared.SQL, "readers") || strings.Contains(shared.SQL, "editors") {
		t.Fatalf("unexpected open action route: %+v", shared)
	}
}
