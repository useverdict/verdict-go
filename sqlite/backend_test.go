package sqlite_test

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/sqlite"
	"useverdict.dev/go/verdict/stdsql"
)

const policy = `@database("sqlite")
@table("grants", actor: "text", resource: "text") declare grant(User, Document);
@table("edges", child: "text", parent: "text") declare parent(Document, Document);
reachable(u, d) if grant(u, d);
reachable(u, d) if parent(d, p) and reachable(u, p);
role(u, "reader", d) if grant(u, d);
role(u, "reader", d) if parent(d, p) and role(u, "reader", p);
allow(u, "read", d) if reachable(u, d);
allow(u, "view", d) if role(u, "reader", d);`

func fixture(t *testing.T) (*sql.DB, verdict.Config) {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	backend, err := sqlite.NewBackend(db)
	if err != nil {
		t.Fatal(err)
	}
	return db, verdict.Config{Backend: backend, Program: policy}
}

func TestVerifyTables(t *testing.T) {
	db, cfg := fixture(t)
	client, err := verdict.NewAuthorizationClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err = db.ExecContext(ctx, "CREATE TABLE grants(actor INTEGER)"); err != nil {
		t.Fatal(err)
	}
	var mismatch *verdict.TableVerificationError
	if err := client.VerifyTables(ctx); !errors.As(err, &mismatch) || len(mismatch.Issues) != 3 {
		t.Fatalf("verification: %v", err)
	}
}

func TestRecursiveProofAndTransaction(t *testing.T) {
	db, cfg := fixture(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `CREATE TABLE grants(actor TEXT, resource TEXT);
 CREATE TABLE edges(child TEXT, parent TEXT);
 INSERT INTO edges VALUES('leaf','root'),('root','leaf');`); err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyTables(ctx); err != nil {
		t.Fatal(err)
	}
	general, err := verdict.NewGeneralClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO grants VALUES('alice','root')"); err != nil {
		t.Fatal(err)
	}
	actor, leaf := verdict.Identity("User", "alice"), verdict.Identity("Document", "leaf")
	for _, action := range []string{"read", "view"} {
		ok, err := client.Authorize(ctx, actor, action, leaf, stdsql.WithTx(tx))
		if !ok || err != nil {
			t.Fatalf("%s: %v %v", action, ok, err)
		}
		proof, err := general.Prove(ctx, verdict.Query{Name: "allow", Terms: []verdict.Term{actor, verdict.String(action), leaf}}, stdsql.WithTx(tx))
		if err != nil || !proof.Result || proof.Evidence == nil {
			t.Fatalf("%s proof: %+v %v", action, proof, err)
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if ok, err := client.Authorize(ctx, actor, "read", leaf); ok || err != nil {
		t.Fatalf("rollback: %v %v", ok, err)
	}
}

func TestPairedFragments(t *testing.T) {
	db, cfg := fixture(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `CREATE TABLE grants(actor TEXT, resource TEXT);
 CREATE TABLE edges(child TEXT, parent TEXT);
 INSERT INTO grants VALUES('alice','root');
 INSERT INTO edges VALUES('leaf','root');
 CREATE TABLE pairs(actor TEXT,resource TEXT);
 INSERT INTO pairs VALUES('alice','leaf'),('bob','leaf');`); err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	actor, err := verdict.Column("p.actor", "User")
	if err != nil {
		t.Fatal(err)
	}
	resource, err := verdict.Column("p.resource", "Document")
	if err != nil {
		t.Fatal(err)
	}
	for _, correlated := range []bool{true, false} {
		first, err := client.SQL().IsAuthorized(actor, "read", resource, verdict.SQLOptions{Correlated: correlated})
		if err != nil {
			t.Fatal(err)
		}
		second, err := client.SQL().IsAuthorized(actor, "view", resource, verdict.SQLOptions{Correlated: correlated, StartParameter: first.NextParameter})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := db.QueryContext(ctx, "SELECT "+first.SQL+", "+second.SQL+" FROM pairs p ORDER BY p.actor", append(first.Parameters, second.Parameters...)...)
		if err != nil {
			t.Fatal(err)
		}
		var got []bool
		for rows.Next() {
			var a, b bool
			if err := rows.Scan(&a, &b); err != nil {
				t.Fatal(err)
			}
			got = append(got, a, b)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, []bool{true, true, false, false}) {
			t.Fatalf("correlated=%v: %v", correlated, got)
		}
	}
}

func TestBinaryProjectionAndCaseFoldedNames(t *testing.T) {
	db, cfg := fixture(t)
	ctx := t.Context()
	cfg.Program = `@database("sqlite")
 @table("GRANT", actor:"text", resource:"text") declare grant(User,Document);
 allow(a,"read",d) if grant(a,d);`
	if _, err := db.ExecContext(ctx, `CREATE TABLE "GRANT"(actor TEXT,resource TEXT COLLATE NOCASE);
 INSERT INTO "GRANT" VALUES ('alice','A'),('alice','a');`); err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewAuthorizationClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	ids, err := client.Enumerate(ctx, actor, "read", verdict.Typed("Document"))
	if err != nil || len(ids.Values) != 2 {
		t.Fatalf("binary distinct: %v %v", ids, err)
	}
	frag, err := client.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Document"), verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM ("+frag.SQL+")", frag.Parameters...).Scan(&count); err != nil || count != 2 {
		t.Fatalf("projection: %d %v", count, err)
	}
	general, err := verdict.NewGeneralClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := general.Prove(ctx, verdict.Query{Name: "grant", Terms: []verdict.Term{actor, verdict.Identity("Document", "A")}})
	if err != nil || !proof.Result {
		t.Fatalf("case folded CTE: %+v %v", proof, err)
	}
}

func TestNamedSlotComposition(t *testing.T) {
	compiler, err := sqlite.NewSQLCompiler(sqlite.SQLCompilerConfig{Program: policy, Authorization: true})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := verdict.Param("User", "@actor")
	if err != nil {
		t.Fatal(err)
	}
	resource, err := verdict.Column("p.resource", "Document")
	if err != nil {
		t.Fatal(err)
	}
	first, err := compiler.SQL().IsAuthorized(actor, "read", resource, verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if first.NextParameter != 2 {
		t.Fatalf("next slot: %+v", first)
	}
	second, err := compiler.SQL().IsAuthorized(verdict.Identity("User", "bob"), "read", resource, verdict.SQLOptions{StartParameter: first.NextParameter})
	if err != nil || second.NextParameter != 3 {
		t.Fatalf("second fragment: %+v %v", second, err)
	}
}

func TestFilteredProofReplay(t *testing.T) {
	db, cfg := fixture(t)
	cfg.Program = `@database("sqlite")
@table("edges", child: "text", parent: "text") declare parent(Document, Document);
reach(x, y) if parent(x, y);
reach(x, y) if reach(x, z) and parent(z, y) and x != y;`
	if _, err := db.ExecContext(t.Context(), "CREATE TABLE edges(child TEXT, parent TEXT); INSERT INTO edges VALUES('a','b'),('b','c'),('c','a')"); err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := sqlite.NewSQLCompiler(sqlite.SQLCompilerConfig{Program: cfg.Program})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"c", "a"} {
		q := verdict.Query{Name: "reach", Terms: []verdict.Term{verdict.Identity("Document", "a"), verdict.Identity("Document", target)}}
		result, err := client.Prove(t.Context(), q)
		if err != nil || result.Result != (target == "c") {
			t.Fatalf("%s: %+v %v", target, result, err)
		}
		stmt, err := compiler.Compile(q, verdict.CompileProof)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stmt.SQL, "ancestry") || !strings.Contains(stmt.SQL, "proof_goals") {
			t.Fatalf("expected goal-gated replay: %s", stmt.SQL)
		}
	}
}

func TestMutualProof(t *testing.T) {
	db, cfg := fixture(t)
	cfg.Program = `@database("sqlite")
@table("edges", child: "text", parent: "text") declare edge(Document, Document);
@table("roots", id: "text") declare root(Document);
even(x) if root(x);
odd(y) if even(x) and edge(x, y);
even(y) if odd(x) and edge(x, y);`
	if _, err := db.ExecContext(t.Context(), "CREATE TABLE roots(id TEXT); INSERT INTO roots VALUES('a'); CREATE TABLE edges(child TEXT, parent TEXT); INSERT INTO edges VALUES('a','b'),('b','c'),('c','b')"); err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	query := verdict.Query{Name: "even", Terms: []verdict.Term{verdict.Identity("Document", "c")}}
	result, err := client.Prove(t.Context(), query)
	if err != nil || !result.Result || result.Evidence == nil {
		t.Fatalf("even(c): %+v %v", result, err)
	}
	var names []string
	for _, step := range result.Evidence.Steps {
		names = append(names, step.Fact.Name)
	}
	if !slices.Equal(names, []string{"root", "even", "edge", "odd", "edge", "even"}) {
		t.Fatalf("unexpected proof: %v", names)
	}
	query.Name = "odd"
	if result, err := client.Prove(t.Context(), query); err != nil || result.Result {
		t.Fatalf("odd(c): %+v %v", result, err)
	}
}

func TestContractedWalk(t *testing.T) {
	db, cfg := fixture(t)
	cfg.Program = `@database("sqlite")
 @table("edges", child:"text", parent:"text") declare edge(Node,Node);
 link(a,b) if edge(a,b);
 link(a,c) if edge(a,b) and link(b,c);
 reach(x,y) if edge(x,y);
 reach(x,y) if link(x,z) and reach(z,y);`
	if _, err := db.ExecContext(t.Context(), "CREATE TABLE edges(child TEXT, parent TEXT); INSERT INTO edges VALUES('a','b'),('b','c'),('c','b'),('d','e')"); err != nil {
		t.Fatal(err)
	}
	compiler, err := sqlite.NewSQLCompiler(sqlite.SQLCompilerConfig{Program: cfg.Program})
	if err != nil {
		t.Fatal(err)
	}
	q := verdict.Query{Name: "reach", Terms: []verdict.Term{verdict.Var("x"), verdict.Var("y")}}
	stmt, err := compiler.Compile(q, verdict.CompileBindings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stmt.SQL, `"link"(`) || strings.Count(stmt.SQL, "UNION") != 1 {
		t.Errorf("nested closure: %s", stmt.SQL)
	}
	rows, err := db.QueryContext(t.Context(), stmt.SQL, stmt.Parameters...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var pairs []string
	for rows.Next() {
		var tagA, a, tagB, b string
		if err := rows.Scan(&tagA, &a, &tagB, &b); err != nil {
			t.Fatal(err)
		}
		pairs = append(pairs, a+b)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(pairs)
	if !slices.Equal(pairs, []string{"ab", "ac", "bb", "bc", "cb", "cc", "de"}) {
		t.Fatal(pairs)
	}
}

func TestInvariantTemplateOnlyRejectsExecution(t *testing.T) {
	_, cfg := fixture(t)
	cfg.Program = `@database("sqlite") @context declare tenant(User);
 @data_invariant assume x = User:alice if tenant(x);
 allowed(x) if tenant(x);`
	client, err := verdict.NewGeneralClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Check(t.Context(), verdict.Query{Name: "allowed", Terms: []verdict.Term{verdict.Identity("User", "alice")}}, verdict.WithContextModes(verdict.ContextModes{"tenant": "present"}), verdict.WithTemplateOnly())
	if err == nil {
		t.Fatal("executed a template-only request")
	}
}

func TestInvariantProofAndAudit(t *testing.T) {
	db, cfg := fixture(t)
	cfg.Program = `@database("sqlite") @profile("general")
 @table("grants",actor:"text") declare grant(User);
 @table("roles",actor:"text") declare role(User);
 @table("access",actor:"text") declare access(User);
 @data_invariant role_grant: assume role(x) if grant(x);
 @data_invariant role_access: assume access(x) if role(x);
 eligible(x) if grant(x) and role(x) and access(x);`
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `CREATE TABLE grants(actor TEXT); CREATE TABLE roles(actor TEXT); CREATE TABLE access(actor TEXT);
 INSERT INTO grants VALUES('alice'); INSERT INTO roles VALUES('alice'); INSERT INTO access VALUES('alice');`); err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Prove(ctx, verdict.Query{Name: "eligible", Terms: []verdict.Term{verdict.Identity("User", "alice")}})
	if err != nil || !result.Result || result.Evidence == nil {
		t.Fatalf("%+v %v", result, err)
	}
	proof := result.Evidence
	if len(proof.Assumptions) != 2 || len(proof.Steps) != 4 || proof.Steps[1].AssumedBy != "role_grant" || proof.Steps[2].AssumedBy != "role_access" {
		t.Fatal(proof)
	}
	compiler, err := sqlite.NewSQLCompiler(sqlite.SQLCompilerConfig{Program: cfg.Program})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := compiler.AuditInvariant("role_grant")
	if err != nil {
		t.Fatal(err)
	}
	var violation int
	if err := db.QueryRowContext(ctx, audit.SQL, audit.Parameters...).Scan(&violation); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected no violation, got %v", err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM roles"); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, audit.SQL, audit.Parameters...).Scan(&violation); err != nil || violation != 1 {
		t.Fatalf("violation %d: %v", violation, err)
	}
}
