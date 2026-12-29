package sqlite_test

import (
	"database/sql"
	"errors"
	"slices"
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
