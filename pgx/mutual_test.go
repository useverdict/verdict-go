package pgx_test

import (
	"database/sql"
	"slices"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
	"useverdict.dev/go/verdict/sqlgen"
	"useverdict.dev/go/verdict/sqlite"
)

func TestMutualSeedsAndArity(t *testing.T) {
	const ddl = "CREATE TABLE seeds(id bigint); INSERT INTO seeds VALUES (9007199254740993), (NULL); CREATE TABLE edges(src text, dst text); INSERT INTO edges VALUES ('a','b'),('b','c'),('c','b')"
	for _, dialect := range []string{"sqlite", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			var cfg verdict.Config
			if dialect == "sqlite" {
				ddl := strings.ReplaceAll(ddl, "bigint", "integer")
				db, err := sql.Open("sqlite", ":memory:")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				db.SetMaxOpenConns(1)
				if _, err = db.ExecContext(t.Context(), ddl); err != nil {
					t.Fatal(err)
				}
				cfg.Backend, err = sqlite.NewBackend(db)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				backend, err := adapter.NewBackend(adapter.Config{Pool: testPool(t, ddl), UseSearchPath: true})
				if err != nil {
					t.Fatal(err)
				}
				cfg.Backend = backend
			}
			t.Run("mapped", func(t *testing.T) {
				cfg.Program = `@database("` + dialect + `")
 @table("edges", src:"text", dst:"text") declare edge(string,string);
 @table("edges", src:"text") @where(src == "a") declare even(string);
 odd(y) if even(x) and edge(x,y);
 even(y) if odd(x) and edge(x,y);`
				client, err := verdict.NewGeneralClient(cfg)
				if err != nil {
					t.Fatal(err)
				}
				result, err := client.Prove(t.Context(), verdict.Query{Name: "even", Terms: []verdict.Term{verdict.String("c")}})
				if err != nil || !result.Result || result.Evidence == nil {
					t.Fatalf("even(c): %+v %v", result, err)
				}
				var names []string
				for _, step := range result.Evidence.Steps {
					names = append(names, step.Fact.Name)
				}
				if !slices.Equal(names, []string{"even", "edge", "odd", "edge", "even"}) {
					t.Fatal(names)
				}
			})
			cfg.Program = `@database("` + dialect + `")
 @table("seeds", id:"bigint") declare start(int);
 @context declare start(int);
 start(7);
 pair(x,"open") if start(x);
 start(x) if pair(x,"open");
 link(x,s) if pair(x,s);
 triple(x,s,true) if link(x,s);
 link(x,s) if triple(x,s,b);
 triple(10,"closed",false);`
			if dialect == "sqlite" {
				cfg.Program = strings.ReplaceAll(cfg.Program, "bigint", "integer")
			}
			client, err := verdict.NewGeneralClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			q := verdict.Query{Name: "link", Terms: []verdict.Term{verdict.Int(10), verdict.String("closed")}}
			result, err := client.Prove(t.Context(), q)
			if err != nil || !result.Result || result.Evidence == nil || len(result.Evidence.Steps) != 2 || result.Evidence.Steps[0].Fact.Name != "triple" {
				t.Fatalf("wide seed: %+v %v", result, err)
			}
			for _, id := range []int64{9007199254740993, 7, 8, 9} {
				x := verdict.Int(id)
				opts := verdict.WithContextFacts([]verdict.Fact{{Name: "start", Terms: []verdict.GroundTerm{verdict.Int(8)}}})
				q := verdict.Query{Name: "triple", Terms: []verdict.Term{x, verdict.String("open"), verdict.Bool(true)}}
				want := id != 9
				if ok, err := client.Check(t.Context(), q, opts); err != nil || ok != want {
					t.Fatalf("check %d: %v %v", id, ok, err)
				}
				result, err := client.Prove(t.Context(), q, opts)
				if err != nil || result.Result != want {
					t.Fatalf("prove %d: %+v %v", id, result, err)
				}
				if !want {
					continue
				}
				if result.Evidence == nil || len(result.Evidence.Steps) != 4 {
					t.Fatalf("evidence: %+v", result)
				}
				for i, name := range []string{"start", "pair", "link", "triple"} {
					fact := result.Evidence.Steps[i].Fact
					if fact.Name != name || len(fact.Terms) != []int{1, 2, 2, 3}[i] || !slices.EqualFunc(fact.Terms, q.Terms[:len(fact.Terms)], func(v verdict.GroundTerm, term verdict.Term) bool { return v == term }) {
						t.Fatalf("step %d: %+v", i, fact)
					}
				}
			}
		})
	}
}

// Inline SQL must keep the caller's parameter outside the shared fixed point.
func TestMutualInlineSQL(t *testing.T) {
	pool := testPool(t, `CREATE TABLE grants(actor text, doc text); INSERT INTO grants VALUES ('a','b')`)
	generator, err := sqlgen.New(sqlgen.Config{UseSearchPath: true, Policy: `@database("postgres")
 @table("grants", actor:"text", doc:"text") declare access(User, Document);
 permission(u,"read",d) if access(u,d);
 access(u,d) if permission(u,"read",d);
 allow(u,a,d) if permission(u,a,d);`})
	if err != nil {
		t.Fatal(err)
	}
	query, err := generator.InlineSQL("access.sql", `SELECT EXISTS (SELECT 1 WHERE verdict.is_authorized(User($1), 'read', Document($2)))`)
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range []string{"b", "c"} {
		var allowed bool
		if err := pool.QueryRow(t.Context(), query, "a", doc).Scan(&allowed); err != nil || allowed != (doc == "b") {
			t.Fatalf("%s: %v %v\n%s", doc, allowed, err, query)
		}
	}
}
