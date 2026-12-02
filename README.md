# Verdict for Go

Verdict lets you write fine-grained authorization rules that compile to SQL and run in PostgreSQL using your existing tables, connections, and transactions.

## How it works

Start your `.vd` policy with `@database("postgres")`. Use `@table(...)` to map PostgreSQL tables to facts and `@context` to declare facts supplied by your application for a request. For example, in a document-sharing app where workspace members and direct share recipients can read documents:

```verdict
@database("postgres")

@table("documents", id: "text", workspace_id: "text")
declare in_workspace(Document, Workspace);

@table("workspace_members", user_id: "text", workspace_id: "text")
declare member(User, Workspace);

@table("document_shares", document_id: "text", user_id: "text")
declare shared_with(Document, User);

allow(user: User, "read", doc: Document) if
  in_workspace(doc, ws) and
  member(user, ws);

allow(user: User, "read", doc: Document) if
  shared_with(doc, user);
```

When your application checks whether a user can read a document, Verdict compiles the policy into a single parameterized SQL query that executes directly on your PostgreSQL connection or pool:

```sql
SELECT EXISTS (
  SELECT 1
  FROM documents d
  JOIN workspace_members m ON m.workspace_id = d.workspace_id
  WHERE d.id = $1 AND m.user_id = $2
  UNION
  SELECT 1
  FROM document_shares s
  WHERE s.document_id = $1 AND s.user_id = $2
) AS authorized;
```

One policy supports role checks, relationships, recursive hierarchies, attributes, and explicit `deny` overrides. The Go module is pure Go (`CGO_ENABLED=0`).

## Quick start

Requires Go 1.25 or later. Add the module and `pgx/v5`:

```sh
go get useverdict.dev/go/verdict github.com/jackc/pgx/v5
```

Save the policy above as `policy.vd`, embed it with `//go:embed`, and create an authorization client backed by your existing `*pgxpool.Pool` (or `*pgx.Conn` / `pgx.Tx`):

```go
package main

import (
	"context"
	_ "embed"
	"fmt"
	"log"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"
	"useverdict.dev/go/verdict"
	verdictpgx "useverdict.dev/go/verdict/pgx"
)

//go:embed policy.vd
var policy string

func main() {
	ctx := context.Background()

	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Pool: pool})
	if err != nil {
		log.Fatal(err)
	}

	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Program: policy,
		Backend: backend,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Optional startup or test check for the tables and views declared with @table(...).
	if err := client.VerifyTables(ctx); err != nil {
		log.Fatal(err)
	}

	alice := verdict.Identity("User", "alice")
	roadmap := verdict.Identity("Document", "roadmap")

	// Boolean check or error-returning guard
	allowed, err := client.Authorize(ctx, alice, "read", roadmap)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("alice can read roadmap:", allowed)

	if err := client.Enforce(ctx, alice, "read", roadmap); err != nil {
		log.Fatal(err)
	}

	// Or compose the same policy directly into your own SQL list queries:
	col, err := verdict.Column("documents.id", "Document")
	if err != nil {
		log.Fatal(err)
	}
	auth, err := client.SQL().Exists(alice, "read", col, verdict.SQLOptions{})
	if err != nil {
		log.Fatal(err)
	}

	rows, err := pool.Query(
		ctx,
		"SELECT id, title FROM documents WHERE "+auth.SQL+" ORDER BY id LIMIT 50",
		auth.Parameters...,
	)
	if err != nil {
		log.Fatal(err)
	}
	defer rows.Close()
}
```

The optional `VerifyTables` call checks that the tables, views, and columns declared with `@table(...)` exist, that column types match, and that `text` columns use deterministic collations. Verdict also verifies `SELECT` access with `SELECT ... LIMIT 0` and returns any mismatches in a `*verdict.TableVerificationError`.

To evaluate against uncommitted writes in an active transaction, pass `verdictpgx.WithTx(tx)` (or `verdictpgx.WithConn(conn)` for a reserved connection) to any client method:

```go
err = client.Enforce(ctx, alice, "read", roadmap, verdictpgx.WithTx(tx))
```

See [`examples/document-sharing/`](examples/document-sharing/) for a complete runnable PostgreSQL example with schema and seed data.

## Authoring and testing policies locally

The [`@useverdict/cli`](https://github.com/useverdict/verdict) package provides policy validation, formatting, an editor language server, and an in-memory runner for inline `test` blocks. It is optional and used only during authoring or CI (requires Node.js 24 or later):

```sh
npm install -g @useverdict/cli
```

Or run commands on demand with `npx @useverdict/cli <command>`:

```sh
verdict validate policy.vd         # static diagnostics and type checks
verdict test policy.vd             # run inline test { ... } blocks in memory
verdict fmt policy.vd              # format .vd files
verdict lsp                        # start the Language Server Protocol server for editors
```

If you share a generated JSON table catalog across services (`verdict generate catalog policy.vd --output verdict.catalog.json`), pass its bytes to `verdictpgx.Config{SourcesJSON: catalogBytes, Pool: pool}` or `postgres.Config{SourcesJSON: catalogBytes, Adapter: adapter}`.

## General logic programs

Verdict is a general-purpose, typed logic language whose ergonomics were shaped for authorization. Use `verdict.NewGeneralClient` to compile custom rules to PostgreSQL and run `Check`, `Query`, and `Prove` against your existing tables without authorization-specific `allow` or `deny` rules:

```go
general, err := verdict.NewGeneralClient(verdict.Config{
	Program: program,
	Backend: backend,
})
if err != nil {
	log.Fatal(err)
}

result, err := general.Query(ctx, verdict.Query{
	Name:  "reaches",
	Terms: []verdict.Term{verdict.Identity("Service", "api"), verdict.Var("target")},
})
```

## Packages

| Package | Role |
| :------ | :--- |
| [`useverdict.dev/go/verdict`](.) | Authorization and general program clients (`Authorize`, `Enforce`, `Enumerate`, `Filter`, `Check`, `Query`, `Prove`, `SQL`) |
| [`useverdict.dev/go/verdict/postgres`](postgres) | Driver-neutral PostgreSQL backend (`NewBackend`, `NewSQLCompiler`) |
| [`useverdict.dev/go/verdict/pgx`](pgx) | `pgx/v5` adapter (`NewBackend`, `WithPool`, `WithConn`, `WithTx`) |

## License

Verdict is licensed under the [Apache License, Version 2.0](LICENSE).

**Trademarks:** Verdict™ and the Verdict logos and wordmarks (in any color or configuration) are product names and trademarks of Marc Porciuncula (trading as Strange Computer). The Apache-2.0 license does not grant permission to use the Verdict name, wordmarks, or logos to endorse, promote, or brand derivative works or third-party services; see [NOTICE](NOTICE) and Section 6 of the [LICENSE](LICENSE).
