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
	auth, err := client.SQL().IsAuthorized(alice, "read", col, verdict.SQLOptions{})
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

If your application uses `database/sql` with a PostgreSQL driver, use the `stdsql` adapter with its existing `*sql.DB`, `*sql.Conn`, or `*sql.Tx`:

```go
import verdictsql "useverdict.dev/go/verdict/stdsql"

backend, err := verdictsql.NewBackend(verdictsql.Config{DB: db})
// Pass backend to verdict.NewAuthorizationClient as in the example above.
// For an active transaction, pass verdictsql.WithTx(tx) to a client method.
```

The application registers and configures its PostgreSQL `database/sql` driver. `WithDB` and `WithConn` also select a handle for an individual call.

See [`examples/document-sharing/`](examples/document-sharing/) for a complete runnable PostgreSQL example with schema and seed data.

## Generate a typed Go client

Generate a client at build time to call your policy through typed Go methods and use a binary that contains the generated SQL and its execution runtime. Pin the generator and runtime together in your Go module:

```sh
go get -tool useverdict.dev/go/verdict/cmd/verdict-gen@v0.3.0-alpha.3
```

Save `verdict.gen.yaml` beside `policy.vd`. The following configuration generates a `verdict` package under `internal/verdict` for the document policy above:

```yaml
version: 1
policy: policy.vd
go:
  emit_test_fake: true
  authorize:
    Document:
      actions: [read]
      operations: [authorize, enforce, authorized_ids, filter, sql.is_authorized, sql.authorized_ids]
```

Add a generation directive to a Go file in the same directory:

```go
//go:generate go tool verdict-gen
```

Run `go generate ./...` and import `internal/verdict` from your module. Pass your PostgreSQL pool to `verdict.New(pool)` and check access with `client.Document().Authorize(ctx, "alice", verdict.DocumentRead, "roadmap")`. Call `WithTx(tx)` when the check needs to see writes in an active transaction. In tests, import the generated `internal/verdict/fakeverdict` package to supply decisions without opening a database connection.

For SQL fragments without a connection, call `NewSQL()` and use `IsAuthorizedSQL` or `AuthorizedIDsSQL`. If the policy declares runtime bindings, call `NewSQL().Bind(bindings)` first. Use `driver: none` when the package only needs SQL fragments.

Run `go tool verdict-gen --check` in CI to verify that the committed Go files match the policy and configuration. Use `--config path/to/verdict.gen.yaml` to select a different configuration. Paths in the YAML file resolve relative to that file.

### SQL specialization

The generator defaults to `go.sql_variants: specialized`. It selects SQL by actor type and action for authorization methods, and by entity input types for custom queries. Intermediate rules keep native PostgreSQL column types wherever their producer layouts can be separated. The default `go.max_variants: 64` bounds expansion for an entry point or intermediate predicate. Increase it or select `go.sql_variants: shared` if generation reaches the limit. Shared mode shares SQL across input types and actions for each operation.

In a custom query, leave an entity variable unqualified to infer its supported types from the policy. For a variable with multiple entity types, the generated method accepts an `EntityRef`. Construct it with a generated function such as `User(userID)` or `ServiceAccount(serviceID)`. A polymorphic result also returns an `EntityRef`, whose `Identity()` method gives the entity type and ID.

Set `sql_comments: true` under `go:` or `sql:` to include rule summaries and preceding `//` or `#` doc comments at branch boundaries in generated SQL files. Each target defaults to `false`. Generated Go clients strip block comments when loading embedded SQL.

Text equality assumes deterministic PostgreSQL collations, as checked by `VerifyTables`. If you manage schema verification separately and use nondeterministic collations, set `go.defensive_collation: true` to require byte equality. Set `DefensiveCollation: true` on `SQLCompilerConfig` or the client `Config` for the same behavior when compiling SQL at runtime.

### Generate SQL for sqlc

Use a top-level `sql` target to emit SQL files without generating a Go SDK. A single configuration can also include a `go` target.

```yaml
version: 1
policy: policy.vd
sql:
  out: fragments
  placeholder_style: sqlc
  outer_column: d.id
  authorize:
    Document:
      actions: [read]
      operations: [sql.is_authorized, sql.is_authorized_correlated, sql.authorized_ids, filter, authorize]
  parameters:
    query:0: sqlc.arg(actor_id)
    runtime:organization: sqlc.arg(organization_id)
  templates:
    - src: queries/*.sql.tmpl
```

Add a block comment such as `/* verdict: document_read_is_authorized_correlated */` where a template needs the named fragment. The generator wraps the expansion in parentheses and writes `list.sql.tmpl` to `list.gen.sql` beside the source. Use `out` on a template entry to put its output in a different directory or to name a single `.gen.sql` file. Point sqlc at the generated query directory. The `.sql.tmpl` sources stay outside sqlc's SQL inputs.

The SQL target uses `sql_variants: specialized` and `max_variants: 64` by default. Shared variants use a bound action and, for polymorphic inputs, a separate logical tag such as `identity:User`. Change `placeholder_style` to `postgres` for positional binds. The optional `parameters` map overrides generated placeholders by origin, including `query:0` for an authorization actor, `runtime:<name>` for a policy binding, and `candidate-array:value` for filter IDs. The generated fragment header lists its bind origins. Set `emit_fragments: false` to write only expanded templates. Run `verdict-gen --check` to check both kinds of SQL for drift.

### Compile SQL with caller-supplied parameters

Pass `Param("User", "sqlc.arg(actor_id)")` to `SQLCompiler.SQL().IsAuthorized`, `AuthorizedIDs`, or `Filter`, or as a term in `SQLCompiler.Compile`. `Filter` takes a typed candidate parameter for the array of resource IDs. Omit the token to allocate a positional bind. Supply runtime placeholders with `SQLOptions.RuntimeParameters` for fragments or `WithSQLRuntimeParameters` for `Compile`.

Each symbolic result lists the token and origin for each parameter slot. A symbolic slot has a nil value until the caller binds it. Use a qualified column with `Correlated: true` when composing SQL for static analysis. Symbolic fragments use that column directly, and concrete fragments can select the same behavior with `DirectOuterColumn: true`.

## Authoring and testing policies locally

The [Verdict CLI](https://github.com/useverdict/verdict/tree/main/packages/cli#readme) provides policy validation, formatting, an editor language server, and a test runner for inline `test` blocks. It is optional and used only during authoring or CI:

```sh
# Homebrew
brew install useverdict/tap/verdict

# Shell installer (installs to ~/.local/bin by default)
curl -fsSL https://useverdict.dev/install.sh | sh
```

See the [CLI documentation](https://github.com/useverdict/verdict/tree/main/packages/cli#readme) for supported platforms and additional installation options.

```sh
verdict validate policy.vd         # static diagnostics and type checks
verdict test policy.vd             # run inline test { ... } blocks
verdict fmt policy.vd              # format .vd files
verdict lsp                        # start the Language Server Protocol server for editors
```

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
| [`useverdict.dev/go/verdict/stdsql`](stdsql) | `database/sql` PostgreSQL adapter (`NewBackend`, `WithDB`, `WithConn`, `WithTx`) |

## License

Verdict is licensed under the [Apache License, Version 2.0](LICENSE).

**Trademarks:** Verdict™ and the Verdict logos and wordmarks (in any color or configuration) are product names and trademarks of Marc Porciuncula (trading as Strange Computer). The Apache-2.0 license does not grant permission to use the Verdict name, wordmarks, or logos to endorse, promote, or brand derivative works or third-party services; see [NOTICE](NOTICE) and Section 6 of the [LICENSE](LICENSE).
