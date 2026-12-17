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

Write authorization checks directly in your sqlc query templates. For example, if your policy grants users `read` and `edit` access to documents in a bound `$organization`, save this query as `queries/list.sql`.

```sql
-- name: ListReadableDocuments :many
SELECT d.id,
       verdict.is_authorized(User(sqlc.arg(actor_id)), 'edit', Document(d.id),
           organization => sqlc.arg(organization_id)) AS can_edit,
       parent.id AS readable_parent_id
FROM documents AS d
LEFT JOIN documents AS parent ON parent.id = d.parent_id
    AND verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(parent.id),
        organization => sqlc.arg(organization_id), correlated => true)
WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(d.id),
    organization => sqlc.arg(organization_id))
ORDER BY d.id;
```

Configure `verdict-gen` to expand the calls into PostgreSQL expressions.

```yaml
version: 1
policy: policy.vd
sql:
  inline:
    - src: "queries/*.sql"
      out: "gen/"
```

Run `go tool verdict-gen`, point sqlc's `queries` setting at `gen/`, then run `sqlc generate`. This example produces `gen/list.gen.sql`. To name one output explicitly, set `out` to a `.gen.sql` file and match one source. Run `go tool verdict-gen --check` in CI to check that the generated SQL is current. A configuration can include both `sql:` and `go:` targets.

`verdict.is_authorized` returns a boolean you can use in projections, `CASE` expressions, joins, recursive queries, and filters on reads or writes. With one outer column, Verdict defaults to a set-based membership check. Set `correlated => true` to use an `EXISTS` check against the current row. Two outer columns use correlation automatically.

`verdict.authorized_ids` returns a one-column subquery of distinct IDs. Use a bare entity type in the slot to project. For example, use the subquery with `IN` or join to it as `permitted(id)`.

```sql
SELECT d.id
FROM documents AS d
JOIN verdict.authorized_ids(User(sqlc.arg(actor_id)), 'read', Document,
    organization => sqlc.arg(organization_id)) AS permitted(id) ON permitted.id = d.id;
```

Use `JOIN LATERAL` when a call argument references a preceding table alias in the join.

Wrap bound values as `Type(expression)` and write the action in single quotes. Expressions can be PostgreSQL positional parameters such as `$1`, named parameters such as `:actor_id` or `@actor_id`, `sqlc.arg` or `sqlc.narg` calls, or qualified columns such as `d.id`. Specify the PostgreSQL type with `Document(d.id::uuid)` when the rules reached by the call map the entity to columns with different storage types. In a correlated or set-based check, this declares the type of the outer column so Verdict can compare it directly.

Bind policy globals with `name => expression` at each call that uses them. Any call that reaches an `@context` relation fails generation with a source location. To let query-local CTEs supply unqualified `@table` names, set `sql.use_search_path: true`.

For a custom build pipeline, create a generator with `sqlgen.New(sqlgen.Config{Policy: policySource})` and call `InlineSQL(filename, sqlText)` on your query text. The generator also exposes `IsAuthorized`, `AuthorizedIDs`, and `FilterIDs` for composing SQL in Go. Generated SQL includes policy constants as literals and preserves your query parameters.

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
| [`useverdict.dev/go/verdict/sqlgen`](sqlgen) | Build-time PostgreSQL generation and SQL template expansion |
| [`useverdict.dev/go/verdict/postgres`](postgres) | Driver-neutral PostgreSQL backend (`NewBackend`, `NewSQLCompiler`) |
| [`useverdict.dev/go/verdict/pgx`](pgx) | `pgx/v5` adapter (`NewBackend`, `WithPool`, `WithConn`, `WithTx`) |
| [`useverdict.dev/go/verdict/stdsql`](stdsql) | `database/sql` PostgreSQL adapter (`NewBackend`, `WithDB`, `WithConn`, `WithTx`) |

## License

Verdict is licensed under the [Apache License, Version 2.0](LICENSE).

**Trademarks:** Verdict™ and the Verdict logos and wordmarks (in any color or configuration) are product names and trademarks of Marc Porciuncula (trading as Strange Computer). The Apache-2.0 license does not grant permission to use the Verdict name, wordmarks, or logos to endorse, promote, or brand derivative works or third-party services; see [NOTICE](NOTICE) and Section 6 of the [LICENSE](LICENSE).
