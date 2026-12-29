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

## Choose where to authorize

Verdict runs over your existing PostgreSQL tables and connections alongside whatever drives your business queries (`sqlc`, `pgx`, `database/sql`, or an ORM). Default to dedicated client calls for single-resource operations and reach for SQL composition when you need set filtering in the database.

| Operation | Recommended Verdict surface | Why |
| :--- | :--- | :--- |
| Single-row reads, mutations (`INSERT`, `UPDATE`, `DELETE`, upserts), and RPC guards | Client `Authorize` or `Enforce` on the same pool or `WithTx(tx)` | Keeps one auditable authorization choke point, preserves `403` vs. `404` semantics, supports `@context` facts, and leaves CRUD SQL plain |
| Bounded candidate slices already in memory | Client `Filter` or `FilterIDs` | Checks a batch in one query without coupling query files to a SQL preprocessor |
| Paginated, sorted, or searched lists (`ORDER BY ... LIMIT`, `COUNT(*)`) and multi-entity fan-out joins | `IsAuthorizedSQL`, `AuthorizedIDsSQL`, or `sql.inline` | Filters rows before sorting, pagination, or counting without N+1 round trips |

Routing single-resource checks through `Authorize` and `Enforce` gives your application a single boundary for structured audit logs, denial metrics, and distinguishing a denied request (`403`) from a missing record (`404`). Baking `AND verdict.is_authorized(...)` into single-row `GET`, `UPDATE`, or `DELETE` statements turns denials into silent `0 rows` results, prevents passing request-scoped `@context` facts, and exposes surrounding `OR`, `LEFT JOIN ... ON`, or `ON CONFLICT DO UPDATE` clauses to SQL precedence mistakes. Treat single-row or mutation SQL inlining as a specialized escape hatch rather than the default pattern.

## Generate a typed Go client

Start with `NewAuthorizationClient` when you want zero code generation and runtime policy compilation. Step up to `go tool verdict-gen` when you want typed entity and action methods, reviewable `sql/*.gen.sql` diffs in git, generated `fake<pkg>` test doubles, and production binaries that use the lightweight `verdict/aot` runtime without bundling the policy compiler.

Import `useverdict.dev/go/verdict/types` when writing helpers that share decision hooks, SQL fragments, or errors across dynamic and generated clients.

Pin the generator and runtime together in your Go module:

```sh
go get -tool useverdict.dev/go/verdict/cmd/verdict-gen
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
      operations: [authorize, enforce, enumerate, filter, sql.is_authorized, sql.authorized_ids]
```

Add a generation directive to a Go file in the same directory:

```go
//go:generate go tool verdict-gen
```

Run `go generate ./...` and import `internal/verdict` from your module. Pass your PostgreSQL pool to `verdict.New(pool)` and check access with `client.Document().Authorize(ctx, "alice", verdict.DocumentRead, "roadmap")`. Call `WithTx(tx)` when the check needs to see writes in an active transaction, and call `VerifyTables(ctx)` at startup or in tests to validate mapped columns against PostgreSQL. In unit tests, import the generated `internal/verdict/fakeverdict` package to stub decisions without opening a database connection.

For query builders and repository layers that only need SQL fragments, call `NewSQL()` and use `IsAuthorizedSQL` or `AuthorizedIDsSQL` without passing a database handle. If the policy declares runtime bindings, call `NewSQL().Bind(bindings)` first. Set `driver: none` when the generated package only exposes connectionless SQL fragments.

Run `go tool verdict-gen --check` in CI to verify that committed generated files match the policy and configuration. Use `--config path/to/verdict.gen.yaml` to select a different configuration; paths inside the YAML file resolve relative to that file.

### Generator configuration

The `go:` target accepts these settings:

| Key | Meaning |
| :--- | :--- |
| `package`, `out` | Generated package name and directory; default `verdict` and `internal/verdict`. |
| `driver` | `pgx/v5` (default), `stdsql`, `adapter`, or `none` (connectionless SQL fragments only). |
| `uuid_type` | `google/uuid` (default), `pgtype`, or `string`. |
| `id_types` | `raw` (default) or distinct `newtype` IDs per entity type. |
| `sql_variants`, `max_variants` | `specialized` (default) or `shared`, capped at 64 variants by default. |
| `sql_comments` | Include factored rule provenance comments in generated SQL; default `false`. |
| `emit_test_fake` | Generate a test double package, named `fake<package>` by default. |
| `use_search_path` | Resolve unqualified table names through PostgreSQL's `search_path`. |
| `defensive_collation` | Emit `COLLATE "C"` byte-equality text comparisons; default `false`. |
| `authorize` | Map resource types to `actions` (`"*"` or a list) and `operations`: `authorize`, `enforce`, `enumerate`, `filter`, `sql.is_authorized`, and `sql.authorized_ids`. |
| `queries` | Define custom query methods with `name`, `query`, `inputs`, and `mode` (`query` or `check`). |

Set `authorize` and `queries` at the top level to share defaults across Go targets. `go:` accepts either a single target mapping or a list of targets:

```yaml
version: 1
policy: policy.vd
authorize:
  Document:
    actions: [read]
    operations: [authorize, enforce]
queries:
  - name: impacted_services
    query: impacted_by(service: Service, incident: Incident)
    inputs: [incident]
    mode: query
go:
  - out: internal/verdict
  - out: internal/reporting
    package: reporting
```

Each Go target inherits the root `authorize` or `queries` block unless it defines its own. Inherited query names convert to exported Go `PascalCase`, so `impacted_services` becomes `ImpactedServices`.

The `catalog:` target writes the policy's `@table` mappings as JSON. Pass an output path (`catalog: verdict.catalog.json`), a mapping (`catalog: {out: verdict.catalog.json}`), or a list of either:

```yaml
catalog:
  - verdict.catalog.json
  - out: internal/verdict/verdict.catalog.json
```

Run `go tool verdict-gen --check` to verify catalogs alongside your other configured outputs. Use `--target` to run specific targets (`go`, `sql`, or `catalog`), or `--skip` to omit them. Both flags accept repeated values or comma-separated lists and cannot be combined.

In a shared `verdict.gen.yaml` that also configures other language generators, `verdict-gen` ignores unrecognized top-level keys as long as at least one `go`, `sql`, or `catalog` target is configured.

### SQL specialization

The generator defaults to `go.sql_variants: specialized`. It selects SQL by actor type and action for authorization methods, and by entity input types for custom queries. Intermediate rules keep native PostgreSQL column types wherever their producer layouts can be separated. The default `go.max_variants: 64` bounds expansion for an entry point or intermediate predicate. Increase it or select `go.sql_variants: shared` if generation reaches the limit. Shared mode shares SQL across input types and actions for each operation.

In a custom query, leave an entity variable unqualified to infer its supported types from the policy. For a variable with multiple entity types, the generated method accepts an `EntityRef`. Construct it with a generated function such as `User(userID)` or `ServiceAccount(serviceID)`. A polymorphic result also returns an `EntityRef`, whose `Identity()` method gives the entity type and ID.

Set `sql_comments: true` under `go:` or `sql:` to include rule summaries and preceding `//` or `#` doc comments at branch boundaries in generated SQL files. Each target defaults to `false`. Generated Go clients strip block comments when loading embedded SQL.

Text equality assumes deterministic PostgreSQL collations, as checked by `VerifyTables`. If you manage schema verification separately and use nondeterministic collations, set `go.defensive_collation: true` (or `DefensiveCollation: true` on `SQLCompilerConfig` or `Config`) to enforce byte equality. Because `defensive_collation` emits `COLLATE "C"` predicates, PostgreSQL requires matching `COLLATE "C"` B-tree indexes for those predicates to remain indexable.

### Generate SQL for sqlc

For paginated list queries, counts, and multi-entity fan-out joins, write `verdict.is_authorized(...)` and `verdict.authorized_ids(...)` directly in your `.sql` query templates. For example, if your policy grants users `read` and `edit` access to documents in a bound `$organization`, save this query as `queries/list.sql`:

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

Configure `verdict-gen` to expand the calls into PostgreSQL expressions:

```yaml
version: 1
policy: policy.vd
sql:
  inline:
    - src: "queries/*.sql"
      out: "gen/"
```

Set `sql.lint.recursive-in-subquery: error` in `verdict.gen.yaml` to catch generated `WITH RECURSIVE` clauses inside `IN` or `NOT IN` subqueries. Some SQL parsers, including sqlc, cannot parse this shape; hoist the CTE or use `correlated => true` to produce a compatible query.

Run `go tool verdict-gen`, point `sqlc`'s `queries` setting at `gen/`, then run `sqlc generate`. This example produces `gen/list.gen.sql`, which you can also embed and execute directly with `pgx` or `database/sql`. To name a single output explicitly, set `out` to a `.gen.sql` file matching one source. Run `go tool verdict-gen --check` in CI to catch drift; a single `verdict.gen.yaml` can declare both `go:` and `sql:` targets. Diagnostics report exact `file:line:col` locations.

`verdict.is_authorized` expands to a boolean expression for row filters, joins, and capability projections (such as `AS can_edit` on already-filtered rows). With one outer column, Verdict defaults to a set-based semi-join check. Set `correlated => true` to emit an `EXISTS` check against the current row, and pass two outer columns (for example, `verdict.is_authorized(User(u.id), 'push', Device(d.id))`) for automatic two-column correlation in fan-out joins.

Pass `bypass_when => sqlc.arg(is_sudo)::boolean` to `verdict.is_authorized` to allow the row when a SQL boolean expression is true; otherwise the policy predicate applies. The option also works with `correlated => true`. `verdict.authorized_ids` returns an ID set and does not accept `bypass_when`.

`verdict.authorized_ids` expands to a one-column subquery of distinct IDs. Use a bare entity type in the slot to project, then use the subquery with `IN` or join to it as `permitted(id)`:

```sql
SELECT d.id
FROM documents AS d
JOIN verdict.authorized_ids(User(sqlc.arg(actor_id)), 'read', Document,
    organization => sqlc.arg(organization_id)) AS permitted(id) ON permitted.id = d.id;
```

Use `JOIN LATERAL` when a call argument references a preceding table alias in the join.

Wrap bound values as `Type(expression)` and write the action in single quotes. Expressions can be PostgreSQL positional parameters (`$1`), named parameters (`:actor_id` or `@actor_id`), `sqlc.arg` or `sqlc.narg` calls, or qualified outer columns (`d.id`). Add an explicit PostgreSQL cast such as `Document(d.id::uuid)` when reachable rules map the entity across mixed physical column types so Verdict can compare against the outer column natively.

Bind declared policy `$globals` with `name => expression` at each call that reaches them. Any call reaching an `@context` relation fails generation with a source location. To let query-local CTEs supply unqualified `@table` names, set `sql.use_search_path: true`.

#### Keyset pagination and ordered index scans

When combining `ORDER BY <ts> DESC, id ASC LIMIT N` with `verdict.is_authorized(..., correlated => true)`, PostgreSQL cannot always push a correlated `EXISTS` subquery (for example, a self-join from a child row to a root row) into an outer composite ordered index. Keep a matching outer narrowing predicate (such as tenant or parent scope) so the ordered index drives the scan while Verdict enforces the authoritative policy, or join against `verdict.authorized_ids(...)` when the authorized set is small. If you enable `defensive_collation: true`, ensure the driving B-tree index uses `COLLATE "C"` so PostgreSQL can probe it with the generated predicates.

#### Root self-table elision and locking queries

To elide a redundant self-join when `verdict.is_authorized(...)` filters rows from the same table a policy reads at its root, annotate the `@table` declaration with `@primary_key("<col>")`:

```verdict
@table("tasks", id: "text", assignee_id: "text")
@primary_key("id")
@where(deleted_at == null)
declare assignee(Task, User);
```

`@primary_key("<col>")` is optional and valid only on `@table` declarations. Place it before `declare` (in either order with `@where`), use it at most once per declaration, and pass a single string literal naming an existing declared physical column. It is an explicit assertion of the actual PostgreSQL primary key: Verdict never infers a primary key from a column named `id`, and policies without `@primary_key` retain their table scans.

When `verdict-gen` or `sqlgen.InlineSQL` expands a column-bound `verdict.is_authorized(...)` call (with or without `correlated => true`), Verdict binds the outer row's primary-key reference directly to the root table's column reads, `@where` filter, and outgoing foreign-key reads instead of scanning the root table again. With `UseSearchPath` disabled (the default), table mappings default to `public`, so the host query must schema-qualify the table (for example, `FROM public.tasks AS t`) to prove table identity; an unqualified `FROM tasks` can resolve differently at runtime through `search_path` and will not elide. Enable `sql.use_search_path: true` (or `sqlgen.Config.UseSearchPath: true`) to let matching unqualified names (such as `@table("tasks", ...)` and `FROM tasks`) elide unless shadowed by a CTE. Elision does not apply to:

- CTE-shadowed or derived tables, schema mismatches, non-primary-key columns, or ambiguous column references.
- Non-root hops that scan the same table again.

For dynamic SQL, `client.SQL().IsAuthorized` retains the table scan unless you opt in with `SQLColumn.WithTable`. For a query using `FROM public.tasks AS t`, pass the qualified resource key to the composer.

```go
col, err := verdict.Column("t.id", "Task")
if err != nil {
    return err
}
guard, err := client.SQL().IsAuthorized(actor, "edit", col.WithTable("public.tasks"), verdict.SQLOptions{})
if err != nil {
    return err
}
```

The alias must bind directly to the physical table with its original column names. Avoid CTEs, subqueries, and column alias lists for this binding. `WithTable("tasks")` resolves to `public.tasks` by default. With `UseSearchPath: true`, it matches an unqualified `@table("tasks", ...)` mapping.

`IsAuthorized` rejects the assertion if you use it on the actor, omit the resource column's qualifier, supply an invalid table name, or lack a matching `@table` and `@primary_key` for the resource's logical and physical types.

Under PostgreSQL `READ COMMITTED`, `EvalPlanQual` re-evaluates the outer row after a row lock (`UPDATE`, `DELETE`, or `SELECT ... FOR UPDATE`, `FOR NO KEY UPDATE`, `FOR SHARE`, or `FOR KEY SHARE`). Eliding the root self-table scan keeps root row reads fresh against the locked row, whereas a residual same-table scan can still read pre-lock values and triggers a `self-table-in-locking-query` warning. When it warns, add `@primary_key("<col>")` if applicable, or acquire the lock in a first statement and authorize in a subsequent `READ COMMITTED` statement, or use `REPEATABLE READ` (retrying on serialization failures). Multi-table policies still need lock-then-authorize or `REPEATABLE READ` for post-lock freshness on other tables.

#### Programmatic build-time generation

For custom Go code-generation pipelines, create a generator with `sqlgen.New(sqlgen.Config{Policy: policySource})` and call `InlineSQL(filename, sqlText)` on your query templates. `sqlgen.Generator` also exposes `IsAuthorized`, `AuthorizedIDs`, and `FilterIDs` for composing SQL programmatically. Policy constants are inlined as SQL literals so only your caller parameters remain.

### Host-SQL composition checks

When expanding `verdict.is_authorized(...)` and `verdict.authorized_ids(...)`, `verdict-gen` and `sqlgen.InlineSQL` analyze the surrounding SQL statement to catch clause, join, and precedence mistakes that would bypass a valid Verdict predicate. Diagnostics report the template `filename:line:col`, severity, and rule code during both generation and `verdict-gen --check`:

| Code | Default | What it catches |
| :--- | :--- | :--- |
| `unparenthesized-or-guard` | `error` | Unparenthesized `OR` in `WHERE` or `JOIN` that lets sibling branches bypass authorization |
| `outer-join-on-primary-entity` | `error` | `LEFT`/`RIGHT`/`FULL JOIN ... ON` checking a column from the preserved outer table instead of filtering in `WHERE` |
| `self-authorizing-actor-column` | `error` | Actor and resource referencing columns on the same table alias (distinct-alias fan-out joins remain allowed) |
| `partial-upsert-guard` | `error` | `INSERT ... ON CONFLICT DO UPDATE` guarding only `DO UPDATE WHERE` while leaving the inserted source unguarded |
| `outer-join-missing-correlated` | `warn` | Outer-join `ON` clause checking a nullable joined alias without `correlated => true` |
| `negated-authorization-filter` | `warn` | `NOT verdict.is_authorized(...)` (or `= FALSE`) used in a row filter |
| `unguarded-projection-only` | `warn` | `SELECT` projecting `verdict.is_authorized(...)` with no authorization row filter in the query or its `WITH` CTEs |
| `self-table-in-locking-query` | `warn` | Authorization still scans a table locked or modified by the host statement, which can read pre-lock values under `READ COMMITTED` (add `@primary_key("<col>")` when applicable, lock then authorize in separate `READ COMMITTED` statements, or use `REPEATABLE READ`) |

For intentional exceptions (such as an administrative audit query or a single-row projection already enforced in Go via `Enforce`), place an inline suppression comment before the statement:

```sql
-- verdict-sql: allow(negated-authorization-filter)
SELECT d.id FROM documents d
WHERE NOT verdict.is_authorized(User($1), 'read', Document(d.id));
```

To override severities project-wide, set any rule to `error`, `warn`, or `off` under `sql.lint` in `verdict.gen.yaml`:

```yaml
sql:
  lint:
    unguarded-projection-only: off
  inline:
    - src: "queries/*.sql"
      out: "gen/"
```

Both errors and warnings fail generation by default. Pass `--allow-warnings` to `verdict-gen` to print warnings without failing the build, or configure `sqlgen.Config.Lint`, `AllowWarnings`, and `OnWarning` in custom Go pipelines.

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
