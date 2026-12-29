// Package sqlite provides a SQLite backend for Verdict over caller-owned
// database/sql handles.
//
// Use this package with policies that declare @database("sqlite") and map
// application tables or views with @table(...). Package sqlite does not bundle
// or register a SQLite driver; register your preferred database/sql driver in
// your application and pass an existing handle to NewBackend.
//
// # Caller-owned database/sql handles
//
// Pass a caller-owned *sql.DB to NewBackend to bind Verdict to an existing
// SQLite database. The caller owns the handle and its lifecycle; Verdict runs
// read-only SQL queries through it and never calls sql.Open, closes the handle,
// or alters your schema. Because *sql.DB manages a connection pool,
// database/sql itself may open additional connections as needed. For in-memory
// databases (":memory:"), call db.SetMaxOpenConns(1) so pooled connections do
// not open separate empty databases. When a call runs on an open transaction
// (via stdsql.WithTx), queries execute inside that transaction without
// committing or rolling it back.
//
// # Mapped tables and column types
//
// Unqualified @table names use SQLite's default unqualified lookup, and "main"
// may be specified explicitly (for example, "main.documents"). Rows where any
// mapped column is NULL are excluded from evaluation. String and identity
// comparisons use binary collation (COLLATE BINARY) so case-insensitive column
// collations do not merge distinct values.
//
// Supported @table column types:
//
//   - "text": entity identities, strings, and string literals (stored as TEXT).
//   - "integer": integers and integer literals (stored as INTEGER).
//   - "boolean": booleans and boolean literals (stored as INTEGER 0/1 or BOOLEAN).
//
// # Verifying mapped tables
//
// Call VerifyTables at startup or in tests to check that every table, view,
// mapped column, and @where filter column declared in the policy exists and is
// readable through the configured handle. Verification inspects each relation
// with pragma_table_xinfo—checking declared column types where SQLite reports
// them—and runs a zero-row SELECT ... LIMIT 0 projection to confirm read access.
//
// # Composing SQL fragments and compiling without a connection
//
// AuthorizationClient.SQL and NewSQLCompiler(...).SQL compose SQLite fragments
// (IsAuthorized, AuthorizedIDs, and Filter) using numbered ?N placeholders
// starting at SQLOptions.StartParameter (default 1). Pass a fragment's
// NextParameter as the next fragment's StartParameter when combining multiple
// fragments in one query. Explicit symbolic parameters from verdict.Param
// accept ?N, @name, and :name without type casts, and array inputs for Filter
// or context relations are bound as JSON strings consumed by json_each.
//
// NewSQLCompiler compiles SQLite statements and query fragments directly from
// a policy and its table mappings without opening a database connection. Use it
// to inspect generated SQL or prepare parameterized predicates offline.
package sqlite
