# Document sharing example (Go + PostgreSQL)

A runnable Go example exercising `VerifyTables`, `Authorize`, `Enforce`, and `SQL().IsAuthorized` against PostgreSQL using `pgx/v5`.

## Run

Load `schema.sql` into a PostgreSQL database and run `main.go`:

```sh
psql "$DATABASE_URL" -f examples/document-sharing/schema.sql
go run ./examples/document-sharing
```

Expected output:

```text
alice read roadmap: true
bob read roadmap: denied (authorization denied for action "read")
documents visible to bob:
- handbook (Team handbook)
```
