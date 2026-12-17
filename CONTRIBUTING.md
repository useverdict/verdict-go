# Contributing to Verdict

Verdict is under active development. We're not actively seeking external contributors right now, but we'd like to hear from you.

For feedback, bug reports, or contribution ideas, email [hey@useverdict.dev](mailto:hey@useverdict.dev). Please get in touch before starting work or opening a pull request so we can agree on scope. For bugs, include what you expected, what happened, and a minimal reproduction.

Contributions are coordinated individually. We can't promise acceptance or a review timeline.

## AI-assisted contributions

You must understand, review, and verify anything you submit, including AI-assisted work. Be prepared to explain your changes and respond to feedback yourself. Please don't send unsolicited automated audits, bulk suggestions, or agent-generated pull requests.

## Agreed contributions

Use Go 1.25 or later. Run `gofmt -w .`, `go vet ./...`, `CGO_ENABLED=0 go build ./...`, and `go test -race ./...` before submitting changes. Set `VERDICT_PG_TEST_URL` to a PostgreSQL 18 instance with a test role that can create databases to run the PostgreSQL integration tests.

The tests in `internal/aotscenarios` check the committed Go clients and SQL snapshots against the current `verdict-gen` source. Install sqlc v1.31.1 to run the offline sqlc generation check. After changing a policy or the generator, refresh the fixtures and review the diff.

```bash
go install github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1
go generate ./internal/aotscenarios
```

Accepted contributions are licensed under the project's [Apache-2.0 license](LICENSE) (see Section 5, Submission of Contributions).
