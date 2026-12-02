# Security policy

## Supported versions

Security fixes are provided for the latest release of `useverdict.dev/go/verdict`. If you run an earlier version, plan to upgrade to the latest release when a fix is available.

## Report a vulnerability

Submit a private report through [GitHub Security Advisories](https://github.com/useverdict/verdict-go/security/advisories/new). If you cannot use GitHub's private reporting form, email [hey@useverdict.dev](mailto:hey@useverdict.dev). Keep vulnerability details out of public issues, pull requests, and discussions while the report is under review.

Include enough information for the maintainers to reproduce the issue safely:

- The `useverdict.dev/go/verdict` version, Go version, `pgx` version, and PostgreSQL version.
- A minimal `.vd` policy, any table mappings, and Go call reproducing the behavior.
- The observed behavior, expected behavior, and potential impact.

Remove credentials, database connection strings, and production data from reports and attachments. Test only databases and applications you own or have permission to assess.

Maintainers will review the report privately and coordinate disclosure with you.
