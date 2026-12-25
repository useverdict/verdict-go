// Package aotfixture exercises generated Go clients against PostgreSQL.
package aotfixture

//go:generate -command verdict-gen go run ../../cmd/verdict-gen
//go:generate verdict-gen
//go:generate verdict-gen --config verdict.stdsql.gen.yaml
//go:generate verdict-gen --config verdict.connectionless.gen.yaml
//go:generate verdict-gen --config verdict.roles.gen.yaml
//go:generate verdict-gen --config verdict.recursive.gen.yaml
//go:generate verdict-gen --config verdict.specialized.gen.yaml
//go:generate verdict-gen --config verdict.shared.gen.yaml
//go:generate verdict-gen --config verdict.polymorphic-uuid.gen.yaml
//go:generate verdict-gen --config general/verdict.gen.yaml
//go:generate verdict-gen --config sqlc/verdict.gen.yaml
//go:generate verdict-gen --config context/verdict.gen.yaml
//go:generate verdict-gen --config context/verdict.string.gen.yaml
//go:generate verdict-gen --config context/verdict.pgtype.gen.yaml
//go:generate verdict-gen --config item-role-lineage/verdict.gen.yaml
//go:generate verdict-gen --config invoice-approval/verdict.gen.yaml
//go:generate sqlc -f sqlc/sqlc.yaml generate
