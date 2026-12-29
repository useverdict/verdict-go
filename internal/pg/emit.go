package pg

import (
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/sqlemit"
	"useverdict.dev/go/verdict/internal/sqlplan"
)

func Quote(name string) string                 { return sqlemit.Quote(name) }
func RelationName(schema, table string) string { return sqlemit.RelationName(schema, table) }
func SQLType(physical string) string           { return sqlemit.SQLType(physical) }

type emitter struct {
	output                     Statement
	offset                     int
	maxParameters, maxSQLBytes int
}

// emit assembles the PostgreSQL query, trims unused parameters, rewrites UUID
// binds, and enforces statement-wide parameter and byte limits.
func (r emitter) emit(plan sqlplan.SqlPlan) (Statement, error) {
	r.output, r.offset = Statement{Statement: plan.Result}, plan.Offset
	r.output.SQL = sqlemit.Renderer{}.Render(plan)
	sqlemit.CompactBinds(&r.output, plan.Offset, false)
	if len(r.output.Parameters) > r.maxParameters || len(r.output.Parameters) > 0 && r.offset+len(r.output.Parameters)-1 > 65535 {
		return Statement{}, engine.Invalid("parameter-limit-exceeded", "SQL statement exceeds %d parameters", r.maxParameters)
	}
	query := r.bindUUIDParameters(r.output.SQL)
	if len(query) > r.maxSQLBytes {
		return Statement{}, engine.Invalid("sql-length-limit-exceeded", "SQL statement exceeds %d bytes", r.maxSQLBytes)
	}
	r.output.SQL = query
	return r.output, nil
}
