package pg

import (
	"fmt"
	"strings"
	"useverdict.dev/go/verdict/internal/engine"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func assemble(plan sqlplan.SqlPlan) string {
	var query strings.Builder
	if len(plan.CTEs) != 0 {
		query.WriteString("WITH ")
		if plan.Recursive {
			query.WriteString("RECURSIVE ")
		}
		for i, cte := range plan.CTEs {
			if i != 0 {
				query.WriteString(",\n")
			}
			if cte.Label != "" {
				query.WriteString("-- " + cte.Label + "\n")
			}
			if cte.Name == "" {
				query.WriteString(cte.Body)
				continue
			}
			fmt.Fprintf(&query, "%s(%s) AS ", cte.Name, strings.Join(cte.Columns, ", "))
			if cte.InlineHint {
				query.WriteString("NOT MATERIALIZED ")
			}
			query.WriteString("(\n" + cte.Body + "\n)")
		}
		query.WriteByte('\n')
	}
	query.WriteString(plan.Body)
	sql := query.String()
	if plan.Result.MembershipInput != "" {
		sql = plan.Result.MembershipInput + " IN (" + sql + ")"
	}
	if plan.WrapExists {
		sql = "EXISTS (" + sql + ")"
	}
	if len(plan.Gates) > 0 {
		sql = "(" + strings.Join(plan.Gates, " AND ") + " AND " + sql + ")"
	}
	return sql
}

type emitter struct {
	output                     Statement
	offset                     int
	maxParameters, maxSQLBytes int
}

// emit assembles the PostgreSQL query, trims unused parameters, rewrites UUID
// binds, and enforces statement-wide parameter and byte limits.
func (r emitter) emit(plan sqlplan.SqlPlan) (Statement, error) {
	r.output, r.offset = plan.Result, plan.Offset
	query := assemble(plan)
	query = r.removeUnusedParameters(query)
	if len(r.output.Parameters) > r.maxParameters || len(r.output.Parameters) > 0 && r.offset+len(r.output.Parameters)-1 > 65535 {
		return Statement{}, engine.Invalid("parameter-limit-exceeded", "SQL statement exceeds %d parameters", r.maxParameters)
	}
	query = r.bindUUIDParameters(query)
	if len(query) > r.maxSQLBytes {
		return Statement{}, engine.Invalid("sql-length-limit-exceeded", "SQL statement exceeds %d bytes", r.maxSQLBytes)
	}
	r.output.SQL = query
	return r.output, nil
}
