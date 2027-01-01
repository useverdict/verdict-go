package sqlemit

import (
	"regexp"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func (r Renderer) with(ctes []sqlplan.CTE, recursive bool, separator string) string {
	if len(ctes) == 0 {
		return ""
	}
	prefix := "WITH "
	if recursive {
		prefix += "RECURSIVE "
	}
	parts := make([]string, len(ctes))
	for i, cte := range ctes {
		name := cte.Name
		if cte.Quoted {
			name = Quote(name)
		}
		if cte.Label != "" {
			name = "-- " + cte.Label + "\n" + name
		}
		if cte.Body.Op == sqlplan.Candidate {
			parts[i] = r.candidate(name, cte.Body)
			continue
		}
		if len(cte.Columns) > 0 {
			name += "(" + columns(cte.Columns, cte.Quoted) + ")"
		}
		name += " AS "
		if cte.Materialized {
			name += "MATERIALIZED "
		}
		if cte.InlineHint {
			name += "NOT MATERIALIZED "
		}
		gap := "\n"
		if cte.Compact {
			gap = ""
		}
		body := r.Expr(cte.Body)
		if cte.Compact && cte.Body.Op == sqlplan.Compound {
			sep := " UNION "
			if cte.Body.Index == 1 {
				sep = " UNION ALL "
			}
			body = r.list(cte.Body.Data.Arms, sep)
		}
		parts[i] = name + "(" + gap + body + gap + ")"
	}
	return prefix + strings.Join(parts, ",\n") + separator
}

var positional = regexp.MustCompile(`^(c[0-9]+|t[0-9]+_(tag|value)|unit|witness|ancestry|verdict_native)$`)

func columns(names []string, head bool) string {
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = name
		if head && !positional.MatchString(name) {
			parts[i] = Quote(name)
		}
	}
	return strings.Join(parts, ", ")
}

// SQLite accepts a column list on a CTE but requires derived tables to
// name the first SELECT's outputs. Later UNION arms inherit those names.
func (r Renderer) derived(x sqlplan.Expr) string {
	names := x.Data.Columns
	body := x.Data.Args[0]
	if body.Op == sqlplan.Reuse {
		if r.sources != nil {
			r.sources.reuse(body)
		}
		if r.sources != nil && r.sources.names[body.Data] != "" {
			return Quote(r.sources.names[body.Data]) + " AS " + x.Name
		}
		body = body.Data.Args[0]
	}
	if r.SQLite && len(names) > 0 {
		return "(" + r.named(body, names) + ") AS " + x.Name
	}
	sql := "(" + r.Expr(body) + ") AS " + x.Name
	if len(names) > 0 {
		sql += "(" + columns(names, true) + ")"
	}
	return sql
}

func (r Renderer) named(x sqlplan.Expr, names []string) string {
	switch x.Op {
	case sqlplan.Annotated:
		return notes(x.Data.Notes) + r.named(x.Data.Args[0], names)
	case sqlplan.Select:
		return r.block(x.Data.Block, names)
	case sqlplan.Compound:
		return r.compound(x, names)
	case sqlplan.With:
		return r.with(x.Data.CTEs, x.Index == 1, " ") + r.named(x.Data.Args[0], names)
	case sqlplan.Group:
		return r.named(x.Data.Args[0], names)
	default:
		return r.Expr(x)
	}
}

func (r Renderer) block(b *sqlplan.SelectBlock, names []string) string {
	var sql strings.Builder
	sql.WriteString("SELECT ")
	if b.Distinct {
		sql.WriteString("DISTINCT ")
	}
	if r.SQLite {
		for _, join := range b.From {
			if join.Probe != nil {
				r.hop = &join.Probe.Value
			}
		}
	}
	for i, item := range b.Projection {
		if i > 0 {
			sql.WriteString(", ")
		}
		if i < len(names) && item.Op != sqlplan.Star {
			if item.Op == sqlplan.Alias {
				item = item.Data.Args[0]
			}
			sql.WriteString(r.Expr(item) + " AS " + Quote(names[i]))
		} else {
			sql.WriteString(r.Expr(item))
		}
	}
	if len(b.From) > 0 {
		sql.WriteString(" FROM " + r.joined(b.From))
	}
	seen := make(map[string]bool, len(b.Tests))
	sep := " WHERE "
	for _, test := range b.Tests {
		value := r.Expr(test)
		if value == "" || value == "TRUE" || seen[value] {
			continue
		}
		seen[value] = true
		sql.WriteString(sep + value)
		sep = " AND "
	}
	if b.Order.Op != sqlplan.Missing {
		sql.WriteString(" ORDER BY " + r.Expr(b.Order))
	}
	if b.Limit > 0 {
		sql.WriteString(" LIMIT " + strconv.Itoa(b.Limit))
	}
	if b.Barrier {
		if r.SQLite && b.Limit == 0 {
			sql.WriteString(" LIMIT -1")
		}
		sql.WriteString(" OFFSET 0")
	}
	return sql.String()
}

func (r Renderer) compound(x sqlplan.Expr, names []string) string {
	sep := "\nUNION\n"
	if x.Index == 1 {
		sep = "\nUNION ALL\n"
	}
	if r.MaxCompoundTerms > 0 && len(x.Data.Arms) > r.MaxCompoundTerms {
		midpoint := len(x.Data.Arms) / 2
		left, right := x, x
		left.Data = &sqlplan.Operands{Arms: x.Data.Arms[:midpoint]}
		right.Data = &sqlplan.Operands{Arms: x.Data.Arms[midpoint:]}
		return "SELECT * FROM (" + r.compound(left, names) + ")" + sep + "SELECT * FROM (" + r.compound(right, nil) + ")"
	}
	parts := make([]string, len(x.Data.Arms))
	for i, arm := range x.Data.Arms {
		if r.SQLite && arm.Op == sqlplan.Select && arm.Data.Block.Limit != 0 {
			var aliases []string
			if i == 0 {
				aliases = names
			}
			parts[i] = "SELECT * FROM (" + r.named(arm, aliases) + ")"
		} else if r.SQLite && arm.Op == sqlplan.Group {
			parts[i] = "SELECT * FROM (" + r.named(arm.Data.Args[0], names) + ")"
		} else if i == 0 && len(names) > 0 {
			parts[i] = r.named(arm, names)
		} else {
			parts[i] = r.Expr(arm)
		}
	}
	return strings.Join(parts, sep)
}

func (r Renderer) recursive(x sqlplan.Expr) string {
	seed := r.Expr(x.Data.Args[0])
	if r.SQLite {
		if x.Data.Args[0].Op == sqlplan.Group {
			seed = "SELECT * FROM " + seed
		}
		return seed + "\nUNION\n" + r.list(x.Data.Arms, "\nUNION\n")
	}
	if x.Index == 1 {
		return seed + "\nUNION\n" + r.Expr(x.Data.Arms[0])
	}
	step := x.Data.Columns[0]
	return "(" + seed + ")\nUNION\nSELECT " + step + ".* FROM " + Quote(x.Name) + " AS " + x.Qualifier +
		" CROSS JOIN LATERAL (" + r.list(x.Data.Arms, "\nUNION ALL\n") + ") AS " + step
}

func (r Renderer) validate(x sqlplan.Expr) string {
	args := x.Data.Args
	query := r.Expr(args[0])
	guards := r.list(args[1:1+x.Index], " OR ")
	selections := r.list(args[1+x.Index:], ", ")
	lateral := "LATERAL "
	if r.SQLite {
		lateral = ""
	}
	return "SELECT " + selections + " FROM (SELECT " + guards + " AS invalid_identity_operand) AS validation" +
		" LEFT JOIN " + lateral + "(SELECT result.*, TRUE AS found FROM (" + query +
		") AS result) AS data ON NOT validation.invalid_identity_operand"
}

func (r Renderer) joined(joins []sqlplan.Join) string {
	var sql strings.Builder
	for i, join := range joins {
		if p := join.Probe; p != nil {
			source, condition := r.Expr(p.Source), r.Expr(p.Condition)
			if r.SQLite {
				sql.WriteString(" JOIN " + source + " ON " + condition)
			} else {
				sql.WriteString(" CROSS JOIN LATERAL (SELECT " + r.Expr(p.Value) + " AS node FROM " + source + " WHERE " + condition + " OFFSET 0) AS hop")
			}
			continue
		}
		switch {
		case i == 0:
			// The first source has no join operator.
		case len(join.On) == 0:
			sql.WriteString(" CROSS JOIN ")
		default:
			sql.WriteString(" JOIN ")
		}
		sql.WriteString(r.Expr(join.Source))
		if i > 0 && len(join.On) > 0 {
			sql.WriteString(" ON " + r.list(join.On, " AND "))
		}
	}

	return sql.String()
}
