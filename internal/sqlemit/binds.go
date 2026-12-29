package sqlemit

import (
	"iter"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/sqllex"
	"useverdict.dev/go/verdict/internal/sqlplan"
)

// Statement combines the rendered text with the plan's result metadata.
type Statement struct {
	sqlplan.Statement
	SQL string
}

// Bind identifies a numbered placeholder outside strings and comments.
type Bind struct {
	Start, End, Index int
}

// Binds uses the SQL lexer to skip quoted text. SQLite's question mark is
// a separate token, so read its trailing decimal digits here.
func Binds(sql string, sqlite bool) iter.Seq[Bind] {
	return func(yield func(Bind) bool) {
		for token := range sqllex.Tokens(sql) {
			end := token.End
			if sqlite {
				if sql[token.Start] != '?' {
					continue
				}
				for end < len(sql) && sql[end] >= '0' && sql[end] <= '9' {
					end++
				}
			} else if token.Kind != sqllex.Parameter {
				continue
			}
			n, err := strconv.Atoi(sql[token.Start+1 : end])
			if err == nil && !yield(Bind{token.Start, end, n}) {
				return
			}
		}
	}
}

// CompactBinds drops parameters from producers that the planner inlined
// away. Retain allocation order even when a later slot appears first in SQL.
func CompactBinds(statement *Statement, offset int, sqlite bool) {
	if len(statement.Parameters) == 0 {
		return
	}
	start := max(1, offset)
	indexes := make([]int, len(statement.Parameters))
	sql := statement.SQL
	for bind := range Binds(sql, sqlite) {
		if i := bind.Index - start; i >= 0 && i < len(indexes) {
			indexes[i] = 1
		}
	}
	count := 0
	for i, used := range indexes {
		if used != 0 {
			indexes[i] = start + count
			statement.Parameters[count] = statement.Parameters[i]
			statement.Origins[count] = statement.Origins[i]
			count++
		}
	}
	if count == len(indexes) {
		return
	}
	statement.Parameters = statement.Parameters[:count]
	statement.Origins = statement.Origins[:count]
	var out strings.Builder
	last := 0
	for bind := range Binds(sql, sqlite) {
		if i := bind.Index - start; i >= 0 && i < len(indexes) {
			out.WriteString(sql[last : bind.Start+1])
			out.WriteString(strconv.Itoa(indexes[i]))
			last = bind.End
		}
	}
	out.WriteString(sql[last:])
	statement.SQL = out.String()
}
