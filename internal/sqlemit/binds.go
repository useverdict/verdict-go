package sqlemit

import (
	"iter"
	"strconv"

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

// Emit assigns each surviving parameter its first output position while
// rendering. Keep the source slots immutable so repeated uses remain stable.
func (r Renderer) Emit(plan sqlplan.SqlPlan) Statement {
	result := Statement{Statement: plan.Result}
	result.Parameters, result.Origins = nil, nil
	r.bindings = &bindings{
		start:  max(1, plan.Offset),
		slots:  make([]int, len(plan.Result.Parameters)),
		source: plan.Result,
		output: &result,
	}
	result.SQL = r.Render(plan)
	return result
}

type bindings struct {
	start  int
	slots  []int
	source sqlplan.Statement
	output *Statement
}

func (b *bindings) number(index int) int {
	i := index - b.start
	if i < 0 || i >= len(b.slots) {
		return index
	}
	if b.slots[i] == 0 {
		b.slots[i] = b.start + len(b.output.Parameters)
		b.output.Parameters = append(b.output.Parameters, b.source.Parameters[i])
		b.output.Origins = append(b.output.Origins, b.source.Origins[i])
	}
	return b.slots[i]
}
