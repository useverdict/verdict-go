package sqlemit

import (
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

type sourceRefs struct {
	names    map[*sqlplan.Operands]string
	uses     map[*sqlplan.Operands]int
	order    []sqlplan.Expr
	tables   map[string]int
	physical []sqlplan.Expr
	shared   map[string]string
}

func (s *sourceRefs) reuse(body sqlplan.Expr) {
	if s.uses[body.Data] == 0 {
		s.order = append(s.order, body)
	}
	s.uses[body.Data]++
}

func (s *sourceRefs) table(x sqlplan.Expr, name string) {
	if s.tables[name] == 0 {
		s.physical = append(s.physical, x)
	}
	s.tables[name]++
}

// shareSources counts reachable uses of mapped projections before allocating
// CTEs. Counting physical scans after projection sharing avoids double counting
// the same mapping. Only the final rendering assigns bind positions.
func (r *Renderer) shareSources(plan sqlplan.SqlPlan) sqlplan.SqlPlan {
	s := &sourceRefs{names: map[*sqlplan.Operands]string{}, uses: map[*sqlplan.Operands]int{}, tables: map[string]int{}, shared: map[string]string{}}
	count := *r
	count.bindings = nil
	count.sources = s
	visit := func() {
		count.with(plan.CTEs, plan.Recursive, "")
		count.Expr(plan.Body)
		for _, gate := range plan.Gates {
			count.Expr(gate)
		}
	}
	visit()
	reserved := map[string]bool{}
	for _, cte := range plan.CTEs {
		reserved[strings.ToLower(cte.Name)] = true
	}
	for _, x := range s.physical {
		reserved[strings.ToLower(x.Name)] = true
	}
	serial := 0
	next := func() string {
		for {
			serial++
			name := "verdict_source_" + strconv.Itoa(serial)
			if !reserved[name] {
				return name
			}
		}
	}
	var shared []sqlplan.CTE
	for _, body := range s.order {
		if s.uses[body.Data] > 1 {
			name := next()
			if body.Name != "" {
				name = body.Name
				for i := 2; reserved[strings.ToLower(name)]; i++ {
					name = body.Name + "_" + strconv.Itoa(i)
				}
				reserved[strings.ToLower(name)] = true
			}
			s.names[body.Data] = name
			shared = append(shared, sqlplan.CTE{Name: name, Quoted: true, Columns: body.Data.Columns, InlineHint: true, Body: body.Data.Args[0]})
		}
	}
	if len(shared) > 0 {
		clear(s.tables)
		s.physical = nil
		visit()
		count.with(shared, false, "")
	}
	for _, x := range s.physical {
		key := RelationName(x.Data.Columns[0], x.Name)
		// Repeated recursive inputs can share a physical scan name. Acyclic
		// alternatives retain their own selective table lookups.
		if plan.Recursive && s.tables[key] > 4 {
			name := next()
			s.shared[key] = name
			x.Qualifier = ""
			shared = append(shared, sqlplan.CTE{Name: name, InlineHint: true, Body: sqlplan.Expr{Op: sqlplan.Select, Data: &sqlplan.Operands{Block: &sqlplan.SelectBlock{Projection: []sqlplan.Expr{{Op: sqlplan.Star}}, From: []sqlplan.Join{{Source: x}}}}}})
		}
	}
	if len(shared) > 0 {
		if plan.Result.Predicate && plan.Membership.Op == sqlplan.Missing {
			plan.Recursive = false
			plan.Body = sqlplan.Expr{Op: sqlplan.Select, Data: &sqlplan.Operands{Block: &sqlplan.SelectBlock{Projection: []sqlplan.Expr{plan.Body}}}}
		}
		plan.CTEs = append(shared, plan.CTEs...)
		r.sources = s
	}
	return plan
}
