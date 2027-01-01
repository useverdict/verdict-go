// Package sqlemit renders SQL blocks and scalar expressions for each dialect.
package sqlemit

import (
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

// Renderer keeps the SQL syntax separate from the planner's storage choices.
type Renderer struct {
	bindings         *bindings
	SQLite           bool
	MaxCompoundTerms int
	hop              *sqlplan.Expr
	sources          *sourceRefs
}

// Render assembles a complete statement, including any caller-side predicate.
func (r Renderer) Render(plan sqlplan.SqlPlan) string {
	r.MaxCompoundTerms = plan.MaxCompoundTerms
	plan = r.shareSources(plan)
	sql := r.with(plan.CTEs, plan.Recursive, "\n") + r.Expr(plan.Body)
	if plan.Result.Predicate && plan.Membership.Op == sqlplan.Missing && len(plan.CTEs) > 0 {
		sql = "(" + sql + ")"
	}
	if plan.Membership.Op != sqlplan.Missing {
		sql = r.Expr(plan.Membership) + " IN (" + sql + ")"
	}
	if plan.WrapExists {
		sql = "EXISTS (" + sql + ")"
	}
	if len(plan.Gates) > 0 {
		sql = "(" + r.list(plan.Gates, " AND ") + " AND " + sql + ")"
	}
	return sql
}

func Quote(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func RelationName(schema, name string) string {
	if schema != "" {
		return Quote(schema) + "." + Quote(name)
	}
	return Quote(name)
}

// Expr renders a node. Grouping is explicit in the plan.
func (r Renderer) Expr(x sqlplan.Expr) string {
	switch x.Op {
	case sqlplan.Missing:
		return ""
	case sqlplan.Column, sqlplan.MappedColumn, sqlplan.Star:
		name := x.Name
		if x.Op == sqlplan.Star {
			name = "*"
		} else if x.Op == sqlplan.MappedColumn {
			name = Quote(name)
		} else if x.Qualifier == "hop" && name == "node" && r.hop != nil {
			return r.Expr(*r.hop)
		}
		if x.Qualifier != "" {
			return x.Qualifier + "." + name
		}
		return name
	case sqlplan.OuterMappedColumn:
		qualifier := Quote(x.Qualifier)
		if x.Data != nil {
			qualifier = RelationName(x.Data.Columns[0], x.Qualifier)
		}
		return qualifier + "." + Quote(x.Name)
	case sqlplan.External:
		return x.Name
	case sqlplan.Literal:
		return r.literal(x.Name)
	case sqlplan.Number:
		if x.Name != "" {
			return x.Name
		}
		return strconv.Itoa(x.Index)
	case sqlplan.Boolean:
		if x.Index != 0 {
			return "TRUE"
		}
		return "FALSE"
	case sqlplan.Null:
		return "NULL"
	case sqlplan.BindSlot:
		prefix := "$"
		if r.SQLite {
			prefix = "?"
		}
		index := x.Index
		if r.bindings != nil {
			index = r.bindings.number(index)
		}
		return prefix + strconv.Itoa(index)
	case sqlplan.Table:
		name := x.Name
		if x.Data != nil {
			name = RelationName(x.Data.Columns[0], name)
			if r.sources != nil && x.Qualifier != "" {
				r.sources.table(x, name)
				if shared := r.sources.shared[name]; shared != "" {
					name = shared
				}
			}
		} else if x.Index == 1 {
			name = Quote(name)
		}
		if x.Qualifier != "" {
			name += " AS " + x.Qualifier
		}
		return name
	case sqlplan.Joined:
		return r.joined(x.Data.Block.From)
	case sqlplan.Select:
		return r.block(x.Data.Block, nil)
	case sqlplan.Except:
		left, right := r.Expr(x.Data.Args[0]), r.Expr(x.Data.Args[1])
		if r.SQLite {
			if x.Data.Args[1].Op == sqlplan.Compound {
				right = "SELECT value FROM (" + right + ")"
			}
			return left + " EXCEPT " + right
		}
		return left + " EXCEPT (" + right + ")"
	case sqlplan.Reuse:
		return r.Expr(x.Data.Args[0])
	case sqlplan.Compound:
		return r.compound(x, nil)
	case sqlplan.Recursive:
		return r.recursive(x)
	case sqlplan.With:
		return r.with(x.Data.CTEs, x.Index == 1, " ") + r.Expr(x.Data.Args[0])
	case sqlplan.Derived:
		return r.derived(x)
	case sqlplan.ArrayScan:
		return r.arrayScan(x.Name, x.Data.Columns, x.Data.Args)
	case sqlplan.Validate:
		return r.validate(x)
	case sqlplan.ProofStepOp:
		return r.proofStep(x.Data.Step)
	}
	args := x.Data.Args
	switch x.Op {
	case sqlplan.And:
		return r.list(args, " AND ")
	case sqlplan.Or:
		return r.list(args, " OR ")
	case sqlplan.Case:
		var out strings.Builder
		out.WriteString("CASE")
		for i := 0; i+1 < len(args); i += 2 {
			out.WriteString(" WHEN " + r.Expr(args[i]) + " THEN " + r.Expr(args[i+1]))
		}
		if len(args)%2 == 1 {
			out.WriteString(" ELSE " + r.Expr(args[len(args)-1]))
		}
		return out.String() + " END"
	case sqlplan.Coalesce:
		return "COALESCE(" + r.list(args, ", ") + ")"
	case sqlplan.ProofAppend:
		return r.appendProof(args)
	case sqlplan.ProofGraph:
		aggregate := "jsonb_agg(evidence.witness)"
		goals := "jsonb_agg(proof_steps)"
		if r.SQLite {
			aggregate = "json_group_array(json(evidence.witness))"
			goals = "json_group_array(proof_steps)"
		}
		return r.jsonFunction("array") + "(" + r.jsonFunction("array") + "((SELECT " + goals + " FROM " + r.Expr(args[0]) + "), (SELECT " + aggregate + " FROM (" + r.Expr(args[1]) + ") AS evidence)))"
	}
	left := r.Expr(args[0])
	switch x.Op {
	case sqlplan.Annotated:
		return notes(x.Data.Notes) + left
	case sqlplan.Cast, sqlplan.NativeBound, sqlplan.Epoch, sqlplan.OrderedTimestamp, sqlplan.Collate, sqlplan.BooleanText, sqlplan.StorageGuard:
		return r.scalar(x, left)
	case sqlplan.Group:
		return "(" + left + ")"
	case sqlplan.Alias:
		return left + " AS " + x.Name
	case sqlplan.Equal:
		return left + " = " + r.Expr(args[1])
	case sqlplan.Compare:
		return left + " " + x.Name + " " + r.Expr(args[1])
	case sqlplan.Not:
		if args[0].Op == sqlplan.Exists {
			return "NOT " + left
		}
		return "NOT (" + left + ")"
	case sqlplan.NotTrue:
		return "(" + left + ") IS NOT TRUE"
	case sqlplan.IsNull:
		return left + " IS NULL"
	case sqlplan.NotNull:
		return left + " IS NOT NULL"
	case sqlplan.In:
		return left + " IN (" + r.list(args[1:], ", ") + ")"
	case sqlplan.Exists:
		return "EXISTS (" + left + ")"
	case sqlplan.Identity:
		return left + " LIKE 'identity:%'"
	default:
		panic("unexpected SQL expression " + strconv.Itoa(int(x.Op)))
	}
}

func (r Renderer) list(items []sqlplan.Expr, sep string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = r.Expr(item)
	}
	return strings.Join(parts, sep)
}

func notes(lines []string) string {
	var out strings.Builder
	for _, line := range lines {
		out.WriteString("-- " + line + "\n")
	}
	return out.String()
}
