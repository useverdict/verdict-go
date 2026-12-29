package sqlemit

import (
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func (r Renderer) arrayScan(alias string, columns []string, args []sqlplan.Expr) string {
	if !r.SQLite {
		return "unnest(" + r.list(args, ", ") + ") AS " + alias + "(" + strings.Join(columns, ", ") + ")"
	}
	// The columns are parallel arrays. Pair them by JSON index, including
	// repeated values, so context rows retain their original arity.
	var from strings.Builder
	projection := make([]string, len(args))
	for i, arg := range args {
		source := "a" + strconv.Itoa(i)
		if i == 0 {
			from.WriteString("json_each(" + r.Expr(arg) + ") AS " + source)
		} else {
			from.WriteString(" JOIN json_each(" + r.Expr(arg) + ") AS " + source + " ON " + source + ".key = a0.key")
		}
		projection[i] = source + ".value AS " + Quote(columns[i])
	}
	return "(SELECT " + strings.Join(projection, ", ") + " FROM " + from.String() + ") AS " + alias
}

func (r Renderer) candidate(name string, x sqlplan.Expr) string {
	args := x.Data.Args
	columns := []string{"value"}
	projection := "value"
	scan := r.arrayScan("candidate", columns, args[:1])
	switch {
	case x.Name == "uuid":
		columns = []string{"native"}
		projection = "id"
		scan = r.arrayScan("candidate", []string{"id"}, args[:1])
	case x.Name != "":
		columns = []string{"value", "native"}
		projection = "id::text, id"
		if r.SQLite {
			projection = "CAST(id AS TEXT), " + SQLiteCast("id", x.Name)
		}
		scan = r.arrayScan("candidate", []string{"id"}, args[:1])
	case len(args) > 1 && args[1].Op != sqlplan.Missing:
		columns = []string{"tag", "value"}
		projection = "tag, value"
		scan = r.arrayScan("candidate", columns, []sqlplan.Expr{args[1], args[0]})
	}
	return name + "(" + strings.Join(columns, ", ") + ") AS (SELECT " + projection + " FROM " + scan + ")"
}
