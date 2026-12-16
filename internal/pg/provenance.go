package pg

import (
	"slices"
	"strings"
	"unicode"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type sqlArm struct {
	sql        string
	provenance []string
	scope      *selectScope
}

func (arm sqlArm) render(label string) string {
	return annotateSQL(arm.sql, label, arm.provenance)
}

type selectScope struct {
	from    string
	tests   []string
	columns []termSQL
}

func (r *renderer) ruleArm(relation engine.Relation, clause engine.Clause, gate bool, arms map[int]sqlArm) sqlArm {
	arm := r.rule(relation, clause, gate, arms)
	arm.provenance = appendDescription(nil, clauseDescription(clause))
	return arm
}

func clauseDescription(clause engine.Clause) string {
	return ruleDescription(clause.Provenance, clause.Head.Terms, clause.LiteralFilters)
}

func ruleDescription(provenance *language.RuleProvenance, head []values.Term, filters []engine.LiteralFilter) string {
	if provenance == nil {
		return ""
	}
	summary := provenance.Summary(head)
	for _, filter := range filters {
		literals := make([]string, len(filter.Values))
		for i, value := range filter.Values {
			literals[i] = language.DescribeTerm(value)
		}
		slices.Sort(literals)
		summary += ", " + language.DescribeTerm(filter.Term) + " in {" + strings.Join(literals, ", ") + "}"
	}
	if provenance.Doc != "" {
		summary = provenance.Doc + " · " + summary
	}
	return summary
}

func appendDescription(notes []string, description string) []string {
	if description != "" && !slices.Contains(notes, description) {
		return append(notes, description)
	}
	return notes
}

func annotateSQL(sql, label string, notes []string) string {
	if len(notes) == 0 {
		return sql
	}
	var out strings.Builder
	for _, note := range notes {
		note = strings.Join(strings.FieldsFunc(label+note, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}), " ")
		// PostgreSQL block comments nest. Neutralize both delimiters,
		// including overlapping sequences such as /*/.
		note = strings.ReplaceAll(note, "*/", "* /")
		note = strings.ReplaceAll(note, "/*", "/ *")
		out.WriteString("/* " + note + " */\n")
	}
	out.WriteString(sql)
	return out.String()
}
