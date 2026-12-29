package pg

import (
	"strings"

	"useverdict.dev/go/verdict/internal/sqlplan"
)

func arrayScan(alias string, columns, parameters []string) string {
	return "unnest(" + strings.Join(parameters, ", ") + ") AS " + alias + "(" + strings.Join(columns, ", ") + ")"
}

func candidateRows(input sqlplan.CandidateRows) string {
	columns := "value"
	projection := "value"
	scan := arrayScan("candidate", []string{"value"}, []string{input.Values})
	switch {
	case input.Physical == "uuid":
		columns, projection = "native", "id"
		scan = arrayScan("candidate", []string{"id"}, []string{input.Values})
	case input.Physical != "":
		columns, projection = "value, native", "id::text, id"
		scan = arrayScan("candidate", []string{"id"}, []string{input.Values})
	case input.Tags != "":
		columns, projection = "tag, value", "tag, value"
		scan = arrayScan("candidate", []string{"tag", "value"}, []string{input.Tags, input.Values})
	}
	return input.Name + "(" + columns + ") AS (SELECT " + projection + " FROM " + scan + ")"
}

func recursiveStep(name, alias, step string, arms []string) string {
	return "SELECT " + step + ".* FROM " + name + " AS " + alias + " CROSS JOIN LATERAL (" +
		strings.Join(arms, "\nUNION ALL\n") + ") AS " + step
}

func edgeProbe(source, value, condition string) string {
	return " CROSS JOIN LATERAL (SELECT " + value + " AS node FROM " + source + " WHERE " + condition + " OFFSET 0) AS hop"
}

func validateComparisons(query string, guards, selections []string) string {
	return "SELECT " + strings.Join(selections, ", ") +
		" FROM (SELECT " + strings.Join(guards, " OR ") + " AS invalid_identity_operand) AS validation" +
		" LEFT JOIN LATERAL (SELECT result.*, TRUE AS found FROM (" + query +
		") AS result) AS data ON NOT validation.invalid_identity_operand"
}
