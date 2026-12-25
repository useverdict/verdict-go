package sqlgen

import (
	"fmt"
	"strings"

	"useverdict.dev/go/verdict/internal/sqllex"
)

// sqlcIssue reports the first unsupported shape and its byte offset.
func sqlcIssue(sql string) (int, error) { return sqlcIssueAfter(sql, 0) }

func sqlcIssueAfter(sql string, after int) (int, error) {
	var query string
	var inMembership []bool
	var previous string
	var previousStart int
	for token := range sqllex.Tokens(sql) {
		value := sql[token.Start:token.End]
		if token.Kind == sqllex.Comment {
			if annotation, ok := strings.CutPrefix(value, "--"); ok {
				fields := strings.Fields(annotation)
				if len(fields) >= 2 && fields[0] == "name:" {
					query = fields[1]
				}
			}
			continue
		}
		nested := len(inMembership) > 0 && inMembership[len(inMembership)-1]
		switch token.Kind {
		case sqllex.Word:
			value = strings.ToUpper(value)
		case sqllex.Other:
		default:
			value = ""
		}
		switch value {
		case "(":
			inMembership = append(inMembership, nested || previous == "IN")
		case ")":
			if len(inMembership) > 0 {
				inMembership = inMembership[:len(inMembership)-1]
			}
		case ";":
			query = ""
		case "RECURSIVE":
			if nested && previous == "WITH" && previousStart >= after {
				label := ""
				if query != "" {
					label = fmt.Sprintf("query %s contains ", query)
				}
				return previousStart, fmt.Errorf(
					"%sWITH RECURSIVE inside an IN or NOT IN subquery is unsupported by some SQL parsers (such as sqlc); hoist the CTE or use correlated => true", label)
			}
		}
		previous, previousStart = value, token.Start
	}
	return 0, nil
}
