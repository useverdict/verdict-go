package sqllex

import "strings"

// Format changes whitespace at token boundaries. Existing newlines remain
// significant after line comments and between adjacent string literals.
func Format(sql string) string { return FormatIndented(sql, "") }

// FormatIndented prefixes generated lines without changing whitespace inside SQL tokens.
func FormatIndented(sql, indent string) string {
	var out strings.Builder
	end, depth := 0, 0
	var prev string
	var afterLineComment bool
	subquery := make(map[int]bool)
	for token := range Tokens(sql) {
		text := sql[token.Start:token.End]
		gap := sql[end:token.Start]
		line := afterLineComment || strings.ContainsAny(gap, "\r\n")
		afterLineComment = token.Kind == Comment && strings.HasPrefix(text, "--")
		if token.Kind == Comment {
			line = true
			if prev == "(" {
				subquery[depth] = true
			}
		}
		if token.Kind == Word {
			switch text {
			case "SELECT", "WITH":
				line = line || token.Start != 0 && (gap != "" || prev == "(")
				if prev == "(" {
					subquery[depth] = true
				}
			case "JOIN":
				line = line || gap != "" && prev != "CROSS" && prev != "LEFT" && prev != "INNER"
			case "CROSS", "LEFT", "INNER", "FROM", "WHERE", "AND", "OR", "UNION", "HAVING", "LIMIT", "OFFSET":
				line = line || gap != ""
			}
		}
		if text == ")" {
			line = line || subquery[depth]
			delete(subquery, depth)
			depth--
		}
		if end == 0 {
			out.WriteString(indent)
		} else {
			if line {
				out.WriteByte('\n')
				out.WriteString(indent)
				out.WriteString(strings.Repeat("  ", max(0, depth)))
			} else if gap != "" {
				out.WriteByte(' ')
			}
		}
		out.WriteString(text)
		if text == "(" {
			depth++
		}
		end = token.End
		if token.Kind != Comment {
			prev = text
		}
	}
	out.WriteByte('\n')
	return out.String()
}
