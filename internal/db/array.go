package db

import "strings"

// EncodeArray quotes exact text values for use with PostgreSQL's array input cast.
func EncodeArray(values []string) string {
	var out strings.Builder
	out.WriteByte('{')
	for i, value := range values {
		if i > 0 {
			out.WriteByte(',')
		}
		out.WriteByte('"')
		for j := range len(value) {
			c := value[j]
			if c == '\\' || c == '"' {
				out.WriteByte('\\')
			}
			out.WriteByte(c)
		}
		out.WriteByte('"')
	}
	out.WriteByte('}')
	return out.String()
}
