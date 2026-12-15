package aot

import "useverdict.dev/go/verdict/internal/db"

// EncodeArray quotes exact text values for use with PostgreSQL's array input cast.
func EncodeArray(values []string) string { return db.EncodeArray(values) }

// ValidUUID reports whether text has PostgreSQL's canonical UUID spelling.
func ValidUUID(text string) bool {
	if len(text) != 36 {
		return false
	}
	for i := range len(text) {
		c := text[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}
