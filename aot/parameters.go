package aot

import "useverdict.dev/go/verdict/internal/db"

// EncodeArray quotes exact text values for use with PostgreSQL's array input cast.
func EncodeArray(values []string) string { return db.EncodeArray(values) }

// ValidUUID reports whether text has PostgreSQL's canonical UUID spelling.
func ValidUUID(text string) bool { return db.ValidUUID(text) }

// UUIDParameter returns an exact UUID bind value, or nil for other spellings.
func UUIDParameter(text string) any { return db.UUIDParameter(text) }

// EncodeUUIDArray encodes canonical UUIDs and drops values with other spellings.
func EncodeUUIDArray(values []string) string {
	valid := make([]string, 0, len(values))
	for _, value := range values {
		if db.ValidUUID(value) {
			valid = append(valid, value)
		}
	}
	return db.EncodeArray(valid)
}
