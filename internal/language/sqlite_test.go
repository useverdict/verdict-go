package language

import "testing"

func TestSQLiteDeclaration(t *testing.T) {
	if _, err := Parse(`@database("sqlite")
		@table("documents", id: "text") declare document(Document);`); err != nil {
		t.Fatal(err)
	}
}

func TestSQLitePhysicalTypes(t *testing.T) {
	for _, column := range []string{`"bigint") declare p(int)`, `"varchar") declare p(string)`, `"uuid") declare p(User)`, `"timestamptz") declare p(timestamptz)`, `"timestamptz:s") declare p(int)`, `"timestamptz:ms") declare p(int)`} {
		source := `@database("sqlite") @table("items", id: ` + column
		for _, mode := range []string{"", "mapped"} {
			if _, err := ParseWithOptions(source, ParseOptions{HostMode: mode}); err == nil {
				t.Errorf("%q accepted %s", mode, column)
			}
		}
		for _, mode := range []string{"managed", "test"} {
			if _, err := ParseWithOptions(source, ParseOptions{HostMode: mode, IgnoreDatabaseDirectives: true}); err != nil {
				t.Errorf("%q rejected %s: %v", mode, column, err)
			}
		}
	}
}
