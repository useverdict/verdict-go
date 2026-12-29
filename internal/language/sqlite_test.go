package language

import "testing"

func TestSQLiteDeclaration(t *testing.T) {
	if _, err := Parse(`@database("sqlite")
		@table("documents", id: "text") declare document(Document);`); err != nil {
		t.Fatal(err)
	}
}
