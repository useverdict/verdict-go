package engine

import (
	"testing"
	"useverdict.dev/go/verdict/internal/language"
)

func TestMutualValidation(t *testing.T) {
	for _, tc := range []struct{ name, body, code string }{
		{"negative", "a(x) if seed(x) and not b(x); b(x) if a(x);", "recursive-negation"},
		{"nonlinear", "a(x) if b(x) and a(x); b(x) if a(x);", "unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			program, err := language.Parse(`@database("postgres") seed(1); a(1); ` + tc.body)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Build(program, false, 16)
			if failure, ok := err.(*Error); !ok || failure.Code != tc.code {
				t.Fatalf("wanted %s, got %v", tc.code, err)
			}
		})
	}
}
