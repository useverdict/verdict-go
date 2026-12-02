package language

import (
	"testing"

	"useverdict.dev/go/verdict/internal/values"
)

func TestPolicyLiteralEscapes(t *testing.T) {
	program, err := Parse(`
@database("postgres")
allow(User:"alice\u0061", "read\n\"\\", Document:guide);
`)
	if err != nil {
		t.Fatal(err)
	}
	terms := program.Facts[0].Terms
	if want := values.Identity("User", `alice\u0061`); terms[0] != want {
		t.Errorf("quoted identity ID = %q, want %q", terms[0].Text(), want.Text())
	}
	if want := values.String(`read\n"\`); terms[1] != want {
		t.Errorf("string literal = %q, want %q", terms[1].Text(), want.Text())
	}
}

func TestPolicyLiteralRejectsBareNewline(t *testing.T) {
	_, err := ParseAtom("action(\"read\nwrite\")")
	if err == nil {
		t.Fatal("expected an error for a bare newline in a string literal")
	}
}
