package verdict_test

import (
	"slices"
	"strings"
	"testing"

	"useverdict.dev/go/verdict"
)

func TestAuditInvariant(t *testing.T) {
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Program: `@database("postgres") @profile("general")
 @table("left_ids",id:"uuid") declare left_id(User);
 @table("right_ids",id:"text") declare right_id(User);
 @context declare tenant(User);
 @data_invariant same: assume x = y if left_id(x) and right_id(y);
 @data_invariant present: assume left_id(x) if tenant(x);`})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := compiler.AuditInvariant("same")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stmt.SQL, "LIMIT 1") || !strings.Contains(stmt.SQL, "::text") || strings.Contains(stmt.SQL, "::uuid") || len(stmt.Parameters) != 0 || len(stmt.Optimizations) != 0 {
		t.Fatal(stmt)
	}
	for _, id := range []string{"", "missing", "present"} {
		if _, err := compiler.AuditInvariant(id); err == nil {
			t.Fatalf("accepted %q", id)
		}
	}
	modes := verdict.WithContextModes(verdict.ContextModes{"tenant": "present"})
	if _, err := compiler.AuditInvariant("same", modes); err == nil {
		t.Fatal("table-only audit accepted modes")
	}
	stmt, err = compiler.AuditInvariant("present", modes, verdict.WithTemplateOnly())
	if err != nil || !strings.Contains(stmt.SQL, "NOT EXISTS") {
		t.Fatalf("%v %v", stmt, err)
	}
	facts := verdict.WithContextFacts([]verdict.Fact{{Name: "tenant", Terms: []verdict.GroundTerm{verdict.Identity("User", "a")}}})
	runtime, err := compiler.AuditInvariant("present", modes, facts)
	if err != nil || runtime.SQL != stmt.SQL || !slices.Equal(runtime.Parameters[0].([]string), []string{"a"}) {
		t.Fatalf("%v %v", runtime, err)
	}
}

func TestInvariantContextModes(t *testing.T) {
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Program: `@database("sqlite") @profile("general")
 @table("docs",d:"text",o:"text") declare doc_org(Document,Org);
 @context declare tenant(Org);
 @data_invariant pinned: assume o = t if doc_org(d,o) and tenant(t);
 visible(d) if doc_org(d,o) and tenant(o);`, Database: "sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	q := verdict.Query{Name: "visible", Terms: []verdict.Term{verdict.Identity("Document", "a")}}
	present := verdict.WithContextModes(verdict.ContextModes{"tenant/1": "present"})
	stmt, err := compiler.Compile(q, verdict.CompileCheck, present, verdict.WithTemplateOnly())
	if err != nil || strings.Contains(stmt.SQL, "json_each") || len(stmt.Optimizations) == 0 {
		t.Fatalf("%v %v", stmt, err)
	}
	if _, err := compiler.Compile(q, verdict.CompileCheck, present); err == nil {
		t.Fatal("accepted missing facts")
	}
	absent := verdict.WithContextModes(verdict.ContextModes{"tenant": "absent"})
	stmt, err = compiler.Compile(q, verdict.CompileCheck, absent)
	if err != nil || len(stmt.Parameters) != 0 || strings.Contains(stmt.SQL, "json_each") {
		t.Fatalf("%v %v", stmt, err)
	}
	for _, m := range []verdict.ContextModes{{"tenant": "bad"}, {"missing": "present"}, {"tenant": "absent", "tenant/1": "present"}} {
		if _, err := compiler.Compile(q, verdict.CompileCheck, verdict.WithContextModes(m)); err == nil {
			t.Fatal(m)
		}
	}
}
