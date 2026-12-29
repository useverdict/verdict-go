package sqlite_test

import (
	"errors"
	"strings"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/sqlite"
)

func TestRootTable(t *testing.T) {
	db, _ := fixture(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `CREATE TABLE tasks(id TEXT PRIMARY KEY, owner TEXT);
 INSERT INTO tasks VALUES ('a','alice'),('b','bob');`); err != nil {
		t.Fatal(err)
	}
	compiler, err := sqlite.NewSQLCompiler(sqlite.SQLCompilerConfig{Authorization: true, Program: `@database("sqlite")
 @table("tasks", id:"text", owner:"text") @primary_key("id") declare owns(Task, User);
 allow(u,"read",d) if owns(d,u);`})
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	col, err := verdict.Column("t.id", "Task")
	if err != nil {
		t.Fatal(err)
	}
	for _, correlated := range []bool{false, true} {
		for _, table := range []string{"", "tasks"} {
			fragment, err := compiler.SQL().IsAuthorized(actor, "read", col.WithTable(table), verdict.SQLOptions{Correlated: correlated})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(fragment.SQL, `"tasks"`) != (table == "") || table != "" && !strings.Contains(fragment.SQL, `"t"."owner"`) {
				t.Fatalf("table=%q correlated=%t: %s", table, correlated, fragment.SQL)
			}
			var count int
			err = db.QueryRowContext(ctx, "SELECT count(*) FROM tasks t WHERE "+fragment.SQL, fragment.Parameters...).Scan(&count)
			if err != nil || count != 1 {
				t.Fatalf("count=%d err=%v SQL=%s", count, err, fragment.SQL)
			}
		}
	}
	wrong, err := verdict.Column("t.owner", "Task")
	if err != nil {
		t.Fatal(err)
	}
	_, err = compiler.SQL().IsAuthorized(actor, "read", wrong.WithTable("tasks"), verdict.SQLOptions{})
	var invalid *verdict.EngineError
	if !errors.As(err, &invalid) || invalid.Code != "invalid-column" {
		t.Fatalf("wrong key: %v", err)
	}
}
