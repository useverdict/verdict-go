package engine

import (
	"slices"
	"testing"

	"useverdict.dev/go/verdict/internal/values"
)

func TestFoldInlineLiterals(t *testing.T) {
	const schema = `@database("postgres")
 @table("items", id:"text", role:"text") declare item(Item, string);
 @table("projects", id:"text", role:"text") declare project(Item, string);
 @table("blocked", id:"text") declare blocked(Item);
 `
	root := Relation{Name: "result", Arity: 1}
	for _, tc := range []struct {
		name, body string
		clauses    int
	}{
		{"equality", `item(i,r) and (r = "editor" or "admin" = r or "editor" = r) and not blocked(i)`, 1},
		{"argument", `item(i,"editor") or item(i,"admin") or item(i,"editor")`, 1},
		{"mixed tags", `item(i,r) and (r = "editor" or r = 1)`, 2},
		{"different joins", `item(i,"editor") or project(i,"admin")`, 2},
		{"different tests", `item(i,r) and ((r = "editor" and not blocked(i)) or (r = "admin" and i != Item:other))`, 2},
		{"different assignments", `item(i,r) and ((r = "editor" and x = 1) or (r = "admin" and x = 2))`, 2},
		{"two positions", `blocked(i) and (item(Item:first,"editor") or item(Item:second,"admin"))`, 2},
		{"correlated variables", `item(i,r) and ((r = "editor" and i = Item:first) or (r = "admin" and i = Item:second))`, 2},
		{"negated equality", `item(i,r) and (not r = "editor" or not r = "admin")`, 2},
		{"separate rules", `item(i,"editor"); result(i) if item(i,"admin")`, 2},
		{"recursive", `item(i,r) or (result(i) and item(i,r) and (r = "editor" or r = "admin"))`, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defs, _ := specializePolicy(t, schema+"result(i) if "+tc.body+";", root)
			clauses := defs[len(defs)-1].Clauses
			if len(clauses) != tc.clauses {
				t.Fatalf("got %d clauses, want %d", len(clauses), tc.clauses)
			}
			if tc.clauses != 1 {
				return
			}
			c := clauses[0]
			want := []values.GroundTerm{values.String("editor"), values.String("admin")}
			if len(c.LiteralFilters) != 1 || !slices.Equal(c.LiteralFilters[0].Values, want) ||
				c.LiteralFilters[0].Term != c.Joins[0].Terms[1] {
				t.Fatalf("unexpected filter: %+v", c)
			}
			if RelationUses(defs)[c.Joins[0].Relation] != 1 {
				t.Fatal("expected one item use")
			}
			if tc.name == "equality" && (len(c.Tests) != 1 || !c.Tests[0].Goal.Negated) {
				t.Fatalf("lost negation: %+v", c.Tests)
			}
		})
	}
}
