package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func specializePolicy(t *testing.T, policy string, root Relation) ([]*Definition, map[Relation][]Demand) {
	t.Helper()
	program, err := language.Parse(policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Build(program, false, 16)
	if err != nil {
		t.Fatal(err)
	}
	defs, demands, _ := plan.SpecializeDemands(plan.Reachable(root), root, make([]Demand, root.Arity))
	return defs, demands
}

func TestSpecializeSharedCallDemands(t *testing.T) {
	root := Relation{Name: "result", Arity: 1}
	defs, demands := specializePolicy(t, `@database("postgres")
		@table("viewers", role: "text", item: "text") declare role("viewer", Item);
		@table("editors", role: "text", item: "text") declare role("editor", Item);
		role("viewer", Item:shared);
		role("editor", Item:team);
		role("viewer", i) if viewer(i);
		role("editor", i) if editor(i);
		viewer(Item:sample);
		editor(Item:sample);
		result(i) if role("viewer", i) and not role("editor", i);
		result(i) if role("viewer", i);
		result(i) if role(r, i);`, root)
	calls := defs[len(defs)-1].Clauses
	viewer := calls[0].Joins[0].Relation
	editor := calls[0].Tests[0].Relation
	mixed := calls[2].Joins[0].Relation
	if calls[1].Joins[0].Relation != viewer || viewer == mixed || editor == viewer || editor == mixed {
		t.Fatalf("equal calls should share a definition and the open call should have its own: %+v", calls)
	}
	for _, def := range defs {
		if def.Name != "role" {
			continue
		}
		if def.Relation == mixed {
			if len(def.Facts) != 2 || len(def.Sources) != 2 || len(def.Clauses) != 2 {
				t.Fatalf("open call lost producers: %+v", def)
			}
			continue
		}
		role := "editor"
		if def.Relation == viewer {
			role = "viewer"
		}
		want := values.String(role)
		if len(def.Facts) != 1 || def.Facts[0].Terms[0] != want ||
			len(def.Sources) != 1 || *def.Sources[0].Columns[0].Literal != want ||
			len(def.Clauses) != 1 || def.Clauses[0].Head.Terms[0] != want ||
			!slices.Equal(demands[def.Relation][0].Literals, []values.GroundTerm{want}) {
			t.Fatalf("%s call selected incompatible producers: %+v", role, def)
		}
	}
}

func TestSpecializeDemandBoundOnLayeredRules(t *testing.T) {
	const depth = 12
	var policy strings.Builder
	policy.WriteString(`@database("postgres")
		@table("items"`)
	var columns, vars, types []string
	for i := range depth {
		name := fmt.Sprintf("v%d", i)
		columns = append(columns, name+`: "text"`)
		vars = append(vars, name)
		types = append(types, name+": string")
	}
	fmt.Fprintf(&policy, ", %s) declare layer%d(%s);\n", strings.Join(columns, ", "), depth, strings.Join(types, ", "))
	for i := range depth {
		for _, tag := range []string{`"left"`, `"right"`} {
			terms := slices.Clone(vars)
			terms[i] = tag
			args := strings.Join(terms, ", ")
			fmt.Fprintf(&policy, "layer%d(%s) if layer%d(%s);\n", i, args, i+1, args)
		}
	}
	defs, demands := specializePolicy(t, policy.String(), Relation{Name: "layer0", Arity: depth})
	var rows [depth + 1]int
	for i := range rows {
		for _, def := range defs {
			if def.Name == fmt.Sprintf("layer%d", i) {
				rows[i]++
				if i == 4 && !slices.Equal(demands[def.Relation][0].Literals, []values.GroundTerm{values.String("left"), values.String("right")}) {
					t.Fatalf("merged layer lost a demand: %+v", demands[def.Relation])
				}
			}
		}
	}
	if want := [depth + 1]int{1, 2, 4, 8, 1, 2, 4, 8, 1, 2, 4, 8, 1}; rows != want {
		t.Fatalf("definitions by layer = %v, want %v", rows, want)
	}
}
