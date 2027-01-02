package pg

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func TestInvariantContextShape(t *testing.T) {
	p, err := language.Parse(`@database("postgres") @profile("general")
 @table("doc_org",c0:"text",c1:"text") declare doc_org(Document,Org);
 @context declare tenant(Org); @context declare tenant(User);
 @data_invariant pinned: assume o = t if doc_org(d,o) and tenant(t);
 visible(d) if doc_org(d,o) and tenant(t:Org) and o = t;`)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Build(p, false, 8)
	if err != nil {
		t.Fatal(err)
	}
	for _, compiler := range []*Compiler{NewCompiler(plan, 8, 1<<20, 100, 1<<20), NewSQLiteCompiler(plan, 8, 1<<20, 100, 1<<20)} {
		req := Request{Query: values.Atom{Name: "visible", Terms: []values.Term{values.Identity("Document", "a")}}}
		org := values.Fact{Name: "tenant", Terms: []values.GroundTerm{values.Identity("Org", "x")}}
		user := values.Fact{Name: "tenant", Terms: []values.GroundTerm{values.Identity("User", "x")}}
		for _, facts := range [][]values.Fact{nil, {user}, {org}, {org, org}, nil, {user, org}} {
			req.Context = facts
			stmt, err := compiler.Prepare(req)
			if err != nil {
				t.Fatal(err)
			}
			if (strings.Contains(stmt.SQL, "unnest") || strings.Contains(stmt.SQL, "json_each")) == (len(facts) > 0 && facts[len(facts)-1].Terms[0] == org.Terms[0]) {
				t.Fatalf("context %v: %s", facts, stmt.SQL)
			}
		}
	}
}

// TestInvariantSQLSnapshots covers the mapped data-invariants scenarios in
// both dialects, including the controls that still need DISTINCT.
func TestInvariantSQLSnapshots(t *testing.T) {
	const docs = `@table("doc_org", c0:"text",c1:"text") declare doc_org(Document,Organization);`
	const auth = `@table("admin",c0:"text") declare admin(User);
 @table("contractor",c0:"text") declare contractor(User);
 @table("guest",c0:"text") declare guest(User);
 @data_invariant assume not (admin(u) and contractor(u));
 allow(u,"read",Document:a) if admin(u);
 deny(u,"read",Document:a) if contractor(u);`
	const keyed = `@table("document",c0:"text") @primary_key("c0") declare document(Document);
 @table("link",c0:"text",c1:"text") @primary_key("c0") declare link(User,Document);
 visible(d) if document(d) and link(l,d);`
	const unique = `@data_invariant unique_link: assume a = b if link(a,d) and link(b,d);`
	const tenant = docs + `@context declare rls_tenant(Organization);
 @data_invariant assume o = t if doc_org(d,o) and rls_tenant(t);
 visible(d) if doc_org(d,o) and rls_tenant(o);`
	actor := values.Identity("User", "a")
	doc := values.Identity("Document", "a")
	check := Request{Query: values.Atom{Name: "visible", Terms: []values.Term{doc}}}
	present := check
	present.Context = []values.Fact{{Name: "rls_tenant", Terms: []values.GroundTerm{values.Identity("Organization", "one")}}}
	list := Request{Mode: Bindings, Distinct: true, Query: values.Atom{Name: "visible", Terms: []values.Term{values.Variable{Name: "d"}}}}
	grants := Request{Mode: Bindings, Distinct: true, Query: values.Atom{Name: "authorize", Terms: []values.Term{actor, values.String("read"), values.Variable{Name: "d", Type: "Document"}}}}
	for _, dialect := range []string{"postgres", "sqlite"} {
		var snapshot strings.Builder
		for _, tc := range []struct {
			name, policy, kind string
			request            Request
		}{
			{"self-join", docs + `@data_invariant assume o = t if doc_org(d,o) and doc_org(d,t); visible(d) if doc_org(d,o) and doc_org(d,t);`, "self_join_elide", check},
			{"deny", auth, "deny_prune", grants},
			{"partial", auth + `allow(u,"read",Document:a) if guest(u);`, "", grants},
			{"implication", `@table("admin",c0:"text") declare admin(User);
 @table("member",c0:"text") declare member(User);
 @data_invariant assume member(u) if admin(u);
 eligible(u) if admin(u) and member(u); eligible(u) if member(u);`, "union_subsume", Request{Query: values.Atom{Name: "eligible", Terms: []values.Term{actor}}}},
			{"present", tenant, "context_elide", present},
			{"absent", tenant, "", check},
			{"distinct-elide", keyed + unique, "distinct_elide", list},
			{"duplicate-rows", strings.Replace(keyed, `@primary_key("c0") declare link`, "declare link", 1) + unique, "", list},
			{"undetermined-key", keyed, "", list},
		} {
			p, err := language.Parse(`@database("` + dialect + `") ` + tc.policy)
			if err != nil {
				t.Fatal(tc.name, err)
			}
			plan, err := engine.Build(p, tc.request.Query.Name == "authorize", 8)
			if err != nil {
				t.Fatal(tc.name, err)
			}
			compiler := NewCompiler(plan, 8, 1<<20, 100, 1<<20)
			if dialect == "sqlite" {
				compiler = NewSQLiteCompiler(plan, 8, 1<<20, 100, 1<<20)
			}
			stmt, err := compiler.Prepare(tc.request)
			if err != nil {
				t.Fatal(tc.name, err)
			}
			if tc.kind != "" && !slices.ContainsFunc(stmt.Optimizations, func(event engine.Optimization) bool { return event.Kind == tc.kind }) {
				t.Errorf("%s: missing %s in %+v", tc.name, tc.kind, stmt.Optimizations)
			}
			if snapshot.Len() > 0 {
				snapshot.WriteByte('\n')
			}
			fmt.Fprintf(&snapshot, "-- %s | params: %d\n%s\n", tc.name, len(stmt.Parameters), stmt.SQL)
		}
		path := "testdata/" + dialect + "/data-invariants.sql"
		want, err := os.ReadFile(path)
		if err != nil || string(want) != snapshot.String() {
			t.Errorf("%s snapshot:\n%s", dialect, snapshot.String())
		}
	}
}
