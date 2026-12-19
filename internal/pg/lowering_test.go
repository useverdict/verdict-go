package pg

import (
	"strings"
	"testing"

	"useverdict.dev/go/verdict/internal/values"
)

func TestFiniteLiteralProjection(t *testing.T) {
	c := specializationCompiler(t, `
		@table("direct_grants", role: "text") declare direct_grant(string);
		@table("delegations", id: "uuid") declare delegation(Document);
		@table("preferred_roles", role: "text") declare preferred_role(string);

		role("editor") if delegation(_);
		role(r) if direct_grant(r);
		accepted("viewer");
		accepted("editor");

		permitted("view") if role(r) and accepted(r);
		preferred("view") if role(r) and accepted(r) and preferred_role(r);
	`)
	for _, tc := range []struct {
		name string
		dead bool
	}{
		{"permitted", true},
		{"preferred", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stmt, err := c.Prepare(Request{
				Query: values.Atom{Name: tc.name, Terms: []values.Term{values.String("view")}},
				Mode:  Check,
			})
			if err != nil {
				t.Fatal(err)
			}
			if onlyFilter := strings.Count(stmt.SQL, `"role"`) == 1; onlyFilter != tc.dead {
				t.Fatalf("role used only by its scan filter = %t, want %t:\n%s", onlyFilter, tc.dead, stmt.SQL)
			}
			if !strings.Contains(stmt.SQL, `"role" IN (`) || strings.Contains(stmt.SQL, ".t0_value IN (") {
				t.Fatalf("expected finite filter at the role scan:\n%s", stmt.SQL)
			}
		})
	}
}

func TestCorrelatedProjectionNeedsEveryArm(t *testing.T) {
	for _, tc := range []struct{ name, extra string }{
		{"mapped", ""},
		{"literal", `allow(User:alice, "read", Document:"00000000-0000-0000-0000-000000000001");`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := specializationCompiler(t, `
				@table("documents", id: "uuid") declare document(Document);
				allow(User:alice, "read", doc) if document(doc);
			`+tc.extra)
			req := authorizationRequest("read", "Document", "unused")
			req.Mode, req.Fragment, req.Correlated = Bindings, true, true
			req.Query.Terms[2] = values.Variable{Name: "value"}
			req.Outer = &OuterColumn{Reference: `d."id"`, TypedColumn: TypedColumn{Position: 2, Tag: "identity:Document", Physical: "uuid"}}
			stmt, err := c.Prepare(req)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stmt.SQL, "verdict_outer.value IS NOT NULL") ||
				strings.Contains(stmt.SQL, "verdict_outer.value = verdict_outer.value") {
				t.Fatalf("expected a single outer non-null guard and no self-equality:\n%s", stmt.SQL)
			}
			if kept := strings.Contains(stmt.SQL, `allow_row."doc"`); kept != (tc.extra != "") {
				t.Fatalf("outer resource projection = %t:\n%s", kept, stmt.SQL)
			}
		})
	}
}

func TestFilterKeepsResourceDependentActorJoin(t *testing.T) {
	c := specializationCompiler(t, `
		@table("active_users", id: "text") declare active(User);
		@table("account_members", id: "text") declare member(User);
		allow(actor, "view", resource) if active(actor) and member(actor) and resource == actor;
	`)
	req := authorizationRequest("view", "User", "alice")
	req.Mode, req.Distinct = Bindings, true
	req.Query.Terms[2] = values.Variable{Name: "candidate", Type: "User"}
	req.Candidates = []values.GroundTerm{values.Identity("User", "alice")}
	stmt, err := c.Prepare(req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stmt.SQL, "FROM filter_candidates") || strings.Contains(stmt.SQL, "actor_gate") {
		t.Fatalf("expected the actor join to remain in the candidate scope:\n%s", stmt.SQL)
	}
}

func TestTimestampColumnComparisonAndProjection(t *testing.T) {
	c := specializationCompiler(t, `
  @table("events", start: "timestamptz:ms", finish: "timestamptz:ms") declare event(int, int);
  ordered(start) if event(start, finish) and start < finish;
 `)
	stmt, err := c.Prepare(Request{Query: values.Atom{Name: "ordered", Terms: []values.Term{values.Variable{Name: "start"}}}, Mode: Bindings})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stmt.SQL, "event_row.c0 < event_row.c1") || !strings.Contains(stmt.SQL, "FLOOR(EXTRACT(EPOCH FROM") || !strings.Contains(stmt.SQL, " * 1000)::bigint") {
		t.Fatalf("expected native comparison and millisecond projection: %s", stmt.SQL)
	}
}
