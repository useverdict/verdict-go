package pg

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func specializationCompiler(t *testing.T, policy string) *Compiler {
	t.Helper()
	program, err := language.Parse(`@database("postgres")` + "\n" + policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Build(program, true, 16)
	if err != nil {
		t.Fatal(err)
	}
	return NewCompiler(plan, 16, 1<<20, 65535, 1<<20)
}

func authorizationRequest(action, typ, id string) Request {
	return Request{Mode: Check, Query: values.Atom{Name: "authorize", Terms: []values.Term{
		values.Identity("User", "alice"), values.String(action), values.Identity(typ, id),
	}}}
}

func TestSpecializeRuntimeAndOrdering(t *testing.T) {
	c := specializationCompiler(t, `
		declare $org_id: Organization;
		declare $team_role: string;
		@table("documents", owner: "uuid", id: "uuid", org: "uuid")
		declare document(user: User, doc: Document, org: Organization);
		@table("documents", id: "uuid", distance: "integer", depth: "bigint")
		declare limits(doc: Document, distance: int, depth: int);
		@table("teams", member: "uuid", id: "uuid", role: "text")
		declare team(user: User, team: Team, role: string);
		@table("suspended", id: "uuid") declare suspended(user: User);
		allow(u, "read", d) if document(u, d, $org_id) and limits(d, distance, depth) and distance < depth;
		allow(u, "read", t) if team(u, t, $team_role);
		allow(u, "edit", d) if document(u, d, $org_id) and team(u, _, $team_role);
		deny(u: User, _, _) if suspended(u);`)
	req := authorizationRequest("read", "Document", "b")
	req.Runtime = map[string]values.GroundTerm{"org_id": values.Identity("Organization", "org")}
	stmt, err := c.Prepare(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"owner" = $1::uuid`, `"suspended"`, `document_row."org" = $3::uuid`, `limits_row."distance" < limits_row."depth"`} {
		if !strings.Contains(stmt.SQL, want) {
			t.Errorf("missing %s in %s", want, stmt.SQL)
		}
	}
	if strings.Contains(stmt.SQL, `"teams"`) || strings.Contains(stmt.SQL, "::bigint <") || stmt.ComparisonValidation {
		t.Fatal(stmt.SQL)
	}
	runtime := slices.Index(stmt.Origins, "runtime:org_id")
	if runtime < 0 || stmt.Parameters[runtime] != nil {
		t.Fatalf("expected malformed runtime UUID to bind NULL, got %v", stmt.Parameters)
	}
	const org = "12345678-1234-1234-1234-123456789abc"
	req.Runtime["org_id"] = values.Identity("Organization", org)
	stmt, err = c.Prepare(req)
	if err != nil || stmt.Parameters[runtime] != org {
		t.Fatalf("cached runtime UUID = %v, err = %v", stmt.Parameters, err)
	}
	req.Query.Terms[2] = values.Identity("Team", "b")
	_, err = c.Prepare(req)
	var invalid *engine.Error
	if !errors.As(err, &invalid) || invalid.Code != "missing-runtime-bindings" {
		t.Fatalf("team read: %v", err)
	}
}

func TestSpecializeForwardedAction(t *testing.T) {
	c := specializationCompiler(t, `
		@table("roles", actor: "uuid", role: "text", folder: "uuid") declare role_row(actor: User, role: string, folder: Folder);
		@table("viewers", actor: "uuid", folder: "uuid") declare viewer(actor: User, folder: Folder);
		role_grants("viewer", "view");
		role_grants("editor", "view");
		role_grants("editor", "edit");
		staff_role("admin");
		staff_role("member");
		has_role(u, r, f) if role_row(u, r, f);
		has_role(u, "folder_viewer", f) if viewer(u, f);
		has_permission(u: User, a: string, f: Folder) if has_role(u, r, f) and role_grants(r, a);
		has_permission(u, "view", f) if has_role(u, "folder_viewer", f);
		has_permission(u, "staff", f) if has_role(u, r, f) and staff_role(r);
		allow(u, a, f) if has_permission(u, a, f);`)
	for _, action := range []string{"view", "edit", "delete", "staff", "edit"} {
		stmt, err := c.Prepare(authorizationRequest(action, "Folder", "f"))
		if err != nil {
			t.Fatal(err)
		}
		if action == "delete" {
			if !stmt.StaticFalse {
				t.Errorf("unknown action reused a grant: %s", stmt.SQL)
			}
			continue
		}
		if strings.Contains(stmt.SQL, `"viewers"`) != (action == "view") || !strings.Contains(stmt.SQL, `"role" = '`) && !strings.Contains(stmt.SQL, `"role" IN ('`) {
			t.Errorf("%s: %s", action, stmt.SQL)
		}
		if !slices.Equal(stmt.Origins, []string{"query:0", "query:2"}) {
			t.Errorf("%s parameter origins: %v", action, stmt.Origins)
		}
		for _, tag := range []string{"identity:Folder", "identity:User", "string"} {
			if strings.Contains(stmt.SQL, cast(stringLiteral(tag), "text")+" = "+cast(stringLiteral(tag), "text")) {
				t.Errorf("redundant %s tag in %s", tag, stmt.SQL)
			}
		}
		if action == "edit" && (strings.Contains(stmt.SQL, "UNION ALL") || strings.Contains(stmt.SQL, stringLiteral("viewer")) || strings.Count(stmt.SQL, stringLiteral("editor")) != 1 || strings.Contains(stmt.SQL, "FROM (SELECT") || strings.Contains(stmt.SQL, `"role" IS NOT NULL`)) {
			t.Errorf("edit: %+v", stmt)
		}
		if action == "staff" && (!strings.Contains(stmt.SQL, stringLiteral("member")) || strings.Contains(stmt.SQL, "\nUNION ALL\nSELECT ($")) {
			t.Errorf("staff: %+v", stmt)
		}
	}
}

func TestSpecializeDeclaredScalarTypes(t *testing.T) {
	c := specializationCompiler(t, `
		declare $org: Organization;
		declare $limit: int;
		@table("members", id: "uuid", rank: "integer", name: "text")
		declare member(u: User, rank: int, name: string);
		@table("members", id: "uuid", active: "boolean") declare status(User, boolean);
		allow(u, "read", $org) if member(u, _, _);
		allow(u, "read", Folder:one) if member(u, n, name) and status(u, active) and n < $limit and name >= "a" and active > false;`)
	req := authorizationRequest("read", "Folder", "one")
	req.Runtime = map[string]values.GroundTerm{"limit": values.Int(2)}
	stmt, err := c.Prepare(req)
	if err != nil {
		t.Fatal(err)
	}
	if stmt.ComparisonValidation || !strings.Contains(stmt.SQL, `member_row."rank" < `) ||
		!strings.Contains(stmt.SQL, `member_row."name" COLLATE "C" >= `) || !strings.Contains(stmt.SQL, `status_row."active" > `) {
		t.Fatal(stmt.SQL)
	}
}

func TestSpecializeLiteralCache(t *testing.T) {
	c := specializationCompiler(t, `
		declare $role: string;
		@table("roles", actor: "uuid", role: "text") declare role_row(u: User, role: string);
		allow(u, "view", Folder:shared) if role_row(u, $role);
		allow(u, "view", Folder:home) if role_row(u, "owner");`)
	for _, id := range []string{"home", "other", "shared", "home"} {
		stmt, err := c.Prepare(authorizationRequest("view", "Folder", id))
		if id == "shared" {
			var invalid *engine.Error
			if !errors.As(err, &invalid) || invalid.Code != "missing-runtime-bindings" {
				t.Fatalf("shared: %v", err)
			}
		} else if err != nil || stmt.StaticFalse != (id == "other") {
			t.Errorf("%s: static false %t, %v", id, stmt.StaticFalse, err)
		}
	}
}

func TestRecursiveDemands(t *testing.T) {
	for _, physical := range []string{"uuid", "text", "varchar", "integer", "bigint"} {
		t.Run(physical, func(t *testing.T) {
			typ := "Folder"
			req := authorizationRequest("read", typ, "folder")
			if physical == "integer" || physical == "bigint" {
				typ = "int"
				req.Query.Terms[2] = values.Int(42)
			}
			c := specializationCompiler(t, `
				@table("shares", actor:"uuid", folder:"`+physical+`") declare share(user: User, folder: `+typ+`);
				@table("edges", child:"`+physical+`", parent:"`+physical+`") @where(deleted_at == null)
				declare edge(child: `+typ+`, parent: `+typ+`);
				access(u,f) if share(u,f);
				access(u,f) if edge(f,p) and access(u,p);
				allow(u,"read",f) if access(u,f);`)
			stmt, err := c.Prepare(req)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stmt.SQL, "(candidate, node)") || !strings.Contains(stmt.SQL, `"actor" = $1::uuid`) || !strings.Contains(stmt.SQL, `"deleted_at" IS NULL`) {
				t.Fatal(stmt.SQL)
			}
		})
	}
}

func TestPermissionRecursionStrata(t *testing.T) {
	const tables = `
		@table("household_members", actor: "uuid", household: "uuid")
		declare member(User, Household);
		@table("meetings", id: "uuid", household: "uuid")
		declare meeting(Meeting, Household);
		@table("tasks", id: "uuid", meeting: "uuid")
		declare task(Task, Meeting);
		@table("folder_grants", actor: "uuid", folder: "uuid")
		declare folder_grant(User, Folder);
		@table("folder_parents", child: "uuid", parent: "uuid")
		declare parent(Folder, Folder);
	`
	const delegation = `
		has_permission(u, "read", h) if member(u, h);
		has_permission(u, "read", m) if meeting(m, h) and has_permission(u, "read", h);
		has_permission(u, "read", t) if task(t, m) and has_permission(u, "read", m);
	`
	const ancestry = `
		has_permission(u, "read", f) if folder_grant(u, f);
		has_permission(u, "read", f) if parent(f, p) and has_permission(u, "read", p);
	`
	const allow = `allow(u, a, r) if has_permission(u, a, r);`
	for _, tc := range []struct {
		name, rules, resource, action string
		tables                        []string
		recursive                     bool
	}{
		{
			name: "three entities", rules: delegation + allow,
			resource: "Task", action: "read", tables: []string{"tasks", "meetings", "household_members"},
		},
		{
			name: "same entity across actions and predicates",
			rules: `
				has_permission(u, "admin", f) if folder_grant(u, f);
				has_permission(u, "read", f) if can_read(u, f);
				can_read(u, f) if has_permission(u, "admin", f);
				allow(u, a, r) if has_permission(u, a, r);`,
			resource: "Folder", action: "read", tables: []string{"folder_grants"},
		},
		{
			name: "allow delegates across entities",
			rules: `
				allow(u, "read", h) if member(u, h);
				allow(u, "read", m) if meeting(m, h) and allow(u, "read", h);`,
			resource: "Meeting", action: "read", tables: []string{"meetings", "household_members"},
		},
		{
			name: "genuine folder recursion", rules: ancestry + allow,
			resource: "Folder", action: "read", tables: []string{"folder_grants", "folder_parents"}, recursive: true,
		},
		{
			name: "acyclic branch beside folder recursion", rules: delegation + ancestry + allow,
			resource: "Task", action: "read", tables: []string{"tasks", "meetings", "household_members"},
		},
		{
			name: "folder recursion beside acyclic branch", rules: delegation + ancestry + allow,
			resource: "Folder", action: "read", tables: []string{"folder_grants", "folder_parents"}, recursive: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := specializationCompiler(t, tables+tc.rules)
			stmt, err := c.Prepare(authorizationRequest(tc.action, tc.resource, "target"))
			if err != nil {
				t.Fatal(err)
			}
			if stmt.StaticFalse || strings.Contains(stmt.SQL, "WITH RECURSIVE") != tc.recursive {
				t.Fatalf("unexpected SQL: %s", stmt.SQL)
			}
			if !tc.recursive && !strings.Contains(stmt.SQL, "EXISTS (") {
				t.Fatalf("expected a membership check: %s", stmt.SQL)
			}
			for _, table := range tc.tables {
				if !strings.Contains(stmt.SQL, Quote(table)) {
					t.Errorf("missing table %s in %s", table, stmt.SQL)
				}
			}
		})
	}
}

func TestRoleWalk(t *testing.T) {
	c := specializationCompiler(t, `
		@table("grants", actor:"uuid", role:"text", folder:"uuid") declare grant(User, string, Folder);
		@table("edges", child:"uuid", parent:"uuid") declare edge(Folder, Folder);
		access(u,r,f) if grant(u,r,f);
		access(u,r,f) if edge(f,p) and access(u,r,p);
		allow(u,"read",f) if access(u,"viewer",f);`)
	stmt, err := c.Prepare(authorizationRequest("read", "Folder", "folder"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"(candidate, node)", `"actor" = $1::uuid`, `"role"`, "viewer"} {
		if !strings.Contains(stmt.SQL, want) {
			t.Errorf("missing %s in %s", want, stmt.SQL)
		}
	}
}
