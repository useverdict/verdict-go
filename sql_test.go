package verdict_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/postgres"
)

func TestExistsSelectsNativeUUIDOrCorrelatesOnRequest(t *testing.T) {
	client := newDirectUUIDGrantClient(t)
	column, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := client.SQL().IsAuthorized(verdict.Identity("User", "alice"), "read", column, verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fragment.SQL, `"d"."id" IN (SELECT DISTINCT grants_row."resource"`) || strings.Contains(fragment.SQL, "WITH ") {
		t.Fatalf("expected native membership predicate: %s", fragment.SQL)
	}
	fragment, err = client.SQL().IsAuthorized(verdict.Identity("User", "alice"), "read", column, verdict.SQLOptions{Correlated: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fragment.SQL, "WITH ") || !strings.Contains(fragment.SQL, `"resource" = verdict_outer.value`) {
		t.Fatalf("expected native UUID correlation in the mapped scan:\n%s", fragment.SQL)
	}
}

func TestEnumerateProjectsMappedUUIDWithoutTextRoundTrip(t *testing.T) {
	client := newDirectUUIDGrantClient(t)
	fragment, err := client.SQL().AuthorizedIDs(verdict.Identity("User", "alice"), "read", verdict.Typed("Document"), verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fragment.SQL, "::uuid") || strings.Contains(fragment.SQL, " ~ ") {
		t.Fatalf("expected native UUID projection without conversion:\n%s", fragment.SQL)
	}
}

func TestFragmentsValidateInputsBeforeFoldingEmptyResults(t *testing.T) {
	client := newDirectUUIDGrantClient(t)
	actor := verdict.Identity("User", "alice")
	for _, test := range []struct {
		name   string
		action string
		opts   verdict.SQLOptions
	}{
		{name: "invalid runtime binding", action: "write", opts: verdict.SQLOptions{
			RuntimeBindings: map[string]verdict.GroundTerm{"bad": {}},
		}},
		{name: "invalid action shorthand", action: "read\x00"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := client.SQL().AuthorizedIDs(actor, test.action, verdict.Typed("Document"), test.opts)
			var classified *verdict.EngineError
			if !errors.As(err, &classified) || classified.Code != "invalid-term" {
				t.Fatalf("expected invalid-term before folding, got %v", err)
			}
		})
	}
}

func TestFragmentsRetainEmptyContextArrayParameters(t *testing.T) {
	client, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Authorization: true, Program: `
		@database("postgres")
		@context declare eligible(actor: User, resource: Document);
		allow(actor, "read", resource) if eligible(actor, resource);
	`})
	if err != nil {
		t.Fatal(err)
	}
	composer := client.SQL()
	actor := verdict.Identity("User", "alice")
	column, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	options := verdict.SQLOptions{PhysicalType: "uuid", StartParameter: 4}
	for _, test := range []struct {
		name    string
		compile func(verdict.SQLOptions) (verdict.SQLFragment, error)
	}{
		{"enumerate", func(options verdict.SQLOptions) (verdict.SQLFragment, error) {
			return composer.AuthorizedIDs(actor, "read", verdict.Typed("Document"), options)
		}},
		{"exists", func(options verdict.SQLOptions) (verdict.SQLFragment, error) {
			return composer.IsAuthorized(actor, "read", column, options)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			empty, err := test.compile(options)
			if err != nil {
				t.Fatal(err)
			}
			populated := options
			populated.ContextFacts = []verdict.Fact{{Name: "eligible", Terms: []verdict.GroundTerm{actor, verdict.Identity("Document", "cd0607bd-bbfb-4780-b2aa-cbadf2612b54")}}}
			full, err := test.compile(populated)
			if err != nil {
				t.Fatal(err)
			}
			if empty.SQL != full.SQL || !strings.Contains(empty.SQL, "unnest(") || empty.NextParameter != full.NextParameter {
				t.Fatalf("context rows changed fragment SQL or bind range: empty=%+v, populated=%+v", empty, full)
			}
			i := slices.Index(empty.ParameterOrigins, "context-array:eligible:2:0:text")
			if i < 0 {
				t.Fatalf("missing context bind: %+v", empty)
			}
			if values, ok := empty.Parameters[i].([]string); !ok || values == nil || len(values) != 0 {
				t.Fatalf("expected a PostgreSQL empty array: %v", empty.Parameters[i])
			}
		})
	}

}

func TestCompileBindsMappedQueriesWithoutConnection(t *testing.T) {
	compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
		Program: `@database("postgres")
			visible(actor, resource) if grant(actor, resource);`,
		SourcesJSON: []byte(`[{
			"predicate": "grant",
			"schema": "public",
			"table": "grants",
			"provenance": {"line": 1, "column": 1},
			"terms": [
				{"column": "actor", "physicalType": "text", "type": {"kind": "identity", "type": "User"}},
				{"column": "resource", "physicalType": "text", "type": {"kind": "identity", "type": "Document"}}
			]
		}]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	resource := verdict.Identity("Document", "doc")
	for _, test := range []struct {
		mode verdict.CompileMode
		term verdict.Term
	}{
		{verdict.CompileCheck, resource},
		{verdict.CompileBindings, verdict.TypedVar("Document", "resource")},
		{verdict.CompileProof, resource},
	} {
		t.Run(string(test.mode), func(t *testing.T) {
			query := verdict.Query{Name: "visible", Terms: []verdict.Term{actor, test.term}}
			statement, err := compiler.Compile(query, test.mode)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(statement.SQL, `"public"."grants"`) || strings.Contains(statement.SQL, "alice") ||
				!slices.Contains(statement.Parameters, any("alice")) ||
				!slices.Contains(statement.ParameterOrigins, "query:0") {
				t.Fatalf("expected a mapped statement with a bound actor, got %+v", statement)
			}
		})
	}
}

func newDirectUUIDGrantClient(t *testing.T) *verdict.SQLCompiler {
	t.Helper()
	client, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Authorization: true, Program: `
		@database("postgres")
		@table("grants", actor: "text", resource: "uuid")
		declare grant(actor: User, resource: Document);
		eligible(actor, resource) if grant(actor, resource);
		allow(actor, "read", resource) if eligible(actor, resource);
	`})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestCompileSpecializesMeetingReadRoutes(t *testing.T) {
	compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Authorization: true, Program: `
		@database("postgres")
		@table("participants", user_id: "uuid", meeting_id: "uuid")
		declare participant(user: User, meeting: Meeting);
		@table("calendar_attendees", user_id: "uuid", event_id: "uuid")
		declare calendar_attendee(user: User, event: Event);
		@table("meeting_events", event_id: "uuid", meeting_id: "uuid")
		declare meeting_event(event: Event, meeting: Meeting);
		@table("external_participants", contact_id: "uuid", meeting_id: "uuid")
		declare external_participant(contact: Contact, meeting: Meeting);
		@table("household_contacts", contact_id: "uuid", household_id: "uuid")
		declare household_contact(contact: Contact, household: Household);
		@table("household_members", user_id: "uuid", household_id: "uuid")
		declare household_member(user: User, household: Household);
		@table("sync_exclusions", user_id: "uuid", meeting_id: "uuid", excluded: "boolean")
		declare sync_excluded(user: User, meeting: Meeting, excluded: boolean);
		@table("organizers", user_id: "uuid", meeting_id: "uuid")
		declare organizer(user: User, meeting: Meeting);
		@table("recordings", recording_id: "uuid", meeting_id: "uuid")
		declare recording_meeting(recording: Recording, meeting: Meeting);

		readable(u, m) if participant(u, m);
		readable(u, m) if calendar_attendee(u, e) and meeting_event(e, m);
		readable(u, m) if external_participant(c, m) and household_contact(c, h) and
			household_member(u, h) and not sync_excluded(u, m, true);
		allow(u, "edit", m) if organizer(u, m);
		readable(u, r) if recording_meeting(r, m) and readable(u, m);
		allow(u, "read", r) if readable(u, r);
	`})
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "12345678-1234-1234-1234-123456789abc")
	meeting := verdict.Identity("Meeting", "12345678-1234-1234-1234-123456789def")
	column, err := verdict.Column("m.id", "Meeting")
	if err != nil {
		t.Fatal(err)
	}
	check, err := compiler.Compile(verdict.Query{Name: "allow", Terms: []verdict.Term{
		actor, verdict.String("read"), meeting,
	}}, verdict.CompileCheck)
	if err != nil {
		t.Fatal(err)
	}
	exists, err := compiler.SQL().IsAuthorized(actor, "read", column, verdict.SQLOptions{StartParameter: 4})
	if err != nil {
		t.Fatal(err)
	}
	enumerate, err := compiler.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Meeting"), verdict.SQLOptions{})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, sql, meetingFilter string
	}{
		{"Check", check.SQL, `"meeting_id" = $2::uuid`},
		{"Exists", exists.SQL, `"m"."id" IN (SELECT`},
		{"Enumerate", enumerate.SQL, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, unexpected := range []string{
				"WITH RECURSIVE", " ~ ", `"organizers"`, `"recordings"`, `"meeting_id"::text`, `"excluded"::text`,
			} {
				if strings.Contains(test.sql, unexpected) {
					t.Errorf("unexpected %q in SQL:\n%s", unexpected, test.sql)
				}
			}
			for _, expected := range []string{
				`"participants"`, `"calendar_attendees"`, `"meeting_events"`, `"external_participants"`,
				`"household_contacts"`, `"household_members"`, `"sync_exclusions"`,
				`NOT EXISTS`, `"user_id" = $`, `"excluded" = `, "::boolean", test.meetingFilter,
			} {
				if !strings.Contains(test.sql, expected) {
					t.Errorf("expected %q in SQL:\n%s", expected, test.sql)
				}
			}
		})
	}
	if exists.NextParameter != 4+len(exists.Parameters) || !slices.Contains(exists.ParameterOrigins, "query:0") {
		t.Fatalf("expected fragment to bind the actor from the caller's offset, got %+v", exists)
	}
	for _, id := range []string{"external-id", strings.ToUpper(actor.Text()), actor.Text()} {
		fragment, err := compiler.SQL().IsAuthorized(verdict.Identity("User", id), "read", column, verdict.SQLOptions{StartParameter: 4})
		if err != nil {
			t.Fatal(err)
		}
		i := slices.Index(fragment.ParameterOrigins, "query:0")
		var want any
		if id == actor.Text() {
			want = id
		}
		if i < 0 || fragment.Parameters[i] != want {
			t.Fatalf("expected %v from cached UUID bind for %q, got %+v", want, id, fragment.Parameters)
		}
	}
}

func TestCompileInlinesPolicyConstants(t *testing.T) {
	compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
		Authorization: true,
		Program: `@database("postgres")
			@table("access", actor: "text", role: "text", active: "boolean")
			declare access(User, string, boolean);
			@table("access", actor: "text", expiry: "bigint", resource: "text")
			declare expires(User, int, Document);
			allow(actor, $action, resource) if access(actor, $role, $active) and expires(actor, expiry, resource) and expiry > $current_unix_time;
			const $action = "read";
			const $role = "owner's\\role";
			const $active = true;
			const $current_unix_time = 42;`,
	})
	if err != nil {
		t.Fatal(err)
	}
	query := verdict.Query{Name: "allow", Terms: []verdict.Term{verdict.Identity("User", "alice"), verdict.String("read"), verdict.Var("resource")}}
	statement, err := compiler.Compile(query, verdict.CompileBindings)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`owner''s\\role`, `'42'`, `'true'`, `"access"`} {
		if !strings.Contains(statement.SQL, fragment) {
			t.Errorf("missing %q in SQL: %s", fragment, statement.SQL)
		}
	}
	if strings.Contains(statement.SQL, "verdict_runtime_") ||
		slices.Contains(statement.Parameters, any(`owner's\role`)) ||
		slices.Contains(statement.Parameters, any("42")) || slices.Contains(statement.Parameters, any("true")) {
		t.Fatalf("expected constants to compile as SQL literals: %+v", statement)
	}

	bindings := map[string]verdict.GroundTerm{"current_unix_time": verdict.Int(42)}
	_, err = compiler.Compile(query, verdict.CompileBindings, verdict.WithRuntimeBindings(bindings))
	assertConstOverride(t, err)
	_, err = compiler.SQL().AuthorizedIDs(verdict.Identity("User", "alice"), "read", verdict.Typed("Document"), verdict.SQLOptions{RuntimeBindings: bindings})
	assertConstOverride(t, err)
}

func TestCompileDeclaredRuntimeInput(t *testing.T) {
	compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Program: `@database("postgres")
		value($input) if seed(1);
		@context declare seed(int);
		declare $input: int;`})
	if err != nil {
		t.Fatal(err)
	}
	query := verdict.Query{Name: "value", Terms: []verdict.Term{verdict.Var("value")}}
	context := verdict.WithContextFacts([]verdict.Fact{{Name: "seed", Terms: []verdict.GroundTerm{verdict.Int(1)}}})
	_, err = compiler.Compile(query, verdict.CompileBindings, context)
	var classified *verdict.EngineError
	if !errors.As(err, &classified) || classified.Code != "missing-runtime-bindings" {
		t.Fatalf("expected missing-runtime-bindings, got %v", err)
	}
	statement, err := compiler.Compile(query, verdict.CompileBindings, context, verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"input": verdict.Int(17)}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(statement.ParameterOrigins, "runtime:input") || !slices.Contains(statement.Parameters, any("17")) {
		t.Fatalf("expected a runtime bind for input: %+v", statement)
	}
	_, err = compiler.Compile(query, verdict.CompileBindings, context, verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"input": verdict.String("17")}))
	if !errors.As(err, &classified) || classified.Code != "runtime-binding-type-mismatch" {
		t.Fatalf("expected runtime-binding-type-mismatch, got %v", err)
	}
}

func assertConstOverride(t *testing.T, err error) {
	t.Helper()
	var classified *verdict.EngineError
	if !errors.As(err, &classified) || classified.Category != "invalid-input" || classified.Code != "constant-runtime-binding" {
		t.Fatalf("expected a constant override error, got %v", err)
	}
}

func TestVarcharPhysicalTypeNormalizationAndFastPaths(t *testing.T) {
	t.Run("accepts varchar for identity and string and normalizes SQLOptions", func(t *testing.T) {
		compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
			Authorization: true,
			Program: `@database("postgres")
				@table("grants", actor: "varchar", role: "varchar", resource: "varchar")
				declare grant(actor: User, role: string, resource: Document);
				allow(actor, "read", resource) if grant(actor, "reader", resource);`,
		})
		if err != nil {
			t.Fatal(err)
		}
		actor := verdict.Identity("User", "alice")
		col, err := verdict.Column("d.id", "Document")
		if err != nil {
			t.Fatal(err)
		}

		// Inferred physical type from varchar source is canonical "text".
		exists, err := compiler.SQL().IsAuthorized(actor, "read", col, verdict.SQLOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if exists.PhysicalType != "text" {
			t.Fatalf("inferred Exists PhysicalType = %q, want %q", exists.PhysicalType, "text")
		}

		// Explicit SQLOptions{PhysicalType: "varchar"} normalizes to "text".
		enumFrag, err := compiler.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Document"), verdict.SQLOptions{
			PhysicalType: "varchar",
		})
		if err != nil {
			t.Fatal(err)
		}
		if enumFrag.PhysicalType != "text" {
			t.Fatalf("explicit varchar Enumerate PhysicalType = %q, want %q", enumFrag.PhysicalType, "text")
		}
	})

	t.Run("rejects varchar for non-text logical types and rejects unsupported physical types", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			program string
		}{
			{
				name: "varchar on int",
				program: `@database("postgres")
					@table("t", n: "varchar") declare item(n: int);`,
			},
			{
				name: "varchar on boolean",
				program: `@database("postgres")
					@table("t", b: "varchar") declare item(b: boolean);`,
			},
			{
				name: "citext rejected",
				program: `@database("postgres")
					@table("t", s: "citext") declare item(s: string);`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Program: tc.program})
				var classified *verdict.EngineError
				if !errors.As(err, &classified) || classified.Code != "invalid-source" {
					t.Fatalf("expected invalid-source, got %v", err)
				}
			})
		}
	})

	t.Run("rejects SQLOptions varchar when only uuid is mapped", func(t *testing.T) {
		client := newDirectUUIDGrantClient(t)
		_, err := client.SQL().AuthorizedIDs(verdict.Identity("User", "alice"), "read", verdict.Typed("Document"), verdict.SQLOptions{
			PhysicalType: "varchar",
		})
		var classified *verdict.EngineError
		if !errors.As(err, &classified) || classified.Code != "invalid-physical-type" {
			t.Fatalf("expected invalid-physical-type, got %v", err)
		}
	})

	t.Run("uses direct and recursive varchar lookups", func(t *testing.T) {
		// mappedForwarding: direct forwarding check should not wrap in CTEs.
		forwardCompiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
			Program: `@database("postgres")
				@table("grants", actor: "varchar", resource: "varchar")
				declare grant(actor: User, resource: Document);
				visible(actor, resource) if grant(actor, resource);`,
		})
		if err != nil {
			t.Fatal(err)
		}
		fwdStmt, err := forwardCompiler.Compile(verdict.Query{
			Name:  "visible",
			Terms: []verdict.Term{verdict.Identity("User", "alice"), verdict.Identity("Document", "d1")},
		}, verdict.CompileCheck)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(fwdStmt.SQL, "WITH ") {
			t.Fatalf("expected mappedForwarding fast path without CTEs, got:\n%s", fwdStmt.SQL)
		}

		// A resource-specific denial applies to the original document.
		reachCompiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
			Authorization: true,
			Program: `@database("postgres")
				@table("grants", actor: "varchar", resource: "varchar")
				declare grant(actor: User, resource: Document);
				@table("edges", child: "varchar", parent: "varchar")
				declare parent(child: Document, parent: Document);
				@table("denies", actor: "varchar", resource: "varchar")
				declare blocked(actor: User, resource: Document);
				reachable(actor, doc) if grant(actor, doc);
				reachable(actor, doc) if parent(doc, p) and reachable(actor, p);
				allow(actor, "read", doc) if reachable(actor, doc);
				deny(actor, "read", doc) if blocked(actor, doc);`,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkStmt, err := reachCompiler.Compile(verdict.Query{
			Name:  "authorize",
			Terms: []verdict.Term{verdict.Identity("User", "alice"), verdict.String("read"), verdict.Identity("Document", "d1")},
		}, verdict.CompileCheck)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(checkStmt.SQL, "verdict_walk") {
			t.Fatalf("expected reverse walk, got:\n%s", checkStmt.SQL)
		}

		// A correlated lookup walks up from the outer document.
		existsCompiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{
			Authorization: true,
			Program: `@database("postgres")
				@table("grants", actor: "varchar", resource: "varchar")
				declare grant(actor: User, resource: Document);
				@table("edges", child: "varchar", parent: "varchar")
				declare parent(child: Document, parent: Document);
				reachable(actor, doc) if grant(actor, doc);
				reachable(actor, doc) if parent(doc, p) and reachable(actor, p);
				allow(actor, "read", doc) if reachable(actor, doc);`,
		})
		if err != nil {
			t.Fatal(err)
		}
		col, err := verdict.Column("d.id", "Document")
		if err != nil {
			t.Fatal(err)
		}
		existsFrag, err := existsCompiler.SQL().IsAuthorized(verdict.Identity("User", "alice"), "read", col, verdict.SQLOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(existsFrag.SQL, "CROSS JOIN LATERAL") {
			t.Fatalf("expected lateral edge lookup, got:\n%s", existsFrag.SQL)
		}
	})
}

func TestWhereSQL(t *testing.T) {
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Program: `
		@database("postgres")
		@table("grants", id: "text")
		@where(deleted_at == null and (role != $excluded or role == null) or active == true and rank != -1)
		declare grant(id: string);
		const $excluded = "org:client";
	`})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := compiler.Compile(verdict.Query{Name: "grant", Terms: []verdict.Term{verdict.String("a")}}, verdict.CompileCheck)
	if err != nil {
		t.Fatal(err)
	}
	want := `(grants_row."deleted_at" IS NULL AND (grants_row."role" != 'org:client' OR grants_row."role" IS NULL) OR grants_row."active" = TRUE AND grants_row."rank" != -1)`
	if !strings.Contains(stmt.SQL, want) {
		t.Fatalf("expected grouped filter %s in SQL:\n%s", want, stmt.SQL)
	}
}

func TestWhereRuntimeErrors(t *testing.T) {
	for _, test := range []struct{ declaration, code string }{
		{`declare $role: string;`, "unsupported-where-runtime"},
		{"", "undeclared-runtime-variable"},
	} {
		t.Run(test.code, func(t *testing.T) {
			_, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Program: `
				@database("postgres")
				@table("grants", id: "text") @where(role == $role) declare grant(id: string);
			` + test.declaration})
			var engineErr *verdict.EngineError
			if !errors.As(err, &engineErr) || engineErr.Code != test.code {
				t.Fatalf("expected %s, got %v", test.code, err)
			}
		})
	}
}

func TestExistsBoundsSharedDefinitionExpansion(t *testing.T) {
	column, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	const program = `@database("postgres")
		@table("documents", id: "uuid") declare visible(d: Document);
		two(d) if visible(d) and visible(d);
		four(d) if two(d) and two(d);
		eight(d) if four(d) and four(d);
		sixteen(d) if eight(d) and eight(d);
		thirty_two(d) if sixteen(d) and sixteen(d);
		sixty_four(d) if thirty_two(d) and thirty_two(d);
		allow(User:alice, "read", d) if sixty_four(d) and sixty_four(d);
		allow(User:alice, "edit", d) if sixty_four(d) and sixty_four(d) and visible(d);`
	compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Authorization: true, Program: program})
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"read", "edit"} {
		frag, err := compiler.SQL().IsAuthorized(verdict.Identity("User", "alice"), action, column, verdict.SQLOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if action == "read" {
			if strings.Contains(frag.SQL, "WITH ") || strings.Count(frag.SQL, `"documents"`) != 64 {
				t.Fatalf("expected inline shared definitions with redundant scans removed: %s", frag.SQL)
			}
		} else if !strings.HasPrefix(frag.SQL, "EXISTS (WITH ") || strings.Count(frag.SQL, `"documents"`) != 1 {
			t.Fatalf("expected shared CTEs: %s", frag.SQL)
		}
	}
}

func TestTraversalDirection(t *testing.T) {
	c, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Authorization: true, Program: `@database("postgres")
		@table("shares", actor:"uuid", folder:"uuid") declare share(user: User, folder: Folder);
		@table("folders", id:"uuid", parent:"uuid") @where(deleted_at == null) declare edge(child: Folder, parent: Folder);
		access(u,f) if share(u,f);
		access(u,f) if edge(f,p) and access(u,p);
		allow(u,"read",f) if access(u,f);`})
	if err != nil {
		t.Fatal(err)
	}
	column, err := verdict.Column("f.id", "Folder")
	if err != nil {
		t.Fatal(err)
	}
	actor := verdict.Identity("User", "alice")
	for _, direction := range []verdict.TraversalDirection{verdict.TraversalAuto, verdict.TraversalFromActor, verdict.TraversalFromResource, verdict.TraversalFromActor} {
		frag, err := c.SQL().IsAuthorized(actor, "read", column, verdict.SQLOptions{Traversal: direction, StartParameter: 7})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(frag.SQL, `"f"."id" IN (WITH RECURSIVE`) != (direction == verdict.TraversalFromActor) || strings.Count(frag.SQL, `"f"."id"`) != 1 || !strings.Contains(frag.SQL, "$7") {
			t.Fatalf("direction %q: %s", direction, frag.SQL)
		}
	}
	_, err = c.SQL().IsAuthorized(actor, "unknown", column, verdict.SQLOptions{Traversal: "sideways"})
	var classified *verdict.EngineError
	if !errors.As(err, &classified) || classified.Code != "invalid-argument" {
		t.Fatal(err)
	}
}

func TestSQLCompilerSymbolicParameters(t *testing.T) {
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Authorization: true, Program: `
		@database("postgres")
		declare $org: Organization;
		@table("grants", actor: "uuid", document: "uuid", org: "uuid")
		declare grant(User, Document, Organization);
		allow(user, "read", document) if grant(user, document, $org);
	`})
	if err != nil {
		t.Fatal(err)
	}
	param := func(typ, token string) verdict.SQLParameter {
		t.Helper()
		bind, err := verdict.Param(typ, token)
		if err != nil {
			t.Fatal(err)
		}
		return bind
	}
	actor := param("User", "sqlc.arg(actor_id)")
	runtime := map[string]string{"org": "sqlc.narg(org_id)"}
	opts := verdict.SQLOptions{RuntimeParameters: runtime, Correlated: true}
	for _, alias := range []string{"m", "g0", "root", "allowed_row"} {
		col, err := verdict.Column(alias+".id", "Document")
		if err != nil {
			t.Fatal(err)
		}
		got, err := compiler.SQL().IsAuthorized(actor, "read", col, opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{`"` + alias + `"."id"`, "sqlc.arg(actor_id)::uuid", "sqlc.narg(org_id)::uuid"} {
			if !strings.Contains(got.SQL, expected) {
				t.Errorf("%s missing %s: %s", alias, expected, got.SQL)
			}
		}
		if strings.Contains(got.SQL, "verdict_outer") || strings.Contains(got.SQL, " ~ ") {
			t.Errorf("expected native direct correlation: %s", got.SQL)
		}
		if len(got.Parameters) != 2 || got.Parameters[0] != nil || got.Parameters[1] != nil ||
			len(got.ParameterPlaceholders) != 2 || got.NextParameter != 1 {
			t.Errorf("symbolic bind metadata: %+v", got)
		}
	}
	list, err := compiler.SQL().AuthorizedIDs(actor, "read", verdict.Typed("Document"), opts)
	if err != nil || !strings.Contains(list.SQL, "sqlc.arg(actor_id)::uuid") {
		t.Fatalf("Enumerate: %+v, %v", list, err)
	}
	filter, err := compiler.SQL().Filter(actor, "read", param("Document", "sqlc.arg(ids)"), opts)
	if err != nil || !strings.Contains(filter.SQL, "sqlc.arg(ids)::uuid[]") {
		t.Fatalf("Filter: %+v, %v", filter, err)
	}

	q := verdict.Query{Name: "authorize", Terms: []verdict.Term{actor, param("string", ":action"), param("Document", "$8")}}
	stmt, err := compiler.Compile(q, verdict.CompileCheck, verdict.WithSQLRuntimeParameters(map[string]string{"org": "@org"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, bind := range []string{"sqlc.arg(actor_id)::uuid", ":action::text", "$8::uuid", "@org::uuid"} {
		if !strings.Contains(stmt.SQL, bind) {
			t.Errorf("missing bind %s: %s", bind, stmt.SQL)
		}
	}
	if strings.Contains(stmt.SQL, "00000000-0000") {
		t.Fatal(stmt.SQL)
	}

	q.Terms = []verdict.Term{param("User", "sqlc.arg(actor_id)::uuid"), param("string", ":action::text"), param("Document", "$8::uuid")}
	explicit, err := compiler.Compile(q, verdict.CompileCheck, verdict.WithSQLRuntimeParameters(map[string]string{"org": "@org::uuid"}))
	if err != nil || explicit.SQL != stmt.SQL {
		t.Fatalf("Compile with explicit scalar casts: %s, %v; want %s", explicit.SQL, err, stmt.SQL)
	}
	explicitFilter, err := compiler.SQL().Filter(actor, "read", param("Document", "sqlc.arg(ids)::uuid[]"), opts)
	if err != nil || explicitFilter.SQL != filter.SQL {
		t.Fatalf("Filter with explicit array cast: %s, %v; want %s", explicitFilter.SQL, err, filter.SQL)
	}
}

func TestSQLParameterRejectsNonPlaceholderTokens(t *testing.T) {
	for _, token := range []string{"", "$0", "$65536", "actor", "@actor.id", "sqlc.arg(actor, org)", "sqlc.arg(actor) ", "sqlc.arg('actor')", "sqlc.narg(actor)::uuid + 1"} {
		if _, err := verdict.Param("User", token); err == nil {
			t.Errorf("accepted %q", token)
		}
	}
}

func TestDirectCorrelatedOuterColumn(t *testing.T) {
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Authorization: true, Program: `
		@database("postgres")
		@table("grants", actor: "uuid", document: "uuid") declare grant(User, Document);
		allow(u, "read", d) if grant(u, d);
	`})
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"grants_row", "root", "allow_row"} {
		col, err := verdict.Column(alias+".id", "Document")
		if err != nil {
			t.Fatal(err)
		}
		fragment, err := compiler.SQL().IsAuthorized(verdict.Identity("User", "11111111-1111-1111-1111-111111111111"), "read", col,
			verdict.SQLOptions{Correlated: true, DirectOuterColumn: true})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(fragment.SQL, `"`+alias+`"."id"`) ||
			strings.Contains(fragment.SQL, " AS verdict_outer") ||
			strings.Contains(fragment.SQL, " AS "+alias+" ") ||
			alias == "grants_row" && !strings.Contains(fragment.SQL, " AS verdict_local_grants_row ") {
			t.Errorf("outer alias %s was not isolated: %s", alias, fragment.SQL)
		}
	}
}

func TestIsAuthorizedColumnArguments(t *testing.T) {
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{
		Authorization: true,
		Program: `
			@database("postgres")
			@table("grants", actor: "uuid", resource: "uuid") declare grant(User, Document);
			allow(u, "read", d) if grant(u, d);
		`,
	})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := verdict.Column("u.id", "User")
	if err != nil {
		t.Fatal(err)
	}
	resource, err := verdict.Column("d.id", "Document")
	if err != nil {
		t.Fatal(err)
	}
	unqualified, err := verdict.Column("id", "User")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                    string
		actor, action, resource verdict.EnumArg
	}{
		{"no column", verdict.Typed("User"), "read", verdict.Typed("Document")},
		{"action column", actor, actor, resource},
		{"unqualified column in pair", unqualified, "read", resource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := compiler.SQL().IsAuthorized(tc.actor, tc.action, tc.resource, verdict.SQLOptions{})
			var classified *verdict.EngineError
			if !errors.As(err, &classified) || classified.Code != "invalid-column" {
				t.Fatalf("expected invalid-column, got %v", err)
			}
		})
	}
}

func TestTimestamptzSQLUsesNativePredicatesAndEmptyProjection(t *testing.T) {
	for _, physical := range []string{"timestamptz:s", "timestamptz:ms"} {
		t.Run(physical, func(t *testing.T) {
			compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Authorization: true, Program: `
				@database("postgres")
				@table("events", stamp: "` + physical + `") declare event(stamp: int);
				declare $now: int;
				allow(User:alice, "read", stamp) if event(stamp) and stamp > $now;`})
			if err != nil {
				t.Fatal(err)
			}
			runtime := map[string]verdict.GroundTerm{"now": verdict.Int(0)}
			actor := verdict.Identity("User", "alice")
			statement, err := compiler.Compile(verdict.Query{Name: "authorize", Terms: []verdict.Term{
				actor, verdict.String("read"), verdict.Var("stamp"),
			}}, verdict.CompileBindings, verdict.WithRuntimeBindings(runtime))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(statement.SQL, " > CASE WHEN ") || !strings.Contains(statement.SQL, "to_timestamp(") ||
				strings.Contains(statement.SQL, "::timestamptz:") ||
				strings.Contains(statement.SQL, " / 1000.0") != (physical == "timestamptz:ms") {
				t.Fatalf("expected a native timestamp predicate for %s, got:\n%s", physical, statement.SQL)
			}
			column, err := verdict.Column("e.stamp", "int")
			if err != nil {
				t.Fatal(err)
			}
			for _, correlated := range []bool{false, true} {
				fragment, err := compiler.SQL().IsAuthorized(actor, "read", column, verdict.SQLOptions{RuntimeBindings: runtime, Correlated: correlated})
				if err != nil || !strings.Contains(fragment.SQL, "to_timestamp(") || strings.Contains(fragment.SQL, "::timestamptz:") {
					t.Fatalf("unexpected membership SQL: %+v, %v", fragment, err)
				}
			}
			empty, err := compiler.SQL().AuthorizedIDs(actor, "missing", verdict.Typed("int"), verdict.SQLOptions{RuntimeBindings: runtime})
			if err != nil || empty.SQL != `SELECT NULL::timestamptz AS "value" WHERE FALSE` || empty.PhysicalType != physical {
				t.Fatalf("unexpected empty fragment: %+v, %v", empty, err)
			}
		})
	}
}
