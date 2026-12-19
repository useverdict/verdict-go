package pgx_test

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"useverdict.dev/go/verdict"
	adapter "useverdict.dev/go/verdict/pgx"
	"useverdict.dev/go/verdict/postgres"
)

func TestTimestamptzComparisonsAndBindings(t *testing.T) {
	pool := testPool(t, `
		CREATE TABLE events (id text, stamp timestamptz, finish timestamptz);
		CREATE INDEX events_stamp ON events (stamp);
		INSERT INTO events VALUES
			('before', '1969-12-31 23:59:59.999999+00', '1970-01-01 00:00:00+00'),
			('epoch', '1970-01-01 00:00:00+00', '1970-01-01 00:00:00+00'),
			('half', '1970-01-01 00:00:00.5+00', '1970-01-01 00:00:00.4+00'),
			('exact', '1970-01-01 00:00:00.123+00', '1970-01-01 00:00:00.123+00'),
			('fraction', '1970-01-01 00:00:00.123456+00', '1970-01-01 00:00:00.123+00'),
			('future', '2200-01-01 00:00:00.999999+00', '2200-01-02 00:00:00+00');`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}

	for _, unit := range []struct {
		physical, afterID, exactID string
		now, future                int64
	}{
		{"timestamptz:s", "half", "epoch", 0, 7258118400},
		{"timestamptz:ms", "fraction", "exact", 123, 7258118400999},
	} {
		t.Run(unit.physical, func(t *testing.T) {
			program := fmt.Sprintf(`@database("postgres")
				@table("events", id: "text", stamp: %q, finish: %q) declare event(string, int, int);
				declare $now: int;
				gt(id) if event(id, stamp, end) and stamp > $now;
				ge(id) if event(id, stamp, end) and stamp >= $now;
				lt(id) if event(id, stamp, end) and stamp < $now;
				reversed(id) if event(id, stamp, end) and $now < stamp;
				le(id) if event(id, stamp, end) and stamp <= $now;
				eq(id) if event(id, stamp, end) and stamp == $now;
				ne(id) if event(id, stamp, end) and stamp != $now;
				ordered(id) if event(id, stamp, end) and stamp <= end;
				mixed(stamp) if event("before", stamp, end);
				mixed(12345);`, unit.physical, unit.physical)
			client, err := verdict.NewGeneralClient(verdict.Config{Backend: backend, Program: program})
			if err != nil {
				t.Fatal(err)
			}
			if err := client.VerifyTables(t.Context()); err != nil {
				t.Fatal(err)
			}
			check := func(rule, id string, now int64, want bool) {
				t.Helper()
				q := verdict.Query{Name: rule, Terms: []verdict.Term{verdict.String(id)}}
				got, err := client.Check(t.Context(), q, timestampRuntime(now))
				if err != nil || got != want {
					t.Errorf("%s(%q) with now=%d = %t, %v; want %t", rule, id, now, got, err, want)
				}
			}
			for _, tc := range []struct {
				rule                 string
				after, before, exact bool
			}{
				{"gt", true, false, false}, {"ge", true, false, true},
				{"lt", false, true, false}, {"le", false, true, true},
				{"eq", false, false, true}, {"ne", true, true, false},
			} {
				check(tc.rule, unit.afterID, unit.now, tc.after)
				check(tc.rule, "before", unit.now, tc.before)
				check(tc.rule, unit.exactID, unit.now, tc.exact)
			}
			check("reversed", unit.afterID, unit.now, true)
			check("reversed", unit.exactID, unit.now, false)
			check("gt", unit.afterID, math.MinInt64, true)
			check("gt", unit.afterID, math.MaxInt64, false)
			check("lt", unit.afterID, math.MaxInt64, true)
			check("eq", unit.afterID, math.MinInt64, false)
			check("eq", unit.afterID, math.MaxInt64, false)
			check("ne", unit.afterID, math.MaxInt64, true)
			check("ordered", "future", unit.now, true)
			check("ordered", "half", unit.now, false)

			result, err := client.Query(t.Context(), verdict.Query{Name: "event", Terms: []verdict.Term{
				verdict.Var("id"), verdict.Var("stamp"), verdict.Var("end"),
			}})
			if err != nil {
				t.Fatal(err)
			}
			got := make(map[verdict.GroundTerm]verdict.GroundTerm)
			for _, binding := range result.Bindings {
				got[binding["id"]] = binding["stamp"]
			}
			if got[verdict.String("before")] != verdict.Int(-1) ||
				got[verdict.String("future")] != verdict.Int(unit.future) ||
				got[verdict.String(unit.afterID)] != verdict.Int(unit.now) {
				t.Errorf("unexpected epoch bindings: %+v", got)
			}
			mixed, err := client.Query(t.Context(), verdict.Query{Name: "mixed", Terms: []verdict.Term{verdict.Var("stamp")}})
			if err != nil || len(mixed.Bindings) != 2 ||
				!slices.ContainsFunc(mixed.Bindings, func(binding map[string]verdict.GroundTerm) bool { return binding["stamp"] == verdict.Int(-1) }) {
				t.Errorf("timestamp and bigint union returned %+v, %v", mixed, err)
			}
			compiler, err := postgres.NewSQLCompiler(postgres.SQLCompilerConfig{Program: program, UseSearchPath: true})
			if err != nil {
				t.Fatal(err)
			}
			statement, err := compiler.Compile(verdict.Query{Name: "gt", Terms: []verdict.Term{verdict.Var("id")}},
				verdict.CompileBindings, timestampRuntime(unit.now))
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(t.Context())
			if _, err := tx.Exec(t.Context(), "SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off"); err != nil {
				t.Fatal(err)
			}
			rows, err := tx.Query(t.Context(), "EXPLAIN (COSTS OFF) "+statement.SQL, statement.Parameters...)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			explain := strings.Join(plan, "\n")
			if !strings.Contains(explain, "Index Scan using events_stamp") || !strings.Contains(explain, "Index Cond:") ||
				!strings.Contains(explain, "(stamp > ") {
				t.Errorf("expected timestamp range in the index condition:\n%s", explain)
			}
		})
	}
}

func TestTimestamptzAuthorizationAndSQLFragments(t *testing.T) {
	pool := testPool(t, `CREATE TABLE grants (stamp timestamptz);
		INSERT INTO grants VALUES ('1970-01-01 00:00:01+00'), ('1970-01-01 00:00:02+00');
		CREATE TABLE without_zone (stamp timestamp);
        CREATE TABLE narrow_int (stamp int4);
        CREATE TABLE wide_int (stamp int8);`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	const program = `@database("postgres")
		@table("grants", stamp: "timestamptz:s") declare grant(int);
		declare $now: int;
		allow(User:alice, "read", stamp) if grant(stamp) and stamp > $now;`
	client, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: program})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	actor, allowed, expired := verdict.Identity("User", "alice"), verdict.Int(2), verdict.Int(1)
	option := timestampRuntime(1)
	if got, err := client.Authorize(ctx, actor, "read", expired, option); got || err != nil {
		t.Errorf("expired grant returned %t, %v", got, err)
	}
	if err := client.Enforce(ctx, actor, "read", allowed, option); err != nil {
		t.Errorf("current grant could not be enforced: %v", err)
	}
	filtered, err := verdict.Filter(ctx, client, actor, "read", []verdict.GroundTerm{expired, allowed, verdict.Int(math.MaxInt64)},
		verdict.WithFilterOptions[verdict.GroundTerm](option))
	if err != nil || !slices.Equal(filtered, []verdict.GroundTerm{allowed}) {
		t.Errorf("Filter returned %v, %v", filtered, err)
	}
	enumerated, err := client.Enumerate(ctx, actor, "read", verdict.Typed("int"), option)
	if err != nil || !slices.Equal(enumerated.Values, []verdict.GroundTerm{allowed}) {
		t.Errorf("Enumerate returned %v, %v", enumerated, err)
	}

	opts := verdict.SQLOptions{RuntimeBindings: map[string]verdict.GroundTerm{"now": expired}}
	column, err := verdict.Column("g.stamp", "int")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := client.SQL().IsAuthorized(actor, "read", column, opts)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM grants g WHERE "+fragment.SQL, fragment.Parameters...).Scan(&count); err != nil || count != 1 {
		t.Errorf("SQL Exists matched %d rows, %v", count, err)
	}
	fragment, err = client.SQL().AuthorizedIDs(actor, "read", verdict.Typed("int"), opts)
	if err != nil {
		t.Fatal(err)
	}
	var instant time.Time
	if err := pool.QueryRow(ctx, fragment.SQL, fragment.Parameters...).Scan(&instant); err != nil || !instant.Equal(time.Unix(2, 0)) {
		t.Errorf("SQL Enumerate returned %v, %v", instant, err)
	}

	converter, err := verdict.NewAuthorizationClient(verdict.Config{Backend: backend, Program: program + `
		allow(User:alice, "project", 3) if grant(1);
		allow(User:alice, "project", 9223372036854775807) if grant(1);`})
	if err != nil {
		t.Fatal(err)
	}
	projected, err := converter.SQL().AuthorizedIDs(actor, "project", verdict.Typed("int"), opts)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, projected.SQL, projected.Parameters...)
	if err != nil {
		t.Fatal(err)
	}
	instants, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil || len(instants) != 1 || !instants[0].Equal(time.Unix(3, 0)) {
		t.Errorf("SQL Enumerate conversion returned %v, %v", instants, err)
	}

	for _, tc := range []struct{ table, typ string }{
		{"without_zone", "timestamp"}, {"narrow_int", "int4"}, {"wide_int", "int8"},
	} {
		wrong, err := verdict.NewGeneralClient(verdict.Config{Backend: backend, Program: fmt.Sprintf(`@database("postgres")
    @table(%q, stamp: "timestamptz:ms") declare grant(int);`, tc.table)})
		if err != nil {
			t.Fatal(err)
		}
		var mismatch *verdict.TableVerificationError
		if err := wrong.VerifyTables(ctx); !errors.As(err, &mismatch) || len(mismatch.Issues) != 1 ||
			mismatch.Issues[0].Kind != "type-mismatch" || mismatch.Issues[0].Expected != "timestamptz" || mismatch.Issues[0].Actual != tc.typ {
			t.Fatalf("expected %s catalog mismatch, got %v", tc.typ, err)
		}
	}
}

func timestampRuntime(now int64) verdict.CallOption {
	return verdict.WithRuntimeBindings(map[string]verdict.GroundTerm{"now": verdict.Int(now)})
}

func TestTimestamptzMappedJoins(t *testing.T) {
	pool := testPool(t, `CREATE TABLE stamps (seconds timestamptz, millis timestamptz, epoch bigint);
		INSERT INTO stamps VALUES ('1970-01-01 00:00:01+00', '1970-01-01 00:00:00.001999+00', 1);`)
	backend, err := adapter.NewBackend(adapter.Config{Pool: pool, UseSearchPath: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := verdict.NewGeneralClient(verdict.Config{Backend: backend, Program: `@database("postgres")
		@table("stamps", seconds: "timestamptz:s") declare seconds(int);
		@table("stamps", millis: "timestamptz:ms") declare millis(int);
		@table("stamps", epoch: "bigint") declare epoch(int);
		matches(value) if seconds(value) and millis(value) and epoch(value);
		ordered(value) if seconds(value) and millis(other) and value <= other;
		distinct_instants(value) if millis(value) and epoch(value);`})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rule string
		want bool
	}{
		{"matches", true}, {"ordered", true}, {"distinct_instants", false},
	} {
		result, err := client.Query(t.Context(), verdict.Query{Name: tc.rule, Terms: []verdict.Term{verdict.Var("value")}})
		if err != nil || (len(result.Bindings) == 1) != tc.want ||
			(tc.want && result.Bindings[0]["value"] != verdict.Int(1)) {
			t.Errorf("%s returned %+v, %v", tc.rule, result, err)
		}
	}
	for _, value := range []int64{1, math.MaxInt64} {
		ok, err := client.Check(t.Context(), verdict.Query{Name: "distinct_instants", Terms: []verdict.Term{verdict.Int(value)}})
		if err != nil || ok {
			t.Errorf("parameter join at %d returned %t, %v", value, ok, err)
		}
	}
}
