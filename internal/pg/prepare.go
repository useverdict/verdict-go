package pg

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"useverdict.dev/go/verdict/internal/sqlite"
	"useverdict.dev/go/verdict/internal/sqlplan"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

// Compiler owns reusable statement templates for one immutable plan.
type Compiler struct {
	sqlite                     bool
	plan                       *engine.Plan
	contextUUIDTags            map[string]bool
	templates                  *engine.Cache[template]
	maxParameters, maxSQLBytes int
}

type template struct {
	statement Statement
	slots     []slot
}

type slot struct {
	origin   string
	index    int
	position int
	arity    int
	encoding string
	filter   string
	key      string
	static   any
	uuid     bool
}

// NewCompiler assembles PostgreSQL preparation with program-scoped cache limits.
func NewCompiler(plan *engine.Plan, entries, bytes, maxParameters, maxSQLBytes int) *Compiler {
	return &Compiler{plan: plan, contextUUIDTags: programUUIDTags(plan), templates: engine.NewCache[template](entries, bytes), maxParameters: maxParameters, maxSQLBytes: maxSQLBytes}
}

func NewSQLiteCompiler(plan *engine.Plan, entries, bytes, maxParameters, maxSQLBytes int) *Compiler {
	c := NewCompiler(plan, entries, bytes, maxParameters, maxSQLBytes)
	c.sqlite = true
	c.contextUUIDTags = nil
	return c
}

// Prepare reuses SQL templates without retaining request values.
func (c *Compiler) Prepare(request Request) (Statement, error) {
	for _, candidate := range request.Candidates {
		if err := candidate.Validate(); err != nil {
			return Statement{}, engine.Invalid("invalid-term", "%v", err)
		}
	}
	key := shape(request)
	invariantKey, err := c.plan.InvariantShape(request.Context, request.ContextModes, request.TemplateOnly, request.AuditID)
	if err != nil {
		return Statement{}, err
	}
	key += invariantKey
	if request.AuditID != "" {
		key += fmt.Sprintf("/audit:%q", request.AuditID)
	}
	request.ContextUUIDTags, request.FilterContextUUIDTags = c.contextUUIDShape(request)
	for _, tag := range slices.Sorted(maps.Keys(request.ContextUUIDTags)) {
		key += fmt.Sprintf("/context-uuid:%q", tag)
	}
	{
		action, hasAction := c.plan.BoundAction(request.Query)
		hasAction = hasAction && !slices.Contains(request.Parameterized, 1)
		for i, term := range request.Query.Terms {
			if value, ground := term.(values.GroundTerm); ground && !slices.Contains(request.Parameterized, i) && !(hasAction && i == 1) && c.plan.HasLiteral(value) {
				key += fmt.Sprintf("/literal:%d:%q", i, value.Text())
			}
		}
		if hasAction {
			key += c.plan.ActionClass(action)
		}
	}
	if cached, ok := c.templates.Get(key); ok {
		statement, err := cached.bind(request)
		if err == nil && c.sqlite {
			err = sqlite.EncodeParameters(&statement)
		}
		return statement, err
	}
	plan, err := c.plan.SpecializeInvariants(request.Context, request.ContextModes, request.TemplateOnly, request.AuditID, request.Query.Name == "authorize")
	if err != nil {
		return Statement{}, err
	}
	statement, err := renderDialect(plan, request, c.maxParameters, c.maxSQLBytes, c.sqlite)
	if err != nil {
		return Statement{}, err
	}
	statement.Optimizations = append(slices.Clone(plan.Optimizations), statement.Optimizations...)
	cached := template{
		statement: statement,
		slots:     make([]slot, len(statement.Origins)),
	}
	cached.statement.Parameters = nil
	cached.statement.Optimizations = slices.Clone(statement.Optimizations)
	for i, origin := range statement.Origins {
		cached.slots[i] = parameterSlot(origin, statement.Parameters[i])
		cached.slots[i].uuid = slices.Contains(statement.UUIDParameters, i)
	}
	c.templates.Put(key, cached, len(statement.SQL)+len(cached.slots)*64)
	return statement, nil
}

// VerifyFragment checks the caller's highest bind index and final SQL length.
func (c *Compiler) VerifyFragment(sql string, start, parameters int) error {
	if parameters != 0 && start+parameters-1 > c.maxParameters {
		if c.sqlite {
			return engine.Invalid("parameter-limit-exceeded", "SQL fragment exceeds SQLite bind index %d", c.maxParameters)
		}
		return engine.Invalid("parameter-limit-exceeded", "SQL fragment exceeds PostgreSQL bind index %d", c.maxParameters)
	}
	if len(sql) > c.maxSQLBytes {
		return engine.Invalid("sql-length-limit-exceeded", "SQL fragment exceeds %d bytes", c.maxSQLBytes)
	}
	return nil
}

func (t template) bind(request Request) (Statement, error) {
	result := t.statement
	result.Optimizations = slices.Clone(result.Optimizations)
	result.Parameters = make([]any, len(t.slots))
	var contextRows map[sqlplan.ContextInput][]values.Fact
	for i, slot := range t.slots {
		var term values.GroundTerm
		switch slot.origin {
		case "query-tag":
			result.Parameters[i] = request.Query.Terms[slot.index].(values.GroundTerm).Tag()
			continue
		case "query":
			term = request.Query.Terms[slot.index].(values.GroundTerm)
		case "context-array":
			input := sqlplan.ContextInput{Relation: engine.Relation{Name: slot.key, Arity: slot.arity}, Filter: slot.filter}
			rows, found := contextRows[input]
			if !found {
				if contextRows == nil {
					contextRows = make(map[sqlplan.ContextInput][]values.Fact)
				}
				rows = input.Rows(request.Context)
				contextRows[input] = rows
			}
			result.Parameters[i] = sqlplan.ContextColumn(rows, slot.position, slot.encoding)
			continue
		case "candidate-array":
			result.Parameters[i] = sqlplan.CandidateColumn(request.Candidates, slot.key == "tag", result.UUIDCandidates)
			continue
		case "runtime":
			term = request.Runtime[slot.key]
		default:
			result.Parameters[i] = slot.static
			continue
		}
		if err := term.Validate(); err != nil {
			return Statement{}, engine.Invalid("invalid-term", "%v", err)
		}
		result.Parameters[i] = term.Text()
		if slot.uuid {
			result.Parameters[i] = db.UUIDParameter(term.Text())
		}
	}
	return result, nil
}

func parameterSlot(origin string, value any) slot {
	kind, arg, _ := strings.Cut(origin, ":")
	switch kind {
	case "query", "query-tag":
		index, _ := strconv.Atoi(arg)
		return slot{origin: kind, index: index}
	case "context-array":
		parts := strings.SplitN(arg, ":", 4)
		arity, _ := strconv.Atoi(parts[1])
		position, _ := strconv.Atoi(parts[2])
		encoding, filter, _ := strings.Cut(parts[3], "/")
		return slot{origin: kind, key: parts[0], arity: arity, position: position, encoding: encoding, filter: filter}
	case "runtime", "candidate-array":
		return slot{origin: kind, key: arg}
	default:
		return slot{origin: kind, static: value}
	}
}

func shape(request Request) string {
	var key strings.Builder
	fmt.Fprintf(&key, "%d/%t/%d/%d/%t/%t/%q", request.Mode, request.Distinct, request.Limit, request.Start, request.Fragment, request.DefensiveCollation, request.Query.Name)
	if request.Outer != nil {
		fmt.Fprintf(&key, "/outer:%q:%t:%t:%q:%d:%q:%q", request.Traversal, request.Correlated, request.Outer.Direct, request.Outer.Reference, request.Outer.Position, request.Outer.Tag, request.Outer.Physical)
	}
	if request.Outer != nil && request.Outer.RootTable != nil {
		root := request.Outer.RootTable
		fmt.Fprintf(&key, "/root-table:%q:%q:%q:%q:%t", root.Schema, root.Table, root.PrimaryKey, root.Qualifier, root.Qualified)
	}
	if actor := request.OuterActor; actor != nil {
		fmt.Fprintf(&key, "/outer-actor:%q:%q:%q", actor.Reference, actor.Tag, actor.Physical)
	}
	fmt.Fprintf(&key, "/poly:%v/%t/%d/%t", request.PolymorphicInputs, request.NativeArrayBinds, request.ContextIDs, request.NativeBindings)
	if projection := request.Projection; projection != nil {
		fmt.Fprintf(&key, "/projection:%d:%q:%q", projection.Position, projection.Tag, projection.Physical)
	}
	for i, term := range request.Query.Terms {
		if slices.Contains(request.Parameterized, i) {
			key.WriteString("/parameter")
		}
		switch term := term.(type) {
		case values.GroundTerm:
			fmt.Fprintf(&key, "/g%q", term.Tag())
			if slices.Contains(request.PolicyLiterals, i) {
				fmt.Fprintf(&key, "/fixed:%q", term.Text())
			}
		case values.Variable:
			fmt.Fprintf(&key, "/v%q:%q", term.Name, term.Type)
		case values.Runtime:
			fmt.Fprintf(&key, "/r%q", term)
		default:
			key.WriteString("/invalid")
		}
	}
	if request.Mode == Proof && len(request.Context) != 0 {
		key.WriteString("/request-context")
	}
	if len(request.Candidates) > 0 {
		tag := sqlplan.CandidateTag(request.Candidates)
		fmt.Fprintf(&key, "/c%q", tag)
		if tag == "integer" {
			key.WriteString(sqlplan.IntegerCandidateType(request.Candidates))
		}
	}
	// The SQL embeds each runtime term's type but binds its value at execution.
	for _, name := range slices.Sorted(maps.Keys(request.Runtime)) {
		fmt.Fprintf(&key, "/b%q:%q", name, request.Runtime[name].Tag())
	}
	return key.String()
}
