package codegen

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type printer struct{ strings.Builder }

func (p *printer) line(format string, args ...any) {
	fmt.Fprintf(&p.Builder, format, args...)
	p.WriteByte('\n')
}

var quote = strconv.Quote

type method struct {
	Name, Extra, Options, Result, Zero, Args string
}

var methods = map[string]method{
	"authorize":          {"Authorize", ", id %s", "CallOption", "(bool, error)", "false, ", ", id"},
	"enforce":            {"Enforce", ", id %s", "EnforceOption", "error", "", ", id"},
	"enumerate":          {"Enumerate", "", "EnumerateOption", "([]%s, bool, error)", "nil, false, ", ""},
	"filter":             {"FilterIDs", ", ids []%s", "CallOption", "([]%s, error)", "nil, ", ", ids"},
	"sql.is_authorized":  {"IsAuthorizedSQL", ", col string, startParam int", "CallOption", "(%sSQLFragment, error)", "%sSQLFragment{}, ", ", col, startParam"},
	"sql.authorized_ids": {"AuthorizedIDsSQL", ", startParam int", "CallOption", "(%sSQLFragment, error)", "%sSQLFragment{}, ", ", startParam"},
}

func sqlOperation(op string) bool {
	return op == "sql.is_authorized" || op == "sql.authorized_ids"
}

func (r resource) hasSQL() bool {
	return slices.ContainsFunc(r.Operations, sqlOperation)
}

func (m *model) signature(r resource, op, pkg string) string {
	spec := methods[op]
	id := m.goType(r.Tag, pkg)
	extra, result := spec.Extra, spec.Result
	if strings.Contains(extra, "%s") {
		extra = fmt.Sprintf(extra, id)
	}
	if strings.Contains(result, "%s") {
		typ := id
		if strings.HasPrefix(op, "sql.") {
			typ = pkg
		}
		result = fmt.Sprintf(result, typ)
	}
	ctx := "ctx context.Context, "
	if strings.HasPrefix(op, "sql.") {
		ctx = ""
	}
	return fmt.Sprintf("%s(%sactor %s, action %s%sAction%s, opts ...%s%s) %s",
		spec.Name, ctx, m.actorType(r, pkg), pkg, r.Name, extra, pkg, spec.Options, result)
}

func (m *model) actorType(r resource, pkg string) string {
	if len(r.Actors) == 1 {
		return m.goType(r.Actors[0], pkg)
	}
	return pkg + r.Name + "Actor"
}

func (m *model) querySignature(q customQuery, pkg string) string {
	params := []string{"ctx context.Context"}
	for _, input := range q.Inputs {
		params = append(params, "input"+input.Name+" "+m.goType(input.Tag, pkg))
	}
	params = append(params, "opts ..."+pkg+"CallOption")
	return fmt.Sprintf("%s(%s) (%s, error)", q.Name, strings.Join(params, ", "), m.queryResult(q, pkg))
}

func (m *model) queryResult(q customQuery, pkg string) string {
	if q.Check {
		return "bool"
	}
	if len(q.Outputs) == 1 {
		return "[]" + m.goType(q.Outputs[0].Tag, pkg)
	}
	return "[]" + pkg + q.Name + "Row"
}

func (m *model) tags() []string {
	set := make(map[string]bool)
	for _, b := range m.Bindings {
		set[b.Tag] = true
	}
	for _, ctx := range m.Context {
		for _, term := range ctx.Terms {
			set[term.Tag] = true
		}
	}
	for _, r := range m.Resources {
		set[r.Tag] = true
		for _, a := range r.Actors {
			set[a] = true
		}
	}
	for _, q := range m.Queries {
		for _, p := range q.Inputs {
			if p.Tag == entityUnion {
				for _, tag := range p.Entities {
					set[tag] = true
				}
			} else {
				set[p.Tag] = true
			}
		}
		for _, p := range q.Outputs {
			if p.Tag == entityUnion {
				for _, tag := range p.Entities {
					set[tag] = true
				}
			} else {
				set[p.Tag] = true
			}
		}
	}
	return sortedKeys(set)
}

func (m *model) base(tag string) string {
	switch m.physical(tag) {
	case "bigint":
		return "int64"
	case "boolean":
		return "bool"
	case "uuid":
		switch m.Config.UUIDType {
		case "google/uuid":
			return "uuid.UUID"
		case "pgtype":
			return "pgtype.UUID"
		}
	}
	return "string"
}

func (m *model) goType(tag, pkg string) string {
	if tag == entityUnion {
		return pkg + "EntityRef"
	}
	if m.Config.IDTypes == "newtype" && strings.HasPrefix(tag, "identity:") {
		return pkg + goName(entity(tag)) + "ID"
	}
	return m.base(tag)
}

func codec(tag string) string {
	if strings.HasPrefix(tag, "identity:") {
		return "Identity" + goName(entity(tag))
	}
	return "Scalar" + goName(tag)
}

func (m *model) polymorphicEntities() []string {
	set := make(map[string]bool)
	for _, r := range m.Resources {
		if len(r.Actors) > 1 {
			for _, actor := range r.Actors {
				set[actor] = true
			}
		}
	}
	for _, q := range m.Queries {
		for _, field := range append(slices.Clone(q.Inputs), q.Outputs...) {
			for _, tag := range field.Entities {
				set[tag] = true
			}
		}
	}
	return sortedKeys(set)
}

func (m *model) validateNames() error {
	names := []string{"New", "DBTX", "Tx", "Root", "Client", "NewSQL", "SQLRoot", "SQLClient", "SQLFragment", "Bindings",
		"CallOption", "EnforceOption", "EnumerateOption", "Option", "WithLimit", "WithOverflowThrow",
		"WithOverflowTruncate", "WithChunkSize", "WithCorrelated", "WithDenied", "WithDenialError",
		"AuthorizationDeniedError", "PostgresBackendError", "EnumerationLimitExceededError",
		"QueryLimitExceededError", "TableVerificationError", "TableMismatchIssue", "DecisionID",
		"GuardResult", "DecisionGuard", "DecisionGuardFunc", "WithGuard", "DenyZeroIDs"}
	if m.Config.Driver != "none" {
		names = append(names, "DecisionOperation", "DecisionOutcome", "DecisionStart", "DecisionEvent",
			"DecisionHook", "DecisionObserver", "OpAuthorize", "OpEnforce", "OpFilter", "OpEnumerate",
			"OutcomeAllowed", "OutcomeDenied", "OutcomeError", "WithHook", "WithObserver")
		if m.Config.EmitTestFake {
			names = append(names, "DecisionCallMetadata", "ValidateDecisionCall")
		}
	}
	if m.Config.Driver == "stdsql" {
		names = append(names, "NewConn", "NewTx", "NewDBTX")
	}
	if err := unique(parameterNames(m.Bindings), "binding field"); err != nil {
		return err
	}
	for _, tag := range m.tags() {
		names = append(names, "encode"+codec(tag), "decode"+codec(tag))
		if m.goType(tag, "") != m.base(tag) {
			names = append(names, m.goType(tag, ""))
		}
	}
	for _, actor := range m.polymorphicEntities() {
		names = append(names, goName(entity(actor)))
	}
	for _, option := range m.Context {
		names = append(names, "With"+option.Name)
		if len(option.Terms) > 1 {
			names = append(names, option.Name+"ContextRow")
		}
	}
	for _, r := range m.Resources {
		names = append(names, r.Name+"Action")
		if m.Config.Driver != "none" {
			names = append(names, r.Name+"Client")
		}
		if r.hasSQL() {
			names = append(names, r.Name+"SQLClient")
		}
		for _, action := range r.Actions {
			names = append(names, r.Name+goName(action))
		}
		if len(r.Actors) > 1 {
			names = append(names, r.Name+"Actor")
		}
		if slices.Contains(r.Operations, "filter") {
			names = append(names, r.Name+"Filterer", "Filter"+r.Name+"s")
		}
	}
	if m.hasPolymorphicQueries() {
		names = append(names, "EntityRef")
	}
	for _, q := range m.Queries {
		if len(q.Outputs) > 1 {
			names = append(names, q.Name+"Row")
		}
	}
	return unique(names, "package declaration")
}

func emitClient(m *model, sqlFiles []sqlFile) string {
	var p printer
	p.line("package %s", m.Config.Package)
	p.line("import (")
	if m.Config.Driver != "none" {
		p.line(`"context"`)
	}
	if len(sqlFiles) != 0 {
		p.line(`_ "embed"`)
	}
	p.line(`"fmt"`)
	p.line(`"useverdict.dev/go/verdict/aot"`)
	p.line(`verdicttypes "useverdict.dev/go/verdict/types"`)
	driver := driverConfig[m.Config.Driver]
	p.line("%s", driver.imports)
	tags := m.tags()
	if slices.ContainsFunc(tags, func(tag string) bool { return tag == "integer" || tag == "boolean" }) {
		p.line(`"strconv"`)
	}
	if slices.ContainsFunc(tags, func(tag string) bool { return m.base(tag) == "string" }) {
		p.line(`"strings"`)
		p.line(`"unicode/utf8"`)
	}
	emitUUIDImports(&p, m, tags)
	p.line(")")
	if m.Config.Driver != "none" {
		p.line("type DBTX = %s", driver.db)
		p.line("type Tx = %s", driver.tx)
	}
	p.line(`// DecisionID holds the typed ID supplied to or returned by an authorization operation.
type DecisionID = verdicttypes.DecisionID

// GuardResult can deny a call or exclude FilterIDs candidates.
type GuardResult = verdicttypes.GuardResult

// DecisionGuard can restrict an authorization operation before policy evaluation.
type DecisionGuard = verdicttypes.DecisionGuard

// DecisionGuardFunc adapts a function that can deny an entire call.
type DecisionGuardFunc = verdicttypes.DecisionGuardFunc

// WithGuard adds a guard to a client's authorization operations.
func WithGuard(guard DecisionGuard) aot.Option { return aot.WithGuard(guard) }

// DenyZeroIDs rejects absent IDs, empty strings, and zero or invalid UUIDs.
// FilterIDs excludes matching candidates individually.
func DenyZeroIDs() DecisionGuard { return verdicttypes.DenyZeroIDs() }
type SQLFragment = verdicttypes.SQLFragment
type AuthorizationDeniedError = verdicttypes.AuthorizationDeniedError
type PostgresBackendError = verdicttypes.PostgresBackendError
type EnumerationLimitExceededError = verdicttypes.EnumerationLimitExceededError
type QueryLimitExceededError = verdicttypes.QueryLimitExceededError
type TableVerificationError = verdicttypes.TableVerificationError
type TableMismatchIssue = verdicttypes.TableMismatchIssue`)
	emitInterfaces(&p, m, driver)
	emitOptions(&p, m)
	for _, tag := range tags {
		emitCodec(&p, m, tag)
	}
	emitTables(&p, m, sqlFiles)
	emitEntityRefs(&p, m)
	for _, r := range m.Resources {
		emitResource(&p, m, r)
	}
	if slices.ContainsFunc(m.Queries, func(q customQuery) bool {
		return slices.ContainsFunc(q.Outputs, func(field parameter) bool { return field.Tag == "boolean" })
	}) {
		p.line(`// pgx requires a bool destination for binary PostgreSQL booleans.
type booleanRows struct {
	aot.Rows
	positions []int
}

func (r booleanRows) Scan(dest ...any) error {
	values := make([]bool, len(r.positions))
	text := make([]*string, len(r.positions))
	for i, pos := range r.positions {
		text[i] = dest[pos].(*string)
		dest[pos] = &values[i]
	}
	if err := r.Rows.Scan(dest...); err != nil { return err }
	for i, value := range values {
		*text[i] = strconv.FormatBool(value)
	}
	return nil
}`)
	}
	for _, q := range m.Queries {
		emitQuery(&p, m, q)
	}
	return p.String()
}

func emitUUIDImports(p *printer, m *model, tags []string) {
	needs := func(typ string) bool {
		return slices.ContainsFunc(tags, func(tag string) bool {
			return m.base(tag) == typ
		})
	}
	if needs("uuid.UUID") {
		p.line(`"github.com/google/uuid"`)
	}
	if needs("pgtype.UUID") {
		p.line(`"github.com/jackc/pgx/v5/pgtype"`)
	}
}

type driver struct{ imports, db, tx, wrapDB, wrapTx string }

var driverConfig = map[string]driver{
	"adapter": {db: "aot.Adapter", tx: "aot.Adapter", wrapDB: "db", wrapTx: "tx"},
	"pgx/v5": {`"github.com/jackc/pgx/v5"
	aotpgx "useverdict.dev/go/verdict/aot/pgx"`, "aotpgx.DBTX", "pgx.Tx", "aotpgx.Wrap(db)", "aotpgx.Wrap(tx)"},
	"stdsql": {`"database/sql"
	aotstdsql "useverdict.dev/go/verdict/aot/stdsql"`, "aotstdsql.DBTX", "aotstdsql.DBTX", "aotstdsql.NewDB(db)", "aotstdsql.NewTx(tx)"},
}

func emitInterfaces(p *printer, m *model, d driver) {
	p.line("type Bindings struct {")
	for _, b := range m.Bindings {
		p.line("%s %s", b.Name, m.goType(b.Tag, ""))
	}
	p.line("}")
	if slices.ContainsFunc(m.Resources, resource.hasSQL) {
		emitSQLInterfaces(p, m)
	}
	if m.Config.Driver == "none" {
		return
	}
	root := "Client"
	if len(m.Bindings) > 0 {
		root = "Root"
		p.line(`type Root interface {
			Bind(Bindings) Client
			VerifyTables(context.Context) error
		}
		func (c client) Bind(bindings Bindings) Client {
			c.bindings = bindings
			return c
		}`)
	}
	p.line("type Client interface {")
	if m.Config.Driver == "stdsql" {
		p.line(`// WithTx returns a client using an open transaction even if the handle
		// exposes BeginTx. It must route queries and savepoints to that transaction.`)
	}
	p.line(`WithTx(Tx) Client
		// WithOptions returns a client with additional options.
		WithOptions(...Option) Client
		VerifyTables(context.Context) error`)
	for _, r := range m.Resources {
		p.line("%s() %sClient", r.Name, r.Name)
	}
	for _, q := range m.Queries {
		p.line("%s", m.querySignature(q, ""))
	}
	p.line("}")
	p.line(`type DecisionOperation = verdicttypes.DecisionOperation
	type DecisionOutcome = verdicttypes.DecisionOutcome
	type DecisionStart = verdicttypes.DecisionStart
	type DecisionEvent = verdicttypes.DecisionEvent
	type DecisionHook = verdicttypes.DecisionHook
	type DecisionObserver = verdicttypes.DecisionObserver

	const (
		OpAuthorize = verdicttypes.OpAuthorize
		OpEnforce = verdicttypes.OpEnforce
		OpFilter = verdicttypes.OpFilter
		OpEnumerate = verdicttypes.OpEnumerate
		OutcomeAllowed = verdicttypes.OutcomeAllowed
		OutcomeDenied = verdicttypes.OutcomeDenied
		OutcomeError = verdicttypes.OutcomeError
	)

	type client struct {
		db aot.Adapter
		bindings Bindings
		opts aot.ClientOptions
		boundTx bool
		txErr error
	}

	type Option = aot.Option

	// WithDenialError sets the default error returned by Enforce on denial.
	func WithDenialError(err error) Option { return aot.WithDenialError(err) }

	// WithHook adds a decision hook to the client.
	func WithHook(hook DecisionHook) Option { return aot.WithHook(hook) }

	// WithObserver adds a callback for completed authorization operations.
	func WithObserver(observer DecisionObserver) Option { return aot.WithObserver(observer) }

	func (c client) WithOptions(options ...Option) Client {
		c.opts = aot.ApplyOptions(c.opts, options...)
		return c
	}`)
	constructor := func(name, arg, adapter, bound string) {
		p.line(`func %s(%s, options ...Option) %s {
			wrapped := %s
			c := client{db: wrapped, %s}
			c.opts = aot.ApplyOptions(c.opts, options...)
			return c
		}`, name, arg, root, adapter, bound)
	}
	if m.Config.Driver == "stdsql" {
		constructor("New", "db *sql.DB", d.wrapDB, "boundTx: false")
		constructor("NewConn", "conn *sql.Conn", "aotstdsql.NewConn(conn)", "boundTx: false")
		p.line(`// NewTx creates a client using an open transaction even if the handle
		// exposes BeginTx. It must route queries and savepoints to that transaction.`)
		constructor("NewTx", "tx Tx", d.wrapTx, "boundTx: true")
		p.line(`// NewDBTX creates a client for a caller-owned pool, connection, or transaction.
		// Pool and connection wrappers must expose
		// BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error) to open read snapshots.
		// Without BeginTx, the handle must route queries and savepoints to an open transaction.`)
		constructor("NewDBTX", "db DBTX", "aotstdsql.NewDBTX(db)", "boundTx: aot.IsTransaction(wrapped)")
	} else {
		constructor("New", "db DBTX", d.wrapDB, "boundTx: aot.IsTransaction(wrapped)")
	}
	p.line(`func (c client) WithTx(tx Tx) Client {
		if c.txErr != nil { return c }
		if c.boundTx || aot.IsTransaction(c.db) {
			c.txErr = aot.TxRebindError()
			c.db = nil
			return c
		}
		c.db = %s
		c.boundTx = true
		return c
	}
	func (c client) VerifyTables(ctx context.Context) error {
		if c.txErr != nil { return c.txErr }
		return aot.VerifyTables(ctx, c.db, tables)
	}`, d.wrapTx)
}

func emitSQLInterfaces(p *printer, m *model) {
	root := "SQLClient"
	if len(m.Bindings) > 0 {
		root = "SQLRoot"
		p.line("type SQLRoot interface { Bind(Bindings) SQLClient }")
		p.line("func (c sqlClient) Bind(bindings Bindings) SQLClient { c.bindings = bindings; return c }")
	}
	p.line("// NewSQL creates a client that builds SQL fragments without a database connection.")
	p.line("func NewSQL() %s { return sqlClient{} }", root)
	p.line("type sqlClient struct { bindings Bindings }")
	p.line("type SQLClient interface {")
	for _, r := range m.Resources {
		if r.hasSQL() {
			p.line("%s() %sSQLClient", r.Name, r.Name)
		}
	}
	p.line("}")
}

func emitOptions(p *printer, m *model) {
	p.line(`type callOptions struct {
		limit, chunkSize int
		throw, truncate, correlated bool
		denial, err error`)
	if m.Config.Driver != "none" {
		p.line("hasContext bool")
	}
	for _, key := range sortedKeys(m.Context) {
		p.line("%s [][]string", m.Context[key].Name)
	}
	p.line("}")
	p.line(`type CallOption func(*callOptions)
	type EnumerateOption = CallOption
	type EnforceOption = CallOption

	func WithLimit(limit int) EnumerateOption {
		return func(c *callOptions) { c.limit = limit }
	}
	func WithOverflowThrow() EnumerateOption {
		return func(c *callOptions) { c.throw, c.truncate = true, false }
	}
	func WithOverflowTruncate() EnumerateOption {
		return func(c *callOptions) { c.throw, c.truncate = false, true }
	}
	// WithCorrelated makes IsAuthorizedSQL probe the policy for each outer row.
	// Use it when the outer query returns a small set of candidate rows.
	func WithCorrelated() CallOption {
		return func(c *callOptions) { c.correlated = true }
	}
	func WithChunkSize(size int) CallOption {
		return func(c *callOptions) { c.chunkSize = size }
	}
	func WithDenied(err error) EnforceOption {
		return func(c *callOptions) { c.denial = err }
	}
	func collectOptions(options []CallOption) callOptions {
		call := callOptions{chunkSize: 100,`)
	for _, key := range sortedKeys(m.Context) {
		ctx := m.Context[key]
		p.line("%s: make([][]string, %d),", ctx.Name, max(1, len(ctx.Terms)))
	}
	p.line("}")
	if m.Config.Driver != "none" {
		p.line("for _, option := range options { if option != nil { option(&call) } }")
	} else {
		p.line("for _, option := range options { option(&call) }")
	}
	p.line(`if (call.throw || call.truncate) && call.limit < 1 {
			call.err = fmt.Errorf("overflow requires a positive limit")
		}
		call.limit = max(0, call.limit)
		return call
	}`)
	if m.Config.Driver != "none" {
		p.line(`func (call *callOptions) validateFilter() {
			if call.err == nil && call.chunkSize <= 0 {
				call.err = fmt.Errorf("filter chunk size must be positive")
			}
		}`)
	}
	if m.Config.Driver != "none" && m.Config.EmitTestFake {
		p.line(`// ValidateDecisionCall checks options and returns decision metadata for a test client.
		func ValidateDecisionCall(operation DecisionOperation, options ...CallOption) (hasContext bool, denial, err error) {
			call := collectOptions(options)
			if operation == OpFilter { call.validateFilter() }
			return call.hasContext, call.denial, call.err
		}

		// DecisionCallMetadata returns whether the call supplies context facts and its denial error override.
		// Use it when implementing a test client.
		func DecisionCallMetadata(options ...CallOption) (hasContext bool, denial error) {
			hasContext, denial, _ = ValidateDecisionCall("", options...)
			return hasContext, denial
		}`)
	}
	for _, key := range sortedKeys(m.Context) {
		ctx := m.Context[key]
		row := "struct{}"
		if len(ctx.Terms) == 1 {
			row = m.goType(ctx.Terms[0].Tag, "")
		}
		if len(ctx.Terms) > 1 {
			row = ctx.Name + "ContextRow"
			p.line("type %s struct {", row)
			for i, t := range ctx.Terms {
				p.line("Value%d %s", i+1, m.goType(t.Tag, ""))
			}
			p.line("}")
		}
		p.line(`func With%s(rows []%s) CallOption {
			columns := make([][]string, %d)
			var inputErr error`, ctx.Name, row, max(1, len(ctx.Terms)))
		if len(ctx.Terms) == 0 {
			p.line(`for range rows { columns[0] = append(columns[0], "true") }`)
		} else {
			p.line("for _, row := range rows {")
			for i, t := range ctx.Terms {
				expr := "row"
				if len(ctx.Terms) > 1 {
					expr = fmt.Sprintf("row.Value%d", i+1)
				}
				p.line(`value%d, err := encode%s(%s)
					if err != nil { inputErr = err; break }
					columns[%d] = append(columns[%d], value%d)`, i, codec(t.Tag), expr, i, i, i)
			}
			p.line("}")
		}
		p.line("return func(c *callOptions) { c.%s = columns", ctx.Name)
		if m.Config.Driver != "none" {
			p.line("c.hasContext = c.hasContext || len(rows) > 0")
		}
		p.line("if inputErr != nil { c.err = inputErr }\n}\n}")
	}
}

func emitCodec(p *printer, m *model, tag string) {
	typ, base, stem := m.goType(tag, ""), m.base(tag), codec(tag)
	if typ != base {
		p.line("type %s %s", typ, base)
	}
	p.line("func encode%s(value %s) (string, error) {", stem, typ)
	switch base {
	case "uuid.UUID":
		p.line(`id := uuid.UUID(value)
			if id == uuid.Nil { return "", fmt.Errorf("empty UUID") }
			return id.String(), nil`)
	case "pgtype.UUID":
		p.line(`id := pgtype.UUID(value)
			if !id.Valid || id.Bytes == [16]byte{} { return "", fmt.Errorf("empty UUID") }
			return id.String(), nil`)
	case "int64":
		p.line("return strconv.FormatInt(value, 10), nil")
	case "bool":
		p.line("return strconv.FormatBool(value), nil")
	default:
		p.line("text := string(value)")
		p.line(`if !utf8.ValidString(text) || len(text) > 65535 || strings.ContainsRune(text, 0) {
			return "", fmt.Errorf("invalid text value")
		}`)
		if strings.HasPrefix(tag, "identity:") {
			p.line(`if text == "" { return "", fmt.Errorf("empty identity") }`)
		}
		p.line("return text, nil")
	}
	p.line("}")
	p.line(`func decode%s(term verdicttypes.GroundTerm) (%s, error) {
		var zero %s
		if term.Tag() != %q { return zero, fmt.Errorf("expected %%s, got %%s", %q, term.Tag()) }`, stem, typ, typ, tag, tag)
	switch base {
	case "uuid.UUID":
		p.line(`value, err := uuid.Parse(term.Text())
			if err != nil || value.String() != term.Text() { return zero, fmt.Errorf("invalid UUID %%q", term.Text()) }
			return %s(value), nil`, typ)
	case "pgtype.UUID":
		p.line(`var value pgtype.UUID
			if err := value.Scan(term.Text()); err != nil { return zero, err }
			if value.String() != term.Text() { return zero, fmt.Errorf("invalid UUID %%q", term.Text()) }
			return %s(value), nil`, typ)
	case "int64":
		p.line("return term.IntValue(), nil")
	case "bool":
		p.line("return term.BoolValue(), nil")
	default:
		if m.physical(tag) == "uuid" {
			p.line(`if !aot.ValidUUID(term.Text()) { return zero, fmt.Errorf("invalid UUID %%q", term.Text()) }`)
		}
		p.line("return %s(term.Text()), nil", typ)
	}
	p.line("}")
}

func emitTables(p *printer, m *model, sqlFiles []sqlFile) {
	for i, file := range sqlFiles {
		p.line("//go:embed sql/%s%s", file.stem, sqlSuffix)
		p.line("var templateSQL%d string", i)
	}
	p.line("var templates = []aot.Template{")
	for i, t := range m.Templates {
		p.line("{SQL: aot.CleanSQL(templateSQL%d), ParameterOrigins: %s, ComparisonValidation: %t},", i, stringSlice(t.ParameterOrigins), t.ComparisonValidation)
	}
	p.line("}")
	if m.Config.Driver == "none" {
		return
	}
	p.line("var tables = []aot.Table{")
	for _, t := range m.Tables {
		p.line("{Schema: %q, Table: %q, WhereSQL: %q, Columns: []aot.Column{", t.Schema, t.Table, t.WhereSQL)
		for _, c := range t.Columns {
			p.line("{Column: %q, PhysicalType: %q},", c.Column, c.PhysicalType)
		}
		p.line("}, WhereColumns: []aot.WhereColumn{")
		for _, c := range t.WhereColumns {
			p.line("{Column: %q, AllowedTypes: %s, Deterministic: %t},", c.Column, stringSlice(c.AllowedTypes), c.Deterministic)
		}
		p.line("}},")
	}
	p.line("}")
}

func stringSlice(s []string) string {
	if len(s) == 0 {
		return "nil"
	}
	parts := make([]string, len(s))
	for i, v := range s {
		parts[i] = quote(v)
	}
	return "[]string{" + strings.Join(parts, ",") + "}"
}

func emitEntityRefs(p *printer, m *model) {
	actors := m.polymorphicEntities()
	if len(actors) == 0 {
		return
	}
	if m.hasPolymorphicQueries() {
		p.line("// EntityRef holds an entity type and its ID for a polymorphic query.")
		p.line("type EntityRef = actorRef")
	}
	p.line("type actorRef struct { kind, id string; err error")
	if m.Config.Driver != "none" {
		p.line("typed bool")
		bases := make(map[string]bool)
		for _, tag := range actors {
			bases[m.base(tag)] = true
		}
		for _, base := range sortedKeys(bases) {
			p.line("id%s %s", goName(base), base)
		}
	}
	p.line("}")
	p.line(`func (a actorRef) Identity() (string, string, error) {
		if a.kind == "" { return "", "", fmt.Errorf("missing entity type") }
		return a.kind, a.id, a.err
	}`)
	if m.Config.Driver != "none" {
		p.line(`// DecisionIdentity returns the entity kind and ID for a decision hook.
		// Query results that cannot be decoded as the generated ID type retain their text.
		func (a actorRef) DecisionIdentity() (string, DecisionID) {
			if !a.typed && a.kind != "" { return a.kind, verdicttypes.NewDecisionID(a.id) }
			switch a.kind {`)
		for _, tag := range actors {
			value := m.goType(tag, "") + "(a.id" + goName(m.base(tag)) + ")"
			p.line("case %q: return a.kind, %s", entity(tag), m.decisionID(tag, value, ""))
		}
		p.line("default: return a.kind, DecisionID{} } }")
	}
	for _, tag := range actors {
		typedID := ""
		if m.Config.Driver != "none" {
			base := m.base(tag)
			typedID = ", typed: true, id" + goName(base) + ": " + base + "(id)"
		}
		p.line(`func %s(id %s) actorRef {
			value, err := encode%s(id)
			return actorRef{kind: %q, id: value, err: err%s}
		}`, goName(entity(tag)), m.goType(tag, ""), codec(tag), entity(tag), typedID)
	}
}

func emitDecoder(p *printer, m *model, name, typ string, output []parameter) {
	p.line(`func %s(rows aot.Rows) (%s, error) {
		var zero %s`, name, typ, typ)
	var booleans []string
	for i, field := range output {
		if field.Tag == "boolean" {
			booleans = append(booleans, strconv.Itoa(2*i+1))
		}
	}
	if len(booleans) > 0 {
		p.line("rows = booleanRows{Rows: rows, positions: []int{%s}}", strings.Join(booleans, ", "))
	}
	p.line(`terms, err := aot.DecodeTerms(rows, %d)
		if err != nil { return zero, err }`, len(output))
	for i, field := range output {
		if field.Tag == entityUnion {
			p.line("var value%d EntityRef; switch terms[%d].Tag() {", i, i)
			for _, tag := range field.Entities {
				p.line("case %q: value%d = actorRef{kind: %q, id: terms[%d].Text()}", tag, i, entity(tag), i)
				if m.Config.Driver != "none" {
					base := m.base(tag)
					p.line(`if id, err := decode%s(terms[%d]); err == nil {
						value%d.id%s = %s(id)
						value%d.typed = true
					}`, codec(tag), i, i, goName(base), base, i)
				}
			}
			p.line(`default: return zero, fmt.Errorf("unexpected type %%q for %s", terms[%d].Tag()); }`, field.Name, i)
		} else {
			p.line(`value%d, err := decode%s(terms[%d])
				if err != nil { return zero, err }`, i, codec(field.Tag), i)
		}
	}
	if len(output) == 1 {
		p.line("return value0, nil")
	} else {
		p.line("return %s{", typ)
		for i, field := range output {
			p.line("%s: value%d,", field.Name, i)
		}
		p.line("}, nil")
	}
	p.line("}")
}

func emitBinding(p *printer, field parameter, zero, expr string) {
	p.line(`value%s, err := encode%s(%s)
		if err != nil { return %serr }
		_ = value%s`, field.Name, codec(field.Tag), expr, zero, field.Name)
}

func callArgs(c call) (string, string) {
	args := slices.Clone(c.Args)
	for _, i := range c.UUIDParameters {
		args[i] = "aot.UUIDParameter(" + args[i] + ")"
	}
	return fmt.Sprintf("templates[%d]", c.Index), "[]any{" + strings.Join(args, ",") + "}"
}

func (m *model) hasPolymorphicQueries() bool {
	for _, q := range m.Queries {
		if slices.ContainsFunc(q.Inputs, func(field parameter) bool { return field.Tag == entityUnion }) ||
			slices.ContainsFunc(q.Outputs, func(field parameter) bool { return field.Tag == entityUnion }) {
			return true
		}
	}
	return false
}
