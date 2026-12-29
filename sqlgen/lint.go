package sqlgen

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"useverdict.dev/go/verdict/internal/sqllex"
)

// LintSeverity controls a host SQL composition diagnostic.
type LintSeverity string

const (
	LintError LintSeverity = "error"
	LintWarn  LintSeverity = "warn"
	LintOff   LintSeverity = "off"
)

type lintRule struct {
	severity LintSeverity
	message  string
}

var lintRules = map[string]lintRule{
	"self-table-in-locking-query":   {LintWarn, "authorization still scans a table locked or changed by this statement and can read pre-lock values under READ COMMITTED; add @primary_key(\"<col>\") to the @table declaration when applicable, acquire the row lock in a first statement, then evaluate Verdict in a subsequent READ COMMITTED statement, or use REPEATABLE READ"},
	"recursive-in-subquery":         {LintOff, "WITH RECURSIVE inside an IN or NOT IN subquery is unsupported by some SQL parsers (such as sqlc); hoist the CTE or use correlated => true"},
	"unparenthesized-or-guard":      {LintError, "OR can bypass the authorization filter; parenthesize business conditions so authorization applies to every row"},
	"outer-join-on-primary-entity":  {LintError, "authorization in this outer JOIN ON cannot filter rows on the preserved side; move the guard to WHERE"},
	"self-authorizing-actor-column": {LintError, "actor and resource refer to columns of the same row; bind the requesting actor or use distinct relations"},
	"partial-upsert-guard":          {LintError, "ON CONFLICT DO UPDATE WHERE guards only the update path; authorize the inserted source too"},
	"outer-join-missing-correlated": {LintWarn, "authorization of the nullable joined row should specify correlated => true"},
	"negated-authorization-filter":  {LintWarn, "negated authorization selects rows the actor cannot access"},
	"unguarded-projection-only":     {LintWarn, "projecting authorization does not filter rows; add an authorization row filter"},
}

func validateLint(overrides map[string]LintSeverity) error {
	for _, code := range slices.Sorted(maps.Keys(overrides)) {
		if _, ok := lintRules[code]; !ok {
			return fmt.Errorf("sql.lint: unknown diagnostic %q", code)
		}
		switch overrides[code] {
		case LintError, LintWarn, LintOff:
		default:
			return fmt.Errorf("sql.lint.%s: expected error, warn, or off", code)
		}
	}
	return nil
}

type lintScope struct {
	start, end int
	parent     *lintScope
	clauses    []lintClause
	sources    []string
	derived    []*lintScope
	guarded    bool
	insert     bool
}

type lintClause struct {
	start, end        int
	kind, join, alias string
}

type lintCall struct {
	start, end  int
	call        templateCall
	scope       *lintScope
	clause      lintClause
	or, negated bool
}

type lintScanner struct {
	tokens        []templateToken
	close, parent []int
	scopes        []*lintScope
	ctes          map[*lintScope]map[string]*lintScope
}

func (g *Generator) lintTemplate(filename, sql string) error {
	tokens := templateTokens(sql)
	var failures []error
	previousEnd := 0
	for start := 0; start < len(tokens); {
		end := start
		for end < len(tokens) && !tokens[end].is(";") {
			end++
		}
		if end == start {
			previousEnd = tokens[end].End
			start++
			continue
		}
		scanner := newLintScanner(tokens[start:end])
		calls := scanner.calls()
		for _, c := range calls {
			report := func(code string) {
				rule := lintRules[code]
				severity := rule.severity
				if override, ok := g.lint[code]; ok {
					severity = override
				}
				if severity == LintOff || lintSuppressed(sql[previousEnd:tokens[start+c.start].Start], code) {
					return
				}
				diagnostic := templateError(filename, sql, tokens[start+c.start].Start, fmt.Errorf("%s [%s]: %s (suppress with -- verdict-sql: allow(%s))", severity, code, rule.message, code))
				if severity == LintWarn && g.allowWarnings {
					if g.onWarning != nil {
						g.onWarning(diagnostic)
					}
					return
				}
				failures = append(failures, diagnostic)
			}
			if c.call.actor.column && c.call.resource.column && c.call.actor.qualifier == c.call.resource.qualifier {
				report("self-authorizing-actor-column")
			}
			if c.or {
				report("unparenthesized-or-guard")
			}
			if c.negated {
				report("negated-authorization-filter")
			}
			if c.call.operation != "is_authorized" {
				continue
			}
			if c.clause.kind == "on" && c.clause.join != "" && c.clause.join != "inner" && c.call.resource.column {
				joined := c.call.resource.qualifier == c.clause.alias
				if c.clause.join == "full" || (c.clause.join == "left" && !joined) || (c.clause.join == "right" && joined) {
					report("outer-join-on-primary-entity")
				} else if !slices.ContainsFunc(c.call.named, func(n templateNamed) bool {
					return n.name == "correlated" && !n.explicitGlobal && n.value.expr == "true"
				}) {
					report("outer-join-missing-correlated")
				}
			}
			if c.clause.kind == "conflict-where" && !scanner.guarded(c.scope, map[*lintScope]bool{}) {
				report("partial-upsert-guard")
			}
			if c.clause.kind == "select" && !scanner.guarded(c.scope, map[*lintScope]bool{}) {
				report("unguarded-projection-only")
			}
		}
		if end < len(tokens) {
			previousEnd = tokens[end].End
		}
		start = end + 1
	}
	return errors.Join(failures...)
}

var suppression = regexp.MustCompile(`^--\s*verdict-sql:\s*allow\(([a-z-]+)\)`)

func lintSuppressed(sql, code string) bool {
	for token := range sqllex.TemplateTokens(sql) {
		if token.Kind != sqllex.Comment {
			continue
		}
		match := suppression.FindStringSubmatch(sql[token.Start:token.End])
		if len(match) > 0 && match[1] == code {
			return true
		}
	}
	return false
}

// newLintScanner indexes parentheses and query scopes, then classifies clauses
// at each query's own nesting level.
func newLintScanner(tokens []templateToken) *lintScanner {
	s := &lintScanner{tokens: tokens, close: make([]int, len(tokens)), parent: make([]int, len(tokens)), ctes: map[*lintScope]map[string]*lintScope{}}
	open := -1
	for i, t := range tokens {
		s.parent[i] = open
		s.close[i] = len(tokens)
		if t.is("(") {
			open = i
		}
		if t.is(")") && open >= 0 {
			s.close[open] = i
			open = s.parent[open]
		}
	}
	root := &lintScope{start: 0, end: len(tokens)}
	s.scopes = append(s.scopes, root)
	for i, t := range tokens {
		if !t.is("(") {
			continue
		}
		if s.startsQuery(i + 1) {
			scope := &lintScope{start: i + 1, end: s.close[i], parent: s.scope(i)}
			s.scopes = append(s.scopes, scope)
		}
	}
	s.registerCTEs()

	for _, scope := range s.scopes {
		s.classify(scope)
	}
	return s
}

func (s *lintScanner) word(i int) string {
	if i < 0 || i >= len(s.tokens) || s.tokens[i].Kind != sqllex.Word {
		return ""
	}
	return s.tokens[i].identifier()
}

func (s *lintScanner) scope(i int) *lintScope {
	for j := len(s.scopes) - 1; j >= 0; j-- {
		scope := s.scopes[j]
		if i >= scope.start && i < scope.end {
			return scope
		}
	}
	return s.scopes[0]
}

func (s *lintScanner) classify(scope *lintScope) {
	clause := lintClause{start: scope.start, end: scope.end}
	join, alias := "", ""
	conflict, conflictUpdate := false, false
	setClause := func(i int, kind string) {
		clause.end = i
		scope.clauses = append(scope.clauses, clause)
		clause = lintClause{start: i, end: scope.end, kind: kind, join: join, alias: alias}
	}
	for i := scope.start; i < scope.end; i++ {
		if s.tokens[i].is("(") {
			i = s.close[i]
			continue
		}
		switch s.word(i) {
		case "insert":
			scope.insert = true
		case "select":
			setClause(i, "select")
		case "do":
			if conflict && s.word(i+1) == "update" {
				conflictUpdate = true
			}
		case "from", "join":
			if s.word(i) == "from" && s.word(i-1) == "distinct" {
				continue
			}
			if s.word(i) == "join" {
				j := i - 1
				if s.word(j) == "outer" {
					j--
				}
				join = s.word(j)
				switch join {
				case "left", "right", "full":
				default:
					join = "inner"
				}
			} else {
				join = ""
			}
			name, a := s.relation(i + 1)
			alias = a
			if !conflict && (join == "" || join == "inner") {
				if name != "" {
					scope.sources = append(scope.sources, name)
				}
				relationStart := i + 1
				if s.word(relationStart) == "lateral" {
					relationStart++
				}
				for _, child := range s.scopes {
					if child.parent == scope && child.start == relationStart+1 && s.tokens[relationStart].is("(") {
						scope.derived = append(scope.derived, child)
					}
				}
			}
			setClause(i, s.word(i))
		case "on":
			if scope.insert && s.word(i+1) == "conflict" {
				conflict = true
				setClause(i, "conflict")
			} else {
				setClause(i, "on")
			}
		case "where":
			if conflictUpdate {
				setClause(i, "conflict-where")
			} else if conflict {
				setClause(i, "conflict")
			} else {
				setClause(i, "where")
			}
		case "group", "having", "order", "limit", "offset", "returning", "union", "intersect", "except", "window", "fetch", "set", "values":
			setClause(i, s.word(i))
		}
	}
	scope.clauses = append(scope.clauses, clause)
}

func (s *lintScanner) relation(i int) (string, string) {
	if s.word(i) == "lateral" || s.word(i) == "only" {
		i++
	}
	if i >= len(s.tokens) {
		return "", ""
	}
	name := s.tokens[i].identifier()
	alias := name
	if s.tokens[i].is("(") {
		i = s.close[i]
	} else {
		for i+2 < len(s.tokens) && s.tokens[i+1].is(".") {
			i += 2
			alias = s.tokens[i].identifier()
			name = ""
		}
		if i+1 < len(s.tokens) && s.tokens[i+1].is("(") {
			i = s.close[i+1]
			name = ""
		}
	}
	i++
	if s.word(i) == "as" {
		i++
		if i < len(s.tokens) {
			return name, s.tokens[i].identifier()
		}
	}
	if i < len(s.tokens) {
		switch s.word(i) {
		case "", "where", "on", "join", "left", "right", "full", "inner", "cross", "group", "order", "limit", "having", "returning", "union", "using", "offset", "fetch":
		default:
			return name, s.tokens[i].identifier()
		}
		if s.tokens[i].Kind == sqllex.Identifier {
			return name, s.tokens[i].identifier()
		}
	}
	return name, alias
}

func (s *lintScanner) calls() []lintCall {
	var calls []lintCall
	for i := 0; i+3 < len(s.tokens); i++ {
		if (i > 0 && s.tokens[i-1].is(".")) || s.tokens[i].identifier() != "verdict" || !s.tokens[i+1].is(".") || !s.tokens[i+3].is("(") {
			continue
		}
		call, close, err := parseTemplateCall(s.tokens[i+2].identifier(), s.tokens[i+4:])
		if err != nil {
			continue
		}
		scope := s.scope(i)
		c := lintCall{start: i, end: i + 4 + close, call: call, scope: scope}
		for _, clause := range scope.clauses {
			if i >= clause.start && i < clause.end {
				c.clause = clause
				break
			}
		}
		filter := c.clause.kind == "where" || c.clause.kind == "on" || c.clause.kind == "conflict-where"
		if filter {
			c.or, c.negated = s.booleanSpine(c)
		}
		if (c.clause.kind == "where" || (c.clause.kind == "on" && c.clause.join == "inner") || (c.clause.kind == "join" && c.clause.join == "inner" && call.operation == "authorized_ids")) && !c.or && !c.negated {
			scope.guarded = true
		}
		calls = append(calls, c)
		i = c.end
	}
	return calls
}

// booleanSpine visits the call's enclosing groups up to the containing clause.
// Parenthesized sibling expressions are skipped, as are nested queries.
func (s *lintScanner) booleanSpine(c lintCall) (bool, bool) {
	foundOR, negated := false, false
	first, last := c.start, c.end
	for {
		open := s.parent[first]
		lo, hi := c.clause.start+1, c.clause.end
		if open >= lo {
			lo, hi = open+1, s.close[open]
		}
		for i := lo; i < hi; i++ {
			if i == first {
				i = last
				continue
			}
			if s.tokens[i].is("(") {
				i = s.close[i]
				continue
			}
			if s.word(i) == "or" {
				foundOR = true
			}
		}
		if (c.call.operation == "authorized_ids" && s.word(first-1) == "in" && s.word(first-2) == "not") || s.word(first-1) == "not" || (last+2 < hi && s.tokens[last+1].is("=") && s.word(last+2) == "false") || (s.word(last+1) == "is" && s.word(last+2) == "false") {
			negated = true
		}
		if open < c.clause.start+1 {
			break
		}
		first, last = open, s.close[open]
	}
	return foundOR, negated
}

func (s *lintScanner) guarded(scope *lintScope, seen map[*lintScope]bool) bool {
	if scope == nil || seen[scope] {
		return false
	}
	seen[scope] = true
	if scope.guarded {
		return true
	}
	for _, child := range scope.derived {
		if s.guarded(child, seen) {
			return true
		}
	}
	for _, name := range scope.sources {
		for owner := scope; owner != nil; owner = owner.parent {
			if cte := s.ctes[owner][name]; cte != nil {
				if s.guarded(cte, seen) {
					return true
				}
				break
			}
		}
	}
	return false
}

func (g *Generator) lintRecursive(filename, source, expanded string, replacements []sqlReplacement) error {
	const code = "recursive-in-subquery"
	severity := lintRules[code].severity
	if override, ok := g.lint[code]; ok {
		severity = override
	}
	if severity == LintOff {
		return nil
	}
	var failures []error
	for base := 0; base < len(expanded); {
		offset, issue := sqlcIssueAfter(expanded, base)
		if issue == nil {
			break
		}
		sourceOffset := templateOffset(offset, replacements)
		start := 0
		for _, token := range templateTokens(source[:sourceOffset]) {
			if token.is(";") {
				start = token.End
			}
		}
		if !lintSuppressed(source[start:sourceOffset], code) {
			diagnostic := templateError(filename, source, sourceOffset, fmt.Errorf("%s [%s]: %s (suppress with -- verdict-sql: allow(%s))", severity, code, issue, code))
			if severity == LintWarn && g.allowWarnings {
				if g.onWarning != nil {
					g.onWarning(diagnostic)
				}
			} else {
				failures = append(failures, diagnostic)
			}
		}
		base = offset + len("WITH")
	}
	return errors.Join(failures...)
}

// lintSelfTable compares only generated scans with the host statement's locked
// relations. Scans in the template itself do not constitute authorization scans.
func (g *Generator) lintSelfTable(filename, source, expanded string, replacements []sqlReplacement) error {
	const code = "self-table-in-locking-query"
	severity := lintRules[code].severity
	if override, ok := g.lint[code]; ok {
		severity = override
	}
	if severity == LintOff {
		return nil
	}
	var failures []error
	tokens := templateTokens(source)
	for _, replacement := range replacements {
		lo, hi := 0, len(source)
		for _, token := range tokens {
			if token.is(";") {
				if token.End <= replacement.sourceStart {
					lo = token.End
				} else if token.Start >= replacement.sourceEnd {
					hi = token.Start
					break
				}
			}
		}
		if lintSuppressed(source[lo:replacement.sourceStart], code) {
			continue
		}
		host := newLintScanner(templateTokens(source[lo:hi]))
		locked := host.lockedRelations()
		hostScope := host.scopes[0]
		for i, token := range host.tokens {
			if token.Start+lo == replacement.sourceStart {
				hostScope = host.scope(i)
				break
			}
		}
		scanner := newLintScanner(templateTokens(expanded[replacement.outputStart:replacement.outputEnd]))
		found := false
		for _, scope := range scanner.scopes {
			for _, scan := range scanner.relations(scope) {
				if scan.child != nil {
					continue
				}
				scans := []sqlRelation{scan}
				if scan.schema == "" {
					for owner := hostScope; owner != nil; owner = owner.parent {
						if child := host.ctes[owner][scan.table]; child != nil {
							scans = host.physicalRelations(sqlRelation{child: child}, map[*lintScope]bool{})
							break
						}
					}
				}
				for _, physical := range scans {
					for _, target := range locked {
						if g.samePhysical(physical, target) {
							found = true
						}
					}
				}
			}
		}
		if !found {
			continue
		}
		diagnostic := templateError(filename, source, replacement.sourceStart, fmt.Errorf("%s [%s]: %s (suppress with -- verdict-sql: allow(%s))", severity, code, lintRules[code].message, code))
		if severity == LintWarn && g.allowWarnings {
			if g.onWarning != nil {
				g.onWarning(diagnostic)
			}
		} else {
			failures = append(failures, diagnostic)
		}
	}
	return errors.Join(failures...)
}
