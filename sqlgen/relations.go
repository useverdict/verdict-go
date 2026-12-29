package sqlgen

import "useverdict.dev/go/verdict/internal/sqllex"

// sqlRelation separates physical identity from SQL bindings. A group alias hides
// its member aliases; CTE boundaries also stop inherited row locks.
type sqlRelation struct {
	schema, table, alias       string
	child                      *lintScope
	group                      []sqlRelation
	target, cte, columnAliases bool
}

func (s *lintScanner) relations(scope *lintScope) []sqlRelation {
	// Parentheses around a query do not hide its underlying scan from locks.
	if scope.start < scope.end && s.tokens[scope.start].is("(") && s.close[scope.start] == scope.end-1 {
		for _, child := range s.scopes {
			if child.parent == scope && child.start == scope.start+1 {
				return s.relations(child)
			}
		}
	}
	return s.relationsIn(scope, scope.start, scope.end, false)
}

// A join group starts with a relation rather than a FROM keyword.
func (s *lintScanner) relationsIn(scope *lintScope, start, end int, first bool) []sqlRelation {
	var result []sqlRelation
	inFrom := first
	appendRelation := func(r sqlRelation) {
		if len(r.group) > 0 && r.alias == "" {
			result = append(result, r.group...)
		} else {
			result = append(result, r)
		}
	}
	for i := start; i < end; i++ {
		if first {
			r, next := s.readRelation(scope, i)
			appendRelation(r)
			i = next - 1
			first = false
			continue
		}
		if s.tokens[i].is("(") {
			i = s.close[i]
			continue
		}
		w := s.word(i)
		source, target := false, false
		switch w {
		case "update":
			if s.word(i-1) != "do" && s.word(i-1) != "for" && s.word(i-1) != "key" {
				source = true
				target = true
				inFrom = false
			}
		case "table":
			if i == start {
				source = true
				inFrom = true
			}
		case "from":
			if s.word(i-1) == "distinct" {
				continue
			}
			source = true
			inFrom = true
			target = s.word(i-1) == "delete"
		case "join":
			source = true
			inFrom = true
		case "using":
			if s.word(scope.start) == "delete" {
				source = true
				inFrom = true
			}
		case "where", "set", "group", "having", "order", "limit", "offset", "returning", "for", "union", "intersect", "except":
			inFrom = false
		}
		if inFrom && s.tokens[i].is(",") {
			source = true
		}
		if !source {
			continue
		}
		r, next := s.readRelation(scope, i+1)
		r.target = target
		appendRelation(r)
		i = next - 1
	}
	return result
}

func (s *lintScanner) readRelation(scope *lintScope, i int) (sqlRelation, int) {
	var r sqlRelation
	if s.word(i) == "lateral" || s.word(i) == "only" {
		i++
	}
	if i >= scope.end {
		return r, i
	}
	if s.tokens[i].is("(") {
		if s.startsQuery(i + 1) {
			for _, child := range s.scopes {
				if child.parent == scope && child.start == i+1 {
					r.child = child
					break
				}
			}
		} else {
			r.group = s.relationsIn(scope, i+1, s.close[i], true)
		}
		i = s.close[i] + 1
	} else {
		if s.tokens[i].Kind != sqllex.Word && s.tokens[i].Kind != sqllex.Identifier {
			return r, i + 1
		}
		r.table = s.tokens[i].identifier()
		i++
		if i+1 < scope.end && s.tokens[i].is(".") {
			r.schema = r.table
			r.table = s.tokens[i+1].identifier()
			i += 2
		}
		r.alias = r.table
		if i < scope.end && s.tokens[i].is("(") {
			r.table = ""
			i = s.close[i] + 1
		}
		if r.schema == "" {
			for owner := scope; owner != nil; owner = owner.parent {
				if child := s.ctes[owner][r.table]; child != nil {
					r.child = child
					r.table = ""
					r.cte = true
					break
				}
			}
		}
	}
	if s.word(i) == "as" {
		i++
		if i < scope.end {
			r.alias = s.tokens[i].identifier()
			i++
		}
	} else if i < scope.end && relationAlias(s.tokens[i]) {
		r.alias = s.tokens[i].identifier()
		i++
	}
	if i < scope.end && s.tokens[i].is("(") {
		r.columnAliases = true
		i = s.close[i] + 1
	}
	return r, i
}

func relationAlias(t templateToken) bool {
	if t.Kind == sqllex.Identifier {
		return true
	}
	if t.Kind != sqllex.Word {
		return false
	}
	switch t.identifier() {
	case "where", "on", "join", "left", "right", "full", "inner", "cross", "natural", "group", "order", "limit", "having", "returning", "union", "intersect", "except", "using", "offset", "fetch", "for", "set", "tablesample", "window":
		return false
	}
	return true
}

func (s *lintScanner) physicalRelations(r sqlRelation, seen map[*lintScope]bool) []sqlRelation {
	return s.relationTables(r, seen, true)
}

func (s *lintScanner) relationTables(r sqlRelation, seen map[*lintScope]bool, followCTEs bool) []sqlRelation {
	if r.cte && !followCTEs {
		return nil
	}
	var result []sqlRelation
	if len(r.group) > 0 {
		for _, input := range r.group {
			result = append(result, s.relationTables(input, seen, followCTEs)...)
		}
		return result
	}
	if r.child == nil {
		if r.table != "" {
			return []sqlRelation{r}
		}
		return nil
	}
	if seen[r.child] {
		return nil
	}
	seen[r.child] = true
	for _, input := range s.relations(r.child) {
		result = append(result, s.relationTables(input, seen, followCTEs)...)
	}
	return result
}

func (s *lintScanner) lockedRelations() []sqlRelation {
	var result []sqlRelation
	for _, scope := range s.scopes {
		relations := s.relations(scope)
		for _, r := range relations {
			if r.target {
				result = append(result, s.relationTables(r, map[*lintScope]bool{}, false)...)
			}
		}
		for i := scope.start; i < scope.end; i++ {
			if s.tokens[i].is("(") {
				i = s.close[i]
				continue
			}
			if s.word(i) != "for" {
				continue
			}
			j := i + 1
			if s.word(j) == "no" && s.word(j+1) == "key" {
				j += 2
			} else if s.word(j) == "key" {
				j++
			}
			if s.word(j) != "update" && s.word(j) != "share" {
				continue
			}
			j++
			var aliases []string
			if s.word(j) == "of" {
				for j++; j < scope.end; j++ {
					if s.word(j) == "nowait" || s.word(j) == "skip" || s.word(j) == "for" {
						break
					}
					if !s.tokens[j].is(",") {
						aliases = append(aliases, s.tokens[j].identifier())
					}
				}
			}
			for _, r := range relations {
				selected := len(aliases) == 0
				for _, a := range aliases {
					selected = selected || a == r.alias
				}
				if selected {
					result = append(result, s.relationTables(r, map[*lintScope]bool{}, false)...)
				}
			}
		}
	}
	return result
}

func (g *Generator) samePhysical(a, b sqlRelation) bool {
	if a.table != b.table {
		return false
	}
	if g.useSearchPath && (a.schema == "" || b.schema == "") {
		return true
	}
	// Unqualified host names use the same default schema as compiler mappings.
	as, bs := a.schema, b.schema
	if as == "" {
		as = "public"
	}
	if bs == "" {
		bs = "public"
	}
	return a.table == b.table && as == bs
}
