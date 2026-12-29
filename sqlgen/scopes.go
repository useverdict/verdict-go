package sqlgen

// startsQuery recognizes wrapped query operands without treating a
// parenthesized join as a new query namespace.
func (s *lintScanner) startsQuery(i int) bool {
	for i < len(s.tokens) && s.tokens[i].is("(") {
		// An alias or join after this operand makes the enclosing parentheses
		// a relation group, not a transparent wrapper around a query.
		next := s.close[i] + 1
		if next < len(s.tokens) {
			switch s.word(next) {
			case "join", "left", "right", "full", "inner", "cross", "natural":
				return false
			}
			if relationAlias(s.tokens[next]) {
				return false
			}
		}
		i++
	}
	switch s.word(i) {
	case "select", "with", "insert", "update", "delete", "values", "table":
		return true
	}
	return false
}

// registerCTEs reads WITH declarations, not the statements inside their bodies.
// An opaque body still shadows a physical table with the same unqualified name.
func (s *lintScanner) registerCTEs() {
	for _, owner := range s.scopes {
		for i := owner.start; i < owner.end; i++ {
			if s.tokens[i].is("(") {
				i = s.close[i]
				continue
			}
			if s.word(i) != "with" {
				continue
			}
			j := i + 1
			if s.word(j) == "recursive" {
				j++
			}
			// SEARCH and CYCLE can appear between a body and the next CTE. Look
			// for declaration headers until the containing statement begins.
		declarations:
			for j < owner.end {
				switch s.word(j) {
				case "select", "table", "values", "insert", "update", "delete", "merge":
					break declarations
				}
				name := s.tokens[j].identifier()
				k := j + 1
				if k < owner.end && s.tokens[k].is("(") {
					k = s.close[k] + 1
				}
				if name == "" || s.word(k) != "as" {
					j++
					continue
				}
				k++
				if s.word(k) == "not" {
					k++
				}
				if s.word(k) == "materialized" {
					k++
				}
				if k >= owner.end || !s.tokens[k].is("(") {
					j++
					continue
				}
				body := &lintScope{start: k + 1, end: s.close[k], parent: owner}
				for _, scope := range s.scopes {
					if scope.parent == owner && scope.start == k+1 {
						body = scope
						break
					}
				}
				if s.ctes[owner] == nil {
					s.ctes[owner] = map[string]*lintScope{}
				}
				s.ctes[owner][name] = body
				j = s.close[k] + 1
			}
			break
		}
	}
}

func (s *lintScanner) setOperation(scope *lintScope) bool {
	for i := scope.start; i < scope.end; i++ {
		if s.tokens[i].is("(") {
			i = s.close[i]
			continue
		}
		switch s.word(i) {
		case "union", "intersect", "except":
			return true
		}
	}
	return false
}

func (s *lintScanner) enclosingRelations(scope *lintScope) bool {
	for owner := scope.parent; owner != nil; owner = owner.parent {
		if len(s.relations(owner)) > 0 {
			return true
		}
	}
	return false
}
