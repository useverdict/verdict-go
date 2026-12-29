package sqlgen

import (
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/pg"
)

// bindRootTables indexes each statement independently so aliases and CTEs
// cannot supply proof across a semicolon boundary.
func (g *Generator) bindRootTables(sql string) []templateCall {
	tokens := templateTokens(sql)
	var result []templateCall
	for start := 0; start < len(tokens); {
		end := start
		for end < len(tokens) && !tokens[end].is(";") {
			end++
		}
		if start < end {
			scanner := newLintScanner(tokens[start:end])
			for _, c := range scanner.calls() {
				result = append(result, g.bindRootTable(scanner, c))
			}
		}
		start = end + 1
	}
	return result
}

// bindRootTable requires syntactic proof in the call's own query scope. In
// particular, a CTE, derived input, inherited outer scope, or ambiguous column
// never supplies a physical-table proof.
func (g *Generator) bindRootTable(scanner *lintScanner, c lintCall) templateCall {
	call := c.call
	if call.operation != "is_authorized" || scanner.setOperation(c.scope) {
		return call
	}
	relations := scanner.relations(c.scope)
	enclosing := scanner.enclosingRelations(c.scope)
	// With one local relation and no enclosing relation, qualification cannot
	// change which row supplies an unqualified column. This also lets both
	// column-bound inputs use the same direct correlation scope.
	if len(relations) == 1 && relations[0].alias != "" && !enclosing {
		for _, entity := range []*templateEntity{&call.actor, &call.resource} {
			if entity.column && entity.qualifier == "" {
				entity.expr = pg.Quote(relations[0].alias) + "." + entity.expr
				entity.qualifier = relations[0].alias
			}
		}
	}
	if !call.resource.column || c.call.resource.qualifier == "" && enclosing {
		return call
	}
	tokens := templateTokens(call.resource.expr)
	if len(tokens) != 1 && len(tokens) != 3 && len(tokens) != 5 {
		return call
	}
	column := tokens[len(tokens)-1].identifier()
	var matched *sqlRelation
	for i := range relations {
		rel := &relations[i]
		if call.resource.qualifier != "" && rel.alias != call.resource.qualifier {
			continue
		}
		if matched != nil {
			return call
		}
		matched = rel
	}
	if matched == nil || matched.child != nil || matched.columnAliases || matched.table == "" {
		return call
	}
	if len(tokens) == 5 && (matched.schema != tokens[0].identifier() || matched.alias != matched.table) {
		return call
	}
	for _, source := range g.sources {
		schema := source.Schema
		if schema == "" && !g.useSearchPath {
			schema = "public"
		}
		hostSchema := matched.schema
		// A host's unqualified table can resolve to any runtime search_path.
		// Only two unqualified names, or two equal explicit schemas, prove identity.
		if schema != hostSchema || source.Table != matched.table || source.PrimaryKey != column {
			continue
		}
		for _, col := range source.Columns {
			if col.Name != column || col.Tag != language.Tag(call.resource.typ) {
				continue
			}
			// With search_path mappings a same-named CTE would shadow the generated
			// scan even when the host relation was schema-qualified.
			if schema == "" {
				for owner := c.scope; owner != nil; owner = owner.parent {
					if scanner.ctes[owner][source.Table] != nil {
						return call
					}
				}
			}
			qualifier := pg.Quote(matched.alias)
			call.rootTable = &pg.RootTable{Schema: schema, Table: source.Table, PrimaryKey: column, Qualifier: matched.alias}
			if call.resource.qualifier == "" {
				call.resource.expr = qualifier + "." + pg.Quote(column)
				call.resource.qualifier = matched.alias
			}
			return call
		}
	}
	return call
}
