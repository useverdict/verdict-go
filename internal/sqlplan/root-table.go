package sqlplan

import (
	"regexp"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/sqllex"
	"useverdict.dev/go/verdict/internal/values"
)

// RootTable is a host scope's proven physical table binding. Only sources
// whose primary key carries the root query demand may read this outer tuple.
type RootTable struct {
	Schema, Table, PrimaryKey, Qualifier string
	Qualified                            bool
}

func (root *RootTable) column(name string) Expr {
	result := Expr{Op: OuterMappedColumn, Name: name, Qualifier: root.Qualifier}
	if root.Qualified {
		result.Data = &Operands{Columns: []string{root.Schema}}
	}
	return result
}

// ResolveRootTable validates a caller's table assertion against the compiled mappings.
func ResolveRootTable(plan *engine.Plan, defaultSchema, table, reference, tag, physical string) (*RootTable, error) {
	// Column has already validated and quoted each component.
	i := strings.LastIndexByte(reference, '.')
	if i < 0 {
		return nil, engine.Invalid("invalid-column", "WithTable requires a qualified resource column")
	}
	qualifier, column := reference[:i], strings.Trim(reference[i+1:], `"`)
	schema, name, ok := tableIdentifier(table, defaultSchema)
	if !ok {
		return nil, engine.Invalid("invalid-column", "WithTable requires a valid table or schema.table identifier, got %q", table)
	}
	prefix, alias, qualified := strings.Cut(qualifier, ".")
	if !qualified {
		alias = prefix
	}
	alias = strings.Trim(alias, `"`)
	if qualified && (strings.Trim(prefix, `"`) != schema || alias != name) {
		return nil, engine.Invalid("invalid-column", "qualified resource column %s must match WithTable(%q)", reference, table)
	}
	root := &RootTable{Schema: schema, Table: name, PrimaryKey: column, Qualifier: alias, Qualified: qualified}
	for _, source := range plan.Sources() {
		if _, ok := root.keyPosition(source, tag, physical); ok {
			return root, nil
		}
	}
	return nil, engine.Invalid("invalid-column", "WithTable requires a matching @table(%q) in the policy with @primary_key(%q) for the resource type %s (%s)", table, column, tag, physical)
}

func tableIdentifier(value, defaultSchema string) (string, string, bool) {
	tokens := slices.Collect(sqllex.TemplateTokens(value))
	switch len(tokens) {
	case 1:
		name, ok := identifierPart(value, tokens[0])
		return defaultSchema, name, ok
	case 3:
		dot := tokens[1]
		if value[dot.Start:dot.End] == "." {
			schema, validSchema := identifierPart(value, tokens[0])
			table, validTable := identifierPart(value, tokens[2])
			return schema, table, validSchema && validTable
		}
	}
	return "", "", false
}

func identifierPart(value string, token sqllex.Token) (string, bool) {
	text := value[token.Start:token.End]
	switch token.Kind {
	case sqllex.Word:
		if !ValidFragmentIdentifier(text) {
			return "", false
		}
		text = sqllex.FoldIdentifier(text)
	case sqllex.Identifier:
		if len(text) < 2 || text[len(text)-1] != '"' {
			return "", false
		}
		name := strings.ReplaceAll(text[1:len(text)-1], `""`, `"`)
		if strings.ReplaceAll(name, `"`, `""`) != text[1:len(text)-1] {
			return "", false
		}
		text = name
	default:
		return "", false
	}
	return text, values.Identifier(text) == nil && strings.TrimSpace(text) != ""
}

func (root *RootTable) keyPosition(source language.Source, tag, physical string) (int, bool) {
	if source.Schema != root.Schema || source.Table != root.Table || source.PrimaryKey != root.PrimaryKey {
		return 0, false
	}
	for i, column := range source.Columns {
		if column.Name == source.PrimaryKey && column.Tag == tag && language.PhysicalType(column.Physical) == physical {
			return i, true
		}
	}
	return 0, false
}

func (r *planner) elideRootSource(relation engine.Relation, source language.Source) bool {
	outer := r.request.Outer
	if outer == nil || outer.RootTable == nil || source.PrimaryKey == "" {
		return false
	}
	i, ok := outer.RootTable.keyPosition(source, outer.Tag, outer.Physical)
	demand := r.demands[relation]
	return ok && len(demand) > i && demand[i].Query == outer.Position+1
}

var fragmentIdentifier = regexp.MustCompile(`^[\p{L}_][\p{L}\p{M}\p{N}_$]*$`)

// ValidFragmentIdentifier checks the unquoted identifier grammar used by dynamic columns.
func ValidFragmentIdentifier(name string) bool { return fragmentIdentifier.MatchString(name) }
