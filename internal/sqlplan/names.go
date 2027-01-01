package sqlplan

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/values"
)

func allocateName(reserved map[string]bool, name string) string {
	base := name
	for suffix := 2; reserved[name]; suffix++ {
		name = base[:min(len(base), 55)] + "_" + strconv.Itoa(suffix)
	}
	reserved[name] = true
	return name
}

// Correlated references must resolve to the caller's qualifiers.
func (r *planner) alias(name string) string {
	if r.outerQualifiers[name] {
		return allocateName(maps.Clone(r.outerQualifiers), "verdict_local_"+name[:min(len(name), 49)])
	}
	return name
}

// sqlIdentifier produces an ASCII name within PostgreSQL's identifier limit.
func sqlIdentifier(name, fallback string) string {
	var slug strings.Builder
	for _, ch := range strings.ToLower(name) {
		if slug.Len() == 63 {
			break
		}
		if ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' {
			slug.WriteRune(ch)
		} else {
			slug.WriteByte('_')
		}
	}
	result := strings.Trim(slug.String(), "_")
	if result == "" || result[0] >= '0' && result[0] <= '9' {
		return fallback
	}
	return result
}

func (r *planner) scanAlias(name string) string {
	if r.profile.CaseInsensitiveNames {
		return allocateName(r.scanAliases, "s"+strconv.Itoa(len(r.scanAliases)))
	}
	base := sqlIdentifier(name, "input")
	return allocateName(r.scanAliases, r.alias(base[:min(len(base), 59)]+"_row"))
}

// headColumns uses a name only when every rule agrees on that position.
// Positional names are reserved before considering policy variable names.
func headColumns(definition *engine.Definition) []string {
	names := make([]string, definition.Arity)
	reserved := map[string]bool{"unit": true, "witness": true, "ancestry": true, "verdict_native": true}
	for i := range names {
		reserved[fmt.Sprintf("c%d", i)] = true
		reserved[fmt.Sprintf("t%d_tag", i)] = true
	}
	counts := make(map[string]int)
	for i := range names {
		for j, clause := range definition.Clauses {
			term, ok := clause.Head.Terms[i].(values.Variable)
			slug := sqlIdentifier(term.Name, "")
			if !ok || slug == "" || j != 0 && names[i] != slug {
				names[i] = ""
				break
			}
			names[i] = slug
		}
		counts[names[i]]++
	}
	for i, name := range names {
		if name == "" || counts[name] > 1 || reserved[name] {
			names[i] = fmt.Sprintf("c%d", i)
		}
	}
	return names
}

func (r *planner) identifierKey(name string) string {
	if !r.profile.CaseInsensitiveNames {
		return name
	}
	return strings.Map(func(ch rune) rune {
		if ch >= 'A' && ch <= 'Z' {
			return ch + 'a' - 'A'
		}
		return ch
	}, name)
}
