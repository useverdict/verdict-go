package pg

import (
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/sqllex"
)

func (term termSQL) nativeBound(physical string) string {
	if physical == "uuid" && term.parameter != "" {
		return term.parameter + "::uuid"
	}
	return nativeBound(term.value, physical)
}

// A bind slot has one PostgreSQL type across the entire statement. UUID probes
// can use a native bind only if every use accepts the canonical UUID or NULL.
func (r *renderer) bindUUIDParameters(query string) string {
	if len(r.output.Parameters) == 0 || !strings.Contains(query, "::uuid") {
		return query
	}
	type uuidUse struct {
		start, end, slot int
	}
	const uuidCast = "::uuid"
	const (
		uuidProbe = 1 << iota
		otherUse
	)
	var probes []uuidUse
	uses := make([]uint8, len(r.output.Parameters))
	startParameter := max(1, r.request.Start)
	for token := range sqllex.Tokens(query) {
		if token.Kind != sqllex.Parameter {
			continue
		}
		n, _ := strconv.Atoi(query[token.Start+1 : token.End])
		slot := n - startParameter
		if slot < 0 || slot >= len(uses) {
			continue
		}
		if after := query[token.End:]; strings.HasPrefix(after, uuidCast) && !strings.HasPrefix(after[len(uuidCast):], "[") {
			probes = append(probes, uuidUse{token.Start, token.End, slot})
			uses[slot] |= uuidProbe
		} else {
			uses[slot] |= otherUse
		}
	}
	for i, use := range uses {
		if use == uuidProbe {
			r.output.UUIDParameters = append(r.output.UUIDParameters, i)
			r.output.Parameters[i] = db.UUIDParameter(r.output.Parameters[i].(string))
		}
	}

	var sql strings.Builder
	last := 0
	for _, probe := range probes {
		if uses[probe.slot] == uuidProbe {
			continue
		}
		sql.WriteString(query[last:probe.start])
		sql.WriteString(nativeBound(query[probe.start:probe.end]+"::text", "uuid"))
		last = probe.end + len(uuidCast)
	}
	if last == 0 {
		return query
	}
	sql.WriteString(query[last:])
	return sql.String()
}
