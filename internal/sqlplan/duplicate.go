package sqlplan

import (
	"slices"
	"strings"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type mappedCall struct {
	source  language.Source
	terms   []values.Term
	demands []engine.Demand
}

// One retained row can witness both calls when it satisfies every restriction
// on the second and supplies the same bindings. A shared column alone says
// nothing about uniqueness, and removing a scan would change bag multiplicity.
func (r *planner) redundantMappedCall(previous []mappedCall, call mappedCall) bool {
	return slices.ContainsFunc(previous, func(prior mappedCall) bool {
		if prior.source.Schema != call.source.Schema || prior.source.Table != call.source.Table ||
			call.source.Where != nil && r.profile.filter(prior.source.Where, "", true, false) != r.profile.filter(call.source.Where, "", true, false) {
			return false
		}
		shared := false
		for i, col := range call.source.Columns {
			v, variable := call.terms[i].(values.Variable)
			wildcard := variable && strings.HasPrefix(v.Name, "#") && (v.Type == "" || language.Tag(v.Type) == col.Tag)
			found := false
			for j, other := range prior.source.Columns {
				if col.Name != other.Name || col.Tag != other.Tag || col.Physical != other.Physical ||
					col.Literal != nil && (other.Literal == nil || *col.Literal != *other.Literal) ||
					!demandImplies(prior.demand(j), call.demand(i)) {
					continue
				}
				if wildcard || call.terms[i] == prior.terms[j] {
					shared = shared || !wildcard
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return shared
	})
}

func (call mappedCall) demand(position int) engine.Demand {
	if position < len(call.demands) {
		return call.demands[position]
	}
	return engine.Demand{}
}

func demandImplies(prior, other engine.Demand) bool {
	return (other.Query == 0 || prior.Query == other.Query) &&
		(other.Runtime == "" || prior.Runtime == other.Runtime) &&
		(len(other.Literals) == 0 || literalsWithin(prior.Literals, other.Literals))
}
