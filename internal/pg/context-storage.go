package pg

import (
	"strings"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

func programUUIDTags(plan *engine.Plan) map[string]bool {
	mapped := make(map[string]bool)
	mixed := make(map[string]bool)
	for _, source := range plan.Sources() {
		for _, column := range source.Columns {
			if !strings.HasPrefix(column.Tag, "identity:") {
				continue
			}
			mapped[column.Tag] = true
			if language.PhysicalType(column.Physical) != "uuid" {
				mixed[column.Tag] = true
			}
		}
	}
	for value := range plan.Literals() {
		if mapped[value.Tag()] && !db.ValidUUID(value.Text()) {
			mixed[value.Tag()] = true
		}
	}
	for tag := range mixed {
		delete(mapped, tag)
	}
	return mapped
}

func (c *Compiler) contextUUIDShape(request Request) (native, filter map[string]bool) {
	if len(c.contextUUIDTags) == 0 || request.ContextIDs == TextContextIDs {
		return nil, nil
	}
	for _, def := range c.plan.Reachable(engine.Of(request.Query)) {
		if len(def.Context) == 0 {
			continue
		}
		for _, column := range def.Context[0].Terms {
			if c.contextUUIDTags[column.Tag] {
				if native == nil {
					native = make(map[string]bool)
				}
				native[column.Tag] = true
			}
		}
	}
	if len(native) == 0 || request.ContextIDs == TypedContextIDs {
		return native, nil
	}
	reject := func(value values.GroundTerm) {
		if native[value.Tag()] && !db.ValidUUID(value.Text()) {
			delete(native, value.Tag())
			if filter == nil {
				filter = make(map[string]bool)
			}
			filter[value.Tag()] = true
		}
	}
	for _, term := range request.Query.Terms {
		if value, ok := term.(values.GroundTerm); ok {
			reject(value)
		}
	}
	for _, value := range request.Runtime {
		reject(value)
	}
	for _, fact := range request.Context {
		for _, value := range fact.Terms {
			reject(value)
		}
	}
	for _, value := range request.Candidates {
		reject(value)
	}
	return native, filter
}
