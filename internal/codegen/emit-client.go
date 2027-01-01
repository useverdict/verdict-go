package codegen

import (
	"fmt"
	"slices"
	"strings"
)

func emitResource(p *printer, m *model, r resource) {
	name, typ := r.Name, m.goType(r.Tag, "")
	p.line("type %sAction string", name)
	p.line("const (")
	for _, action := range r.Actions {
		p.line("%s%s %sAction = %q", name, goName(action), name, action)
	}
	p.line(")")
	if len(r.Actors) > 1 {
		p.line("type %sActor = actorRef", name)
	}
	if r.hasSQL() {
		p.line("type %sSQLClient interface {", name)
		for _, op := range r.Operations {
			if sqlOperation(op) {
				p.line("%s", m.signature(r, op, ""))
			}
		}
		p.line("}")
		p.line("type sqlClient%s struct { bindings Bindings }", name)
		p.line("func (c sqlClient) %s() %sSQLClient { return sqlClient%s{bindings: c.bindings} }", name, name, name)
		for _, op := range r.Operations {
			if sqlOperation(op) {
				emitOperation(p, m, r, op)
			}
		}
	}
	if m.Config.Driver == "none" {
		return
	}
	p.line("type %sClient interface {", name)
	for _, op := range r.Operations {
		p.line("%s", m.signature(r, op, ""))
	}
	p.line("}")
	if slices.Contains(r.Operations, "filter") {
		p.line("type %sFilterer interface { %s }", name, m.signature(r, "filter", ""))
		p.line(`func Filter%ss[T any](ctx context.Context, c %sFilterer, actor %s, action %sAction, items []T, idFn func(T) %s, opts ...CallOption) ([]T, error) {
			ids := make([]%s, len(items))
			for i, item := range items { ids[i] = idFn(item) }
			filtered, err := c.FilterIDs(ctx, actor, action, ids, opts...)
			if err != nil { return nil, err }
			allowed := make(map[%s]bool, len(filtered))
			for _, id := range filtered { allowed[id] = true }
			result := make([]T, 0, len(filtered))
			for i, item := range items { if allowed[ids[i]] { result = append(result, item) } }
			return result, nil
		}`, name, name, m.actorType(r, ""), name, typ, typ, typ)
	}
	if r.hasSQL() {
		p.line("type client%s struct { c client; sqlClient%s }", name, name)
		p.line("func (c client) %s() %sClient { return client%s{c: c, sqlClient%s: sqlClient%s{bindings: c.bindings}} }", name, name, name, name, name)
	} else {
		p.line("type client%s struct { c client }", name)
		p.line("func (c client) %s() %sClient { return client%s{c: c} }", name, name, name)
	}
	taggedFilter := slices.ContainsFunc(r.Variants, func(v variant) bool {
		c, exists := v.Calls["filter"]
		return exists && !c.NativeProjection
	})
	if slices.Contains(r.Operations, "enumerate") || taggedFilter {
		emitDecoder(p, m, "decode"+name+"Resource", typ, []parameter{{Tag: r.Tag}})
	}
	if slices.ContainsFunc(r.Variants, func(v variant) bool { return v.Calls["filter"].NativeProjection }) {
		p.line(`func decode%sNativeResource(rows aot.Rows) (%s, error) {
			var value %s
			if err := rows.Scan(&value); err != nil { var zero %s; return zero, err }
			return %s(value), nil
		}`, name, typ, m.base(r.Tag), typ, typ)
	}
	selected := make(map[string]bool)
	for _, op := range r.Operations {
		if op == "enforce" {
			op = "authorize"
		}
		if !selected[op] && !sqlOperation(op) {
			emitOperation(p, m, r, op)
			selected[op] = true
		}
	}
	if slices.Contains(r.Operations, "authorize") {
		p.line("func (r client%s) %s {", name, decisionSignature(m, r, "authorize", ""))
		p.line("call := collectOptions(opts)")
		emitDecisionMiddleware(p, m, r, "authorize", "r.c.opts", "r.c.bindings.", "r.c.txErr", false)
		p.line("if r.c.txErr != nil { return false, r.c.txErr }")
		p.line("return r.check(ctx, actor, action, id, call)\n}")
	}
	if slices.Contains(r.Operations, "enforce") {
		p.line("func (r client%s) %s {", name, decisionSignature(m, r, "enforce", ""))
		p.line("call := collectOptions(opts); var denied bool")
		emitDecisionMiddleware(p, m, r, "enforce", "r.c.opts", "r.c.bindings.", "r.c.txErr", false)
		p.line(`if r.c.txErr != nil { return r.c.txErr }
			if call.err != nil { return call.err }
			if !denied {
				allowed, err := r.check(ctx, actor, action, id, call)
				if allowed || err != nil { return err }
				denied = true
			}
			if call.denial != nil { return call.denial }
			if r.c.opts.Denial != nil { return r.c.opts.Denial }`)

		if len(r.Actors) == 1 {
			p.line("kind, actorID := %q, %s", entity(r.Actors[0]), m.decisionText(r.Actors[0], "actor"))
		} else {
			p.line("kind, actorID, _ := actor.Identity()")
		}
		p.line(`return aot.Denied(kind, actorID, string(action), %q, %s)
		}`, entity(r.Tag), m.decisionText(r.Tag, "id"))
	}
}

func emitOperation(p *printer, m *model, r resource, op string) {
	sig := m.signature(r, op, "")
	if op == "filter" || op == "enumerate" {
		sig = decisionSignature(m, r, op, "")
	}
	if op == "authorize" {
		sig = strings.Replace(sig, "Authorize(", "check(", 1)
		sig = strings.Replace(sig, "opts ...CallOption", "call callOptions", 1)
	}
	zero := methods[op].Zero
	if strings.HasPrefix(op, "sql.") {
		zero = fmt.Sprintf(zero, "")
	}
	receiver, bindings := "client", "r.c.bindings."
	if sqlOperation(op) {
		receiver, bindings = "sqlClient", "r.bindings."
	}
	p.line("func (r %s%s) %s {", receiver, r.Name, sig)
	if op == "authorize" {
		p.line("if r.c.txErr != nil { return false, r.c.txErr }")
	}
	if op != "authorize" {
		p.line("call := collectOptions(opts)")
	}
	if op == "enumerate" {
		p.line("var limited bool")
	}
	if op == "filter" {
		p.line("call.validateFilter()")
	}
	if op == "filter" || op == "enumerate" {
		p.line("var guardDenied bool")
		emitDecisionMiddleware(p, m, r, op, "r.c.opts", "r.c.bindings.", "r.c.txErr", false)
		p.line("if r.c.txErr != nil { return %sr.c.txErr }", zero)
	}
	p.line("if call.err != nil { return %scall.err }", zero)
	if op == "filter" {
		p.line("if len(ids) == 0 { return []%s{}, nil }", m.goType(r.Tag, ""))
	}
	if len(r.Actors) > 1 {
		p.line("kind, actorID, err := actor.Identity()")
	} else {
		p.line("kind := %q; actorID, err := encode%s(actor)", entity(r.Actors[0]), codec(r.Actors[0]))
	}
	p.line("if err != nil { return %serr }; _ = actorID", zero)
	for _, field := range m.Bindings {
		emitBinding(p, field, zero, bindings+field.Name)
	}
	if op == "authorize" {
		p.line(`resourceID, err := encode%s(id)
			if err != nil { return false, err }; _ = resourceID`, codec(r.Tag))
	}
	if op == "filter" {
		p.line(`for _, id := range ids {
			if _, err := encode%s(id); err != nil { return nil, err }
		}`, codec(r.Tag))
	}
	p.line("switch {")
	for _, v := range r.Variants {
		c, ok := v.Calls[op]
		if !ok {
			continue
		}
		template, args := callArgs(c)
		if m.Config.SQLVariants == "shared" {
			actors := make([]string, len(r.Actors))
			for i, actor := range r.Actors {
				actors[i] = fmt.Sprintf("kind == %q", entity(actor))
			}
			actions := make([]string, len(v.SharedActions))
			for i, action := range v.SharedActions {
				actions[i] = "action == " + r.Name + goName(action)
			}
			p.line("case (%s) && (%s):", strings.Join(actors, " || "), strings.Join(actions, " || "))
		} else {
			p.line("case kind == %q && action == %s%s:", entity(v.Actor), r.Name, goName(v.Action))
		}
		if c.StaticFalse && op == "authorize" {
			p.line("return false, nil")
			continue
		}
		if c.StaticFalse && op == "enumerate" {
			p.line("return nil, false, nil")
			continue
		}
		switch op {
		case "authorize":
			p.line("return aot.Check(ctx, r.c.db, %s, %s)", template, args)
		case "enumerate":
			p.line(`result, limited, err = aot.Read(ctx, r.c.db, %s, %s, call.limit, decode%sResource)
				if err == nil && limited && call.throw {
					return nil, false, &verdicttypes.EnumerationLimitExceededError{Limit: call.limit}
				}
				return result, limited && call.truncate, err`, template, args, r.Name)
		case "filter":
			decoder := "decode" + r.Name + "Resource"
			if c.NativeProjection {
				decoder = "decode" + r.Name + "NativeResource"
			}
			p.line(`return aot.Filter(ctx, r.c.db, ids, call.chunkSize, func(ctx context.Context, db aot.Adapter, chunk []%s) ([]%s, error) {
				candidates := make([]string, len(chunk))
				for i, id := range chunk {
					value, err := encode%s(id)
					if err != nil { return nil, err }
					candidates[i] = value
				}
				result, _, err := aot.Read(ctx, db, %s, %s, 0, %s)
				return result, err
			})`, m.goType(r.Tag, ""), m.goType(r.Tag, ""), codec(r.Tag), template, args, decoder)
		case "sql.is_authorized":
			correlatedTemplate, correlatedArgs := callArgs(v.CorrelatedExists)
			p.line("if call.correlated { return aot.Fragment(%s, %s, startParam, %q, %q, col) }",
				correlatedTemplate, correlatedArgs, m.physical(r.Tag), outerColumn)
			p.line("return aot.Fragment(%s, %s, startParam, %q, %q, col)", template, args, m.physical(r.Tag), outerColumn)
		case "sql.authorized_ids":
			p.line(`fragment, err := aot.Fragment(%s, %s, startParam, %q, "", "")
				if err == nil { fragment.Column = "value" }
				return fragment, err`, template, args, m.physical(r.Tag))
		}
	}
	p.line("}")
	p.line(`return %sfmt.Errorf("unsupported actor/action combination for %%q", action)`, zero)
	p.line("}")
}

func emitQuery(p *printer, m *model, q customQuery) {
	zero := "false, "
	if !q.Check {
		zero = "nil, "
		typ := strings.TrimPrefix(m.queryResult(q, ""), "[]")
		if len(q.Outputs) > 1 {
			p.line("type %s struct {", typ)
			for _, out := range q.Outputs {
				p.line("%s %s", out.Name, m.goType(out.Tag, ""))
			}
			p.line("}")
		}
		emitDecoder(p, m, "decode"+q.Name+"Row", typ, q.Outputs)
	}
	p.line("func (c client) %s {", m.querySignature(q, ""))
	p.line("if c.txErr != nil { return %sc.txErr }", zero)
	p.line("call := collectOptions(opts); if call.err != nil { return %scall.err }", zero)
	var polymorphic []parameter
	for _, input := range q.Inputs {
		if input.Tag == entityUnion {
			p.line("kind%s, value%s, err := input%s.Identity()", input.Name, input.Name, input.Name)
			p.line("if err != nil { return %serr }; _ = value%s", zero, input.Name)
			polymorphic = append(polymorphic, input)
		} else {
			emitBinding(p, input, zero, "input"+input.Name)
		}
	}
	dispatch := len(polymorphic) != 0 && m.Config.SQLVariants != "shared"
	if dispatch {
		p.line("switch {")
	} else {
		for _, field := range polymorphic {
			kinds := make([]string, len(field.Entities))
			for i, tag := range field.Entities {
				kinds[i] = fmt.Sprintf("%q", entity(tag))
			}
			p.line(`switch kind%s { case %s: default: return %sfmt.Errorf("unsupported entity type %%q for %s", kind%s) }`,
				field.Name, strings.Join(kinds, ", "), zero, field.Name, field.Name)
			p.line(`kind%s = "identity:" + kind%s`, field.Name, field.Name)
		}
	}
	for _, variant := range q.Variants {
		if dispatch {
			conditions := make([]string, len(polymorphic))
			for i, field := range polymorphic {
				conditions[i] = fmt.Sprintf("kind%s == %q", field.Name, entity(variant.Tags[i]))
			}
			p.line("case %s:", strings.Join(conditions, " && "))
		}
		if variant.Call.Index < 0 {
			p.line("return false, nil")
			continue
		}
		for _, field := range m.Bindings {
			if slices.Contains(variant.Call.Args, "value"+field.Name) {
				emitBinding(p, field, zero, "c.bindings."+field.Name)
			}
		}
		template, args := callArgs(variant.Call)
		if q.Check {
			p.line("return aot.Check(ctx, c.db, %s, %s)", template, args)
		} else {
			p.line(`rows, truncated, err := aot.Read(ctx, c.db, %s, %s, call.limit, decode%sRow)
				if err == nil && truncated && call.throw { return nil, &verdicttypes.QueryLimitExceededError{Limit: call.limit} }
				return rows, err`, template, args, q.Name)
		}
	}
	if dispatch {
		p.line(`default: return %sfmt.Errorf("unsupported entity types for %s") }`, zero, q.Name)
	}
	p.line("}")
}
