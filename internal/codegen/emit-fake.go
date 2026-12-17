package codegen

import "strings"

func emitFake(m *model, path string) string {
	var p printer
	p.line("package %s", m.Config.TestPackage)
	p.line("import (")
	if m.Config.Driver != "none" {
		p.line(`"context"`)
	}
	p.line("sdk %q", path)
	client, root := "Client", "Root"
	if m.Config.Driver == "none" {
		client, root = "SQLClient", "SQLRoot"
	}
	var tags []string
	needsAOT := false
	needsFmt := len(m.Queries) > 0
	fakeUUID := make(map[string]bool)
	for _, r := range m.Resources {
		tags = append(tags, r.Tag)
		if len(r.Actors) == 1 {
			tags = append(tags, r.Actors[0])
		}
		for _, op := range r.Operations {
			switch op {
			case "enforce":
				fakeUUID[m.base(r.Tag)] = true
				if len(r.Actors) == 1 {
					fakeUUID[m.base(r.Actors[0])] = true
				}
				needsAOT = true
			case "sql.is_authorized", "sql.authorized_ids":
				fakeUUID[m.base(r.Tag)] = true
				needsAOT = true
			}
		}
	}
	if needsAOT {
		p.line(`"useverdict.dev/go/verdict/aot"`)
	}
	if needsFmt {
		p.line(`"fmt"`)
	}
	for _, q := range m.Queries {
		for _, in := range q.Inputs {
			tags = append(tags, in.Tag)
		}
		if len(q.Outputs) == 1 {
			tags = append(tags, q.Outputs[0].Tag)
		}
	}
	for _, tag := range tags {
		fakeUUID[m.goType(tag, "sdk.")] = true
	}
	if fakeUUID["uuid.UUID"] {
		p.line(`"github.com/google/uuid"`)
	}
	if fakeUUID["pgtype.UUID"] {
		p.line(`"github.com/jackc/pgx/v5/pgtype"`)
	}
	p.line(")")
	p.line("var _ sdk.%s = (*Fake)(nil)", client)
	if len(m.Bindings) > 0 {
		p.line("var _ sdk.%s = (*Fake)(nil)", root)
	}
	p.line(`type Fake struct {
		all bool
		Bindings sdk.Bindings`)
	if m.Config.Driver != "none" {
		p.line(`Transactions []sdk.Tx
		OnVerifyTables func(context.Context) error`)
	}
	for _, r := range m.Resources {
		p.line("grants%s []grant%s", r.Name, r.Name)
		for _, op := range r.Operations {
			spec := methods[op]
			p.line("On%s%s func%s", r.Name, spec.Name, strings.TrimPrefix(m.signature(r, op, "sdk."), spec.Name))
		}
	}
	for _, q := range m.Queries {
		p.line("On%s func%s", q.Name, strings.TrimPrefix(m.querySignature(q, "sdk."), q.Name))
	}
	p.line("}")
	p.line(`type Grant func(*Fake)

	func New(grants ...Grant) *Fake {
		f := &Fake{}
		for _, grant := range grants { grant(f) }
		return f
	}
	func AllowAll(grants ...Grant) *Fake {
		f := New(grants...)
		f.all = true
		return f
	}
	func DenyAll(grants ...Grant) *Fake { return New(grants...) }
	func (f *Fake) Bind(bindings sdk.Bindings) sdk.%s {
		f.Bindings = bindings
		return f
	}
	`, client)
	if m.Config.Driver != "none" {
		p.line(`func (f *Fake) WithTx(tx sdk.Tx) sdk.Client {
		f.Transactions = append(f.Transactions, tx)
		return f
	}
	func (f *Fake) VerifyTables(ctx context.Context) error {
		if f.OnVerifyTables != nil { return f.OnVerifyTables(ctx) }
		return nil
	}`)
	}
	for _, r := range m.Resources {
		emitFakeResource(&p, m, r)
	}
	for _, q := range m.Queries {
		var args []string
		for _, input := range q.Inputs {
			args = append(args, "input"+input.Name+", ")
		}
		zero := "nil"
		if q.Check {
			zero = "false"
		}
		p.line(`func (f *Fake) %s {
			if f.On%s != nil { return f.On%s(ctx, %sopts...) }
			return %s, fmt.Errorf("set On%s to provide a fake result")
		}`, m.querySignature(q, "sdk."), q.Name, q.Name, strings.Join(args, ""), zero, q.Name)
	}
	return p.String()
}

func emitFakeResource(p *printer, m *model, r resource) {
	n, typ, actor := r.Name, m.goType(r.Tag, "sdk."), m.actorType(r, "sdk.")
	client := n + "Client"
	if m.Config.Driver == "none" {
		client = n + "SQLClient"
	}
	p.line(`type grant%[1]s struct {
		actor %[2]s
		action sdk.%[1]sAction
		id %[3]s
		allow bool
	}
	type fake%[1]s struct { *Fake }
	var _ sdk.%[4]s = fake%[1]s{}
	func (f *Fake) %[1]s() sdk.%[4]s { return fake%[1]s{f} }
	func Allow%[1]s(actor %[2]s, action sdk.%[1]sAction, id %[3]s) Grant {
		return func(f *Fake) {
			f.grants%[1]s = append(f.grants%[1]s, grant%[1]s{actor, action, id, true})
		}
	}
	func Deny%[1]s(actor %[2]s, action sdk.%[1]sAction, id %[3]s) Grant {
		return func(f *Fake) {
			f.grants%[1]s = append(f.grants%[1]s, grant%[1]s{actor, action, id, false})
		}
	}
	func (f fake%[1]s) decision(actor %[2]s, action sdk.%[1]sAction, id %[3]s) bool {
		for i := len(f.grants%[1]s)-1; i >= 0; i-- {
			grant := f.grants%[1]s[i]
			if grant.actor == actor && grant.action == action && grant.id == id { return grant.allow }
		}
		return f.all
	}
	func (f fake%[1]s) list(actor %[2]s, action sdk.%[1]sAction, allow bool) []%[3]s {
		result := make([]%[3]s, 0)
		seen := make(map[%[3]s]bool)
		for _, grant := range f.grants%[1]s {
			if grant.actor != actor || grant.action != action || seen[grant.id] { continue }
			seen[grant.id] = true
			if f.decision(actor, action, grant.id) == allow { result = append(result, grant.id) }
		}
		return result
	}`, n, actor, typ, client)
	for _, op := range r.Operations {
		spec := methods[op]
		ctx := "ctx, "
		if strings.HasPrefix(op, "sql.") {
			ctx = ""
		}
		hook := "f.On" + n + spec.Name
		p.line(`func (f fake%s) %s {
			if %s != nil { return %s(%sactor, action%s, opts...) }`, n, m.signature(r, op, "sdk."), hook, hook, ctx, spec.Args)
		switch op {
		case "authorize":
			p.line("return f.decision(actor, action, id), nil")
		case "enforce":
			p.line("if f.decision(actor, action, id) { return nil }")
			if len(r.Actors) == 1 {
				p.line("kind, actorID := %q, %s", entity(r.Actors[0]), m.fakeText(r.Actors[0], "actor"))
			} else {
				p.line("kind, actorID, err := actor.Identity(); if err != nil { return err }")
			}
			p.line("return aot.Denied(kind, actorID, string(action), %q, %s)", entity(r.Tag), m.fakeText(r.Tag, "id"))
		case "authorized_ids":
			p.line("return f.list(actor, action, true), false, nil")
		case "filter":
			p.line(`result := make([]%s, 0, len(ids))
				for _, id := range ids { if f.decision(actor, action, id) { result = append(result, id) } }
				return result, nil`, typ)
		case "sql.is_authorized":
			p.line(`ids := f.list(actor, action, !f.all)
				sql := %q
				if f.all { sql = "NOT ("+sql+")" }
				args := make([]string, len(ids))
				for i, id := range ids { args[i] = %s }
				return aot.Fragment(aot.Template{SQL: sql, ParameterOrigins: []string{"grants"}},
					[]any{aot.EncodeArray(args)}, startParam, %q, %q, col)`,
				outerColumn+" = ANY($1::text::"+m.physical(r.Tag)+"[])", m.fakeText(r.Tag, "id"), m.physical(r.Tag), outerColumn)
		case "sql.authorized_ids":
			p.line(`ids := f.list(actor, action, true)
				args := make([]string, len(ids))
				for i, id := range ids { args[i] = %s }
				fragment, err := aot.Fragment(aot.Template{SQL: %q, ParameterOrigins: []string{"grants"}},
					[]any{aot.EncodeArray(args)}, startParam, %q, "", "")
				if err == nil { fragment.Column = "value" }
				return fragment, err`, m.fakeText(r.Tag, "id"),
				"SELECT value FROM unnest($1::text::"+m.physical(r.Tag)+"[]) AS grants(value)", m.physical(r.Tag))
		}
		p.line("}")
	}
}

func (m *model) fakeText(tag, variable string) string {
	// Nominal UUID types preserve the array/struct representation but lack String.
	// Convert with their base type before formatting.
	if typ := m.base(tag); typ != "string" {
		return typ + "(" + variable + ").String()"
	}
	return "string(" + variable + ")"
}
