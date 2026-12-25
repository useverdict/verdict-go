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
	needsAOT := m.Config.Driver != "none"
	needsFmt := len(m.Queries) > 0
	needsErrors := false
	needsDecisionTypes := false
	fakeUUID := make(map[string]bool)
	for _, r := range m.Resources {
		tags = append(tags, r.Tag)
		if len(r.Actors) == 1 {
			tags = append(tags, r.Actors[0])
		}
		for _, op := range r.Operations {
			fakeUUID[m.base(r.Tag)] = true
			if sqlOperation(op) {
				needsAOT = true
				continue
			}
			needsDecisionTypes = true
			needsErrors = needsErrors || op == "enforce" || op == "enumerate"
			if len(r.Actors) == 1 {
				fakeUUID[m.base(r.Actors[0])] = true
			}
			for _, binding := range m.Bindings {
				base := m.base(binding.Tag)
				fakeUUID[base] = true
				needsFmt = needsFmt || base == "int64" || base == "bool"
			}
		}
	}
	if needsErrors {
		p.line(`"errors"`)
	}

	if needsAOT {
		p.line(`"useverdict.dev/go/verdict/aot"`)
	}
	if needsDecisionTypes {
		p.line(`verdicttypes "useverdict.dev/go/verdict/types"`)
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
		OnVerifyTables func(context.Context) error
		boundTx bool`)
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
	if m.Config.Driver == "stdsql" {
		p.line(`// NewTx mirrors the generated NewTx constructor: the fake records the
		// transaction and rejects rebinding it to another transaction.
		func NewTx(tx sdk.Tx, grants ...Grant) *Fake {
			f := New(grants...)
			f.Transactions = append(f.Transactions, tx)
			f.boundTx = true
			return f
		}
		`)
	}
	if m.Config.Driver != "none" {
		p.line(`type fakeView struct {
			*Fake
			opts aot.ClientOptions
			boundTx bool
			txErr error
		}

		func (f *Fake) WithOptions(options ...sdk.Option) sdk.Client {
			return (fakeView{Fake: f}).WithOptions(options...)
		}
		func (f *Fake) WithTx(tx sdk.Tx) sdk.Client {
			return (fakeView{Fake: f}).WithTx(tx)
		}
		func (v fakeView) WithOptions(options ...sdk.Option) sdk.Client {
			v.opts = aot.ApplyOptions(v.opts, options...)
			return v
		}
		func (v fakeView) WithTx(tx sdk.Tx) sdk.Client {
			if v.txErr != nil { return v }
			if v.boundTx || v.Fake.boundTx {
				v.txErr = aot.TxRebindError()
				return v
			}
			v.Transactions = append(v.Transactions, tx)
			v.boundTx = true
			return v
		}
		func (v fakeView) Bind(bindings sdk.Bindings) sdk.Client {
			v.Bindings = bindings
			return v
		}
		func (v fakeView) VerifyTables(ctx context.Context) error {
			if v.txErr != nil { return v.txErr }
			return v.Fake.VerifyTables(ctx)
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
		forward := "ctx"
		for _, input := range q.Inputs {
			forward += ", input" + input.Name
		}
		if m.Config.Driver != "none" {
			forward += ", opts..."
			p.line(`func (v fakeView) %s {
				if v.txErr != nil { return %s, v.txErr }
				return v.Fake.%s(%s)
			}`, m.querySignature(q, "sdk."), zero, q.Name, forward)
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
	view := "*Fake"
	rootView := "f"
	if m.Config.Driver != "none" {
		view, rootView = "fakeView", "fakeView{Fake: f}"
		p.line("func (v fakeView) %s() sdk.%sClient { return fake%s{v} }", n, n, n)
	}
	p.line(`type grant%[1]s struct {
		actor %[2]s
		action sdk.%[1]sAction
		id %[3]s
		allow bool
	}
	type fake%[1]s struct { %[5]s }
	var _ sdk.%[4]s = fake%[1]s{}
	func (f *Fake) %[1]s() sdk.%[4]s { return fake%[1]s{%[6]s} }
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
	}`, n, actor, typ, client, view, rootView)
	for _, op := range r.Operations {
		spec := methods[op]
		hook := "f.On" + n + spec.Name
		ctx := ""
		if sqlOperation(op) {
			p.line("func (f fake%s) %s {", n, m.signature(r, op, "sdk."))
		} else {
			ctx = "ctx, "
			p.line("func (f fake%s) %s {", n, decisionSignature(m, r, op, "sdk."))
			p.line(`var call struct { hasContext bool; denial, err error }
				if len(opts) > 0 { call.hasContext, call.denial, call.err = sdk.ValidateDecisionCall(verdicttypes.Op%s, opts...) }`, operationName(op))
			switch op {
			case "enforce":
				p.line(`var denied bool
					denial := call.denial
					if denial == nil { denial = f.opts.Denial }`)
			case "filter", "enumerate":
				p.line("var guardDenied bool")
			}
			emitDecisionMiddleware(p, m, r, op, "f.opts", "f.Bindings.", "f.txErr", true)
			p.line("if f.txErr != nil { return %sf.txErr }", spec.Zero)
			p.line("if call.err != nil { return %scall.err }", spec.Zero)
		}
		if op == "enforce" {
			p.line("if !denied && %s != nil { return %s(ctx, actor, action, id, opts...) }", hook, hook)
		} else {
			p.line("if %s != nil { return %s(%sactor, action%s, opts...) }", hook, hook, ctx, spec.Args)
		}

		switch op {
		case "authorize":
			p.line("return f.decision(actor, action, id), nil")
		case "enforce":
			p.line("if !denied && f.decision(actor, action, id) { return nil }")
			if len(r.Actors) == 1 {
				p.line("kind, actorID := %q, %s", entity(r.Actors[0]), m.decisionText(r.Actors[0], "actor"))
			} else {
				p.line("kind, actorID, err := actor.Identity(); if err != nil && !denied { return err }")
			}
			p.line("denied = true; if denial != nil { return denial }")
			p.line("return aot.Denied(kind, actorID, string(action), %q, %s)", entity(r.Tag), m.decisionText(r.Tag, "id"))
		case "enumerate":
			p.line("return f.list(actor, action, true), false, nil")
		case "filter":
			p.line(`result = make([]%s, 0, len(ids))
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
				outerColumn+" = ANY($1::text::"+m.physical(r.Tag)+"[])", m.decisionText(r.Tag, "id"), m.physical(r.Tag), outerColumn)
		case "sql.authorized_ids":
			p.line(`ids := f.list(actor, action, true)
				args := make([]string, len(ids))
				for i, id := range ids { args[i] = %s }
				fragment, err := aot.Fragment(aot.Template{SQL: %q, ParameterOrigins: []string{"grants"}},
					[]any{aot.EncodeArray(args)}, startParam, %q, "", "")
				if err == nil { fragment.Column = "value" }
				return fragment, err`, m.decisionText(r.Tag, "id"),
				"SELECT value FROM unnest($1::text::"+m.physical(r.Tag)+"[]) AS grants(value)", m.physical(r.Tag))
		}
		p.line("}")
	}
}
