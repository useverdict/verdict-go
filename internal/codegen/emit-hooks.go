package codegen

import "strings"

func decisionSignature(m *model, r resource, op, pkg string) string {
	sig := m.signature(r, op, pkg)
	result := map[string]string{
		"authorize": "(allowed bool, err error)",
		"enforce":   "(err error)",
		"filter":    "(result []" + m.goType(r.Tag, pkg) + ", err error)",
		"enumerate": "(result []" + m.goType(r.Tag, pkg) + ", truncated bool, err error)",
	}
	return sig[:strings.LastIndex(sig, ") ")+2] + result[op]
}

// emitDecisionHooks wires up the metadata shared by real and fake operations.
func emitDecisionHooks(p *printer, m *model, r resource, op, hooks, bindings, hasContext string, fake bool) {
	p.line("if len(%s) > 0 {", hooks)
	operation := map[string]string{
		"authorize": "Authorize", "enforce": "Enforce", "filter": "Filter", "enumerate": "Enumerate",
	}
	p.line("start := verdicttypes.DecisionStart{Operation: verdicttypes.Op%s, Action: string(action), ResourceKind: %q, HasContext: %s}", operation[op], entity(r.Tag), hasContext)
	pkg := ""
	if fake {
		pkg = "sdk."
	}
	if len(r.Actors) == 1 {
		tag := r.Actors[0]
		p.line("start.ActorKind, start.ActorID = %q, %s", entity(tag), m.decisionID(tag, "actor", pkg))
	} else {
		p.line("start.ActorKind, start.ActorID = actor.DecisionIdentity()")
	}
	switch op {
	case "authorize", "enforce":
		p.line("start.ResourceID = %s", m.decisionID(r.Tag, "id", pkg))
	case "enumerate":
		p.line(`start.EnumeratedField = "resource"`)
	case "filter":
		p.line(`if len(ids) > 0 {
			start.CandidateIDs = make([]verdicttypes.DecisionID, len(ids))
			for i, id := range ids { start.CandidateIDs[i] = %s }
		}`, m.decisionID(r.Tag, "id", pkg))
	}
	if len(m.Bindings) > 0 {
		p.line("start.Bindings = map[string]string{")
		for _, binding := range m.Bindings {
			p.line("%q: %s,", binding.Original, m.decisionText(binding.Tag, bindings+binding.Name))
		}
		p.line("}")
	}
	p.line(`var finish func(verdicttypes.DecisionEvent)
		ctx, finish = aot.StartHooks(ctx, %s, start)
		defer func() {
			event := verdicttypes.DecisionEvent{Outcome: verdicttypes.OutcomeAllowed, Err: err}
			if err != nil { event.Outcome = verdicttypes.OutcomeError }`, hooks)
	switch op {
	case "authorize":
		p.line(`event.Allowed = err == nil && allowed
			if err == nil && !allowed { event.Outcome = verdicttypes.OutcomeDenied }`)
	case "enforce":
		if fake {
			p.line(`var deniedErr *verdicttypes.AuthorizationDeniedError
				if denied || err != nil && (errors.As(err, &deniedErr) || errors.Is(err, denial)) { event.Outcome = verdicttypes.OutcomeDenied }`)
		} else {
			p.line("if denied { event.Outcome = verdicttypes.OutcomeDenied }")
		}
		p.line("event.Allowed = err == nil")
	case "enumerate":
		if fake {
			p.line(`var exceeded *verdicttypes.EnumerationLimitExceededError
				event.Truncated = truncated || errors.As(err, &exceeded)`)
		} else {
			p.line("event.Truncated = limited")
		}
	}
	if op == "filter" || op == "enumerate" {
		p.line(`if len(result) > 0 {
			event.AllowedIDs = make([]verdicttypes.DecisionID, len(result))
			for i, id := range result { event.AllowedIDs[i] = %s }
		}`, m.decisionID(r.Tag, "id", pkg))
	}
	p.line("finish(event)\n}()\n}")
}

func (m *model) decisionText(tag, variable string) string {
	switch typ := m.base(tag); typ {
	case "uuid.UUID", "pgtype.UUID":
		return typ + "(" + variable + ").String()"
	case "int64", "bool":
		return "fmt.Sprint(" + variable + ")"
	default:
		return "string(" + variable + ")"
	}
}

// decisionID emits a constructor and a non-capturing formatter for defined IDs.
func (m *model) decisionID(tag, variable, pkg string) string {
	typ, base := m.goType(tag, pkg), m.base(tag)
	if typ == base {
		return "verdicttypes.NewDecisionID(" + variable + ")"
	}
	return "verdicttypes.NewFormattedDecisionID(" + variable + ", func(value any) string { return " +
		m.decisionText(tag, "value.("+typ+")") + " })"
}
