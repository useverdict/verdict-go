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

func operationName(op string) string {
	return map[string]string{
		"authorize": "Authorize", "enforce": "Enforce", "filter": "Filter", "enumerate": "Enumerate",
	}[op]
}

// emitDecisionMiddleware wires up the metadata shared by real and fake operations.
func emitDecisionMiddleware(p *printer, m *model, r resource, op, options, bindings, txErr string, fake bool) {
	p.line("if len(%s.Hooks) + len(%s.Guards) > 0 {", options, options)
	p.line("start := verdicttypes.DecisionStart{Operation: verdicttypes.Op%s, Action: string(action), ResourceKind: %q, HasContext: call.hasContext}", operationName(op), entity(r.Tag))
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
		ctx, finish = aot.StartHooks(ctx, %s.Hooks, start)
		defer func() {
			event := verdicttypes.DecisionEvent{Outcome: verdicttypes.OutcomeAllowed, Err: err}
			if err != nil { event.Outcome = verdicttypes.OutcomeError }`, options)
	switch op {
	case "authorize":
		p.line(`event.Allowed = err == nil && allowed
			if err == nil && !allowed { event.Outcome = verdicttypes.OutcomeDenied }`)
	case "enforce":
		if fake {
			p.line(`var deniedErr *verdicttypes.AuthorizationDeniedError
				if denied || %s == nil && call.err == nil && err != nil && (errors.As(err, &deniedErr) || errors.Is(err, denial)) { event.Outcome = verdicttypes.OutcomeDenied }`, txErr)
		} else {
			p.line("if denied { event.Outcome = verdicttypes.OutcomeDenied }")
		}
		p.line("event.Allowed = err == nil")
	case "filter", "enumerate":
		p.line("if guardDenied { event.Outcome = verdicttypes.OutcomeDenied }")
		if op == "filter" {
			break
		}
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
	p.line("finish(event)\n}()")
	p.line("if %s == nil && call.err == nil && len(%s.Guards) > 0 {", txErr, options)
	p.line("guard := verdicttypes.EvaluateGuards(ctx, %s.Guards, start)", options)
	switch op {
	case "authorize":
		p.line("if guard.Denied { return false, nil }")
	case "enforce":
		p.line("denied = guard.Denied; if denied && guard.Err != nil { return guard.Err }")
	case "enumerate":
		p.line("if guard.Denied { guardDenied = true; return nil, false, nil }")
	case "filter":
		typ := m.goType(r.Tag, pkg)
		p.line(`if guard.Denied { guardDenied = true; return []%[1]s{}, nil }
			if len(guard.ExcludedIDs) > 0 {
				kept := make([]%[1]s, 0, len(ids))
				for i, id := range ids {
					if !guard.ExcludedIDs[i] { kept = append(kept, id) }
				}
				if len(kept) == 0 { return kept, nil }
				ids = kept
			}`, typ)
	}
	p.line("}\n}")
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
