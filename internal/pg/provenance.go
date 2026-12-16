package pg

import (
	"slices"
	"strings"
	"unicode"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type provenanceStep struct {
	summary, call, filters, doc string
	depth                       int
	declaration                 bool
}

type sqlArm struct {
	sql        string
	provenance []provenanceStep
	scope      *selectScope
}

func (arm sqlArm) render(label string) string {
	if len(arm.provenance) <= 1 || label != "" {
		if label == "" && len(arm.provenance) == 1 && !arm.provenance[0].declaration {
			label = "Via: "
		}
		return annotateSteps(arm.sql, label, arm.provenance)
	}
	var filters []string
	leaf := -1
	for i, step := range arm.provenance {
		if step.filters != "" && !slices.Contains(filters, step.filters) {
			filters = append(filters, step.filters)
		}
		if leaf == -1 && !step.declaration {
			leaf = i
		}
	}
	if leaf == -1 {
		return annotateSteps(arm.sql, label, arm.provenance)
	}
	note := "Via: " + breadcrumb(arm.provenance)
	if len(filters) != 0 {
		note += " " + strings.Join(filters, " ")
	}
	notes := []string{note, arm.provenance[leaf].doc}
	for _, step := range arm.provenance {
		if step.declaration && strings.HasPrefix(step.summary, "@context ") && !slices.Contains(notes, step.summary) {
			notes = append(notes, step.summary, step.doc)
		}
	}
	return annotateSQL(arm.sql, notes...)
}

// breadcrumb groups conjunctive siblings at the same depth so each arrow
// follows a rule into its actual inputs.
func breadcrumb(steps []provenanceStep) string {
	var calls []string
	for len(steps) != 0 {
		step := steps[0]
		end := 1
		for end < len(steps) && steps[end].depth > step.depth {
			end++
		}
		call := step.call
		if end > 1 {
			inputs := breadcrumb(steps[1:end])
			if strings.Contains(inputs, " and ") {
				inputs = "(" + inputs + ")"
			}
			call += " -> " + inputs
		}
		calls = append(calls, call)
		steps = steps[end:]
	}
	return strings.Join(calls, " and ")
}

// renderArms moves repeated prefixes above each consecutive set of arms.
// Consecutive grouping preserves the order of SQL tokens and alternatives.
func renderArms(arms []sqlArm, separator string, render func(sqlArm) string) string {
	shared := sharedSteps(arms)
	var branches []string
	for i := 0; i < len(arms); {
		arm := arms[i]
		arm.provenance = arm.provenance[len(shared):]
		if len(arm.provenance) != 0 {
			end := i + 1
			for end < len(arms) && len(arms[end].provenance) > len(shared) &&
				arms[end].provenance[len(shared)] == arm.provenance[0] {
				end++
			}
			if end > i+1 && end-i < len(arms) {
				group := slices.Clone(arms[i:end])
				for j := range group {
					group[j].provenance = group[j].provenance[len(shared):]
				}
				branches = append(branches, renderArms(group, separator, render))
				i = end
				continue
			}
		}
		branches = append(branches, render(arm))
		i++
	}
	return annotateSteps(strings.Join(branches, separator), "Shared: ", shared)
}

// sharedSteps finds the common outer derivation in a set of alternative arms.
func sharedSteps(arms []sqlArm) []provenanceStep {
	if len(arms) < 2 {
		return nil
	}
	shared := arms[0].provenance
	for _, arm := range arms[1:] {
		n := 0
		for n < min(len(shared), len(arm.provenance)) && shared[n] == arm.provenance[n] {
			n++
		}
		shared = shared[:n]
	}
	return shared
}

type selectScope struct {
	from       string
	tests      []string
	columns    []termSQL
	provenance []provenanceStep
}

func (r *renderer) ruleArm(relation engine.Relation, clause engine.Clause, gate bool, arms map[int]sqlArm) sqlArm {
	arm := r.rule(relation, clause, gate, arms)
	arm.provenance = append(clauseSteps(clause), arm.provenance...)
	return arm
}

func appendInputSteps(steps, input []provenanceStep) []provenanceStep {
	for _, step := range input {
		step.depth++
		steps = append(steps, step)
	}
	return steps
}

func clauseSteps(clause engine.Clause) []provenanceStep {
	return ruleSteps(clause.Provenance, clause.Head.Terms, clause.LiteralFilters)
}

func ruleSteps(provenance *language.RuleProvenance, head []values.Term, filters []engine.LiteralFilter) []provenanceStep {
	if provenance == nil {
		return nil
	}
	step := provenanceStep{summary: provenance.Summary(head), call: provenance.Call(head), doc: provenance.Doc}
	for _, filter := range filters {
		literals := make([]string, len(filter.Values))
		for i, value := range filter.Values {
			literals[i] = language.DescribeTerm(value)
		}
		slices.Sort(literals)
		step.filters += " [" + language.DescribeTerm(filter.Term) + ": " + strings.Join(literals, " | ") + "]"
	}
	step.filters = strings.TrimSpace(step.filters)
	return []provenanceStep{step}
}

func declarationSteps(provenance *language.DeclarationProvenance) []provenanceStep {
	if provenance == nil {
		return nil
	}
	return []provenanceStep{{
		summary: provenance.Source + " declare " + provenance.Signature,
		call:    strings.SplitN(provenance.Signature, "(", 2)[0], doc: provenance.Doc, declaration: true,
	}}
}

func annotateSteps(sql, label string, steps []provenanceStep) string {
	if len(steps) == 0 {
		return sql
	}
	var notes []string
	for _, step := range steps {
		summary := label + step.summary
		if step.filters != "" {
			summary += " " + step.filters
		}
		notes = append(notes, summary, step.doc)
	}
	return annotateSQL(sql, notes...)
}

func annotateSQL(sql string, notes ...string) string {
	var out strings.Builder
	for _, note := range notes {
		note = strings.Join(strings.FieldsFunc(note, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
		}), " ")
		if strings.HasPrefix(note, "name:") {
			note = "Doc: " + note
		}
		if note != "" {
			out.WriteString("-- " + note + "\n")
		}
	}
	if out.Len() == 0 {
		return sql
	}
	out.WriteString(sql)
	return out.String()
}
