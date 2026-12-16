package engine

import (
	"maps"
	"slices"
	"strings"

	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/values"
)

type tagSet map[string]bool

// InferQualifier returns the logical qualifier for a single known output type.
func (p *Plan) InferQualifier(relation Relation, position int) string {
	tags := p.types[relation]
	if position < 0 || position >= len(tags) || len(tags[position]) != 1 {
		return ""
	}
	for tag := range tags[position] {
		switch tag {
		case "integer":
			return "int"
		case "string", "boolean":
			return tag
		default:
			if strings.HasPrefix(tag, "identity:") {
				return strings.TrimPrefix(tag, "identity:")
			}
		}
	}
	return ""
}

// PositionTags returns the inferred tags for one relation position.
func (p *Plan) PositionTags(relation Relation, position int) []string {
	tags := p.types[relation]
	if position < 0 || position >= len(tags) {
		return nil
	}
	return slices.Sorted(maps.Keys(tags[position]))
}

// ClauseTags returns the inferred term tags for one clause head position.
func (p *Plan) ClauseTags(clause Clause, position int) []string {
	return slices.Sorted(maps.Keys(p.termTypes(clause.Head.Terms[position], p.typeBindings(clause))))
}

// MayCompareIdentity checks whether either operand can contain an identity.
func (p *Plan) MayCompareIdentity(clause Clause, left, right values.Term) bool {
	bindings := p.typeBindings(clause)
	for _, operand := range []values.Term{left, right} {
		tags := p.termTypes(operand, bindings)
		if len(tags) == 0 {
			return true
		}
		for tag := range tags {
			if tag == "any" || strings.HasPrefix(tag, "identity:") {
				return true
			}
		}
	}
	return false
}

func (p *Plan) inferTypes() {
	p.types = make(map[Relation][]tagSet, len(p.order))
	for _, def := range p.order {
		tags := make([]tagSet, def.Arity)
		for i := range tags {
			tags[i] = make(tagSet)
			for _, source := range def.Sources {
				tags[i][source.Columns[i].Tag] = true
			}
			for _, context := range def.Context {
				tags[i][context.Terms[i].Tag] = true
			}
			for _, fact := range def.Facts {
				tags[i][fact.Terms[i].Tag()] = true
			}
		}
		p.types[def.Relation] = tags
	}
	for changed := true; changed; {
		changed = false
		for _, def := range p.order {
			for _, clause := range def.Clauses {
				bindings := p.typeBindings(clause)
				for _, i := range clause.Unbound {
					variable := clause.Head.Terms[i].(values.Variable)
					bindings[variable.Name] = tagSet{"any": true}
				}
				for i, term := range clause.Head.Terms {
					dst := p.types[def.Relation][i]
					for tag := range p.termTypes(term, bindings) {
						if !dst[tag] {
							dst[tag], changed = true, true
						}
					}
				}
			}
		}
	}
}

func (p *Plan) typeBindings(clause Clause) map[string]tagSet {
	bindings := make(map[string]tagSet)
	for _, join := range clause.Joins {
		for i, term := range join.Terms {
			variable, ok := term.(values.Variable)
			if !ok {
				continue
			}
			tags := bindings[variable.Name]
			if tags == nil {
				tags = make(tagSet)
				bindings[variable.Name] = tags
			}
			if variable.Type != "" {
				tags[language.Tag(variable.Type)] = true
				continue
			}
			for tag := range p.types[join.Relation][i] {
				tags[tag] = true
			}
		}
	}
	for _, equality := range clause.Equalities {
		bindings[equality.Name] = p.termTypes(equality.Term, bindings)
	}
	return bindings
}

func (p *Plan) termTypes(term values.Term, bindings map[string]tagSet) tagSet {
	switch term := term.(type) {
	case values.GroundTerm:
		return tagSet{term.Tag(): true}
	case values.Runtime:
		if tag := p.runtimeTypes[string(term)]; tag != "" {
			return tagSet{tag: true}
		}
		return tagSet{"any": true}
	case values.Variable:
		if term.Type != "" {
			return tagSet{language.Tag(term.Type): true}
		}
		return bindings[term.Name]
	default:
		return nil
	}
}
