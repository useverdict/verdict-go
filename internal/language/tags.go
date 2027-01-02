package language

import (
	"cmp"
	"slices"
	"strings"
)

func (p *parser) statementTag() StatementTag {
	text := p.next()
	if !strings.HasPrefix(text, "#") {
		p.fail("expected tag")
		return StatementTag{}
	}
	key, value, hasValue := strings.Cut(text[1:], ":")
	if strings.HasPrefix(value, "\"") {
		value = p.decodeString(value)
	}
	if hasValue && value == "" {
		p.fail("empty tag value")
	}
	return StatementTag{key, value}
}

// statementTags combines inherited and postfix tags without modifying the scope.
func (p *parser) statementTags() []StatementTag {
	var tags []StatementTag
	for _, scope := range p.scopes {
		tags = append(tags, scope...)
	}
	for strings.HasPrefix(p.peek(), "#") {
		tags = append(tags, p.statementTag())
	}
	slices.SortFunc(tags, func(a, b StatementTag) int {
		return cmp.Or(cmp.Compare(a.Key, b.Key), cmp.Compare(a.Value, b.Value))
	})
	return slices.Compact(tags)
}
