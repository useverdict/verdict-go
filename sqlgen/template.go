package sqlgen

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"useverdict.dev/go/verdict/internal/pg"
	"useverdict.dev/go/verdict/internal/sqllex"
)

type templateCall struct {
	rootTable       *pg.RootTable
	operation       string
	actor, resource templateEntity
	action          string
	named           []templateNamed
}

type templateEntity struct {
	typ, expr, physical, qualifier string
	column                         bool
}

type templateNamed struct {
	name           string
	explicitGlobal bool
	value          templateEntity
}

// InlineSQL expands Verdict calls in a PostgreSQL template. Errors identify the
// filename, line, and column of the call. SQL outside the calls keeps its original text.
func (g *Generator) InlineSQL(filename, sqlText string) (string, error) {
	callIndex := 0
	boundCalls := g.bindRootTables(sqlText)
	expanded, err := rewriteTemplate(filename, sqlText, func(call templateCall) (string, error) {
		if callIndex < len(boundCalls) {
			call.rootTable = boundCalls[callIndex].rootTable
			call.resource = boundCalls[callIndex].resource
			call.actor = boundCalls[callIndex].actor
		}
		callIndex++
		return g.inlineCall(call)
	}, func(filename, source, expanded string, replacements []sqlReplacement) error {
		if err := g.lintSelfTable(filename, source, expanded, replacements); err != nil {
			return err
		}
		return g.lintRecursive(filename, source, expanded, replacements)
	})
	if err != nil {
		return "", err
	}
	if err := g.lintTemplate(filename, sqlText); err != nil {
		return "", err
	}
	return expanded, nil
}

func rewriteTemplate(filename, sqlText string, expand func(templateCall) (string, error), lintRecursive func(string, string, string, []sqlReplacement) error) (string, error) {
	tokens := templateTokens(sqlText)
	var out strings.Builder
	var replacements []sqlReplacement
	last := 0
	for i := 0; i+3 < len(tokens); i++ {
		if (i > 0 && tokens[i-1].is(".")) || tokens[i].identifier() != "verdict" ||
			!tokens[i+1].is(".") || !tokens[i+3].is("(") {
			continue
		}
		operation := tokens[i+2].identifier()
		if operation == "" {
			continue
		}
		start := tokens[i].Start
		call, close, err := parseTemplateCall(operation, tokens[i+4:])
		if err != nil {
			return "", templateError(filename, sqlText, start, err)
		}
		fragment, err := expand(call)
		if err != nil {
			return "", templateError(filename, sqlText, start, err)
		}
		i += 4 + close
		out.WriteString(sqlText[last:start])
		outputStart := out.Len()
		out.WriteByte('(')
		indent := templateIndent(sqlText, start)
		body := strings.TrimSuffix(sqllex.FormatIndented(fragment, indent+"  "), "\n")
		if strings.Contains(body, "\n") || strings.HasPrefix(strings.TrimSpace(body), "--") {
			out.WriteByte('\n')
			out.WriteString(body)
			out.WriteByte('\n')
			out.WriteString(indent)
		} else {
			out.WriteString(strings.TrimPrefix(body, indent+"  "))
		}
		out.WriteByte(')')
		last = tokens[i].End
		replacements = append(replacements, sqlReplacement{start, last, outputStart, out.Len()})
	}
	out.WriteString(sqlText[last:])
	expanded := out.String()
	if lintRecursive != nil {
		if err := lintRecursive(filename, sqlText, expanded, replacements); err != nil {
			return "", err
		}
	}
	return expanded, nil
}

type sqlReplacement struct {
	sourceStart, sourceEnd int
	outputStart, outputEnd int
}

// templateOffset maps generated SQL back to the corresponding template call.
func templateOffset(offset int, replacements []sqlReplacement) int {
	source := offset
	for _, replacement := range replacements {
		if offset < replacement.outputStart {
			break
		}
		if offset < replacement.outputEnd {
			return replacement.sourceStart
		}
		source += (replacement.sourceEnd - replacement.sourceStart) - (replacement.outputEnd - replacement.outputStart)
	}
	return source
}

func templateIndent(sql string, start int) string {
	line := sql[strings.LastIndexByte(sql[:start], '\n')+1 : start]
	for i, ch := range line {
		if ch != ' ' && ch != '\t' {
			return line[:i]
		}
	}
	return line
}

func templateError(filename, sqlText string, offset int, err error) error {
	if filename == "" {
		filename = "<sql>"
	}
	before := sqlText[:offset]
	line := strings.Count(before, "\n") + 1
	col := utf8.RuneCountInString(before[strings.LastIndexByte(before, '\n')+1:]) + 1
	return fmt.Errorf("%s:%d:%d: %w", filename, line, col, err)
}

func parseTemplateCall(operation string, tokens []templateToken) (templateCall, int, error) {
	call := templateCall{operation: operation}
	switch operation {
	case "is_authorized", "authorized_ids":
	default:
		return call, 0, fmt.Errorf("unknown Verdict SQL function verdict.%s", operation)
	}
	args, close, err := templateArguments(tokens)
	if err != nil {
		return call, 0, err
	}
	if len(args) < 3 {
		return call, 0, fmt.Errorf("verdict.%s requires actor, action, and resource arguments", operation)
	}
	allowUnbound := operation == "authorized_ids"
	call.actor, err = parseTemplateEntity(args[0], allowUnbound)
	if err != nil {
		return call, 0, fmt.Errorf("actor argument: %w", err)
	}
	var validAction bool
	if len(args[1]) == 1 && args[1][0].Kind == sqllex.Literal {
		call.action, validAction = unquoteTemplateToken(args[1][0].text, '\'')
	}
	if !validAction {
		return call, 0, fmt.Errorf("action must be a single-quoted string literal")
	}
	call.resource, err = parseTemplateEntity(args[2], allowUnbound)
	if err != nil {
		return call, 0, fmt.Errorf("resource argument: %w", err)
	}
	if allowUnbound && (call.actor.expr == "") == (call.resource.expr == "") {
		return call, 0, fmt.Errorf("verdict.authorized_ids requires exactly one unbound entity type")
	}
	var bypassSet bool
	for _, arg := range args[3:] {
		named, err := parseTemplateNamed(arg)
		if err != nil {
			return call, 0, err
		}
		if named.name == "bypass_when" && !named.explicitGlobal {
			if operation != "is_authorized" {
				return call, 0, fmt.Errorf("bypass_when applies only to verdict.is_authorized; verdict.authorized_ids returns an ID set")
			}
			if bypassSet {
				return call, 0, fmt.Errorf("duplicate bypass_when option")
			}
			bypassSet = true
		}
		call.named = append(call.named, named)
	}
	return call, close, nil
}

func templateArguments(tokens []templateToken) ([][]templateToken, int, error) {
	var args [][]templateToken
	depth, brackets, start := 0, 0, 0
	for i, token := range tokens {
		switch {
		case token.is("("):
			depth++
		case token.is(")"):
			if depth == 0 {
				return append(args, tokens[start:i]), i, nil
			}
			depth--
		case token.is("["):
			brackets++
		case token.is("]") && brackets > 0:
			brackets--
		case token.is(",") && depth == 0 && brackets == 0:
			args = append(args, tokens[start:i])
			start = i + 1
		}
	}
	return nil, 0, fmt.Errorf("missing closing parenthesis")
}

func parseTemplateEntity(tokens []templateToken, allowUnbound bool) (templateEntity, error) {
	if allowUnbound && len(tokens) == 1 && tokens[0].Kind == sqllex.Word {
		return templateEntity{typ: tokens[0].text}, nil
	}
	if len(tokens) < 4 || !hasEntityWrapper(tokens) || !tokens[len(tokens)-1].is(")") {
		return templateEntity{}, fmt.Errorf("expected a typed entity argument such as User($1)")
	}
	entity, err := parseTemplateExpression(tokens[2 : len(tokens)-1])
	if err != nil {
		return templateEntity{}, err
	}
	if strings.HasSuffix(entity.physical, "[]") {
		return templateEntity{}, fmt.Errorf("an entity argument requires a scalar PostgreSQL type")
	}
	entity.typ = tokens[0].text
	return entity, nil
}

func hasEntityWrapper(tokens []templateToken) bool {
	return len(tokens) >= 2 && tokens[0].Kind == sqllex.Word && tokens[1].is("(")
}

func parseTemplateNamed(tokens []templateToken) (templateNamed, error) {
	var named templateNamed
	if len(tokens) > 0 && tokens[0].is("$") {
		named.explicitGlobal = true
		tokens = tokens[1:]
	}
	if len(tokens) < 3 || tokens[0].Kind != sqllex.Word || !templateOperator(tokens, 1, "=", ">") {
		return named, fmt.Errorf("expected a named argument such as org_id => sqlc.arg(org_id)")
	}
	named.name = tokens[0].text
	tokens = tokens[3:]
	var err error
	switch {
	case named.name == "bypass_when" && !named.explicitGlobal:
		if len(tokens) == 0 {
			return named, fmt.Errorf("named argument bypass_when: expected a SQL boolean expression")
		}
		named.value.expr = tokens[0].source[tokens[0].Start:tokens[len(tokens)-1].End]
	case named.name == "correlated" && !named.explicitGlobal && len(tokens) == 1 &&
		(tokens[0].identifier() == "true" || tokens[0].identifier() == "false") && tokens[0].Kind == sqllex.Word:
		named.value.expr = tokens[0].identifier()
	case hasEntityWrapper(tokens) && tokens[len(tokens)-1].is(")"):
		named.value, err = parseTemplateEntity(tokens, false)
	default:
		named.value, err = parseTemplateExpression(tokens)
		if strings.HasSuffix(named.value.physical, "[]") {
			err = fmt.Errorf("a global argument requires a scalar PostgreSQL type")
		}
	}
	if err != nil {
		return named, fmt.Errorf("named argument %s: %w", named.name, err)
	}
	return named, nil
}

func parseTemplateExpr(expr string) (templateEntity, error) {
	return parseTemplateExpression(templateTokens(expr))
}

func parseTemplateExpression(tokens []templateToken) (templateEntity, error) {
	var entity templateEntity
	for i := range tokens {
		if !templateOperator(tokens, i, ":", ":") {
			continue
		}
		cast := tokens[i+2:]
		switch {
		case len(cast) == 3 && cast[0].identifier() == "timestamptz" && cast[1].is(":") &&
			(cast[2].identifier() == "s" || cast[2].identifier() == "ms"):
			entity.physical = "timestamptz:" + cast[2].identifier()
		case len(cast) == 1 && cast[0].Kind == sqllex.Word:
			entity.physical = cast[0].identifier()
		case len(cast) == 3 && cast[0].Kind == sqllex.Word && cast[1].is("[") && cast[2].is("]"):
			entity.physical = cast[0].identifier() + "[]"
		default:
			return entity, fmt.Errorf("expected a PostgreSQL type after ::")
		}
		tokens = tokens[:i]
		break
	}
	if placeholder := templatePlaceholder(tokens); placeholder != "" {
		if err := pg.ValidatePlaceholder(placeholder); err != nil {
			return entity, err
		}
		entity.expr = placeholder
		return entity, nil
	}
	switch len(tokens) {
	case 1, 3, 5:
		var parts []string
		for i, token := range tokens {
			if i%2 == 1 {
				if !token.is(".") {
					return entity, templateExpressionError()
				}
				continue
			}
			part := token.identifier()
			if part == "" || len(part) > 63 || !utf8.ValidString(part) || strings.ContainsRune(part, 0) {
				return entity, templateExpressionError()
			}
			parts = append(parts, part)
		}
		if len(parts) > 1 {
			entity.qualifier = parts[len(parts)-2]
		}
		for i, part := range parts {
			parts[i] = pg.Quote(part)
		}
		entity.expr = strings.Join(parts, ".")
		entity.column = true
		return entity, nil
	}
	return entity, templateExpressionError()
}

func templateExpressionError() error {
	return fmt.Errorf("expected a SQL placeholder or qualified column, optionally followed by ::type")
}

func templatePlaceholder(tokens []templateToken) string {
	switch len(tokens) {
	case 1:
		if tokens[0].Kind == sqllex.Parameter {
			return tokens[0].text
		}
	case 2:
		if (tokens[0].is("@") || tokens[0].is(":")) && tokens[1].Kind == sqllex.Word {
			return tokens[0].text + tokens[1].text
		}
	case 6:
		if tokens[0].identifier() == "sqlc" && tokens[1].is(".") &&
			tokens[3].is("(") && tokens[4].Kind == sqllex.Word && tokens[5].is(")") {
			name := tokens[2].identifier()
			if name == "arg" || name == "narg" {
				return "sqlc." + name + "(" + tokens[4].text + ")"
			}
		}
	}
	return ""
}

type templateToken struct {
	sqllex.Token
	text   string
	source string
}

func templateTokens(sql string) []templateToken {
	var tokens []templateToken
	for token := range sqllex.TemplateTokens(sql) {
		if token.Kind != sqllex.Comment {
			tokens = append(tokens, templateToken{token, sql[token.Start:token.End], sql})
		}
	}
	return tokens
}

func templateOperator(tokens []templateToken, i int, first, second string) bool {
	return i+1 < len(tokens) && tokens[i].is(first) && tokens[i+1].is(second) && tokens[i].End == tokens[i+1].Start
}

func (t templateToken) is(text string) bool {
	return t.Kind == sqllex.Other && t.text == text
}

func (t templateToken) identifier() string {
	switch t.Kind {
	case sqllex.Word:
		return strings.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + ('a' - 'A')
			}
			return r
		}, t.text)
	case sqllex.Identifier:
		name, _ := unquoteTemplateToken(t.text, '"')
		return name
	default:
		return ""
	}
}

func unquoteTemplateToken(text string, quote byte) (string, bool) {
	if len(text) < 2 || text[0] != quote || text[len(text)-1] != quote {
		return "", false
	}
	text = text[1 : len(text)-1]
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		out.WriteByte(text[i])
		if text[i] == quote {
			i++
			if i == len(text) || text[i] != quote {
				return "", false
			}
		}
	}
	return out.String(), true
}
