package language

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

type token struct {
	text string
	at   int
	doc  string
}

func lex(source string, captureDocs bool) ([]token, error) {
	var tokens []token
	var documentation []string
	previousEnd := 0
	for i := 0; i < len(source); {
		start := i
		ch, width := utf8.DecodeRuneInString(source[i:])
		if ch == utf8.RuneError && width == 1 {
			return nil, fmt.Errorf("invalid UTF-8 at byte %d", i)
		}
		i += width
		switch {
		case unicode.IsSpace(ch):
			continue
		case ch == '#' || strings.HasPrefix(source[start:], "//"):
			end := strings.IndexByte(source[i:], '\n')
			if end < 0 {
				return tokens, nil
			}
			i += end
			if captureDocs {
				lines := strings.Count(source[previousEnd:start], "\n")
				if lines != 1 {
					documentation = documentation[:0]
				}
				if lines > 0 || previousEnd == 0 {
					markerEnd := start + 1
					if ch == '/' {
						markerEnd++
					}
					documentation = append(documentation, strings.TrimSpace(source[markerEnd:i]))
				}
				previousEnd = i
			}
			continue
		case strings.HasPrefix(source[start:], "/*"):
			end := strings.Index(source[start+2:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("unterminated comment at byte %d", start)
			}
			i = start + 2 + end + 2
			documentation = documentation[:0]
			previousEnd = i
			continue
		case ch == '"':
			for i < len(source) && source[i] != '"' {
				if source[i] == '\n' {
					return nil, fmt.Errorf("newline inside string literal at byte %d", i)
				}
				if source[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(source) {
				return nil, fmt.Errorf("unterminated string at byte %d", start)
			}
			i++
		case unicode.IsLetter(ch) || unicode.IsDigit(ch) || strings.ContainsRune("_@$-", ch):
			for i < len(source) {
				next, n := utf8.DecodeRuneInString(source[i:])
				if !unicode.IsLetter(next) && !unicode.IsDigit(next) && next != '_' && next != '-' {
					break
				}
				i += n
			}
		case strings.ContainsRune("<>=!", ch) && i < len(source) && source[i] == '=':
			i++
		case strings.ContainsRune("(),:;{}.<>?*=|", ch):
		default:
			return nil, fmt.Errorf("unexpected character %q at byte %d", ch, start)
		}
		t := token{text: source[start:i], at: start}
		if len(documentation) > 0 && strings.Count(source[previousEnd:start], "\n") == 1 {
			t.doc = strings.TrimSpace(strings.Join(documentation, " "))
		}
		tokens = append(tokens, t)
		documentation = documentation[:0]
		previousEnd = i
	}
	return tokens, nil
}
