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
}

func lex(source string) ([]token, error) {
	var tokens []token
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
			continue
		case strings.HasPrefix(source[start:], "/*"):
			end := strings.Index(source[start+2:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("unterminated comment at byte %d", start)
			}
			i = start + 2 + end + 2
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
		tokens = append(tokens, token{source[start:i], start})
	}
	return tokens, nil
}
