package language

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type token struct {
	text string
	at   int
	doc  string
}

// Existing mapped policies use unquoted UUIDs as identity IDs.
var uuidLiteral = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b`)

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
		case strings.ContainsRune(" \t\n\r", ch):
			continue
		case strings.HasPrefix(source[start:], "//"):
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
					markerEnd := start + 2
					documentation = append(documentation, strings.TrimSpace(source[markerEnd:i]))
				}
				previousEnd = i
			}
			continue
		case ch == '#':
			for i < len(source) && tagByte(source[i]) {
				i++
			}
			if i == start+1 || digit(source[start+1]) || source[start+1] == '-' {
				return nil, fmt.Errorf("invalid tag key at byte %d", start)
			}
			if i < len(source) && source[i] == ':' {
				i++
				if i < len(source) && source[i] == '"' {
					end, err := stringEnd(source, i)
					if err != nil {
						return nil, err
					}
					i = end
				} else {
					value := i
					for i < len(source) && (tagByte(source[i]) || source[i] == '.') {
						i++
					}
					if i == value {
						return nil, fmt.Errorf("empty tag value at byte %d", start)
					}
				}
			}
		case ch == '"':
			end, err := stringEnd(source, start)
			if err != nil {
				return nil, err
			}
			i = end
		case len(tokens) >= 2 && tokens[len(tokens)-1].text == ":" && tokens[len(tokens)-2].text[0] >= 'A' && tokens[len(tokens)-2].text[0] <= 'Z' && uuidLiteral.MatchString(source[start:]):
			i = start + 36
		case digit(byte(ch)) && width == 1 || ch == '-':
			for i < len(source) && digit(source[i]) {
				i++
			}
		case ch == '@' || ch == '$' || ch == '_' || alpha(ch):
			for i < len(source) && nameByte(source[i]) {
				i++
			}
		case strings.ContainsRune("<>=!", ch) && i < len(source) && source[i] == '=':
			i++
		case strings.ContainsRune("(),:;{}.<>?*=!", ch):
		default:
			return nil, fmt.Errorf("unexpected character %q at byte %d", ch, start)
		}
		t := token{text: source[start:i], at: start}
		if len(tokens) > 0 && tokens[len(tokens)-1].text == "@" && alpha(ch) {
			tokens[len(tokens)-1].text += t.text
			previousEnd = i
			continue
		}
		if len(documentation) > 0 && strings.Count(source[previousEnd:start], "\n") == 1 {
			t.doc = strings.TrimSpace(strings.Join(documentation, " "))
		}
		tokens = append(tokens, t)
		documentation = documentation[:0]
		previousEnd = i
	}
	return tokens, nil
}

func digit(b byte) bool    { return b >= '0' && b <= '9' }
func alpha(r rune) bool    { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }
func nameByte(b byte) bool { return alpha(rune(b)) || digit(b) || b == '_' }
func tagByte(b byte) bool  { return nameByte(b) || b == '-' }

// stringEnd validates escapes before JSON decoding can replace lone surrogates.
func stringEnd(source string, start int) (int, error) {
	needsLow := false
	for i := start + 1; i < len(source); i++ {
		if needsLow && !strings.HasPrefix(source[i:], "\\u") {
			break
		}
		switch source[i] {
		case '"':
			return i + 1, nil
		case '\\':
			i++
			if i >= len(source) {
				return 0, fmt.Errorf("unterminated escape at byte %d", start)
			}
			if source[i] == 'u' {
				if i+5 > len(source) {
					return 0, fmt.Errorf("short Unicode escape at byte %d", i)
				}
				unit, err := strconv.ParseUint(source[i+1:i+5], 16, 16)
				if err != nil || (unit >= 0xdc00 && unit <= 0xdfff) != needsLow {
					return 0, fmt.Errorf("invalid Unicode escape at byte %d", i)
				}
				needsLow = utf16.IsSurrogate(rune(unit)) && !needsLow
				i += 4
			} else if !strings.ContainsRune("\"\\nrt", rune(source[i])) {
				return 0, fmt.Errorf("invalid escape at byte %d", i)
			}
		default:
			if source[i] < 32 {
				return 0, fmt.Errorf("control character at byte %d", i)
			}
		}
	}
	return 0, fmt.Errorf("invalid or unterminated string at byte %d", start)
}
