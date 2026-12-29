// Package sqllex scans PostgreSQL SQL.
package sqllex

import (
	"iter"
	"strings"
)

type Kind uint8

const (
	Other Kind = iota
	Word
	Identifier
	Literal
	Parameter
	Comment
)

type Token struct {
	Start, End int
	Kind       Kind
}

// Tokens leaves whitespace between tokens and keeps quoted values and comments whole.
func Tokens(sql string) iter.Seq[Token] {
	return tokens(sql, true)
}

// TemplateTokens scans each component of a qualified quoted identifier separately.
func TemplateTokens(sql string) iter.Seq[Token] {
	return tokens(sql, false)
}

func tokens(sql string, groupIdentifiers bool) iter.Seq[Token] {
	return func(yield func(Token) bool) {
		for i := 0; i < len(sql); {
			if strings.ContainsRune(" \t\r\n\f\v", rune(sql[i])) {
				i++
				continue
			}
			end, kind := scan(sql, i, groupIdentifiers)
			if !yield(Token{i, end, kind}) {
				return
			}
			i = end
		}
	}
}

func scan(sql string, i int, groupIdentifiers bool) (int, Kind) {
	switch c := sql[i]; {
	case strings.HasPrefix(sql[i:], "--"):
		end := strings.IndexAny(sql[i+2:], "\r\n")
		if end < 0 {
			return len(sql), Comment
		}
		return i + 2 + end, Comment
	case strings.HasPrefix(sql[i:], "/*"):
		return blockComment(sql, i+2), Comment
	case (c == 'E' || c == 'e') && i+1 < len(sql) && sql[i+1] == '\'':
		return quoteEnd(sql, i+2, '\'', true), Literal
	case c == '\'':
		return quoteEnd(sql, i+1, c, false), Literal
	case c == '"':
		end := quoteEnd(sql, i+1, c, false)
		for groupIdentifiers && strings.HasPrefix(sql[end:], `."`) {
			end = quoteEnd(sql, end+2, c, false)
		}
		return end, Identifier
	case wordStart(c):
		end := i + 1
		for end < len(sql) && (wordStart(sql[end]) || digit(sql[end]) || sql[end] == '$') {
			end++
		}
		return end, Word
	case c == '$' && i+1 < len(sql) && digit(sql[i+1]):
		end := i + 2
		for end < len(sql) && digit(sql[end]) {
			end++
		}
		return end, Parameter
	case c == '$':
		if end := dollarQuoteEnd(sql, i); end > i {
			return end, Literal
		}
	}
	return i + 1, Other
}

func wordStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 128
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func quoteEnd(sql string, i int, quote byte, escapes bool) int {
	for i < len(sql) {
		switch {
		case escapes && sql[i] == '\\' && i+1 < len(sql):
			i += 2
		case sql[i] == quote:
			i++
			if i == len(sql) || sql[i] != quote {
				return i
			}
			i++
		default:
			i++
		}
	}
	return i
}

func dollarQuoteEnd(sql string, start int) int {
	end := start + 1
	if end < len(sql) && wordStart(sql[end]) {
		end++
		for end < len(sql) && (wordStart(sql[end]) || digit(sql[end])) {
			end++
		}
	}
	if end == len(sql) || sql[end] != '$' {
		return start
	}
	delimiter := sql[start : end+1]
	if closing := strings.Index(sql[end+1:], delimiter); closing >= 0 {
		return end + 1 + closing + len(delimiter)
	}
	return len(sql)
}

func blockComment(sql string, i int) int {
	depth := 1
	for i < len(sql) {
		switch {
		case strings.HasPrefix(sql[i:], "/*"):
			depth++
			i += 2
		case strings.HasPrefix(sql[i:], "*/"):
			depth--
			i += 2
			if depth == 0 {
				return i
			}
		default:
			i++
		}
	}
	return i
}

// FoldIdentifier applies PostgreSQL UTF-8 case folding to an unquoted identifier.
func FoldIdentifier(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, name)
}
