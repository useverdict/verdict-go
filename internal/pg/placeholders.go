package pg

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/sqllex"
)

var namedPlaceholder = regexp.MustCompile(`^(?:[@:][A-Za-z_][A-Za-z0-9_]*|sqlc\.(?:arg|narg)\([A-Za-z_][A-Za-z0-9_]*\))$`)
var positionalPlaceholder = regexp.MustCompile(`^\$[1-9][0-9]{0,4}$`)

// ValidatePlaceholder permits only positional and named bind syntax.
func ValidatePlaceholder(token string) error {
	if len(token) <= 80 && (namedPlaceholder.MatchString(token) || position(token) != 0) {
		return nil
	}
	return fmt.Errorf("invalid SQL placeholder %q: expected $N, @name, :name, sqlc.arg(name), or sqlc.narg(name)", token)
}

func position(token string) int {
	if !positionalPlaceholder.MatchString(token) {
		return 0
	}
	n, _ := strconv.Atoi(token[1:])
	if n > 65535 {
		return 0
	}
	return n
}

// Placeholders substitutes compiler-owned binds without changing quoted SQL.
// Unspecified positional binds skip indices explicitly reserved by the caller.
func Placeholders(sql string, origins []string, start int, mapping map[string]string, fallback func(string) string) (string, []string, int, error) {
	for _, token := range mapping {
		if err := ValidatePlaceholder(token); err != nil {
			return "", nil, 0, err
		}
	}
	tokens := make([]string, len(origins))
	reserved := make(map[int]bool)
	next := start
	for i, origin := range origins {
		token := mapping[origin]
		if token == "" && fallback != nil {
			token = fallback(origin)
		}
		if token == "" {
			continue
		}
		if err := ValidatePlaceholder(token); err != nil {
			return "", nil, 0, fmt.Errorf("%s: %w", origin, err)
		}
		tokens[i] = token
		if n := position(token); n != 0 {
			reserved[n] = true
			next = max(next, n+1)
		}
	}
	free := start
	for i, token := range tokens {
		if token == "" {
			for reserved[free] {
				free++
			}
			if free > 65535 {
				return "", nil, 0, fmt.Errorf("SQL bind index exceeds 65535")
			}
			tokens[i] = "$" + strconv.Itoa(free)
			free++
			next = max(next, free)
		}
	}

	var out strings.Builder
	last := 0
	for token := range sqllex.Tokens(sql) {
		if token.Kind != sqllex.Parameter {
			continue
		}
		number, _ := strconv.Atoi(sql[token.Start+1 : token.End])
		if i := number - start; i >= 0 && i < len(tokens) {
			out.WriteString(sql[last:token.Start])
			out.WriteString(tokens[i])
			last = token.End
		}
	}
	out.WriteString(sql[last:])
	return out.String(), tokens, next, nil
}
