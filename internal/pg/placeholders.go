package pg

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"useverdict.dev/go/verdict/internal/sqlemit"
)

var namedPlaceholder = regexp.MustCompile(`^(?:[@:][A-Za-z_][A-Za-z0-9_]*|sqlc\.(?:arg|narg)\([A-Za-z_][A-Za-z0-9_]*\))$`)
var positionalPlaceholder = regexp.MustCompile(`^\$[1-9][0-9]{0,4}$`)

var placeholderCast = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\[\])?`)

// ValidatePlaceholder permits positional and named binds with an optional PostgreSQL type cast.
func ValidatePlaceholder(token string) error {
	bind, cast, explicit := strings.Cut(token, "::")
	if len(token) <= 80 && (namedPlaceholder.MatchString(bind) || position(bind) != 0) &&
		(!explicit || cast != "" && placeholderCast.FindString(cast) == cast) {
		return nil
	}
	return fmt.Errorf("invalid SQL placeholder %q: expected $N, @name, :name, sqlc.arg(name), or sqlc.narg(name), optionally followed by ::type", token)
}

func canonicalCast(cast string) string {
	name, array := strings.CutSuffix(strings.ToLower(cast), "[]")
	switch name {
	case "int4":
		name = "integer"
	case "int8":
		name = "bigint"
	case "bool":
		name = "boolean"
	}
	if array {
		return name + "[]"
	}
	return name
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
	return placeholders(sql, origins, start, mapping, fallback, false)
}

// Placeholders applies the compiler's dialect to caller-supplied bind names.
func (c *Compiler) Placeholders(sql string, origins []string, start int, mapping map[string]string) (string, []string, int, error) {
	return placeholders(sql, origins, start, mapping, nil, c.sqlite)
}

func placeholders(sql string, origins []string, start int, mapping map[string]string, fallback func(string) string, sqlite bool) (string, []string, int, error) {
	prefix := "$"
	validate := ValidatePlaceholder
	if sqlite {
		prefix = "?"
		validate = func(token string) error {
			if strings.HasPrefix(token, "?") && position("$"+token[1:]) != 0 ||
				namedPlaceholder.MatchString(token) && (strings.HasPrefix(token, "@") || strings.HasPrefix(token, ":")) {
				return nil
			}
			return fmt.Errorf("invalid SQLite placeholder %q", token)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(mapping)) {
		token := mapping[key]
		if err := validate(token); err != nil {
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
		if err := validate(token); err != nil {
			return "", nil, 0, fmt.Errorf("%s: %w", origin, err)
		}
		tokens[i] = token
		bind, _, _ := strings.Cut(token, "::")
		if n := position(strings.Replace(bind, "?", "$", 1)); n != 0 {
			reserved[n] = true
			next = max(next, n+1)
		}
	}
	if sqlite {
		return sqliteSlots(sql, tokens, start)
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
			tokens[i] = prefix + strconv.Itoa(free)
			free++
			next = max(next, free)
		}
	}

	var out strings.Builder
	last := 0
	for token := range sqlemit.Binds(sql, sqlite) {
		number := token.Index
		if i := number - start; i >= 0 && i < len(tokens) {
			out.WriteString(sql[last:token.Start])
			out.WriteString(tokens[i])
			last = token.End
			_, cast, explicit := strings.Cut(tokens[i], "::")
			if explicit && strings.HasPrefix(sql[last:], "::") {
				generated := placeholderCast.FindString(sql[last+2:])
				if canonicalCast(cast) == canonicalCast(generated) {
					last += 2 + len(generated)
				}
			}
		}
	}
	out.WriteString(sql[last:])
	return out.String(), tokens, next, nil
}

// sqliteSlots follows SQLite's left-to-right slot allocation. Explicit
// numbers reserve their slots even when a named parameter occurs first.
func sqliteSlots(sql string, tokens []string, start int) (string, []string, int, error) {
	reserved := map[int]bool{}
	for _, token := range tokens {
		if strings.HasPrefix(token, "?") {
			reserved[position("$"+token[1:])] = true
		}
	}
	assigned := map[string]int{}
	next := start
	var out strings.Builder
	last := 0
	for bind := range sqlemit.Binds(sql, true) {
		i := bind.Index - start
		if i < 0 || i >= len(tokens) {
			continue
		}
		token := tokens[i]
		if token == "" {
			for reserved[next] {
				next++
			}
			token = "?" + strconv.Itoa(next)
			tokens[i] = token
		}
		if strings.HasPrefix(token, "?") {
			n := position("$" + token[1:])
			next = max(next, n+1)
		} else if _, ok := assigned[token]; !ok {
			if reserved[next] {
				return "", nil, 0, fmt.Errorf("named placeholder %s collides with ?%d", token, next)
			}
			assigned[token] = next
			next++
		}
		if next > 65536 {
			return "", nil, 0, fmt.Errorf("SQL bind index exceeds 65535")
		}
		out.WriteString(sql[last:bind.Start])
		out.WriteString(token)
		last = bind.End
	}
	out.WriteString(sql[last:])
	return out.String(), tokens, next, nil
}
