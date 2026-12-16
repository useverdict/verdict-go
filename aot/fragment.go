package aot

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/sqllex"
)

// SQLFragment contains PostgreSQL SQL and ordered bind values for composition.
type SQLFragment struct {
	SQL              string   `json:"sql"`
	Parameters       []any    `json:"parameters"`
	ParameterOrigins []string `json:"parameterOrigins"`
	StartParameter   int      `json:"startParameter"`
	NextParameter    int      `json:"nextParameter"`
	PhysicalType     string   `json:"physicalType"`
	Dialect          string   `json:"dialect"`
	Column           string   `json:"column,omitempty"`
	// ParameterPlaceholders gives the SQL token for each symbolic or bound slot.
	ParameterPlaceholders []string `json:"parameterPlaceholders,omitempty"`
}

// Fragment composes a template starting at the caller’s first available bind index. A zero index defaults to one.
// columnMarker, when supplied, identifies the generated correlated column placeholder.
func Fragment(template Template, args []any, start int, physical, columnMarker, column string) (SQLFragment, error) {
	if start == 0 {
		start = 1
	}
	if start < 1 || start > 65535 || len(args) > 65536-start || len(args) != len(template.ParameterOrigins) {
		return SQLFragment{}, fmt.Errorf("invalid PostgreSQL fragment parameter range")
	}
	var qualified string
	if columnMarker != "" {
		parts := strings.Split(column, ".")
		if len(parts) > 3 {
			return SQLFragment{}, fmt.Errorf("invalid SQL column %q", column)
		}
		for i, part := range parts {
			if len(part) > 63 || !columnIdentifier.MatchString(part) {
				return SQLFragment{}, fmt.Errorf("invalid SQL column %q", column)
			}
			parts[i] = quote(part)
		}
		qualified = strings.Join(parts, ".")
	}
	sql, err := composeFragment(template.SQL, len(args), start-1, columnMarker, qualified)
	if err != nil {
		return SQLFragment{}, err
	}
	return SQLFragment{
		SQL: sql, Parameters: append([]any{}, args...), ParameterOrigins: append([]string{}, template.ParameterOrigins...),
		StartParameter: start, NextParameter: start + len(args), PhysicalType: physical, Dialect: "postgres", Column: qualified,
	}, nil
}

var columnIdentifier = regexp.MustCompile(`^[\p{L}_][\p{L}\p{M}\p{N}_$]*$`)

// CleanSQL removes SQL comments and outer whitespace from embedded SQL.
func CleanSQL(sql string) string {
	if !strings.Contains(sql, "--") && !strings.Contains(sql, "/*") {
		return strings.TrimSpace(sql)
	}
	var out strings.Builder
	end := 0
	var run sqllex.Token
	var lineComment bool
	flush := func() {
		if run.End == 0 {
			return
		}
		token := run
		run = sqllex.Token{}
		before := sql[end:token.Start]
		after := sql[token.End:]
		lineStart := strings.LastIndexAny(before, "\r\n") + 1
		startsLine := lineStart > 0 || end == 0 || sql[end-1] == '\n' || sql[end-1] == '\r'
		if startsLine && strings.Trim(before[lineStart:], " \t\f\v") == "" {
			lineEnd := strings.IndexAny(after, "\r\n")
			if lineEnd < 0 {
				lineEnd = len(after)
			}
			if strings.Trim(after[:lineEnd], " \t\f\v") == "" {
				out.WriteString(before[:lineStart])
				end = token.End + lineEnd
				if strings.HasPrefix(sql[end:], "\r\n") {
					end += 2
				} else if end < len(sql) {
					end++
				}
				return
			}
		}
		if lineComment {
			out.WriteString(strings.TrimRight(before, " \t\f\v"))
		} else {
			out.WriteString(before)
		}
		if token.Start > 0 && len(after) > 0 &&
			!strings.ContainsRune(" \t\r\n\f\v", rune(sql[token.Start-1])) &&
			!strings.ContainsRune(" \t\r\n\f\v", rune(after[0])) {
			out.WriteByte(' ')
		}
		end = token.End
	}
	for token := range sqllex.Tokens(sql) {
		if token.Kind != sqllex.Comment {
			flush()
			continue
		}
		if run.End != 0 && strings.Trim(sql[run.End:token.Start], " \t\f\v") != "" {
			flush()
		}
		if run.End == 0 {
			run.Start = token.Start
		}
		run.End = token.End
		lineComment = strings.HasPrefix(sql[token.Start:token.End], "--")
	}
	flush()
	out.WriteString(sql[end:])
	return strings.TrimSpace(out.String())
}

func composeFragment(sql string, count, start int, marker, column string) (string, error) {
	var out strings.Builder
	end := 0
	for token := range sqllex.Tokens(sql) {
		text := sql[token.Start:token.End]
		if token.Kind == sqllex.Identifier && text == marker {
			out.WriteString(sql[end:token.Start])
			out.WriteString(column)
			end = token.End
			continue
		}
		if token.Kind != sqllex.Parameter {
			continue
		}
		ordinal, err := strconv.Atoi(text[1:])
		if err != nil || ordinal < 1 || ordinal > count {
			return "", fmt.Errorf("invalid template parameter %s", text)
		}
		out.WriteString(sql[end:token.Start])
		out.WriteByte('$')
		out.WriteString(strconv.Itoa(ordinal + start))
		end = token.End
	}
	out.WriteString(sql[end:])
	return out.String(), nil
}
