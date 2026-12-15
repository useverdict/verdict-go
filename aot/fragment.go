package aot

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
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
	sql, err := shiftParameters(template.SQL, len(args), start-1)
	if err != nil {
		return SQLFragment{}, err
	}
	if columnMarker != "" {
		sql = strings.ReplaceAll(sql, columnMarker, qualified)
	}
	return SQLFragment{
		SQL: sql, Parameters: append([]any{}, args...), ParameterOrigins: append([]string{}, template.ParameterOrigins...),
		StartParameter: start, NextParameter: start + len(args), PhysicalType: physical, Dialect: "postgres", Column: qualified,
	}, nil
}

var columnIdentifier = regexp.MustCompile(`^[\p{L}_][\p{L}\p{M}\p{N}_$]*$`)

// The compiler emits quoted identifiers, standard SQL strings, and numbered placeholders.
var fragmentToken = regexp.MustCompile(`"(?:""|[^"])*"|'(?:''|[^'])*'|[[:alpha:]_][[:alnum:]_$]*|\$([0-9]+)`)

func shiftParameters(sql string, count, start int) (string, error) {
	var out strings.Builder
	end := 0
	for _, token := range fragmentToken.FindAllStringSubmatchIndex(sql, -1) {
		if token[2] == -1 {
			continue
		}
		ordinal, err := strconv.Atoi(sql[token[2]:token[3]])
		if err != nil || ordinal < 1 || ordinal > count {
			return "", fmt.Errorf("invalid template parameter %s", sql[token[0]:token[1]])
		}
		out.WriteString(sql[end:token[0]])
		out.WriteByte('$')
		out.WriteString(strconv.Itoa(ordinal + start))
		end = token[1]
	}
	out.WriteString(sql[end:])
	return out.String(), nil
}
