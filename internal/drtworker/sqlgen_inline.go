package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/sqlgen"
)

// InlineSQLRow holds one ordered row returned by an expanded sqlgen.InlineSQL host query.
type InlineSQLRow struct {
	Seq   int
	Value GroundValue
}

// InlineSQLOutcome records the expanded SQL and evaluated rows for a single host-query template.
type InlineSQLOutcome struct {
	ExpandedSQL string
	Rows        []InlineSQLRow
	Values      []GroundValue
}

// executeInlineSQLOperation evaluates a sql.exists or sql.enumerate operation by expanding
// a real PostgreSQL host query through sqlgen.InlineSQL and executing it on PostgreSQL 18.
//
// Documented static capability limits produce an unsupported operation result.
func executeInlineSQLOperation(
	ctx context.Context,
	exec sqlExecutor,
	gen *sqlgen.Generator,
	bundle SemanticBundle,
	req BundleRequest,
	op BundleOperation,
) (OperationResult, error) {
	switch op.Kind {
	case "sql.exists":
		return executeInlineSQLExists(ctx, exec, gen, bundle, req, op)
	case "sql.enumerate":
		return executeInlineSQLEnumerate(ctx, exec, gen, bundle, req, op)
	default:
		return OperationResult{}, fmt.Errorf("sqlgen.InlineSQL does not apply to operation kind %q", op.Kind)
	}
}

func executeInlineSQLExists(
	ctx context.Context,
	exec sqlExecutor,
	gen *sqlgen.Generator,
	bundle SemanticBundle,
	req BundleRequest,
	op BundleOperation,
) (OperationResult, error) {
	if op.Actor == nil {
		return OperationResult{}, errors.New("sql.exists requires actor")
	}
	if len(op.CandidateDomain) == 0 {
		return valuesResult([]GroundValue{}), nil
	}

	var typeOrder []string
	groups := make(map[string][]GroundValue)
	for _, cand := range op.CandidateDomain {
		ty := cand.LogicalType()
		if _, exists := groups[ty]; !exists {
			typeOrder = append(typeOrder, ty)
		}
		groups[ty] = append(groups[ty], cand)
	}

	collected := make([]GroundValue, 0)
	for _, ty := range typeOrder {
		outcome, reason, err := runInlineSQLExistsForType(ctx, exec, gen, bundle, req, op, ty, groups[ty])
		if err != nil {
			return OperationResult{}, err
		}
		if reason != "" {
			return OperationResult{Kind: "unsupported", Reason: reason}, nil
		}
		collected = append(collected, outcome.Values...)
	}
	return valuesResult(UniqueSortedValues(collected)), nil
}

func runInlineSQLExistsForType(
	ctx context.Context,
	exec sqlExecutor,
	gen *sqlgen.Generator,
	bundle SemanticBundle,
	req BundleRequest,
	op BundleOperation,
	candType string,
	candidates []GroundValue,
) (InlineSQLOutcome, string, error) {
	pgType, ddlType := candidateStorageForType(bundle, candType, candidates)
	if err := populateOrderedCandidateTable(ctx, exec, "vconf_cand_inline_exists", ddlType, candidates); err != nil {
		return InlineSQLOutcome{}, "", err
	}

	actorArg, globalArgs, allParams, err := buildInlineCallParams(bundle, *op.Actor, req.RuntimeBindings)
	if err != nil {
		return InlineSQLOutcome{}, "", err
	}

	resExpr := fmt.Sprintf("%s(c.id::%s)", vdTypeName(candType), inlineCastType(candType, pgType))
	var extra strings.Builder
	for _, ga := range globalArgs {
		extra.WriteString(", ")
		extra.WriteString(ga)
	}
	if op.Correlated {
		extra.WriteString(", correlated => true")
	}

	idSelect := `c."id"`
	if candType == "string" || isEntityType(bundle, candType) {
		idSelect = `c."id"::text`
	}
	tmpl := fmt.Sprintf(
		`SELECT c."seq", %s FROM "vconf_cand_inline_exists" AS c WHERE verdict.is_authorized(%s, %s, %s%s) ORDER BY c."seq"`,
		idSelect, actorArg, quoteSQLString(op.Action), resExpr, extra.String(),
	)

	expanded, err := gen.InlineSQL("fuzz_exists.sql", tmpl)
	if err != nil {
		if isExpectedInlineContextError(err) {
			return InlineSQLOutcome{}, "context-relation", nil
		}
		if isUnknownInlinePolicyTypeError(err) {
			return InlineSQLOutcome{ExpandedSQL: "", Rows: []InlineSQLRow{}, Values: []GroundValue{}}, "", nil
		}
		return InlineSQLOutcome{}, "", fmt.Errorf("sqlgen.InlineSQL(fuzz_exists.sql) failed: %w\ntemplate:\n%s", err, tmpl)
	}

	boundSQL, boundArgs, err := compactPositionalParams(expanded, allParams)
	if err != nil {
		return InlineSQLOutcome{}, "", fmt.Errorf("compact sqlgen params: %w\nsql:\n%s", err, expanded)
	}

	rows, err := queryOrderedTypedColumnValues(ctx, exec, candType, boundSQL, boundArgs...)
	if err != nil {
		return InlineSQLOutcome{}, "", fmt.Errorf("execute inline sql.exists (%s, correlated=%t): %w\nsql:\n%s", candType, op.Correlated, err, boundSQL)
	}

	prevSeq := -1
	vals := make([]GroundValue, len(rows))
	for i, row := range rows {
		if row.Seq <= prevSeq {
			return InlineSQLOutcome{}, "", fmt.Errorf("inline sql.exists returned non-ascending seq %d after %d", row.Seq, prevSeq)
		}
		prevSeq = row.Seq
		vals[i] = row.Value
	}
	return InlineSQLOutcome{
		ExpandedSQL: expanded,
		Rows:        rows,
		Values:      vals,
	}, "", nil
}

func executeInlineSQLEnumerate(
	ctx context.Context,
	exec sqlExecutor,
	gen *sqlgen.Generator,
	bundle SemanticBundle,
	req BundleRequest,
	op BundleOperation,
) (OperationResult, error) {
	if op.Actor == nil {
		return OperationResult{}, errors.New("sql.enumerate requires actor")
	}

	filteredDomain := make([]GroundValue, 0, len(op.CandidateDomain))
	for _, cand := range op.CandidateDomain {
		if cand.LogicalType() == op.ResourceType {
			filteredDomain = append(filteredDomain, cand)
		}
	}

	actorArg, globalArgs, allParams, err := buildInlineCallParams(bundle, *op.Actor, req.RuntimeBindings)
	if err != nil {
		return OperationResult{}, err
	}

	var extra strings.Builder
	for _, ga := range globalArgs {
		extra.WriteString(", ")
		extra.WriteString(ga)
	}

	pgType, ddlType := candidateStorageForType(bundle, op.ResourceType, filteredDomain)
	mapped := mappedPhysicalTypesForLogicalType(bundle, op.ResourceType)
	if isEntityType(bundle, op.ResourceType) && len(mapped) > 1 {
		// The policy maps this entity across mixed uuid/text tables. When an action
		// reaches only one storage type (or zero tables), match the synthetic candidate
		// table column to the reachable projection type returned by authorized_ids.
		probeTmpl := fmt.Sprintf(
			`SELECT permitted."id" FROM verdict.authorized_ids(%s, %s, %s%s) AS permitted(id) LIMIT 0`,
			actorArg, quoteSQLString(op.Action), vdTypeName(op.ResourceType), extra.String(),
		)
		probeExpanded, probeErr := gen.InlineSQL("fuzz_enum_probe.sql", probeTmpl)
		if probeErr != nil {
			return inlineEnumerationError(probeErr, op.ResourceType, mapped, "fuzz_enum_probe.sql", probeTmpl)
		}
		boundProbe, boundArgs, err := compactPositionalParams(probeExpanded, allParams)
		if err != nil {
			return OperationResult{}, fmt.Errorf("compact sqlgen enum probe params: %w", err)
		}
		colTy, err := exec.FirstColumnTypeName(ctx, boundProbe, boundArgs...)
		if err != nil {
			return OperationResult{}, fmt.Errorf("execute sqlgen enum storage probe: %w", err)
		}
		if colTy == "text" {
			pgType, ddlType = "text", `text COLLATE "C"`
		} else if colTy == "uuid" && pgType == "uuid" {
			pgType, ddlType = "uuid", "uuid"
		}
	}

	if err := populateCandidateTable(ctx, exec, "vconf_cand_inline_enum", ddlType, filteredDomain); err != nil {
		return OperationResult{}, err
	}

	joinCond := `permitted."id" = c."id"`
	if pgType == "text" {
		joinCond = `permitted."id" COLLATE "C" = c."id" COLLATE "C"`
	} else if op.ResourceType == "int" {
		if len(mapped) == 1 {
			switch mapped[0] {
			case "timestamptz:s":
				joinCond = `FLOOR(EXTRACT(EPOCH FROM permitted."id"))::bigint = c."id"`
			case "timestamptz:ms":
				joinCond = `FLOOR(EXTRACT(EPOCH FROM permitted."id") * 1000)::bigint = c."id"`
			}
		}
	}

	idSelect := `c."id"`
	if op.ResourceType == "string" || isEntityType(bundle, op.ResourceType) {
		idSelect = `c."id"::text`
	}
	tmpl := fmt.Sprintf(
		`SELECT DISTINCT %s FROM "vconf_cand_inline_enum" AS c JOIN verdict.authorized_ids(%s, %s, %s%s) AS permitted(id) ON %s`,
		idSelect, actorArg, quoteSQLString(op.Action), vdTypeName(op.ResourceType), extra.String(), joinCond,
	)

	expanded, err := gen.InlineSQL("fuzz_enum.sql", tmpl)
	if err != nil {
		return inlineEnumerationError(err, op.ResourceType, mapped, "fuzz_enum.sql", tmpl)
	}

	boundSQL, boundArgs, err := compactPositionalParams(expanded, allParams)
	if err != nil {
		return OperationResult{}, fmt.Errorf("compact sqlgen enum params: %w\nsql:\n%s", err, expanded)
	}

	matched, err := queryTypedColumnValues(ctx, exec, op.ResourceType, boundSQL, boundArgs...)
	if err != nil {
		return OperationResult{}, fmt.Errorf("execute inline sql.enumerate (%s): %w\nsql:\n%s", op.ResourceType, err, boundSQL)
	}
	return valuesResult(UniqueSortedValues(matched)), nil
}

func buildInlineCallParams(
	bundle SemanticBundle,
	actor GroundValue,
	runtimeBindings map[string]GroundValue,
) (actorArg string, globalArgs []string, params []any, err error) {
	actorParam, err := groundValueToSQLParam(actor)
	if err != nil {
		return "", nil, nil, err
	}
	actorType := actor.LogicalType()
	actorPG, _ := candidateStorageForType(bundle, actorType, []GroundValue{actor})
	actorArg = fmt.Sprintf("%s($1::%s)", vdTypeName(actorType), inlineCastType(actorType, actorPG))
	params = append(params, actorParam)

	globals := slices.Clone(bundle.Declarations.Globals)
	slices.SortFunc(globals, func(a, b GlobalDecl) int {
		return strings.Compare(a.Name, b.Name)
	})

	for _, gl := range globals {
		val, ok := runtimeBindings[gl.Name]
		if !ok {
			continue
		}
		param, err := groundValueToSQLParam(val)
		if err != nil {
			return "", nil, nil, fmt.Errorf("runtime binding %s: %w", gl.Name, err)
		}
		params = append(params, param)
		idx := len(params)
		glPG, _ := candidateStorageForType(bundle, gl.TypeName, []GroundValue{val})
		cast := inlineCastType(gl.TypeName, glPG)
		globalArgs = append(globalArgs, fmt.Sprintf("$%s => $%d::%s", gl.Name, idx, cast))
	}
	return actorArg, globalArgs, params, nil
}

func inlineCastType(logicalType, pgType string) string {
	switch logicalType {
	case "int":
		return "bigint"
	case "bool", "boolean":
		return "boolean"
	case "string":
		return "text"
	default:
		if pgType == "uuid" {
			return "uuid"
		}
		return "text"
	}
}

func quoteSQLString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// Classifies the documented static boundaries consistently for both enumeration templates.
func inlineEnumerationError(err error, resourceType string, mapped []string, filename, template string) (OperationResult, error) {
	if isExpectedInlineContextError(err) {
		return OperationResult{Kind: "unsupported", Reason: "context-relation"}, nil
	}
	// The bare resource type cannot carry an explicit cast when its storage is mixed.
	if len(mapped) > 1 && strings.Contains(err.Error(), fmt.Sprintf("resource: policy type %s has mixed PostgreSQL storage (", vdTypeName(resourceType))) && strings.HasSuffix(err.Error(), "); specify an explicit ::<pg_type> cast") {
		return OperationResult{Kind: "unsupported", Reason: "mixed-storage-authorized-ids"}, nil
	}
	if isUnknownInlinePolicyTypeError(err) {
		return valuesResult([]GroundValue{}), nil
	}
	return OperationResult{}, fmt.Errorf("sqlgen.InlineSQL(%s) failed: %w\ntemplate:\n%s", filename, err, template)
}

func isExpectedInlineContextError(err error) bool {
	var diagnostic *verdict.EngineError
	return errors.As(err, &diagnostic) && diagnostic.Code == "unsupported-context"
}

func isUnknownInlinePolicyTypeError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unknown concrete policy type")
}

// compactPositionalParams scans expanded PostgreSQL SQL outside quotes and comments,
// remapping referenced $N positional placeholders into a dense $1..$k sequence matching
// the returned parameter slice. This avoids parameter-count mismatches when sqlgen elides
// unused globals or collapses a branch to constant FALSE/TRUE.
func compactPositionalParams(sqlText string, allParams []any) (string, []any, error) {
	var out strings.Builder
	out.Grow(len(sqlText))
	remap := make(map[int]int)
	var used []any

	n := len(sqlText)
	i := 0
	for i < n {
		ch := sqlText[i]

		// Line comment: -- ... \n
		if ch == '-' && i+1 < n && sqlText[i+1] == '-' {
			start := i
			i += 2
			for i < n && sqlText[i] != '\n' {
				i++
			}
			out.WriteString(sqlText[start:i])
			continue
		}

		// Nested block comment: /* ... */
		if ch == '/' && i+1 < n && sqlText[i+1] == '*' {
			start := i
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if sqlText[i] == '/' && i+1 < n && sqlText[i+1] == '*' {
					depth++
					i += 2
				} else if sqlText[i] == '*' && i+1 < n && sqlText[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			out.WriteString(sqlText[start:i])
			continue
		}

		// Escape string literal: E'...' or e'...'
		if (ch == 'E' || ch == 'e') && i+1 < n && sqlText[i+1] == '\'' && (i == 0 || !isIdentChar(sqlText[i-1])) {
			start := i
			i += 2
			for i < n {
				if sqlText[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if sqlText[i] == '\'' {
					if i+1 < n && sqlText[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			out.WriteString(sqlText[start:i])
			continue
		}

		// Standard single-quoted string literal: '...'
		if ch == '\'' {
			start := i
			i++
			for i < n {
				if sqlText[i] == '\'' {
					if i+1 < n && sqlText[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			out.WriteString(sqlText[start:i])
			continue
		}

		// Double-quoted identifier: "..."
		if ch == '"' {
			start := i
			i++
			for i < n {
				if sqlText[i] == '"' {
					if i+1 < n && sqlText[i+1] == '"' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			out.WriteString(sqlText[start:i])
			continue
		}

		// Positional parameter ($1, $2, ...) or dollar-quoted string ($tag$...$tag$).
		if ch == '$' {
			// Positional parameter: $[1-9][0-9]* not preceded by an identifier character.
			if (i == 0 || !isIdentChar(sqlText[i-1])) && i+1 < n && sqlText[i+1] >= '1' && sqlText[i+1] <= '9' {
				j := i + 1
				for j < n && sqlText[j] >= '0' && sqlText[j] <= '9' {
					j++
				}
				if j == n || !isIdentChar(sqlText[j]) {
					origIdx, err := strconv.Atoi(sqlText[i+1 : j])
					if err != nil || origIdx < 1 || origIdx > len(allParams) {
						return "", nil, fmt.Errorf("positional parameter %s out of range (have %d params)", sqlText[i:j], len(allParams))
					}
					newIdx, seen := remap[origIdx]
					if !seen {
						used = append(used, allParams[origIdx-1])
						newIdx = len(used)
						remap[origIdx] = newIdx
					}
					out.WriteByte('$')
					out.WriteString(strconv.Itoa(newIdx))
					i = j
					continue
				}
			}
			// Dollar-quoted string: $$...$$ or $tag$...$tag$
			if tag, ok := matchDollarQuoteTag(sqlText[i:]); ok {
				start := i
				i += len(tag)
				if end := strings.Index(sqlText[i:], tag); end >= 0 {
					i += end + len(tag)
				} else {
					i = n
				}
				out.WriteString(sqlText[start:i])
				continue
			}
		}

		out.WriteByte(ch)
		i++
	}
	return out.String(), used, nil
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func matchDollarQuoteTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	if !((s[1] >= 'a' && s[1] <= 'z') || (s[1] >= 'A' && s[1] <= 'Z') || s[1] == '_') {
		return "", false
	}
	for i := 2; i < len(s); i++ {
		if s[i] == '$' {
			return s[:i+1], true
		}
		if !((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_') {
			return "", false
		}
	}
	return "", false
}
