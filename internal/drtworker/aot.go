package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/codegen"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/proof"
)

// AOTBatchResult holds the evaluated WorkerResponses for one verdict-gen sql_variants mode.
type AOTBatchResult struct {
	Mode      string           `json:"mode"`
	Responses []WorkerResponse `json:"responses"`
}

//go:embed telemetry.go
var telemetrySource []byte

var goNameWords = regexp.MustCompile(`[A-Za-z0-9]+`)

const verdictGoModulePath = "useverdict.dev/go/verdict"

func hasVerdictGoModule(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "module "+verdictGoModulePath {
			return true
		}
	}
	return false
}

func resolveModuleRoot() (string, error) {
	if envDir := strings.TrimSpace(os.Getenv("VERDICT_GO_MODULE_DIR")); envDir != "" {
		absDir, err := filepath.Abs(envDir)
		if err != nil {
			return "", fmt.Errorf("resolve VERDICT_GO_MODULE_DIR %q: %w", envDir, err)
		}
		if !hasVerdictGoModule(absDir) {
			return "", fmt.Errorf("VERDICT_GO_MODULE_DIR %q does not contain go.mod for module %s", absDir, verdictGoModulePath)
		}
		return absDir, nil
	}

	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	for {
		if hasVerdictGoModule(dir) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("could not locate go.mod for module %s from working directory", verdictGoModulePath)
		}
		dir = parent
	}
}

func buildVerdictGenBinary(ctx context.Context, modDir, dstBin string) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", dstBin, "useverdict.dev/go/verdict/cmd/verdict-gen")
	cmd.Dir = modDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build verdict-gen: %w\n%s", err, string(out))
	}
	return nil
}

type aotBundleItem struct {
	ReqIndex     int
	Request      WorkerRequest
	PolicyVd     string
	DDL          []string
	Level1Tables map[string]Level1TableSpec
	Spec         aotBundleSpec
}

type aotBundleSpec struct {
	Resources      map[string]aotResourceSpec // logical entity type -> actions
	QueryMethods   map[string]aotQuerySpec    // canonical op key -> method spec
	OrderedQueries []aotQuerySpec
	PredArgTypes   map[string][]string
	GlobalTypes    map[string]string
}

type aotResourceSpec struct {
	EntityType string
	Actions    []string
}

type aotQuerySpec struct {
	Key        string
	MethodName string
	Predicate  string
	QueryExpr  string
	Inputs     []aotQueryInput
	FreeVars   []aotQueryOutput
	Check      bool
}

type aotQueryInput struct {
	ArgIndex int
	VarName  string
	TypeName string
}

type aotQueryOutput struct {
	VarName  string // "f_<free>"
	FreeName string
	TypeName string
}

type parsedGenPkg struct {
	PkgAlias    string
	ImportPath  string
	HasBind     bool
	Bindings    []parsedField
	ContextOpts map[string]parsedContextOpt // goName(pred) -> opt
	Resources   map[string]parsedResource   // goName(entity) -> resource
	Queries     map[string]parsedQuery      // methodName -> query
	ActorCtors  map[string]string           // goName(entity) -> ctor func name
}

type parsedField struct {
	Name   string
	GoType string
}

type parsedContextOpt struct {
	FuncName   string
	RowType    string
	Arity      int
	FieldTypes []string
}

type parsedResource struct {
	Name        string // GoName (e.g. "Document", "DocItem")
	LogicalType string // Logical .vd entity name (e.g. "Document", "doc_item")
	ActorType   string // "string" or "<Res>Actor"
	ActionType  string
	Actions     map[string]string // literal action -> const name
}

type parsedQuery struct {
	MethodName     string
	Params         []parsedField // excluding ctx and variadic opts
	Check          bool
	SingleOutType  string
	StructOutType  string
	StructOutField map[string]string // field name -> go type
}

type aotRunnerInput struct {
	Items []aotRunnerBundleInput `json:"items"`
}

type aotRunnerBundleInput struct {
	ReqIndex int                        `json:"reqIndex"`
	ID       string                     `json:"id"`
	Bundle   SemanticBundle             `json:"bundle"`
	DDL      []string                   `json:"ddl"`
	Tables   map[string]Level1TableSpec `json:"tables,omitempty"`
}

type aotRunnerOutput struct {
	Modes map[string]map[int]WorkerResponse `json:"modes"`
}

// EvaluateAOTBatch compiles N Level 1 or Level 2 SemanticBundles via verdict-gen across the
// requested sql_variants modes ("specialized", "shared") using the pgx/v5 driver inside one
// temporary Go module build and executes all requests sequentially against PostgreSQL 18.
func EvaluateAOTBatch(ctx context.Context, dsn string, requests []WorkerRequest, modes []string) ([]AOTBatchResult, error) {
	return EvaluateAOTBatchWithDriver(ctx, dsn, requests, modes, AdapterPGX)
}

// evaluateEmptyAOTBundle returns the results of operations over an empty domain.
func evaluateEmptyAOTBundle(req WorkerRequest) (WorkerResponse, *WorkerError) {
	results := make([]RequestResult, 0, len(req.Bundle.Requests))
	for _, r := range req.Bundle.Requests {
		result := RequestResult{ID: r.ID, Operations: make([]OperationOutput, 0, len(r.Operations))}
		for _, op := range r.Operations {
			var value OperationResult
			switch op.Kind {
			case "prove":
				denied := false
				value = OperationResult{Kind: "proof", Value: &denied, Steps: []GroundFact{}}
			case "authorize":
				value = boolResult(false)
			case "enumerate", "filter", "sql.exists", "sql.enumerate":
				if op.Mode != "" {
					value = OperationResult{Kind: "unsupported", Reason: "paired-exists-unsupported"}
					break
				}
				value = valuesResult([]GroundValue{})
			case "query":
				value = tuplesResult([][]GroundValue{})
			default:
				return WorkerResponse{}, &WorkerError{Code: "EXECUTION_ERROR", Message: fmt.Sprintf("request %s: unknown op kind %q", r.ID, op.Kind)}
			}
			output := OperationOutput{ID: op.ID, Result: value}
			if value.Kind != "unsupported" {
				output.Telemetry = &telemetry{SQL: []string{}}
			}
			result.Operations = append(result.Operations, output)
		}
		results = append(results, result)
	}
	return WorkerResponse{ID: req.ID, OK: true, Requests: results}, nil
}

// EvaluateAOTBatchWithDriver compiles and executes N Level 1 or Level 2 SemanticBundles via
// verdict-gen using either driver "pgx" (pgx/v5) or "stdsql" (database/sql).
func EvaluateAOTBatchWithDriver(ctx context.Context, dsn string, requests []WorkerRequest, modes []string, driver string) ([]AOTBatchResult, error) {
	if dsn == "" {
		dsn = defaultPostgresURL()
	}
	if len(modes) == 0 {
		modes = []string{"specialized", "shared"}
	}
	for _, mode := range modes {
		if mode != "specialized" && mode != "shared" {
			return nil, fmt.Errorf("unsupported AOT mode %q", mode)
		}
	}
	if driver == "" {
		driver = AdapterPGX
	}
	var yamlDriver string
	switch driver {
	case AdapterPGX, "pgx/v5":
		driver = AdapterPGX
		yamlDriver = "pgx/v5"
	case AdapterStdSQL:
		yamlDriver = "stdsql"
	default:
		return nil, fmt.Errorf("unsupported AOT driver %q: expected pgx or stdsql", driver)
	}

	preErrors := make(map[int]*WorkerError)
	emptyResponses := make(map[int]WorkerResponse)
	var validItems []aotBundleItem

	for i, req := range requests {
		var policyVd string
		var ddls []string
		var l1Tables map[string]Level1TableSpec

		switch req.Bundle.Level {
		case "deductive":
			synth, wErr := SynthesizeLevel1(req.Bundle)
			if wErr != nil {
				preErrors[i] = wErr
				continue
			}
			policyVd = synth.PolicyVd
			ddls = synth.DDL
			l1Tables = synth.Tables
		case "physical-sql":
			plan, wErr := PrepareLevel2(req.Bundle)
			if wErr != nil {
				preErrors[i] = wErr
				continue
			}
			policyVd = plan.PolicyVd
			ddls = plan.DDL
		default:
			preErrors[i] = &WorkerError{
				Code:    "UNSUPPORTED_LEVEL",
				Message: fmt.Sprintf("Go AOT worker supports levels \"deductive\" and \"physical-sql\", got %q", req.Bundle.Level),
			}
			continue
		}

		program, err := language.Parse(policyVd)
		if err != nil {
			preErrors[i] = &WorkerError{Code: "COMPILE_ERROR", Message: err.Error()}
			continue
		}
		authorization := usesAuthorization(req.Bundle, program)
		if _, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{
			Program:       policyVd,
			Authorization: authorization,
			UseSearchPath: true,
		}); err != nil {
			var engineErr *verdict.EngineError
			if errors.As(err, &engineErr) && engineErr.Code == "unsupported" {
				preErrors[i] = &WorkerError{
					Code:    "UNSUPPORTED_CAPABILITY",
					Message: fmt.Sprintf("verdict-go %s: %s", engineErr.Code, engineErr.Message),
				}
			} else {
				preErrors[i] = &WorkerError{
					Code:    "COMPILE_ERROR",
					Message: fmt.Sprintf("%v\n--- policy ---\n%s", err, policyVd),
				}
			}
			continue
		}
		bundle := req.Bundle
		if !authorization {
			bundle.Rules.Allows = nil
			bundle.Rules.Denies = nil
		}
		spec, err := buildAOTBundleSpec(bundle, policyVd)
		if err != nil {
			preErrors[i] = &WorkerError{Code: "COMPILE_ERROR", Message: err.Error()}
			continue
		}
		if len(spec.Resources) == 0 && len(spec.OrderedQueries) == 0 {
			response, wErr := evaluateEmptyAOTBundle(req)
			if wErr != nil {
				preErrors[i] = wErr
			} else {
				emptyResponses[i] = response
			}
			continue
		}
		validItems = append(validItems, aotBundleItem{
			ReqIndex:     i,
			Request:      req,
			PolicyVd:     policyVd,
			DDL:          ddls,
			Level1Tables: l1Tables,
			Spec:         spec,
		})
	}

	results := make([]AOTBatchResult, len(modes))
	for mIdx, mode := range modes {
		resps := make([]WorkerResponse, len(requests))
		for i, req := range requests {
			if wErr, failed := preErrors[i]; failed {
				resps[i] = WorkerResponse{ID: req.ID, OK: false, Error: wErr}
			} else if response, ok := emptyResponses[i]; ok {
				resps[i] = response
			}
		}
		results[mIdx] = AOTBatchResult{Mode: mode, Responses: resps}
	}
	if len(validItems) == 0 {
		return results, nil
	}

	modDir, err := resolveModuleRoot()
	if err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("", "verdict-aot-batch-*")
	if err != nil {
		return nil, fmt.Errorf("create AOT temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	verdictGenBin := filepath.Join(tmpDir, "verdict-gen")
	if err := buildVerdictGenBinary(ctx, modDir, verdictGenBin); err != nil {
		return nil, err
	}

	if err := writeTempModuleFiles(modDir, tmpDir); err != nil {
		return nil, err
	}

	type genJob struct {
		item       aotBundleItem
		mode       string
		pkgName    string
		configPath string
		outDir     string
	}
	var jobs []genJob
	for _, item := range validItems {
		for _, mode := range modes {
			pkgName := fmt.Sprintf("b%d_%s", item.ReqIndex, mode)
			policyDir := filepath.Join(tmpDir, "policies", pkgName)
			if err := os.MkdirAll(policyDir, 0o755); err != nil {
				return nil, err
			}
			policyPath := filepath.Join(policyDir, "policy.vd")
			if err := os.WriteFile(policyPath, []byte(item.PolicyVd), 0o644); err != nil {
				return nil, err
			}
			outDir := filepath.Join(tmpDir, "gen", pkgName)
			yamlText := renderVerdictGenYAML(pkgName, filepath.Join("..", "..", "gen", pkgName), mode, yamlDriver, item.Spec)
			configPath := filepath.Join(policyDir, "verdict.gen.yaml")
			if err := os.WriteFile(configPath, []byte(yamlText), 0o644); err != nil {
				return nil, err
			}
			jobs = append(jobs, genJob{
				item:       item,
				mode:       mode,
				pkgName:    pkgName,
				configPath: configPath,
				outDir:     outDir,
			})
		}
	}

	// Generate all AOT subpackages in parallel using the compiled verdict-gen binary.
	sem := make(chan struct{}, max(1, runtime.NumCPU()))
	var wg sync.WaitGroup
	var genMu sync.Mutex
	var firstGenErr error
	for _, job := range jobs {
		wg.Add(1)
		go func(j genJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cmd := exec.CommandContext(ctx, verdictGenBin, "--config", j.configPath)
			cmd.Dir = tmpDir
			if out, err := cmd.CombinedOutput(); err != nil {
				genMu.Lock()
				if firstGenErr == nil {
					firstGenErr = fmt.Errorf("verdict-gen failed for seed %s (%s/%s): %w\n%s\n--- yaml ---\n%s",
						j.item.Request.Bundle.Seed, j.mode, yamlDriver, err, string(out), mustReadString(j.configPath))
				}
				genMu.Unlock()
			}
		}(job)
	}
	wg.Wait()
	if firstGenErr != nil {
		return nil, firstGenErr
	}

	// Parse every generated verdict.gen.go to obtain exact Go signatures.
	parsedByKey := make(map[string]parsedGenPkg, len(jobs))
	for _, job := range jobs {
		genFile := filepath.Join(job.outDir, "verdict.gen.go")
		parsed, err := parseGeneratedClient(genFile, job.pkgName, "verdict_aot_batch/gen/"+job.pkgName, job.item.Spec)
		if err != nil {
			return nil, fmt.Errorf("parse generated client %s: %w", genFile, err)
		}
		parsedByKey[job.pkgName] = parsed
	}

	// Write single Go runner program compiling all generated AOT subpackages in one `go build`.
	if err := os.WriteFile(filepath.Join(tmpDir, "telemetry.go"), telemetrySource, 0o644); err != nil {
		return nil, err
	}
	runnerSrc := generateAOTRunnerMain(validItems, modes, driver, parsedByKey)
	proofSource, err := compileAOTProofs(validItems)
	if err != nil {
		return nil, err
	}
	runnerSrc += proofSource
	if err := os.WriteFile(filepath.Join(tmpDir, "main.go"), []byte(runnerSrc), 0o644); err != nil {
		return nil, err
	}

	runnerInput := aotRunnerInput{Items: make([]aotRunnerBundleInput, len(validItems))}
	for i, item := range validItems {
		runnerInput.Items[i] = aotRunnerBundleInput{
			ReqIndex: item.ReqIndex,
			ID:       item.Request.ID,
			Bundle:   item.Request.Bundle,
			DDL:      item.DDL,
			Tables:   item.Level1Tables,
		}
	}
	inputPath := filepath.Join(tmpDir, "input.json")
	outputPath := filepath.Join(tmpDir, "output.json")
	inputBytes, err := json.Marshal(runnerInput)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(inputPath, inputBytes, 0o644); err != nil {
		return nil, err
	}

	runnerBin := filepath.Join(tmpDir, "aot-runner")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", runnerBin, ".")
	buildCmd.Dir = tmpDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("build batched AOT runner (%s) failed: %w\n%s", driver, err, string(out))
	}

	runCmd := exec.CommandContext(ctx, runnerBin, inputPath, outputPath, dsn)
	runCmd.Dir = tmpDir
	if out, err := runCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("run batched AOT runner (%s) failed: %w\n%s", driver, err, string(out))
	}

	outBytes, err := os.ReadFile(outputPath)
	if err != nil {
		return nil, fmt.Errorf("read AOT runner output: %w", err)
	}
	var parsedOut aotRunnerOutput
	if err := json.Unmarshal(outBytes, &parsedOut); err != nil {
		return nil, fmt.Errorf("decode AOT runner output: %w", err)
	}

	for mIdx, mode := range modes {
		modeMap := parsedOut.Modes[mode]
		for _, item := range validItems {
			resp, ok := modeMap[item.ReqIndex]
			if !ok {
				return nil, fmt.Errorf("missing AOT runner output for mode=%s reqIndex=%d", mode, item.ReqIndex)
			}
			if err := decodeAOTProofs(item.Request.Bundle, resp); err != nil {
				return nil, err
			}
			results[mIdx].Responses[item.ReqIndex] = resp
		}
	}
	return results, nil
}

func writeTempModuleFiles(srcModDir, dstDir string) error {
	absSrcModDir, err := filepath.Abs(srcModDir)
	if err != nil {
		return fmt.Errorf("resolve module root %q: %w", srcModDir, err)
	}
	modBytes, err := os.ReadFile(filepath.Join(absSrcModDir, "go.mod"))
	if err != nil {
		return fmt.Errorf("read go.mod: %w", err)
	}
	var outLines []string
	skipBlock := false
	hasSelfRequire := false
	for _, line := range strings.Split(string(modBytes), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "module ") {
			outLines = append(outLines, "module verdict_aot_batch")
			continue
		}
		if strings.HasPrefix(trimmed, "tool (") || strings.HasPrefix(trimmed, "replace (") {
			skipBlock = true
			continue
		}
		if skipBlock {
			if trimmed == ")" {
				skipBlock = false
			}
			continue
		}
		if strings.HasPrefix(trimmed, "tool ") || strings.HasPrefix(trimmed, "replace ") {
			continue
		}
		if strings.HasPrefix(trimmed, verdictGoModulePath+" ") || strings.HasPrefix(trimmed, "require "+verdictGoModulePath+" ") {
			hasSelfRequire = true
		}
		outLines = append(outLines, line)
	}
	if !hasSelfRequire {
		outLines = append(outLines, "", "require "+verdictGoModulePath+" v0.0.0")
	}
	replaceTarget := filepath.ToSlash(absSrcModDir)
	if strings.ContainsAny(replaceTarget, " \t\"") {
		replaceTarget = strconv.Quote(replaceTarget)
	}
	outLines = append(outLines, "", "replace "+verdictGoModulePath+" => "+replaceTarget, "")
	if err := os.WriteFile(filepath.Join(dstDir, "go.mod"), []byte(strings.Join(outLines, "\n")), 0o644); err != nil {
		return err
	}
	sumBytes, err := os.ReadFile(filepath.Join(absSrcModDir, "go.sum"))
	if err != nil {
		return fmt.Errorf("read go.sum: %w", err)
	}
	return os.WriteFile(filepath.Join(dstDir, "go.sum"), sumBytes, 0o644)
}

func buildAOTBundleSpec(bundle SemanticBundle, policyVd string) (aotBundleSpec, error) {
	predArgTypes := make(map[string][]string, len(bundle.Declarations.Predicates))
	for _, pred := range bundle.Declarations.Predicates {
		predArgTypes[pred.Name] = pred.ArgTypes
	}
	globalTypes := make(map[string]string, len(bundle.Declarations.Globals))
	for _, gl := range bundle.Declarations.Globals {
		globalTypes[gl.Name] = gl.TypeName
	}

	resources := make(map[string]bool)
	for _, rule := range append(slices.Clone(bundle.Rules.Allows), bundle.Rules.Denies...) {
		if len(rule.Head.Terms) == 3 {
			if name := inferRuleTermType(rule.Head.Terms[2]); name != "" {
				resources[name] = true
			}
		}
	}
	var candidates []string
	for _, req := range bundle.Requests {
		for _, op := range req.Operations {
			if op.Action != "" {
				candidates = append(candidates, op.Action)
			}
		}
	}
	finalResources := make(map[string]aotResourceSpec)
	for name := range resources {
		actions, err := codegen.SelectTestableActions(policyVd, name, candidates)
		if err != nil {
			return aotBundleSpec{}, err
		}
		if len(actions) > 0 {
			finalResources[name] = aotResourceSpec{EntityType: name, Actions: actions}
		}
	}

	queryMethods := make(map[string]aotQuerySpec)
	var orderedQueries []aotQuerySpec
	nextQ := 0

	for _, req := range bundle.Requests {
		for _, op := range req.Operations {
			if op.Kind != "query" {
				continue
			}
			key := queryOpCanonicalKey(op, predArgTypes)
			if _, exists := queryMethods[key]; exists {
				continue
			}
			qSpec, ok := buildAOTQuerySpec(fmt.Sprintf("Q%d", nextQ), key, op, bundle.Declarations.Predicates)
			if !ok {
				continue
			}
			nextQ++
			queryMethods[key] = qSpec
			orderedQueries = append(orderedQueries, qSpec)
		}
	}

	return aotBundleSpec{
		Resources:      finalResources,
		QueryMethods:   queryMethods,
		OrderedQueries: orderedQueries,
		PredArgTypes:   predArgTypes,
		GlobalTypes:    globalTypes,
	}, nil
}

func inferRuleTermType(term RuleTerm) string {
	switch term.Kind {
	case "var", "global":
		return term.TypeName
	case "const":
		if term.Value != nil {
			return term.Value.LogicalType()
		}
	}
	return ""
}

func queryOpCanonicalKey(op BundleOperation, predArgTypes map[string][]string) string {
	var b strings.Builder
	b.WriteString(op.Predicate)
	b.WriteByte('(')
	declTypes := predArgTypes[op.Predicate]
	for i, arg := range op.Args {
		if i > 0 {
			b.WriteByte(',')
		}
		if arg.Bound != nil {
			b.WriteString("B:")
			b.WriteString(arg.Bound.LogicalType())
			if arg.Bound.Kind == "string" {
				value, _ := arg.Bound.StringValue()
				b.WriteString(strconv.Quote(value))
			}
		} else {
			b.WriteString("F:")
			b.WriteString(arg.Free)
			b.WriteByte(':')
			ty := arg.TypeName
			if ty == "" && i < len(declTypes) {
				ty = declTypes[i]
			}
			b.WriteString(ty)
		}
	}
	b.WriteByte(')')
	return b.String()
}

func buildAOTQuerySpec(methodName, key string, op BundleOperation, predicates []PredicateDecl) (aotQuerySpec, bool) {
	for _, pred := range predicates {
		if (pred.Name != op.Predicate && pred.SourceName != op.Predicate) || len(pred.ArgTypes) != len(op.Args) {
			continue
		}
		if spec, ok := buildTypedAOTQuery(methodName, key, op, pred.ArgTypes); ok {
			return spec, true
		}
	}
	return aotQuerySpec{}, false
}

func buildTypedAOTQuery(methodName, key string, op BundleOperation, declTypes []string) (aotQuerySpec, bool) {

	var termExprs []string
	var inputs []aotQueryInput
	var freeVars []aotQueryOutput
	seenFree := make(map[string]string)

	for i, arg := range op.Args {
		expectedTy := declTypes[i]
		if arg.Bound != nil {
			if arg.Bound.LogicalType() != expectedTy {
				return aotQuerySpec{}, false
			}
			if expectedTy == "string" {
				value, err := arg.Bound.StringValue()
				if err != nil {
					return aotQuerySpec{}, false
				}
				termExprs = append(termExprs, strconv.Quote(value))
				continue
			}
			varName := fmt.Sprintf("in%d", i)
			termExprs = append(termExprs, fmt.Sprintf("%s:%s", varName, vdTypeName(expectedTy)))
			inputs = append(inputs, aotQueryInput{
				ArgIndex: i,
				VarName:  varName,
				TypeName: expectedTy,
			})
			continue
		}
		ty := arg.TypeName
		if ty != "" && ty != expectedTy {
			return aotQuerySpec{}, false
		}
		if ty == "" {
			ty = expectedTy
		}
		varName := "f_" + arg.Free
		if prev, seen := seenFree[varName]; seen {
			if prev != ty {
				return aotQuerySpec{}, false
			}
			termExprs = append(termExprs, fmt.Sprintf("%s:%s", varName, vdTypeName(ty)))
		} else {
			seenFree[varName] = ty
			termExprs = append(termExprs, fmt.Sprintf("%s:%s", varName, vdTypeName(ty)))
			freeVars = append(freeVars, aotQueryOutput{
				VarName:  varName,
				FreeName: arg.Free,
				TypeName: ty,
			})
		}
	}

	return aotQuerySpec{
		Key:        key,
		MethodName: methodName,
		Predicate:  op.Predicate,
		QueryExpr:  fmt.Sprintf("%s(%s)", op.Predicate, strings.Join(termExprs, ", ")),
		Inputs:     inputs,
		FreeVars:   freeVars,
		Check:      len(freeVars) == 0,
	}, true
}

func renderVerdictGenYAML(pkgName, outRel, mode, yamlDriver string, spec aotBundleSpec) string {
	var b strings.Builder
	b.WriteString("version: 1\n")
	b.WriteString("policy: policy.vd\n")
	b.WriteString("go:\n")
	fmt.Fprintf(&b, "  package: %s\n", pkgName)
	fmt.Fprintf(&b, "  out: %s\n", outRel)
	fmt.Fprintf(&b, "  driver: %s\n", yamlDriver)
	b.WriteString("  uuid_type: string\n")
	b.WriteString("  id_types: raw\n")
	fmt.Fprintf(&b, "  sql_variants: %s\n", mode)
	b.WriteString("  max_variants: 64\n")
	b.WriteString("  use_search_path: true\n")
	b.WriteString("  emit_test_fake: false\n")

	if len(spec.Resources) > 0 {
		b.WriteString("  authorize:\n")
		resNames := make([]string, 0, len(spec.Resources))
		for name := range spec.Resources {
			resNames = append(resNames, name)
		}
		slices.Sort(resNames)
		for _, name := range resNames {
			res := spec.Resources[name]
			fmt.Fprintf(&b, "    %s:\n", name)
			quotedActions := make([]string, len(res.Actions))
			for i, a := range res.Actions {
				quotedActions[i] = strconv.Quote(a)
			}
			fmt.Fprintf(&b, "      actions: [%s]\n", strings.Join(quotedActions, ", "))
			b.WriteString("      operations: [authorize, enforce, enumerate, filter, sql.is_authorized, sql.authorized_ids]\n")
		}
	}

	if len(spec.OrderedQueries) > 0 {
		b.WriteString("  queries:\n")
		for _, q := range spec.OrderedQueries {
			fmt.Fprintf(&b, "    - name: %s\n", q.MethodName)
			fmt.Fprintf(&b, "      query: %s\n", strconv.Quote(q.QueryExpr))
			if len(q.Inputs) > 0 {
				inNames := make([]string, len(q.Inputs))
				for i, inp := range q.Inputs {
					inNames[i] = inp.VarName
				}
				fmt.Fprintf(&b, "      inputs: [%s]\n", strings.Join(inNames, ", "))
			}
			qMode := "query"
			if q.Check {
				qMode = "check"
			}
			fmt.Fprintf(&b, "      mode: %s\n", qMode)
		}
	}

	return b.String()
}

func parseGeneratedClient(path, pkgAlias, importPath string, spec aotBundleSpec) (parsedGenPkg, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return parsedGenPkg{}, err
	}
	res := parsedGenPkg{
		PkgAlias:    pkgAlias,
		ImportPath:  importPath,
		ContextOpts: make(map[string]parsedContextOpt),
		Resources:   make(map[string]parsedResource),
		Queries:     make(map[string]parsedQuery),
		ActorCtors:  make(map[string]string),
	}

	logicalByGoName := make(map[string]string, len(spec.Resources))
	for logical := range spec.Resources {
		logicalByGoName[goName(logical)] = logical
	}

	structTypes := make(map[string][]parsedField)
	actionConsts := make(map[string]map[string]string) // actionType -> literal -> constName

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, sSpec := range d.Specs {
				switch s := sSpec.(type) {
				case *ast.TypeSpec:
					name := s.Name.Name
					if name == "Root" {
						res.HasBind = true
					}
					if st, ok := s.Type.(*ast.StructType); ok {
						fields := extractStructFields(st)
						structTypes[name] = fields
						if name == "Bindings" {
							res.Bindings = fields
						}
					}
					if iface, ok := s.Type.(*ast.InterfaceType); ok && name == "Client" {
						parseClientInterface(iface, &res)
					}
					if iface, ok := s.Type.(*ast.InterfaceType); ok && strings.HasSuffix(name, "Client") && name != "Client" && name != "SQLClient" && !strings.HasSuffix(name, "SQLClient") {
						resName := strings.TrimSuffix(name, "Client")
						r := res.Resources[resName]
						r.Name = resName
						if logical, ok := logicalByGoName[resName]; ok {
							r.LogicalType = logical
						} else {
							r.LogicalType = resName
						}
						r.ActionType = resName + "Action"
						for _, m := range iface.Methods.List {
							if len(m.Names) > 0 && m.Names[0].Name == "Authorize" {
								if ft, ok := m.Type.(*ast.FuncType); ok && len(ft.Params.List) >= 2 {
									r.ActorType = exprTypeName(ft.Params.List[1].Type)
								}
							}
						}
						res.Resources[resName] = r
					}
				case *ast.ValueSpec:
					if d.Tok == token.CONST && s.Type != nil {
						typeName := exprTypeName(s.Type)
						if strings.HasSuffix(typeName, "Action") && len(s.Names) == 1 && len(s.Values) == 1 {
							if lit, ok := s.Values[0].(*ast.BasicLit); ok {
								if val, err := strconv.Unquote(lit.Value); err == nil {
									if actionConsts[typeName] == nil {
										actionConsts[typeName] = make(map[string]string)
									}
									actionConsts[typeName][val] = s.Names[0].Name
								}
							}
						}
					}
				}
			}
		case *ast.FuncDecl:
			if d.Recv != nil {
				continue
			}
			fname := d.Name.Name
			if d.Type.Results != nil && len(d.Type.Results.List) == 1 && exprTypeName(d.Type.Results.List[0].Type) == "actorRef" {
				res.ActorCtors[fname] = fname
			}
			if strings.HasPrefix(fname, "With") && len(d.Type.Params.List) == 1 {
				if arr, ok := d.Type.Params.List[0].Type.(*ast.ArrayType); ok && arr.Len == nil {
					elemType := exprTypeName(arr.Elt)
					predGoName := strings.TrimPrefix(fname, "With")
					opt := parsedContextOpt{
						FuncName: fname,
						RowType:  elemType,
					}
					switch elemType {
					case "struct{}":
						opt.Arity = 0
					case "string", "int64", "bool":
						opt.Arity = 1
						opt.FieldTypes = []string{elemType}
					default:
						// Resolved after structTypes pass below.
						opt.Arity = -1
					}
					res.ContextOpts[predGoName] = opt
				}
			}
		}
	}

	for predGoName, opt := range res.ContextOpts {
		if opt.Arity == -1 {
			fields := structTypes[opt.RowType]
			opt.Arity = len(fields)
			opt.FieldTypes = make([]string, len(fields))
			for i, f := range fields {
				opt.FieldTypes[i] = f.GoType
			}
			res.ContextOpts[predGoName] = opt
		}
	}

	for resName, r := range res.Resources {
		r.Actions = actionConsts[r.ActionType]
		res.Resources[resName] = r
	}

	for qName, q := range res.Queries {
		if q.StructOutType != "" {
			q.StructOutField = make(map[string]string)
			for _, f := range structTypes[q.StructOutType] {
				q.StructOutField[f.Name] = f.GoType
			}
			res.Queries[qName] = q
		}
	}

	return res, nil
}

func parseClientInterface(iface *ast.InterfaceType, res *parsedGenPkg) {
	for _, m := range iface.Methods.List {
		if len(m.Names) == 0 {
			continue
		}
		mName := m.Names[0].Name
		if mName == "WithTx" || mName == "VerifyTables" || !strings.HasPrefix(mName, "Q") {
			continue
		}
		ft, ok := m.Type.(*ast.FuncType)
		if !ok {
			continue
		}
		pq := parsedQuery{MethodName: mName}
		for _, field := range ft.Params.List {
			if _, isEllipsis := field.Type.(*ast.Ellipsis); isEllipsis {
				continue
			}
			goTy := exprTypeName(field.Type)
			if goTy == "context.Context" {
				continue
			}
			for _, n := range field.Names {
				pq.Params = append(pq.Params, parsedField{Name: n.Name, GoType: goTy})
			}
		}
		if ft.Results != nil && len(ft.Results.List) >= 1 {
			retTy := exprTypeName(ft.Results.List[0].Type)
			if retTy == "bool" {
				pq.Check = true
			} else if strings.HasPrefix(retTy, "[]") {
				elem := strings.TrimPrefix(retTy, "[]")
				if elem == "string" || elem == "int64" || elem == "bool" || elem == "EntityRef" {
					pq.SingleOutType = elem
				} else {
					pq.StructOutType = elem
				}
			}
		}
		res.Queries[mName] = pq
	}
}

func extractStructFields(st *ast.StructType) []parsedField {
	var fields []parsedField
	for _, f := range st.Fields.List {
		ty := exprTypeName(f.Type)
		for _, name := range f.Names {
			fields = append(fields, parsedField{Name: name.Name, GoType: ty})
		}
	}
	return fields
}

func exprTypeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprTypeName(e.X) + "." + e.Sel.Name
	case *ast.ArrayType:
		return "[]" + exprTypeName(e.Elt)
	case *ast.StructType:
		return "struct{}"
	default:
		return ""
	}
}

func goName(name string) string {
	var b strings.Builder
	for _, word := range goNameWords.FindAllString(name, -1) {
		if strings.EqualFold(word, "id") {
			b.WriteString("ID")
		} else {
			b.WriteString(strings.ToUpper(word[:1]))
			b.WriteString(word[1:])
		}
	}
	return b.String()
}

func mustReadString(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func generateAOTRunnerMain(items []aotBundleItem, modes []string, driver string, parsedByKey map[string]parsedGenPkg) string {
	var b bytes.Buffer
	b.WriteString(`package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

`)
	if driver == AdapterStdSQL {
		b.WriteString("\t\"database/sql\"\n\t\"github.com/jackc/pgx/v5/stdlib\"\n\t\"github.com/jackc/pgx/v5\"\n")
	} else {
		b.WriteString("\t\"github.com/jackc/pgx/v5\"\n\t\"github.com/jackc/pgx/v5/pgxpool\"\n")
	}
	for _, item := range items {
		for _, mode := range modes {
			pkgName := fmt.Sprintf("b%d_%s", item.ReqIndex, mode)
			p := parsedByKey[pkgName]
			fmt.Fprintf(&b, "\t%s %q\n", p.PkgAlias, p.ImportPath)
		}
	}
	b.WriteString(")\n\n")

	b.WriteString(aotRunnerSharedRuntime)
	if driver == AdapterStdSQL {
		b.WriteString(aotRunnerStdSQLDriver)
	} else {
		b.WriteString(aotRunnerPGXDriver)
	}

	b.WriteString("func runAll(ctx context.Context, db driverDB, schema string, input aotRunnerInput) aotRunnerOutput {\n")
	b.WriteString("\tout := aotRunnerOutput{Modes: make(map[string]map[int]WorkerResponse)}\n")
	for _, mode := range modes {
		fmt.Fprintf(&b, "\tout.Modes[%q] = make(map[int]WorkerResponse)\n", mode)
	}
	b.WriteString("\tbyIdx := make(map[int]aotRunnerBundleInput, len(input.Items))\n")
	b.WriteString("\tfor _, item := range input.Items { byIdx[item.ReqIndex] = item }\n")
	for _, item := range items {
		fmt.Fprintf(&b, "\t{\n\t\titem := byIdx[%d]\n", item.ReqIndex)
		b.WriteString("\t\tif err := provisionBundle(ctx, db, schema, item); err != nil {\n")
		for _, mode := range modes {
			fmt.Fprintf(&b, "\t\t\tout.Modes[%q][%d] = WorkerResponse{ID: item.ID, OK: false, Error: &WorkerError{Code: \"PROVISION_ERROR\", Message: err.Error()}}\n", mode, item.ReqIndex)
		}
		b.WriteString("\t\t} else {\n")
		for _, mode := range modes {
			pkgName := fmt.Sprintf("b%d_%s", item.ReqIndex, mode)
			fmt.Fprintf(&b, "\t\t\tout.Modes[%q][%d] = run_%s(ctx, db, item)\n", mode, item.ReqIndex, pkgName)
		}
		b.WriteString("\t\t}\n\t}\n")
	}
	b.WriteString("\treturn out\n}\n\n")

	for _, item := range items {
		for _, mode := range modes {
			pkgName := fmt.Sprintf("b%d_%s", item.ReqIndex, mode)
			p := parsedByKey[pkgName]
			emitBundleModeRunner(&b, pkgName, item, p)
		}
	}

	return b.String()
}

func emitBundleModeRunner(b *bytes.Buffer, pkgName string, item aotBundleItem, p parsedGenPkg) {
	fmt.Fprintf(b, "func run_%s(ctx context.Context, db driverDB, item aotRunnerBundleInput) WorkerResponse {\n", pkgName)
	fmt.Fprintf(b, "\troot := %s.New(db)\n", p.PkgAlias)
	b.WriteString("\tif item.Bundle.Level == \"physical-sql\" {\n")
	b.WriteString("\t\tif err := root.VerifyTables(ctx); err != nil {\n")
	b.WriteString("\t\t\treturn WorkerResponse{ID: item.ID, OK: false, Error: &WorkerError{Code: \"VERIFY_TABLES_ERROR\", Message: err.Error()}}\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t}\n")
	b.WriteString("\tresults := make([]RequestResult, 0, len(item.Bundle.Requests))\n")
	b.WriteString("\tfor _, req := range item.Bundle.Requests {\n")

	if p.HasBind {
		fmt.Fprintf(b, "\t\tvar bindings %s.Bindings\n", p.PkgAlias)
		globalByGoName := make(map[string]GlobalDecl, len(item.Request.Bundle.Declarations.Globals))
		for _, gl := range item.Request.Bundle.Declarations.Globals {
			globalByGoName[goName(gl.Name)] = gl
		}
		for _, bf := range p.Bindings {
			gl, ok := globalByGoName[bf.Name]
			if !ok {
				continue
			}
			fmt.Fprintf(b, "\t\tif gv, ok := req.RuntimeBindings[%q]; ok {\n", gl.Name)
			switch bf.GoType {
			case "int64":
				fmt.Fprintf(b, "\t\t\tv, err := gv.Int64Value(); if err != nil { return execErr(item.ID, req.ID, err) }; bindings.%s = v\n", bf.Name)
			case "bool":
				fmt.Fprintf(b, "\t\t\tv, err := gv.BoolValue(); if err != nil { return execErr(item.ID, req.ID, err) }; bindings.%s = v\n", bf.Name)
			default:
				fmt.Fprintf(b, "\t\t\tv, err := gv.TextOrID(); if err != nil { return execErr(item.ID, req.ID, err) }; bindings.%s = v\n", bf.Name)
			}
			b.WriteString("\t\t}\n")
		}
		b.WriteString("\t\tclient := root.Bind(bindings)\n")
	} else {
		b.WriteString("\t\tclient := root\n")
	}

	// Build context CallOptions for this request.
	fmt.Fprintf(b, "\t\tvar callOpts []%s.CallOption\n", p.PkgAlias)
	if len(p.ContextOpts) > 0 {
		b.WriteString("\t\tctxByPred := make(map[string][]GroundFact)\n")
		b.WriteString("\t\tfor _, cf := range req.ContextFacts { ctxByPred[cf.Predicate] = append(ctxByPred[cf.Predicate], cf) }\n")
		for _, pred := range item.Request.Bundle.Declarations.Predicates {
			if !pred.AcceptContext {
				continue
			}
			opt, ok := p.ContextOpts[goName(pred.Name)]
			if !ok {
				continue
			}
			fmt.Fprintf(b, "\t\tif rows := ctxByPred[%q]; len(rows) > 0 {\n", pred.Name)
			switch opt.Arity {
			case 0:
				fmt.Fprintf(b, "\t\t\tcallOpts = append(callOpts, %s.%s(make([]struct{}, len(rows))))\n", p.PkgAlias, opt.FuncName)
			case 1:
				fmt.Fprintf(b, "\t\t\tslice := make([]%s, len(rows))\n", opt.RowType)
				b.WriteString("\t\t\tfor i, r := range rows {\n")
				emitExtractToVar(b, "r.Terms[0]", opt.RowType, "slice[i]")
				b.WriteString("\t\t\t}\n")
				fmt.Fprintf(b, "\t\t\tcallOpts = append(callOpts, %s.%s(slice))\n", p.PkgAlias, opt.FuncName)
			default:
				fmt.Fprintf(b, "\t\t\tslice := make([]%s.%s, len(rows))\n", p.PkgAlias, opt.RowType)
				b.WriteString("\t\t\tfor i, r := range rows {\n")
				for idx, fTy := range opt.FieldTypes {
					emitExtractToVar(b, fmt.Sprintf("r.Terms[%d]", idx), fTy, fmt.Sprintf("slice[i].Value%d", idx+1))
				}
				b.WriteString("\t\t\t}\n")
				fmt.Fprintf(b, "\t\t\tcallOpts = append(callOpts, %s.%s(slice))\n", p.PkgAlias, opt.FuncName)
			}
			b.WriteString("\t\t}\n")
		}
	}

	b.WriteString("\t\t_ = callOpts\n")
	b.WriteString("\t\toutputs := make([]OperationOutput, 0, len(req.Operations))\n")
	b.WriteString("\t\tfor _, op := range req.Operations {\n")
	b.WriteString("\t\t\tctx, trace := beginTrace(ctx,db)\n var res OperationResult\n")
	b.WriteString("\t\t\tvar err error\n")
	b.WriteString("\t\t\tswitch op.Kind {\n")

	// authorize
	b.WriteString("\t\t\tcase \"authorize\":\n")
	emitAOTAuthorizeSwitch(b, p, item)

	// enumerate
	b.WriteString("\t\t\tcase \"enumerate\":\n")
	emitAOTEnumerateSwitch(b, p, item)

	// filter
	b.WriteString("\t\t\tcase \"filter\":\n")
	emitAOTFilterSwitch(b, p, item)

	// sql.exists
	b.WriteString("case \"prove\": res,err=runProof(ctx,db,proofs[item.ReqIndex][req.ID][op.ID])\n")
	b.WriteString("case \"sql.exists\": if op.Mode!=\"\" {res=OperationResult{Kind:\"unsupported\",Reason:\"paired-exists-unsupported\"};break}\n")
	emitAOTSQLExistsSwitch(b, p, item)

	// sql.enumerate
	b.WriteString("\t\t\tcase \"sql.enumerate\":\n")
	emitAOTSQLEnumerateSwitch(b, p, item)

	// query
	b.WriteString("\t\t\tcase \"query\":\n")
	emitAOTQuerySwitch(b, p, item)

	b.WriteString("\t\t\tdefault:\n\t\t\t\terr = fmt.Errorf(\"unknown op kind %q\", op.Kind)\n")
	b.WriteString("\t\t\t}\n")
	b.WriteString("\t\t\tif err != nil { return execErr(item.ID, req.ID, fmt.Errorf(\"op %s (%s): %w\", op.ID, op.Kind, err)) }\n")
	b.WriteString("\t\t\tif res.Kind==\"unsupported\" {trace=nil} else if err:=explainPending(ctx);err!=nil{return execErr(item.ID,req.ID,err)}\n outputs = append(outputs, OperationOutput{ID: op.ID, Result: res, Telemetry:trace})\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t\tresults = append(results, RequestResult{ID: req.ID, Operations: outputs})\n")
	b.WriteString("\t}\n")
	b.WriteString("\treturn WorkerResponse{ID: item.ID, OK: true, Requests: results}\n")
	b.WriteString("}\n\n")
}

func emitExtractToVar(b *bytes.Buffer, srcExpr, goTy, dstExpr string) {
	switch goTy {
	case "int64":
		fmt.Fprintf(b, "\t\t\t\t{ v, err := %s.Int64Value(); if err != nil { return execErr(item.ID, req.ID, err) }; %s = v }\n", srcExpr, dstExpr)
	case "bool":
		fmt.Fprintf(b, "\t\t\t\t{ v, err := %s.BoolValue(); if err != nil { return execErr(item.ID, req.ID, err) }; %s = v }\n", srcExpr, dstExpr)
	default:
		fmt.Fprintf(b, "\t\t\t\t{ v, err := %s.TextOrID(); if err != nil { return execErr(item.ID, req.ID, err) }; %s = v }\n", srcExpr, dstExpr)
	}
}

func sortedResourceNames(resources map[string]parsedResource) []string {
	names := make([]string, 0, len(resources))
	for k := range resources {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

func emitActorValue(b *bytes.Buffer, p parsedGenPkg, r parsedResource, item aotBundleItem, actorVar string) {
	if r.ActorType == "" || r.ActorType == "string" {
		fmt.Fprintf(b, "\t\t\t\t\t\t%s := op.Actor.ID\n", actorVar)
		b.WriteString("\t\t\t\t\t\tactorSupported := true\n")
		return
	}
	fmt.Fprintf(b, "\t\t\t\t\t\tvar %s %s.%s\n", actorVar, p.PkgAlias, r.ActorType)
	b.WriteString("\t\t\t\t\t\tactorSupported := true\n")
	b.WriteString("\t\t\t\t\t\tswitch op.Actor.EntityType {\n")
	entities := slices.Clone(item.Request.Bundle.Declarations.Entities)
	slices.Sort(entities)
	for _, ent := range entities {
		ctorName := goName(ent)
		if _, ok := p.ActorCtors[ctorName]; ok {
			fmt.Fprintf(b, "\t\t\t\t\t\tcase %q: %s = %s.%s(op.Actor.ID)\n", ent, actorVar, p.PkgAlias, ctorName)
		}
	}
	b.WriteString("\t\t\t\t\t\tdefault: actorSupported = false\n")
	b.WriteString("\t\t\t\t\t\t}\n")
}

func emitActionLookup(b *bytes.Buffer, pkgAlias string, r parsedResource, varName string) {
	fmt.Fprintf(b, "\t\t\t\tvar %s %s.%s\n", varName, pkgAlias, r.ActionType)
	b.WriteString("\t\t\t\tactionSupported := true\n")
	b.WriteString("\t\t\t\tswitch op.Action {\n")
	acts := make([]string, 0, len(r.Actions))
	for a := range r.Actions {
		acts = append(acts, a)
	}
	slices.Sort(acts)
	for _, act := range acts {
		fmt.Fprintf(b, "\t\t\t\tcase %q: %s = %s.%s\n", act, varName, pkgAlias, r.Actions[act])
	}
	b.WriteString("\t\t\t\tdefault: actionSupported = false\n")
	b.WriteString("\t\t\t\t}\n")
}

func emitAOTAuthorizeSwitch(b *bytes.Buffer, p parsedGenPkg, item aotBundleItem) {
	b.WriteString("\t\t\t\tswitch op.Resource.LogicalType() {\n")
	for _, rName := range sortedResourceNames(p.Resources) {
		r := p.Resources[rName]
		fmt.Fprintf(b, "\t\t\t\tcase %q:\n", r.LogicalType)
		emitActionLookup(b, p.PkgAlias, r, "act")
		b.WriteString("\t\t\t\t\tif !actionSupported {\n\t\t\t\t\t\tres = boolResult(false)\n\t\t\t\t\t} else {\n")
		emitActorValue(b, p, r, item, "actorArg")
		b.WriteString("\t\t\t\t\t\tif !actorSupported {\n\t\t\t\t\t\t\tres = boolResult(false)\n\t\t\t\t\t\t} else {\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\tallowed, callErr := client.%s().Authorize(ctx, actorArg, act, op.Resource.ID, callOpts...)\n", r.Name)
		b.WriteString("\t\t\t\t\t\t\terr = callErr\n\t\t\t\t\t\t\tres = boolResult(allowed)\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n")
	}
	b.WriteString("\t\t\t\tdefault:\n\t\t\t\t\tres = boolResult(false)\n\t\t\t\t}\n")
}

func emitAOTEnumerateSwitch(b *bytes.Buffer, p parsedGenPkg, item aotBundleItem) {
	b.WriteString("\t\t\t\tswitch op.ResourceType {\n")
	for _, rName := range sortedResourceNames(p.Resources) {
		r := p.Resources[rName]
		fmt.Fprintf(b, "\t\t\t\tcase %q:\n", r.LogicalType)
		emitActionLookup(b, p.PkgAlias, r, "act")
		b.WriteString("\t\t\t\t\tif !actionSupported {\n\t\t\t\t\t\tres = valuesResult([]GroundValue{})\n\t\t\t\t\t} else {\n")
		emitActorValue(b, p, r, item, "actorArg")
		b.WriteString("\t\t\t\t\t\tif !actorSupported {\n\t\t\t\t\t\t\tres = valuesResult([]GroundValue{})\n\t\t\t\t\t\t} else {\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\tids, _, callErr := client.%s().Enumerate(ctx, actorArg, act, callOpts...)\n", r.Name)
		b.WriteString("\t\t\t\t\t\t\terr = callErr\n")
		b.WriteString("\t\t\t\t\t\t\tvals := make([]GroundValue, len(ids))\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\tfor i, id := range ids { vals[i] = GroundValue{Kind: \"identity\", EntityType: %q, ID: id} }\n", r.LogicalType)
		b.WriteString("\t\t\t\t\t\t\tres = valuesResult(UniqueSortedValues(vals))\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n")
	}
	b.WriteString("\t\t\t\tdefault:\n\t\t\t\t\tres = valuesResult([]GroundValue{})\n\t\t\t\t}\n")
}

func emitAOTFilterSwitch(b *bytes.Buffer, p parsedGenPkg, item aotBundleItem) {
	b.WriteString("\t\t\t\tvar activeResources []string\n")
	b.WriteString("\t\t\t\tkeptByResource := make(map[string][]string)\n")
	for _, rName := range sortedResourceNames(p.Resources) {
		r := p.Resources[rName]
		b.WriteString("\t\t\t\tif err == nil {\n\t\t\t\t\tvar ids []string\n")
		fmt.Fprintf(b, "\t\t\t\t\tfor _, c := range op.Candidates { if c.LogicalType() == %q { ids = append(ids, c.ID) } }\n", r.LogicalType)
		b.WriteString("\t\t\t\t\tif len(ids) > 0 {\n")
		fmt.Fprintf(b, "\t\t\t\t\t\tactiveResources = append(activeResources, %q)\n", r.LogicalType)
		emitActionLookup(b, p.PkgAlias, r, "act")
		b.WriteString("\t\t\t\t\t\tif actionSupported {\n")
		emitActorValue(b, p, r, item, "actorArg")
		b.WriteString("\t\t\t\t\t\t\tif actorSupported {\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\t\tkept, callErr := client.%s().FilterIDs(ctx, actorArg, act, ids, callOpts...)\n", r.Name)
		b.WriteString("\t\t\t\t\t\t\t\tif callErr != nil { err = callErr } else {\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\t\t\tkeptByResource[%q] = kept\n", r.LogicalType)
		b.WriteString("\t\t\t\t\t\t\t\t}\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n")
	}
	b.WriteString("\t\t\t\tif err == nil {\n")
	b.WriteString("\t\t\t\t\toutVals, mergeErr := mergeAOTFilterResults(op.Candidates, activeResources, keptByResource)\n")
	b.WriteString("\t\t\t\t\tif mergeErr != nil { err = mergeErr } else { res = valuesResult(outVals) }\n")
	b.WriteString("\t\t\t\t}\n")
}

func emitAOTSQLExistsSwitch(b *bytes.Buffer, p parsedGenPkg, item aotBundleItem) {
	b.WriteString("\t\t\t\tcollected := make([]GroundValue, 0)\n")
	for _, rName := range sortedResourceNames(p.Resources) {
		r := p.Resources[rName]
		b.WriteString("\t\t\t\tif err == nil {\n\t\t\t\t\tvar matching []GroundValue\n")
		fmt.Fprintf(b, "\t\t\t\t\tfor _, c := range op.CandidateDomain { if c.LogicalType() == %q { matching = append(matching, c) } }\n", r.LogicalType)
		b.WriteString("\t\t\t\t\tif len(matching) > 0 {\n")
		emitActionLookup(b, p.PkgAlias, r, "act")
		b.WriteString("\t\t\t\t\t\tif actionSupported {\n")
		emitActorValue(b, p, r, item, "actorArg")
		b.WriteString("\t\t\t\t\t\t\tif actorSupported {\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\t\tsqlOpts := slices.Clone(callOpts)\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\t\tif op.Correlated { sqlOpts = append(sqlOpts, %s.WithCorrelated()) }\n", p.PkgAlias)
		fmt.Fprintf(b, "\t\t\t\t\t\t\t\tfrag, fragErr := client.%s().IsAuthorizedSQL(actorArg, act, \"c.id\", 1, sqlOpts...)\n", r.Name)
		b.WriteString("\t\t\t\t\t\t\t\tif fragErr != nil { err = fragErr } else if frag.SQL == \"FALSE\" || strings.HasSuffix(frag.SQL, \"WHERE FALSE\") { res = valuesResult([]GroundValue{}) } else {\n")
		b.WriteString("\t\t\t\t\t\t\t\t\tddlType := `text COLLATE \"C\"`\n\t\t\t\t\t\t\t\t\tidSelect := `c.\"id\"`\n")
		b.WriteString("\t\t\t\t\t\t\t\t\tif frag.PhysicalType == \"uuid\" { ddlType = \"uuid\"; idSelect = `c.\"id\"::text` }\n")
		b.WriteString("\t\t\t\t\t\t\t\t\tif popErr := populateCandidateTable(ctx, db, \"vconf_cand_exists\", ddlType, matching); popErr != nil {\n")
		b.WriteString("\t\t\t\t\t\t\t\t\t\terr = popErr\n\t\t\t\t\t\t\t\t\t} else {\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\t\t\t\tmatched, qErr := queryTypedColumnValues(ctx, db, %q, `SELECT DISTINCT ` + idSelect + ` FROM \"vconf_cand_exists\" AS c WHERE (` + frag.SQL + `)`, frag.Parameters...)\n", r.LogicalType)
		b.WriteString("\t\t\t\t\t\t\t\t\t\tif qErr != nil { err = qErr } else { collected = append(collected, matched...) }\n")
		b.WriteString("\t\t\t\t\t\t\t\t\t}\n\t\t\t\t\t\t\t\t}\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n")
	}
	b.WriteString("\t\t\t\tif err == nil { res = valuesResult(UniqueSortedValues(collected)) }\n")
}

func emitAOTSQLEnumerateSwitch(b *bytes.Buffer, p parsedGenPkg, item aotBundleItem) {
	b.WriteString("\t\t\t\tswitch op.ResourceType {\n")
	for _, rName := range sortedResourceNames(p.Resources) {
		r := p.Resources[rName]
		fmt.Fprintf(b, "\t\t\t\tcase %q:\n", r.LogicalType)
		emitActionLookup(b, p.PkgAlias, r, "act")
		b.WriteString("\t\t\t\t\tif !actionSupported {\n\t\t\t\t\t\tres = valuesResult([]GroundValue{})\n\t\t\t\t\t} else {\n")
		emitActorValue(b, p, r, item, "actorArg")
		b.WriteString("\t\t\t\t\t\tif !actorSupported {\n\t\t\t\t\t\t\tres = valuesResult([]GroundValue{})\n\t\t\t\t\t\t} else {\n")
		b.WriteString("\t\t\t\t\t\t\tvar matching []GroundValue\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\tfor _, c := range op.CandidateDomain { if c.LogicalType() == %q { matching = append(matching, c) } }\n", r.LogicalType)
		fmt.Fprintf(b, "\t\t\t\t\t\t\tfrag, fragErr := client.%s().AuthorizedIDsSQL(actorArg, act, 1, callOpts...)\n", r.Name)
		b.WriteString("\t\t\t\t\t\t\tif fragErr != nil { err = fragErr } else if frag.SQL == \"FALSE\" || strings.HasSuffix(frag.SQL, \"WHERE FALSE\") { res = valuesResult([]GroundValue{}) } else {\n")
		b.WriteString("\t\t\t\t\t\t\t\tddlType := `text COLLATE \"C\"`\n\t\t\t\t\t\t\t\tidSelect := `c.\"id\"`\n\t\t\t\t\t\t\t\tjoinCond := `permitted.\"value\" COLLATE \"C\" = c.\"id\" COLLATE \"C\"`\n")
		b.WriteString("\t\t\t\t\t\t\t\tif frag.PhysicalType == \"uuid\" { ddlType = \"uuid\"; idSelect = `c.\"id\"::text`; joinCond = `permitted.\"value\" = c.\"id\"` }\n")
		b.WriteString("\t\t\t\t\t\t\t\tif popErr := populateCandidateTable(ctx, db, \"vconf_cand_enum\", ddlType, matching); popErr != nil {\n")
		b.WriteString("\t\t\t\t\t\t\t\t\terr = popErr\n\t\t\t\t\t\t\t\t} else {\n")
		fmt.Fprintf(b, "\t\t\t\t\t\t\t\t\tmatched, qErr := queryTypedColumnValues(ctx, db, %q, `SELECT DISTINCT ` + idSelect + ` FROM \"vconf_cand_enum\" AS c JOIN (` + frag.SQL + `) AS permitted ON ` + joinCond, frag.Parameters...)\n", r.LogicalType)
		b.WriteString("\t\t\t\t\t\t\t\t\tif qErr != nil { err = qErr } else { res = valuesResult(UniqueSortedValues(matched)) }\n")
		b.WriteString("\t\t\t\t\t\t\t\t}\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n")
	}
	b.WriteString("\t\t\t\tdefault:\n\t\t\t\t\tres = valuesResult([]GroundValue{})\n\t\t\t\t}\n")
}

func emitAOTQuerySwitch(b *bytes.Buffer, p parsedGenPkg, item aotBundleItem) {
	b.WriteString("\t\t\t\tqKey := queryOpKey(op, item.Bundle.Declarations.Predicates)\n")
	b.WriteString("\t\t\t\tswitch qKey {\n")
	globalByGoName := make(map[string]GlobalDecl, len(item.Request.Bundle.Declarations.Globals))
	for _, gl := range item.Request.Bundle.Declarations.Globals {
		globalByGoName[goName(gl.Name)] = gl
	}
	for _, qSpec := range item.Spec.OrderedQueries {
		pq, ok := p.Queries[qSpec.MethodName]
		if !ok {
			continue
		}
		fmt.Fprintf(b, "\t\t\t\tcase %q:\n", qSpec.Key)
		inputByParamName := make(map[string]aotQueryInput, len(qSpec.Inputs))
		for _, inp := range qSpec.Inputs {
			inputByParamName["input"+goName(inp.VarName)] = inp
		}
		var callArgs []string
		callArgs = append(callArgs, "ctx")
		for pIdx, param := range pq.Params {
			argVar := fmt.Sprintf("qArg%d", pIdx)
			if inp, isQueryIn := inputByParamName[param.Name]; isQueryIn {
				fmt.Fprintf(b, "\t\t\t\t\tvar %s %s\n", argVar, param.GoType)
				emitExtractToVar(b, fmt.Sprintf("(*op.Args[%d].Bound)", inp.ArgIndex), param.GoType, argVar)
			} else if strings.HasPrefix(param.Name, "inputRuntime") {
				glGoName := strings.TrimPrefix(param.Name, "inputRuntime")
				gl := globalByGoName[glGoName]
				fmt.Fprintf(b, "\t\t\t\t\tvar %s %s\n", argVar, param.GoType)
				fmt.Fprintf(b, "\t\t\t\t\tif gv, ok := req.RuntimeBindings[%q]; ok {\n", gl.Name)
				emitExtractToVar(b, "gv", param.GoType, argVar)
				b.WriteString("\t\t\t\t\t}\n")
			} else {
				fmt.Fprintf(b, "\t\t\t\t\tvar %s %s\n", argVar, param.GoType)
			}
			callArgs = append(callArgs, argVar)
		}
		callArgs = append(callArgs, "callOpts...")

		if pq.Check {
			fmt.Fprintf(b, "\t\t\t\t\tokMatch, callErr := client.%s(%s)\n", pq.MethodName, strings.Join(callArgs, ", "))
			b.WriteString("\t\t\t\t\terr = callErr\n")
			b.WriteString("\t\t\t\t\tif okMatch { res = tuplesResult([][]GroundValue{{}}) } else { res = tuplesResult([][]GroundValue{}) }\n")
		} else if pq.SingleOutType != "" {
			fmt.Fprintf(b, "\t\t\t\t\trows, callErr := client.%s(%s)\n", pq.MethodName, strings.Join(callArgs, ", "))
			b.WriteString("\t\t\t\t\terr = callErr\n")
			b.WriteString("\t\t\t\t\ttuples := make([][]GroundValue, len(rows))\n")
			b.WriteString("\t\t\t\t\tfor i, v := range rows {\n")
			fmt.Fprintf(b, "\t\t\t\t\t\ttuples[i] = []GroundValue{%s}\n", emitPackGroundValue("v", qSpec.FreeVars[0].TypeName))
			b.WriteString("\t\t\t\t\t}\n")
			b.WriteString("\t\t\t\t\tres = tuplesResult(UniqueSortedTuples(tuples))\n")
		} else {
			fmt.Fprintf(b, "\t\t\t\t\trows, callErr := client.%s(%s)\n", pq.MethodName, strings.Join(callArgs, ", "))
			b.WriteString("\t\t\t\t\terr = callErr\n")
			b.WriteString("\t\t\t\t\ttuples := make([][]GroundValue, len(rows))\n")
			b.WriteString("\t\t\t\t\tfor i, row := range rows {\n")
			var elems []string
			for _, fv := range qSpec.FreeVars {
				fieldName := goName(fv.VarName)
				elems = append(elems, emitPackGroundValue("row."+fieldName, fv.TypeName))
			}
			fmt.Fprintf(b, "\t\t\t\t\t\ttuples[i] = []GroundValue{%s}\n", strings.Join(elems, ", "))
			b.WriteString("\t\t\t\t\t}\n")
			b.WriteString("\t\t\t\t\tres = tuplesResult(UniqueSortedTuples(tuples))\n")
		}
	}
	b.WriteString("\t\t\t\tdefault:\n\t\t\t\t\tres = tuplesResult([][]GroundValue{})\n\t\t\t\t}\n")
}

func emitPackGroundValue(expr, logicalType string) string {
	switch logicalType {
	case "int":
		return fmt.Sprintf(`GroundValue{Kind: "int", Value: strconv.FormatInt(%s, 10)}`, expr)
	case "bool":
		return fmt.Sprintf(`GroundValue{Kind: "bool", Value: %s}`, expr)
	case "string":
		return fmt.Sprintf(`GroundValue{Kind: "string", Value: %s}`, expr)
	default:
		return fmt.Sprintf(`GroundValue{Kind: "identity", EntityType: %q, ID: %s}`, logicalType, expr)
	}
}

func mergeAOTFilterResults(candidates []GroundValue, activeResources []string, keptByResource map[string][]string) ([]GroundValue, error) {
	if len(activeResources) == 0 {
		return []GroundValue{}, nil
	}
	if len(activeResources) == 1 {
		rName := activeResources[0]
		kept := keptByResource[rName]
		out := make([]GroundValue, len(kept))
		for i, id := range kept {
			out[i] = GroundValue{Kind: "identity", EntityType: rName, ID: id}
		}
		return out, nil
	}
	remaining := make(map[string][]string, len(activeResources))
	for _, rName := range activeResources {
		remaining[rName] = keptByResource[rName]
	}
	out := make([]GroundValue, 0, len(candidates))
	for _, c := range candidates {
		if c.Kind != "identity" {
			continue
		}
		rem := remaining[c.EntityType]
		if len(rem) > 0 && rem[0] == c.ID {
			out = append(out, c)
			remaining[c.EntityType] = rem[1:]
		}
	}
	for _, rName := range activeResources {
		if len(remaining[rName]) > 0 {
			return nil, fmt.Errorf("AOT FilterIDs for %s left %d unconsumed items (order or duplicate mismatch): %v", rName, len(remaining[rName]), remaining[rName])
		}
	}
	return out, nil
}

const aotRunnerPGXDriver = `
type driverDB = *pgxpool.Pool

func openDriverDB(ctx context.Context, dsn, schema string) (driverDB, error) {
	schemaDSN, err := dsnWithSearchPath(dsn, schema)
	if err != nil { return nil, err }
	cfg, err := pgxpool.ParseConfig(schemaDSN)
	if err != nil { return nil, err }
	if cfg.ConnConfig.RuntimeParams == nil { cfg.ConnConfig.RuntimeParams = make(map[string]string) }
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.Tracer=queryTracer{}
 cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	return pgxpool.NewWithConfig(ctx, cfg)
}

func closeDriverDB(ctx context.Context, db driverDB, schema string) {
	_, _ = db.Exec(ctx, "DROP SCHEMA IF EXISTS "+quotePGIdent(schema)+" CASCADE")
	db.Close()
}

func execSQL(ctx context.Context, db driverDB, sqlText string, args ...any) error {
	_, err := db.Exec(ctx, sqlText, args...)
	return err
}

func queryProof(ctx context.Context,db driverDB,sqlText string,args ...any)(pgx.Rows,error){
 return db.Query(ctx,sqlText,args...)
}
func queryTypedColumnValues(ctx context.Context, db driverDB, logicalType, sqlText string, args ...any) ([]GroundValue, error) {
	rows, err := db.Query(ctx, sqlText, args...)
	if err != nil { return nil, err }
	defer rows.Close()
	out := make([]GroundValue, 0)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil { return nil, err }
		out = append(out, GroundValue{Kind: "identity", EntityType: logicalType, ID: v})
	}
	return out, rows.Err()
}
`

const aotRunnerStdSQLDriver = `
type driverDB = *sql.DB

func openDriverDB(ctx context.Context, dsn, schema string) (driverDB, error) {
	schemaDSN, err := dsnWithSearchPath(dsn, schema)
	if err != nil { return nil, err }
	cfg,err:=pgx.ParseConfig(schemaDSN)
 if err!=nil{return nil,err}
 cfg.Tracer=queryTracer{}
 db:=stdlib.OpenDB(*cfg)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func closeDriverDB(ctx context.Context, db driverDB, schema string) {
	_, _ = db.ExecContext(ctx, "DROP SCHEMA IF EXISTS "+quotePGIdent(schema)+" CASCADE")
	_ = db.Close()
}

func execSQL(ctx context.Context, db driverDB, sqlText string, args ...any) error {
	_, err := db.ExecContext(ctx, sqlText, args...)
	return err
}

func queryProof(ctx context.Context,db driverDB,sqlText string,args ...any)(*sql.Rows,error){
 recordQuery(ctx,sqlText,args)
 return db.QueryContext(ctx,sqlText,args...)
}
func queryTypedColumnValues(ctx context.Context, db driverDB, logicalType, sqlText string, args ...any) ([]GroundValue, error) {
	rows, err := db.QueryContext(ctx, sqlText, args...)
	if err != nil { return nil, err }
	defer rows.Close()
	out := make([]GroundValue, 0)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil { return nil, err }
		out = append(out, GroundValue{Kind: "identity", EntityType: logicalType, ID: v})
	}
	return out, rows.Err()
}
`

const aotRunnerSharedRuntime = `
type GroundValue struct {
	Kind        string ` + "`json:\"kind\"`" + `
	EntityType  string ` + "`json:\"entityType,omitempty\"`" + `
	ID          string ` + "`json:\"id,omitempty\"`" + `
	Value       any    ` + "`json:\"value,omitempty\"`" + `
	EpochMicros string ` + "`json:\"epochMicros,omitempty\"`" + `
	ISO         string ` + "`json:\"iso,omitempty\"`" + `
}

func (g GroundValue) MarshalJSON() ([]byte, error) {
	switch g.Kind {
	case "bool":
		b, _ := g.BoolValue()
		return json.Marshal(struct {
			Kind  string ` + "`json:\"kind\"`" + `
			Value bool   ` + "`json:\"value\"`" + `
		}{Kind: "bool", Value: b})
	case "int":
		s, _ := g.StringValue()
		return json.Marshal(struct {
			Kind  string ` + "`json:\"kind\"`" + `
			Value string ` + "`json:\"value\"`" + `
		}{Kind: "int", Value: s})
	case "string":
		s, _ := g.StringValue()
		return json.Marshal(struct {
			Kind  string ` + "`json:\"kind\"`" + `
			Value string ` + "`json:\"value\"`" + `
		}{Kind: "string", Value: s})
	case "identity":
		return json.Marshal(struct {
			Kind       string ` + "`json:\"kind\"`" + `
			EntityType string ` + "`json:\"entityType\"`" + `
			ID         string ` + "`json:\"id\"`" + `
		}{Kind: "identity", EntityType: g.EntityType, ID: g.ID})
	default:
		return nil, fmt.Errorf("unknown GroundValue kind %q", g.Kind)
	}
}

func (g GroundValue) BoolValue() (bool, error) {
	b, ok := g.Value.(bool)
	if !ok { return false, fmt.Errorf("expected bool, got %T", g.Value) }
	return b, nil
}
func (g GroundValue) StringValue() (string, error) {
	s, ok := g.Value.(string)
	if !ok { return "", fmt.Errorf("expected string, got %T", g.Value) }
	return s, nil
}
func (g GroundValue) Int64Value() (int64, error) {
	s, err := g.StringValue()
	if err != nil { return 0, err }
	return strconv.ParseInt(s, 10, 64)
}
func (g GroundValue) TextOrID() (string, error) {
	if g.Kind == "identity" { return g.ID, nil }
	return g.StringValue()
}
func (g GroundValue) LogicalType() string {
	if g.Kind == "identity" { return g.EntityType }
	return g.Kind
}

type PredicateDecl struct {
	Name          string   ` + "`json:\"name\"`" + `
	ArgTypes      []string ` + "`json:\"argTypes\"`" + `
	Kind          string   ` + "`json:\"kind\"`" + `
	AcceptContext bool     ` + "`json:\"acceptContext,omitempty\"`" + `
}
type Declarations struct {
	Predicates []PredicateDecl ` + "`json:\"predicates\"`" + `
}
type PhysicalColumn struct {
	Name     string ` + "`json:\"name\"`" + `
	SQLType  string ` + "`json:\"sqlType\"`" + `
	Nullable bool   ` + "`json:\"nullable\"`" + `
}
type PhysicalTable struct {
	TableName string                    ` + "`json:\"tableName\"`" + `
	Columns   []PhysicalColumn          ` + "`json:\"columns\"`" + `
	Rows      []map[string]*GroundValue ` + "`json:\"rows\"`" + `
}
type GroundFact struct {
	Predicate string        ` + "`json:\"predicate\"`" + `
	Terms     []GroundValue ` + "`json:\"terms\"`" + `
}
type QueryArg struct {
	Bound    *GroundValue ` + "`json:\"bound,omitempty\"`" + `
	Free     string       ` + "`json:\"free,omitempty\"`" + `
	TypeName string       ` + "`json:\"typeName,omitempty\"`" + `
}
type BundleOperation struct {
 Mode string ` + "`json:\"mode\"`" + `
	ID              string        ` + "`json:\"id\"`" + `
	Kind            string        ` + "`json:\"kind\"`" + `
	Actor           *GroundValue  ` + "`json:\"actor,omitempty\"`" + `
	Action          string        ` + "`json:\"action,omitempty\"`" + `
	Resource        *GroundValue  ` + "`json:\"resource,omitempty\"`" + `
	ResourceType    string        ` + "`json:\"resourceType,omitempty\"`" + `
	Candidates      []GroundValue ` + "`json:\"candidates,omitempty\"`" + `
	Correlated      bool          ` + "`json:\"correlated,omitempty\"`" + `
	CandidateDomain []GroundValue ` + "`json:\"candidateDomain,omitempty\"`" + `
	Predicate       string        ` + "`json:\"predicate,omitempty\"`" + `
	Args            []QueryArg    ` + "`json:\"args,omitempty\"`" + `
}
type BundleRequest struct {
	ID              string                 ` + "`json:\"id\"`" + `
	RuntimeBindings map[string]GroundValue ` + "`json:\"runtimeBindings\"`" + `
	ContextFacts    []GroundFact           ` + "`json:\"contextFacts\"`" + `
	Operations      []BundleOperation      ` + "`json:\"operations\"`" + `
}
type SemanticBundle struct {
	Seed           string          ` + "`json:\"seed\"`" + `
	Level          string          ` + "`json:\"level\"`" + `
	Declarations   Declarations    ` + "`json:\"declarations\"`" + `
	GroundFacts    []GroundFact    ` + "`json:\"groundFacts\"`" + `
	PhysicalTables []PhysicalTable ` + "`json:\"physicalTables,omitempty\"`" + `
	Requests       []BundleRequest ` + "`json:\"requests\"`" + `
}
type Level1TableSpec struct {
	Predicate string   ` + "`json:\"Predicate\"`" + `
	TableName string   ` + "`json:\"TableName\"`" + `
	ArgTypes  []string ` + "`json:\"ArgTypes\"`" + `
	Nullary   bool     ` + "`json:\"Nullary\"`" + `
}
type aotRunnerBundleInput struct {
	ReqIndex int                        ` + "`json:\"reqIndex\"`" + `
	ID       string                     ` + "`json:\"id\"`" + `
	Bundle   SemanticBundle             ` + "`json:\"bundle\"`" + `
	DDL      []string                   ` + "`json:\"ddl\"`" + `
	Tables   map[string]Level1TableSpec ` + "`json:\"tables,omitempty\"`" + `
}
type aotRunnerInput struct {
	Items []aotRunnerBundleInput ` + "`json:\"items\"`" + `
}
type OperationResult struct {
 Witness string ` + "`json:\"witness,omitempty\"`" + `
 Reason string ` + "`json:\"reason,omitempty\"`" + `
	Kind   string          ` + "`json:\"kind\"`" + `
	Value  *bool           ` + "`json:\"value,omitempty\"`" + `
	Values []GroundValue   ` + "`json:\"values,omitempty\"`" + `
	Tuples [][]GroundValue ` + "`json:\"tuples,omitempty\"`" + `
}
func (r OperationResult) MarshalJSON() ([]byte, error) {
	switch r.Kind {
 case "unsupported":
 return json.Marshal(map[string]string{"kind":r.Kind,"reason":r.Reason})
 case "proof":
  return json.Marshal(map[string]any{"kind":"proof","value":r.Value,"witness":r.Witness})
 case "boolean":
		v := false
		if r.Value != nil { v = *r.Value }
		return json.Marshal(struct {
			Kind  string ` + "`json:\"kind\"`" + `
			Value bool   ` + "`json:\"value\"`" + `
		}{Kind: "boolean", Value: v})
	case "values":
		vals := r.Values
		if vals == nil { vals = []GroundValue{} }
		return json.Marshal(struct {
			Kind   string        ` + "`json:\"kind\"`" + `
			Values []GroundValue ` + "`json:\"values\"`" + `
		}{Kind: "values", Values: vals})
	case "tuples":
		tuples := r.Tuples
		if tuples == nil { tuples = [][]GroundValue{} }
		return json.Marshal(struct {
			Kind   string          ` + "`json:\"kind\"`" + `
			Tuples [][]GroundValue ` + "`json:\"tuples\"`" + `
		}{Kind: "tuples", Tuples: tuples})
	default:
		return nil, fmt.Errorf("unknown OperationResult kind %q", r.Kind)
	}
}
func boolResult(v bool) OperationResult { return OperationResult{Kind: "boolean", Value: &v} }
func valuesResult(vals []GroundValue) OperationResult {
	if vals == nil { vals = []GroundValue{} }
	return OperationResult{Kind: "values", Values: vals}
}
func tuplesResult(tuples [][]GroundValue) OperationResult {
	if tuples == nil { tuples = [][]GroundValue{} }
	return OperationResult{Kind: "tuples", Tuples: tuples}
}
type OperationOutput struct {
 Telemetry *telemetry ` + "`json:\"telemetry,omitempty\"`" + `
	ID     string          ` + "`json:\"id\"`" + `
	Result OperationResult ` + "`json:\"result\"`" + `
}
type RequestResult struct {
	ID         string            ` + "`json:\"id\"`" + `
	Operations []OperationOutput ` + "`json:\"operations\"`" + `
}
type WorkerError struct {
	Code    string ` + "`json:\"code\"`" + `
	Message string ` + "`json:\"message\"`" + `
}
type WorkerResponse struct {
	ID       string          ` + "`json:\"id\"`" + `
	OK       bool            ` + "`json:\"ok\"`" + `
	Requests []RequestResult ` + "`json:\"requests,omitempty\"`" + `
	Error    *WorkerError    ` + "`json:\"error,omitempty\"`" + `
}
type aotRunnerOutput struct {
	Modes map[string]map[int]WorkerResponse ` + "`json:\"modes\"`" + `
}

func execErr(id, reqID string, err error) WorkerResponse {
	return WorkerResponse{ID: id, OK: false, Error: &WorkerError{Code: "EXECUTION_ERROR", Message: fmt.Sprintf("request %s: %v", reqID, err)}}
}

func dsnWithSearchPath(dsn, schema string) (string, error) {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil { return "", err }
		q := u.Query()
		q.Set("search_path", schema)
		q.Set("default_query_exec_mode", "exec")
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	return fmt.Sprintf("%s search_path=%s default_query_exec_mode=exec", dsn, schema), nil
}

func mergeAOTFilterResults(candidates []GroundValue, activeResources []string, keptByResource map[string][]string) ([]GroundValue, error) {
	if len(activeResources) == 0 {
		return []GroundValue{}, nil
	}
	if len(activeResources) == 1 {
		rName := activeResources[0]
		kept := keptByResource[rName]
		out := make([]GroundValue, len(kept))
		for i, id := range kept {
			out[i] = GroundValue{Kind: "identity", EntityType: rName, ID: id}
		}
		return out, nil
	}
	remaining := make(map[string][]string, len(activeResources))
	for _, rName := range activeResources {
		remaining[rName] = keptByResource[rName]
	}
	out := make([]GroundValue, 0, len(candidates))
	for _, c := range candidates {
		if c.Kind != "identity" {
			continue
		}
		rem := remaining[c.EntityType]
		if len(rem) > 0 && rem[0] == c.ID {
			out = append(out, c)
			remaining[c.EntityType] = rem[1:]
		}
	}
	for _, rName := range activeResources {
		if len(remaining[rName]) > 0 {
			return nil, fmt.Errorf("AOT FilterIDs for %s left %d unconsumed items (order or duplicate mismatch): %v", rName, len(remaining[rName]), remaining[rName])
		}
	}
	return out, nil
}

func quotePGIdent(ident string) string { return ` + "`\"`" + ` + strings.ReplaceAll(ident, ` + "`\"`" + `, ` + "`\"\"`" + `) + ` + "`\"`" + ` }

func groundValueToSQLParam(v GroundValue) (any, error) {
	switch v.Kind {
	case "bool": return v.BoolValue()
	case "int": return v.Int64Value()
	case "string": return v.StringValue()
	case "identity": return v.ID, nil
	default: return nil, fmt.Errorf("unsupported SQL param kind %q", v.Kind)
	}
}

func encodePhysicalCell(col PhysicalColumn, cell *GroundValue) (any, error) {
	if cell == nil { return nil, nil }
	switch col.SQLType {
	case "timestamptz:s":
		n, err := cell.Int64Value()
		if err != nil { return nil, err }
		return time.Unix(n, 0).UTC(), nil
	case "timestamptz:ms":
		n, err := cell.Int64Value()
		if err != nil { return nil, err }
		return time.UnixMilli(n).UTC(), nil
	case "timestamptz":
		us, err := strconv.ParseInt(cell.EpochMicros, 10, 64)
		if err != nil { return nil, err }
		return time.UnixMicro(us).UTC(), nil
	case "integer":
		n, err := cell.Int64Value()
		if err != nil { return nil, err }
		if n < math.MinInt32 || n > math.MaxInt32 { return nil, fmt.Errorf("int32 overflow %d", n) }
		return int32(n), nil
	case "bigint":
		return cell.Int64Value()
	case "boolean":
		return cell.BoolValue()
	case "uuid", "text", "varchar":
		if cell.Kind == "identity" { return cell.ID, nil }
		return cell.StringValue()
	default:
		return nil, fmt.Errorf("unsupported physical SQL type %q", col.SQLType)
	}
}

func provisionBundle(ctx context.Context, db driverDB, schema string, item aotRunnerBundleInput) error {
	qSchema := quotePGIdent(schema)
	if err := execSQL(ctx, db, "DROP SCHEMA IF EXISTS "+qSchema+" CASCADE"); err != nil { return err }
	if err := execSQL(ctx, db, "CREATE SCHEMA "+qSchema); err != nil { return err }
	for _, ddl := range item.DDL {
		if err := execSQL(ctx, db, ddl); err != nil { return err }
	}
	if item.Bundle.Level == "physical-sql" {
		for _, tbl := range item.Bundle.PhysicalTables {
			if len(tbl.Columns) == 0 { continue }
			cols := make([]string, len(tbl.Columns))
			placeholders := make([]string, len(tbl.Columns))
			for i, col := range tbl.Columns {
				cols[i] = quotePGIdent(col.Name)
				placeholders[i] = fmt.Sprintf("$%d", i+1)
			}
			insertSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", quotePGIdent(tbl.TableName), strings.Join(cols, ", "), strings.Join(placeholders, ", "))
			for _, row := range tbl.Rows {
				args := make([]any, len(tbl.Columns))
				for i, col := range tbl.Columns {
					var cell *GroundValue
					if row != nil { cell = row[col.Name] }
					val, err := encodePhysicalCell(col, cell)
					if err != nil { return err }
					args[i] = val
				}
				if err := execSQL(ctx, db, insertSQL, args...); err != nil { return err }
			}
		}
		return nil
	}
	for _, fact := range item.Bundle.GroundFacts {
		spec, ok := item.Tables[fact.Predicate]
		if !ok { return fmt.Errorf("undeclared fact predicate %q", fact.Predicate) }
		if spec.Nullary {
			if err := execSQL(ctx, db, fmt.Sprintf("INSERT INTO %s (\"present\") VALUES (TRUE)", quotePGIdent(spec.TableName))); err != nil { return err }
			continue
		}
		cols := make([]string, len(spec.ArgTypes))
		placeholders := make([]string, len(spec.ArgTypes))
		args := make([]any, len(spec.ArgTypes))
		for i, term := range fact.Terms {
			cols[i] = fmt.Sprintf("\"c%d\"", i)
			placeholders[i] = fmt.Sprintf("$%d", i+1)
			val, err := groundValueToSQLParam(term)
			if err != nil { return err }
			args[i] = val
		}
		sqlText := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", quotePGIdent(spec.TableName), strings.Join(cols, ", "), strings.Join(placeholders, ", "))
		if err := execSQL(ctx, db, sqlText, args...); err != nil { return err }
	}
	return nil
}

func populateCandidateTable(ctx context.Context, db driverDB, tableName, ddlType string, values []GroundValue) error {
	if err:=explainPending(ctx);err!=nil{return err}
 qTable := quotePGIdent(tableName)
	if err := execSQL(ctx, db, "DROP TABLE IF EXISTS "+qTable); err != nil { return err }
	if err := execSQL(ctx, db, fmt.Sprintf("CREATE TABLE %s (\"id\" %s NOT NULL)", qTable, ddlType)); err != nil { return err }
	for _, val := range values {
		param, err := groundValueToSQLParam(val)
		if err != nil { return err }
		if err := execSQL(ctx, db, fmt.Sprintf("INSERT INTO %s (\"id\") VALUES ($1)", qTable), param); err != nil { return err }
	}
	return nil
}

func queryOpKey(op BundleOperation, preds []PredicateDecl) string {
	var declTypes []string
	for _, p := range preds {
		if p.Name == op.Predicate { declTypes = p.ArgTypes; break }
	}
	var b strings.Builder
	b.WriteString(op.Predicate)
	b.WriteByte('(')
	for i, arg := range op.Args {
		if i > 0 { b.WriteByte(',') }
		if arg.Bound != nil {
			b.WriteString("B:")
			b.WriteString(arg.Bound.LogicalType())
			if arg.Bound.Kind == "string" {
				value, _ := arg.Bound.StringValue()
				b.WriteString(strconv.Quote(value))
			}
		} else {
			b.WriteString("F:")
			b.WriteString(arg.Free)
			b.WriteByte(':')
			ty := arg.TypeName
			if ty == "" && i < len(declTypes) { ty = declTypes[i] }
			b.WriteString(ty)
		}
	}
	b.WriteByte(')')
	return b.String()
}

var kindRank = map[string]int{"bool": 0, "int": 1, "timestamptz": 2, "string": 3, "identity": 4}

func CompareGroundValues(a, b GroundValue) int {
	ra, rb := kindRank[a.Kind], kindRank[b.Kind]
	if ra != rb { if ra < rb { return -1 }; return 1 }
	switch a.Kind {
	case "bool":
		ab, _ := a.BoolValue()
		bb, _ := b.BoolValue()
		if !ab && bb { return -1 }
		if ab && !bb { return 1 }
		return 0
	case "int":
		as, _ := a.StringValue()
		bs, _ := b.StringValue()
		ai, aErr := strconv.ParseInt(as, 10, 64)
		bi, bErr := strconv.ParseInt(bs, 10, 64)
		if aErr == nil && bErr == nil {
			if ai < bi { return -1 }
			if ai > bi { return 1 }
			return 0
		}
		var ab, bb big.Int
		ab.SetString(as, 10); bb.SetString(bs, 10)
		return ab.Cmp(&bb)
	case "string":
		as, _ := a.StringValue()
		bs, _ := b.StringValue()
		return strings.Compare(as, bs)
	case "identity":
		if c := strings.Compare(a.EntityType, b.EntityType); c != 0 { return c }
		return strings.Compare(a.ID, b.ID)
	default:
		return strings.Compare(a.Kind, b.Kind)
	}
}

func CompareTuples(a, b []GroundValue) int {
	for i := range min(len(a), len(b)) {
		if c := CompareGroundValues(a[i], b[i]); c != 0 { return c }
	}
	if len(a) < len(b) { return -1 }
	if len(a) > len(b) { return 1 }
	return 0
}

func UniqueSortedValues(in []GroundValue) []GroundValue {
	if len(in) == 0 { return []GroundValue{} }
	out := slices.Clone(in)
	slices.SortFunc(out, CompareGroundValues)
	dedup := out[:0]
	for i, val := range out {
		if i == 0 || CompareGroundValues(val, out[i-1]) != 0 { dedup = append(dedup, val) }
	}
	return dedup
}

func UniqueSortedTuples(in [][]GroundValue) [][]GroundValue {
	if len(in) == 0 { return [][]GroundValue{} }
	out := slices.Clone(in)
	slices.SortFunc(out, CompareTuples)
	dedup := out[:0]
	for i, row := range out {
		if i == 0 || CompareTuples(row, out[i-1]) != 0 { dedup = append(dedup, row) }
	}
	return dedup
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: aot-runner <input.json> <output.json> <dsn>")
		os.Exit(2)
	}
	inBytes, err := os.ReadFile(os.Args[1])
	if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	var input aotRunnerInput
	if err := json.Unmarshal(inBytes, &input); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }

	ctx := context.Background()
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	schema := fmt.Sprintf("fuzz_go_aot_%d_%s", os.Getpid(), hex.EncodeToString(raw[:]))

	db, err := openDriverDB(ctx, os.Args[3], schema)
	if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	defer closeDriverDB(context.Background(), db, schema)

	_ = errors.New
	_ = time.UTC
	_ = math.MaxInt32
	out := runAll(ctx, db, schema, input)
	outBytes, err := json.Marshal(out)
	if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	if err := os.WriteFile(os.Args[2], outBytes, 0o644); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
}
`

// Compile each bound proof before building the generated client. The runner
// executes the prepared statement and returns its witness for SDK decoding.
func compileAOTProofs(items []aotBundleItem) (string, error) {
	var b strings.Builder
	b.WriteString(`
type proofStatement struct { sql string; args []any }
var proofs = map[int]map[string]map[string]proofStatement{
`)
	for _, item := range items {
		var compiler *verdict.SQLCompiler
		fmt.Fprintf(&b, "%d:{\n", item.ReqIndex)
		for _, req := range item.Request.Bundle.Requests {
			fmt.Fprintf(&b, "%q:{\n", req.ID)
			for _, op := range req.Operations {
				if op.Kind != "prove" {
					continue
				}
				if compiler == nil {
					var err error
					compiler, err = verdict.NewSQLCompiler(verdict.SQLCompilerConfig{Program: item.PolicyVd, UseSearchPath: true, Authorization: len(item.Request.Bundle.Rules.Allows)+len(item.Request.Bundle.Rules.Denies) > 0})
					if err != nil {
						return "", err
					}
				}
				query, err := proofQuery(op)
				if err != nil {
					return "", err
				}
				bindings, err := toVerdictRuntimeBindings(req.RuntimeBindings)
				if err != nil {
					return "", err
				}
				facts, err := toVerdictContextFacts(req.ContextFacts)
				if err != nil {
					return "", err
				}
				stmt, err := compiler.Compile(query, verdict.CompileProof, verdict.WithRuntimeBindings(bindings), verdict.WithContextFacts(facts))
				if err != nil {
					return "", err
				}
				fmt.Fprintf(&b, "%q:{sql:%q,args:%#v},\n", op.ID, stmt.SQL, stmt.Parameters)
			}
			b.WriteString("},\n")
		}
		b.WriteString("},\n")
	}
	b.WriteString(`}
func runProof(ctx context.Context,db driverDB,stmt proofStatement)(OperationResult,error){
 rows,err:=queryProof(ctx,db,stmt.sql,stmt.args...)
 if err!=nil{return OperationResult{},err}
 defer rows.Close()
 value:=rows.Next()
 result:=OperationResult{Kind:"proof",Value:&value}
 if value {
  var raw any
  if err:=rows.Scan(&raw);err!=nil{return result,err}
  switch v:=raw.(type) {
  case bool:value=v
  case string:result.Witness=v
  case []byte:result.Witness=string(v)
  default:return result,fmt.Errorf("unexpected proof result %T",raw)
  }
 }
 return result,rows.Err()
}
`)
	return b.String(), nil
}

func decodeAOTProofs(bundle SemanticBundle, response WorkerResponse) error {
	for _, req := range response.Requests {
		for i, op := range req.Operations {
			if op.Result.Kind != "proof" {
				continue
			}
			result := verdict.ProofResult{Result: *op.Result.Value}
			if op.Result.Witness != "" {
				steps, err := proof.Decode(op.Result.Witness)
				var evidence verdict.ProofEvidence
				for _, step := range steps {
					evidence.Steps = append(evidence.Steps, verdict.ProofStep(step))
				}
				if err != nil {
					return err
				}
				result.Evidence = &evidence
			}
			converted, err := proofResult(bundle, result)
			if err != nil {
				return err
			}
			req.Operations[i].Result = converted
		}
	}
	return nil
}
