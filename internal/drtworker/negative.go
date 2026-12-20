package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/postgres"
	"useverdict.dev/go/verdict/sqlgen"
)

// NegativeRequest represents one NDJSON malformed-.vd / malformed-host-SQL fuzz case.
type NegativeRequest struct {
	ID        string `json:"id"`
	PolicyVd  string `json:"policyVd"`
	InlineSQL string `json:"inlineSql,omitempty"`
}

// NegativeResponse reports whether verdict-go handled the input without panicking.
type NegativeResponse struct {
	ID       string       `json:"id"`
	OK       bool         `json:"ok"`
	Rejected *bool        `json:"rejected,omitempty"`
	Error    *WorkerError `json:"error,omitempty"`
}

type negativeNoopAdapter struct{}

func (negativeNoopAdapter) Query(context.Context, string, ...any) (verdict.Rows, error) {
	return nil, errors.New("negative test adapter does not execute SQL")
}

// ServeNegativeStdio reads NDJSON NegativeRequest lines and writes NegativeResponse lines.
func ServeNegativeStdio(in io.Reader, out io.Writer) error {
	reader := bufio.NewReader(in)
	writer := bufio.NewWriter(out)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				resp := handleNegativeLine([]byte(trimmed))
				encoded, marshalErr := json.Marshal(resp)
				if marshalErr != nil {
					return fmt.Errorf("marshal negative response: %w", marshalErr)
				}
				if _, writeErr := writer.Write(encoded); writeErr != nil {
					return writeErr
				}
				if writeErr := writer.WriteByte('\n'); writeErr != nil {
					return writeErr
				}
				if flushErr := writer.Flush(); flushErr != nil {
					return flushErr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func handleNegativeLine(raw []byte) NegativeResponse {
	var req NegativeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return NegativeResponse{
			ID: "",
			OK: false,
			Error: &WorkerError{
				Code:    "INVALID_JSON",
				Message: fmt.Sprintf("failed to decode negative request: %v", err),
			},
		}
	}
	return EvaluateNegative(req)
}

// EvaluateNegative feeds arbitrary policyVd and optional host inlineSql to verdict-go's
// authorization compiler, general compiler, and sqlgen template expander. Any panic is
// caught via recover() and surfaced as a PANIC WorkerError.
func EvaluateNegative(req NegativeRequest) NegativeResponse {
	return evaluateNegativeWithHook(req, nil)
}

func evaluateNegativeWithHook(req NegativeRequest, hook func()) (resp NegativeResponse) {
	resp.ID = req.ID
	defer func() {
		if r := recover(); r != nil {
			resp = NegativeResponse{
				ID: req.ID,
				OK: false,
				Error: &WorkerError{
					Code:    "PANIC",
					Message: fmt.Sprintf("panic: %v\n%s", r, string(debug.Stack())),
				},
			}
		}
	}()

	if hook != nil {
		hook()
	}

	backend, err := postgres.NewBackend(postgres.Config{
		Adapter:       negativeNoopAdapter{},
		UseSearchPath: true,
	})
	if err != nil {
		return NegativeResponse{
			ID:    req.ID,
			OK:    false,
			Error: &WorkerError{Code: "BACKEND_ERROR", Message: err.Error()},
		}
	}

	rejected := false
	if _, err := verdict.NewAuthorizationClient(verdict.Config{
		Program: req.PolicyVd,
		Backend: backend,
	}); err != nil {
		rejected = true
	}
	if _, err := verdict.NewGeneralClient(verdict.Config{
		Program: req.PolicyVd,
		Backend: backend,
	}); err != nil {
		rejected = true
	}
	gen, err := sqlgen.New(sqlgen.Config{
		Policy:        req.PolicyVd,
		UseSearchPath: true,
	})
	if err != nil {
		rejected = true
	} else if req.InlineSQL != "" {
		if _, err := gen.InlineSQL("negative.sql", req.InlineSQL); err != nil {
			rejected = true
		}
	}

	return NegativeResponse{
		ID:       req.ID,
		OK:       true,
		Rejected: &rejected,
	}
}
