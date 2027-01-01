package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type telemetry struct {
	SQL        []string          `json:"sql"`
	ParamCount int               `json:"paramCount"`
	Explain    []json.RawMessage `json:"explain,omitempty"`
	mu         sync.Mutex
	args       [][]any
	db         any
}

type traceKey struct{}

func beginTrace(ctx context.Context, db any) (context.Context, *telemetry) {
	t := &telemetry{SQL: []string{}, db: db}
	return context.WithValue(ctx, traceKey{}, t), t
}

// queryTracer records SQL only when ctx carries a per-operation collector,
// leaving untraced pool queries (schema setup, table provisioning) out of telemetry.
// Filtering to SELECT and WITH statements excludes DDL, DML, and transaction control.
type queryTracer struct{}

func (queryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	args := data.Args
	for len(args) > 0 {
		switch args[0].(type) {
		case pgx.QueryResultFormats, pgx.QueryResultFormatsByOID, pgx.QueryExecMode, pgx.QueryRewriter:
			args = args[1:]
			continue
		}
		break
	}
	recordQuery(ctx, data.SQL, args)
	return ctx
}

func recordQuery(ctx context.Context, query string, args []any) {
	t, ok := ctx.Value(traceKey{}).(*telemetry)
	if !ok {
		return
	}
	fields := strings.Fields(query)
	if len(fields) == 0 || !(strings.EqualFold(fields[0], "SELECT") || strings.EqualFold(fields[0], "WITH")) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.SQL = append(t.SQL, query)
	t.ParamCount += len(args)
	t.args = append(t.args, slices.Clone(args))
}

func (queryTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// explainPending runs EXPLAIN replay inside a transaction that always rolls back so
// replayed statements cannot persist state changes across operations.
func explainPending(ctx context.Context) (err error) {
	t, ok := ctx.Value(traceKey{}).(*telemetry)
	if !ok || len(t.args) == 0 {
		return nil
	}
	var scan func(string, []any, *[]byte) error
	const setup = "SET LOCAL enable_seqscan = off"
	switch db := t.db.(type) {
	case interface {
		explain(context.Context, *telemetry) error
	}:
		return db.explain(ctx, t)
	case *pgxpool.Pool:
		tx, err := db.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			err = errors.Join(err, tx.Rollback(cleanup))
		}()
		if _, err := tx.Exec(ctx, setup); err != nil {
			return err
		}
		scan = func(q string, args []any, dest *[]byte) error { return tx.QueryRow(ctx, q, args...).Scan(dest) }
	case *sql.DB:
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() {
			rollbackErr := tx.Rollback()
			if !errors.Is(rollbackErr, sql.ErrTxDone) {
				err = errors.Join(err, rollbackErr)
			}
		}()
		if _, err := tx.ExecContext(ctx, setup); err != nil {
			return err
		}
		scan = func(q string, args []any, dest *[]byte) error { return tx.QueryRowContext(ctx, q, args...).Scan(dest) }
	default:
		return fmt.Errorf("unknown EXPLAIN driver %T", t.db)
	}
	for i, q := range t.SQL[len(t.SQL)-len(t.args):] {
		var raw []byte
		if err := scan("EXPLAIN (ANALYZE, FORMAT JSON, COSTS OFF, TIMING OFF) "+q, t.args[i], &raw); err != nil {
			return err
		}
		var plans []json.RawMessage
		if err := json.Unmarshal(raw, &plans); err != nil {
			return err
		}
		t.Explain = append(t.Explain, plans...)
	}
	t.args = nil
	return nil
}
