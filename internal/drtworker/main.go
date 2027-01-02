package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	frontend := flag.Bool("frontend-stdio", false, "read frontend policy requests over stdin/stdout")
	stdio := flag.Bool("stdio", false, "run persistent NDJSON Level 1/Level 2 conformance worker over stdin/stdout")
	adapter := flag.String("adapter", AdapterPGX, "adapter for --stdio: pgx, stdsql, or sqlite")
	sqlgenInline := flag.Bool("sqlgen-inline", false, "execute sql.exists and sql.enumerate via sqlgen.InlineSQL host queries on --stdio")
	aotBatch := flag.Bool("aot-batch", false, "compile and evaluate a batch of NDJSON WorkerRequests via verdict-gen AOT")
	aotMode := flag.String("aot-mode", "both", "verdict-gen AOT sql_variants mode: specialized, shared, or both")
	aotDriver := flag.String("aot-driver", AdapterPGX, "verdict-gen AOT driver: pgx or stdsql")
	negativeStdio := flag.Bool("negative-stdio", false, "run persistent NDJSON malformed-.vd and malformed-host-SQL no-panic worker over stdin/stdout")
	dsn := flag.String("dsn", "", "PostgreSQL connection URL (defaults to VERDICT_TEST_POSTGRES_URL or local postgres)")
	flag.Parse()

	modeCount := 0
	if *frontend {
		modeCount++
	}
	if *stdio {
		modeCount++
	}
	if *aotBatch {
		modeCount++
	}
	if *negativeStdio {
		modeCount++
	}
	if modeCount != 1 {
		fmt.Fprintln(os.Stderr, "Usage: drtworker (--stdio [--adapter pgx|stdsql|sqlite] [--sqlgen-inline] | --aot-batch [--aot-mode specialized|shared|both] [--aot-driver pgx|stdsql] | --negative-stdio | --frontend-stdio) [--dsn URL]")
		os.Exit(2)
	}

	if *frontend {
		if err := serveFrontend(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *negativeStdio {
		if err := ServeNegativeStdio(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "negative stdio error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	resolvedDSN := *dsn
	if resolvedDSN == "" {
		resolvedDSN = defaultPostgresURL()
	}

	if *stdio {
		worker, err := NewWorkerWithOptions(ctx, WorkerOptions{
			DSN:          resolvedDSN,
			Adapter:      *adapter,
			SQLGenInline: *sqlgenInline,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "go worker init failed: %v\n", err)
			os.Exit(1)
		}
		runErr := ServeStdio(ctx, worker, os.Stdin, os.Stdout)
		cleanupCtx := context.Background()
		closeErr := worker.Close(cleanupCtx)
		if err := errors.Join(runErr, closeErr); err != nil {
			fmt.Fprintf(os.Stderr, "go worker error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	modes, err := parseAOTModes(*aotMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --aot-mode: %v\n", err)
		os.Exit(2)
	}
	requests, err := readNDJSONRequests(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read AOT batch requests: %v\n", err)
		os.Exit(1)
	}
	results, err := EvaluateAOTBatchWithDriver(ctx, resolvedDSN, requests, modes, *aotDriver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "AOT batch failed: %v\n", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(results); err != nil {
		fmt.Fprintf(os.Stderr, "encode AOT batch output: %v\n", err)
		os.Exit(1)
	}
}

func parseAOTModes(mode string) ([]string, error) {
	switch mode {
	case "specialized":
		return []string{"specialized"}, nil
	case "shared":
		return []string{"shared"}, nil
	case "both":
		return []string{"specialized", "shared"}, nil
	default:
		return nil, fmt.Errorf("expected specialized, shared, or both; got %q", mode)
	}
}

func readNDJSONRequests(in io.Reader) ([]WorkerRequest, error) {
	reader := bufio.NewReader(in)
	var requests []WorkerRequest
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				var req WorkerRequest
				if unmarshalErr := json.Unmarshal([]byte(trimmed), &req); unmarshalErr != nil {
					return nil, unmarshalErr
				}
				requests = append(requests, req)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return requests, nil
			}
			return nil, err
		}
	}
}
