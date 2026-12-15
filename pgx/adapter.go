// Package pgx adapts caller-owned pgx/v5 connections to Verdict.
package pgx

import (
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/db"
	"useverdict.dev/go/verdict/internal/dbpgx"
	"useverdict.dev/go/verdict/postgres"
)

// Config selects source mappings and one caller-owned pgx connection handle.
type Config struct {
	SourcesJSON   []byte
	Sources       []postgres.Source
	Pool          *pgxpool.Pool
	Conn          *pgx.Conn
	Tx            pgx.Tx
	UseSearchPath bool
}

// NewBackend combines PostgreSQL mappings with a caller-owned pgx handle.
func NewBackend(cfg Config) (verdict.Backend, error) {
	connection, err := newAdapter(cfg.Pool, cfg.Conn, cfg.Tx)
	if err != nil {
		return nil, err
	}
	return postgres.NewBackend(postgres.Config{
		SourcesJSON: cfg.SourcesJSON, Sources: cfg.Sources, Adapter: connection, UseSearchPath: cfg.UseSearchPath,
	})
}

func newAdapter(pool *pgxpool.Pool, conn *pgx.Conn, tx pgx.Tx) (verdict.Adapter, error) {
	if tx != nil && db.IsNil(tx) {
		return nil, &verdict.PostgresBackendError{Code: "invalid-connection", Err: errors.New("transaction is nil")}
	}
	switch {
	case pool != nil && conn == nil && tx == nil:
		return dbpgx.Wrap(pool), nil
	case conn != nil && pool == nil && tx == nil:
		return dbpgx.Wrap(conn), nil
	case tx != nil && conn == nil && pool == nil:
		return dbpgx.Wrap(tx), nil
	default:
		return nil, &verdict.PostgresBackendError{Code: "invalid-connection", Err: errors.New("provide exactly one non-nil pool, connection, or transaction")}
	}
}

// WithPool selects a caller-owned pool for one call.
func WithPool(pool *pgxpool.Pool) verdict.CallOption {
	connection, _ := newAdapter(pool, nil, nil)
	return verdict.WithAdapter(connection)
}

// WithConn selects a caller-owned connection for one call.
func WithConn(conn *pgx.Conn) verdict.CallOption {
	connection, _ := newAdapter(nil, conn, nil)
	return verdict.WithAdapter(connection)
}

// WithTx selects a caller-owned transaction for one call.
func WithTx(tx pgx.Tx) verdict.CallOption {
	connection, _ := newAdapter(nil, nil, tx)
	return verdict.WithAdapter(connection)
}
