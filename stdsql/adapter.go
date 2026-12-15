// Package stdsql adapts database/sql PostgreSQL handles to Verdict.
package stdsql

import (
	"database/sql"
	"errors"

	"useverdict.dev/go/verdict"
	"useverdict.dev/go/verdict/internal/dbstdsql"
	"useverdict.dev/go/verdict/postgres"
)

// Config selects source mappings and one caller-owned database/sql handle.
type Config struct {
	SourcesJSON   []byte
	Sources       []postgres.Source
	DB            *sql.DB
	Conn          *sql.Conn
	Tx            *sql.Tx
	UseSearchPath bool
}

// NewBackend combines PostgreSQL mappings with a caller-owned database/sql handle.
func NewBackend(cfg Config) (verdict.Backend, error) {
	connection, err := newAdapter(cfg.DB, cfg.Conn, cfg.Tx)
	if err != nil {
		return nil, err
	}
	return postgres.NewBackend(postgres.Config{SourcesJSON: cfg.SourcesJSON, Sources: cfg.Sources, Adapter: connection, UseSearchPath: cfg.UseSearchPath})
}

func newAdapter(database *sql.DB, conn *sql.Conn, tx *sql.Tx) (verdict.Adapter, error) {
	switch {
	case database != nil && conn == nil && tx == nil:
		return dbstdsql.Wrap(database), nil
	case conn != nil && database == nil && tx == nil:
		return dbstdsql.Wrap(conn), nil
	case tx != nil && database == nil && conn == nil:
		return dbstdsql.Wrap(tx), nil
	default:
		return nil, &verdict.PostgresBackendError{Code: "invalid-connection", Err: errors.New("provide exactly one non-nil database, connection, or transaction")}
	}
}

// WithDB selects a caller-owned database for one call.
func WithDB(database *sql.DB) verdict.CallOption {
	connection, _ := newAdapter(database, nil, nil)
	return verdict.WithAdapter(connection)
}

// WithConn selects a caller-owned connection for one call.
func WithConn(conn *sql.Conn) verdict.CallOption {
	connection, _ := newAdapter(nil, conn, nil)
	return verdict.WithAdapter(connection)
}

// WithTx selects a caller-owned transaction for one call.
func WithTx(tx *sql.Tx) verdict.CallOption {
	connection, _ := newAdapter(nil, nil, tx)
	return verdict.WithAdapter(connection)
}
