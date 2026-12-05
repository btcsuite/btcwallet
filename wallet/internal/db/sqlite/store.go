package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	_ "modernc.org/sqlite" // Import sqlite driver for sqlite database/sql support.
)

// Store is the SQLite implementation of the WalletStore interface.
type Store struct {
	// db is the shared SQLite connection pool.
	db *sql.DB

	// queries executes SQLite statements on db.
	queries *sqlc.Queries

	// utxoCacheReader observes commits from all other connections. A
	// checked-out connection keeps data_version in the same namespace.
	utxoCacheReader *sql.Conn

	// deriveAddress derives address data for SQL-derived address rows.
	deriveAddress db.AddressDerivationFunc

	// runtimeStats tracks shared runtime counters and unhealthy state.
	runtimeStats dbruntime.Stats
}

// NewStore creates a new SQLite-based WalletStore. It handles the full
// connection setup including DSN construction with pragmas, connection
// opening, health checks, connection pool configuration, and migration
// application.
func NewStore(ctx context.Context, cfg Config) (*Store,
	error) {

	err := cfg.Validate()
	if err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	dsn := cfg.DBPath + "?_pragma=foreign_keys=on"
	dsn += "&_txlock=immediate"
	dsn += "&_pragma=busy_timeout=5000"
	dsn += "&_time_format=sqlite"

	dbConn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	connCtx, cancel := context.WithTimeout(ctx, db.DefaultConnectionTimeout)
	defer cancel()

	err = dbConn.PingContext(connCtx)
	if err != nil {
		_ = dbConn.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	maxConns := cmp.Or(cfg.MaxConnections, db.DefaultMaxConnections)
	dbConn.SetMaxOpenConns(maxConns)
	dbConn.SetMaxIdleConns(maxConns)
	dbConn.SetConnMaxIdleTime(db.DefaultConnIdleLifetime)

	err = initializeDatabaseIdentity(ctx, dbConn, cfg.Identity)
	if err != nil {
		_ = dbConn.Close()

		return nil, fmt.Errorf("initialize database identity: %w", err)
	}

	var journalMode string

	err = dbConn.QueryRowContext(
		ctx, sqlite.DatabaseIdentityJournal,
	).Scan(&journalMode)
	if err != nil {
		_ = dbConn.Close()

		return nil, fmt.Errorf("enable WAL: %w", err)
	}

	if journalMode != "wal" {
		_ = dbConn.Close()

		return nil, fmt.Errorf("enable WAL: got %q", journalMode)
	}

	err = sqlite.ApplyMigrations(dbConn)
	if err != nil {
		_ = dbConn.Close()
		return nil, fmt.Errorf("apply migrations: %w", err)
	}

	// Prepare every generated statement once after migrations. Unprepared
	// sqlc calls compile their SQL text again on every read and write;
	// database/sql instead caches each prepared statement per connection.
	queries, err := sqlc.Prepare(ctx, dbConn)
	if err != nil {
		_ = dbConn.Close()
		return nil, fmt.Errorf("prepare queries: %w", err)
	}

	// Leave at least one pool connection for ordinary reads and writes. If
	// the observer cannot be acquired, the prepared queries still suffice.
	var utxoCacheReader *sql.Conn
	if maxConns > 1 {
		utxoCacheReader, _ = dbConn.Conn(ctx)
	}

	return &Store{
		db:              dbConn,
		queries:         queries,
		utxoCacheReader: utxoCacheReader,
		deriveAddress:   cfg.DeriveAddress,
	}, nil
}

// Close releases the prepared statements and then closes the database
// connection. It always attempts both steps and returns every failure joined,
// so a statement error is not lost when closing the database also fails.
func (s *Store) Close() error {
	// Return the observer before closing the pool. A retired observer has
	// already returned its connection and needs no further cleanup.
	var observerErr error
	if s.utxoCacheReader != nil {
		err := s.utxoCacheReader.Close()
		if err != nil && !errors.Is(err, sql.ErrConnDone) {
			observerErr = fmt.Errorf("close UTXO cache observer: %w", err)
		}
	}

	// Release prepared statements before their connections close.
	var stmtErr error

	err := s.queries.Close()
	if err != nil {
		stmtErr = fmt.Errorf("close prepared queries: %w", err)
	}

	var dbErr error

	err = s.db.Close()
	if err != nil {
		dbErr = fmt.Errorf("close database: %w", err)
	}

	return errors.Join(observerErr, stmtErr, dbErr)
}
