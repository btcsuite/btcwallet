package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"golang.org/x/sync/semaphore"
	_ "modernc.org/sqlite" // Import sqlite driver for sqlite database/sql support.
)

// busyTimeout is SQLite's normal upper bound for native lock waits.
const busyTimeout = 5 * time.Second

// Store is the SQLite implementation of the WalletStore interface.
type Store struct {
	// db is the shared SQLite connection pool.
	db *sql.DB

	// queries executes SQLite statements on db.
	queries *sqlc.Queries

	// deriveAddress derives address data for SQL-derived address rows.
	deriveAddress db.AddressDerivationFunc

	// cache owns the UTXO views and accounts for the lifetime of this
	// Store.
	cache db.Cache

	// runtimeStats tracks shared runtime counters and unhealthy state.
	runtimeStats dbruntime.Stats

	// writeGate serializes in-process SQLite write transactions in FIFO
	// order before BeginTx so concurrent writers wait with context
	// cancellation instead of contending across multiple connections in
	// SQLite's busy_timeout polling loop.
	writeGate *semaphore.Weighted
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
	dsn += fmt.Sprintf("&_pragma=busy_timeout=%d", busyTimeout.Milliseconds())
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

	// Use the configured limit for open and idle connections.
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

	store := &Store{
		db:            dbConn,
		queries:       queries,
		deriveAddress: cfg.DeriveAddress,
		writeGate:     semaphore.NewWeighted(1),
	}

	// Hydrate before publishing the Store so its first UTXO read can use
	// the same complete view as subsequent reads.
	err = store.cache.Load(ctx, store.IterWallets,
		func(ctx context.Context, id uint32) (db.CacheUpdate, error) {
			return store.loadUtxoView(ctx, store.queries, id)
		},
		store.readAccounts,
	)
	if err != nil {
		_ = store.Close()

		return nil, fmt.Errorf("load cache: %w", err)
	}

	return store, nil
}

// Close releases the prepared statements and then closes the database
// connection. It always attempts both steps and returns every failure joined,
// so a statement error is not lost when closing the database also fails.
func (s *Store) Close() error {
	s.cache.Close()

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

	return errors.Join(stmtErr, dbErr)
}
