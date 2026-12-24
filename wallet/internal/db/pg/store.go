package pg

import (
	"cmp"
	"context"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

// transactionPool is the lifecycle surface used after Store construction.
// The concrete pool stays owned by NewStore; tests can verify public commits
// without maintaining an additional connection or transaction-state field.
type transactionPool interface {
	// Begin starts the native transaction used by the shared runtime.
	Begin(ctx context.Context) (pgx.Tx, error)

	// Close releases the pool owned by Store after its users have stopped.
	Close()
}

var _ transactionPool = (*pgxpool.Pool)(nil)

// Store is the PostgreSQL implementation of the
// WalletStore interface.
type Store struct {
	// pool is the native PostgreSQL connection pool used by Store queries.
	pool transactionPool

	// queries executes native PostgreSQL statements on the owned pool.
	queries *sqlc.Queries

	// deriveAddress derives address data for SQL-derived address rows.
	deriveAddress db.AddressDerivationFunc

	// cache owns the UTXO views and accounts for the lifetime of this
	// Store.
	cache db.Cache

	// runtimeStats tracks shared runtime counters and unhealthy state.
	runtimeStats dbruntime.Stats
}

// NewStore creates a new PostgreSQL-based WalletStore. It handles
// the full connection setup including config validation, connection opening,
// health checks, connection pool configuration, and migration application.
func NewStore(ctx context.Context, cfg Config) (*Store,
	error) {

	err := cfg.Validate()
	if err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	poolConfig, err := pgxpool.ParseConfig(cfg.Dsn)
	if err != nil {
		return nil, fmt.Errorf("parse pool config: %w", err)
	}

	// Pin wallet objects ahead of temporary objects on every connection.
	poolConfig.ConnConfig.RuntimeParams["search_path"] =
		pg.WalletSchemaName + ", pg_temp"

	// The correlated recursive eligibility views are costed for every row
	// even though they only run for unconfirmed transactions. Their inflated
	// estimates cross jit_above_cost while the plans themselves stay cheap,
	// so JIT compilation dominates those reads instead of speeding them up.
	poolConfig.ConnConfig.RuntimeParams["jit"] = "off"

	// A zero config uses the shared default. Convert the result for the
	// native pool's int32 limit.
	maxConns := cmp.Or(cfg.MaxConnections, db.DefaultMaxConnections)

	poolConfig.MaxConns, err = db.Int64ToInt32(int64(maxConns))
	if err != nil {
		return nil, fmt.Errorf("max connections: %w", err)
	}
	// TODO(yy): make the idle connection lifetime configurable.
	poolConfig.MaxConnIdleTime = db.DefaultConnIdleLifetime

	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	connCtx, cancel := context.WithTimeout(ctx, db.DefaultConnectionTimeout)
	defer cancel()

	err = pool.Ping(connCtx)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	// Claim or verify durable identity before applying numbered migrations.
	err = initializeDatabaseIdentity(ctx, pool, cfg.Identity)
	if err != nil {
		pool.Close()

		return nil, fmt.Errorf("initialize database identity: %w", err)
	}

	// Migrations borrow the same pool through their required SQL adapter.
	migrationDB := stdlib.OpenDBFromPool(pool)

	err = pg.ApplyMigrations(ctx, migrationDB)
	if err != nil {
		_ = migrationDB.Close()
		pool.Close()

		return nil, fmt.Errorf("apply migrations: %w", err)
	}

	err = migrationDB.Close()
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("close migration database: %w", err)
	}

	store := &Store{
		pool:          pool,
		queries:       sqlc.New(pool),
		deriveAddress: cfg.DeriveAddress,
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

// Close closes the database connection.
func (s *Store) Close() error {
	s.cache.Close()

	s.pool.Close()

	return nil
}
