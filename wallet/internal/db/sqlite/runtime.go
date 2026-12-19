package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dberr "github.com/btcsuite/btcwallet/wallet/internal/db/err"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

var (
	// Compile-time interface checks keep Store aligned with the shared runtime
	// hook contracts.
	_ dbruntime.ReadHooks  = (*Store)(nil)
	_ dbruntime.WriteHooks = (*Store)(nil)
)

// Default SQLite read retry settings.
const (
	// defaultReadMaxAttempts keeps retries bounded to one initial attempt plus
	// up to two retries for short-lived lock contention.
	defaultReadMaxAttempts = 3

	// defaultReadBaseDelay starts backoff at 10 ms so brief lock contention can
	// clear without noticeably delaying callers.
	defaultReadBaseDelay = 10 * time.Millisecond

	// defaultReadMaxDelay caps retry backoff at 100 ms so repeated transient
	// errors do not stall wallet operations for too long.
	defaultReadMaxDelay = 100 * time.Millisecond
)

// execRead executes one SQLite read operation through the shared runtime
// helper.
func (s *Store) execRead(ctx context.Context,
	fn func(*sqlc.Queries) error) error {

	_, err := dbruntime.Read(
		ctx, s, s.queries, defaultReadConfig(),
		func(_ context.Context, q *sqlc.Queries) (struct{}, error) {
			return struct{}{}, fn(q)
		},
	)

	return err
}

// execWrite executes one SQLite write operation through the shared runtime
// helper.
func (s *Store) execWrite(ctx context.Context,
	fn func(*sqlc.Queries) error) error {

	_, err := dbruntime.Write(
		ctx, s, s.writeTxOps(),
		func(qtx *sqlc.Queries) (struct{}, error) {
			return struct{}{}, fn(qtx)
		},
	)

	return err
}

// execCacheWrite binds the cache commit path to the native transaction.
func (s *Store) execCacheWrite(ctx context.Context, walletID *uint32,
	write db.CacheWrite,
	prepare func(*sqlc.Queries) (db.CacheUpdate, error)) error {

	return db.WriteWithCache(
		ctx, &s.cache, walletID, write, s, s.writeTxOps(), prepare,
	)
}

// execUtxoWrite runs a write that may change the wallet's UTXO view.
func (s *Store) execUtxoWrite(ctx context.Context, walletID *uint32,
	prepare func(*sqlc.Queries) (db.CacheUpdate, error)) error {

	return s.execCacheWrite(ctx, walletID, db.UtxoWrite, prepare)
}

// execAccountRefresh reloads the wallet's accounts with the same transaction
// that changed them. A failed write leaves the cached accounts intact.
func (s *Store) execAccountRefresh(ctx context.Context, walletID uint32,
	write func(*sqlc.Queries) error) error {

	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		err := write(qtx)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		accounts, err := loadAccountView(ctx, qtx, walletID)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		return db.CacheUpdate{Accounts: accounts}, nil
	}

	return s.execCacheWrite(ctx, &walletID, db.AccountWrite, prepare)
}

// execCounterWrite publishes the account branch counters write advances in
// the same transaction.
func (s *Store) execCounterWrite(ctx context.Context, walletID uint32,
	write func(*sqlc.Queries, *db.AccountCounters) error) error {

	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		var counters db.AccountCounters

		err := write(qtx, &counters)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		return db.CacheUpdate{Counters: counters}, nil
	}

	return s.execCacheWrite(ctx, &walletID, db.CounterWrite, prepare)
}

// execUtxoRefresh runs a transaction-graph write, then deletes the foreign rows
// whose anchor it ended and reloads the wallet's view (settleTxGraph), all in
// the same transaction. A failed mutation or projection leaves the previous
// view intact.
func (s *Store) execUtxoRefresh(ctx context.Context, walletID uint32,
	write func(*sqlc.Queries) error) error {

	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		err := write(qtx)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		return s.settleTxGraph(ctx, qtx, walletID)
	}

	return s.execUtxoWrite(ctx, &walletID, prepare)
}

// writeTxOps keeps native commit classification and cleanup identical for
// ordinary and cache-maintaining writes.
func (s *Store) writeTxOps() dbruntime.WriteTxOps[*sql.Tx, *sqlc.Queries] {
	return s.writeTxOpsWithBegin(func(ctx context.Context) (*sql.Tx, error) {
		return s.db.BeginTx(ctx, nil)
	})
}

// writeTxOpsWithBegin applies SQLite writer serialization and commit policy
// to both the ordinary BeginTx and cancellable wallet genesis admission.
func (s *Store) writeTxOpsWithBegin(
	begin func(context.Context) (*sql.Tx, error),
) dbruntime.WriteTxOps[*sql.Tx, *sqlc.Queries] {

	return dbruntime.WriteTxOps[*sql.Tx, *sqlc.Queries]{
		Begin: func(ctx context.Context) (*sql.Tx, error) {
			// Serialize in-process writers before BeginTx so queued
			// callers wait in FIFO order with context cancellation
			// instead of spinning in SQLite's busy_timeout loop.
			err := s.writeGate.Acquire(ctx, 1)
			if err != nil {
				return nil, err
			}

			tx, err := begin(ctx)
			if err != nil {
				s.writeGate.Release(1)
				return nil, err
			}

			return tx, nil
		},
		Bind: s.queries.WithTx,
		Commit: func(tx *sql.Tx) error {
			err := tx.Commit()
			if isCommitAmbiguous(err) {
				return &dbruntime.AmbiguousTxCommitError{Err: err}
			}

			return err
		},
		Rollback: func(tx *sql.Tx) error {
			// dbruntime.Write always defers Rollback once after a
			// successful Begin (including after Commit or panic)
			// and skips it on Begin failure, so releasing here is
			// the single post-Begin release point.
			defer s.writeGate.Release(1)

			return tx.Rollback()
		},
	}
}

// defaultReadConfig returns the SQLite read retry policy.
func defaultReadConfig() dbruntime.ReadConfig {
	// TODO(yy): make it configurable.
	return dbruntime.ReadConfig{
		MaxAttempts: defaultReadMaxAttempts,
		BaseDelay:   defaultReadBaseDelay,
		MaxDelay:    defaultReadMaxDelay,
	}
}

// CheckHealthy reports whether a prior fatal SQL backend error poisoned the
// store.
func (s *Store) CheckHealthy() error {
	return s.runtimeStats.CheckHealthy()
}

// ClassifyError normalizes one SQLite backend error into the shared SQL error
// model while preserving ordinary domain errors unchanged.
func (s *Store) ClassifyError(err error) error {
	return dberr.Normalize(dberr.BackendSQLite, mapErr, err)
}

// RecordError records one classified SQLite backend error and marks the store
// unhealthy after fatal failures.
func (s *Store) RecordError(err error) {
	s.runtimeStats.RecordError(err)
}

// RecordRetryAttempt records one SQLite read retry attempt.
func (s *Store) RecordRetryAttempt() {
	s.runtimeStats.RecordRetryAttempt()
}

// RecordRetrySuccess records one successful SQLite read retry outcome.
func (s *Store) RecordRetrySuccess() {
	s.runtimeStats.RecordRetrySuccess()
}

// RecordRetryExhausted records one exhausted SQLite read retry sequence.
func (s *Store) RecordRetryExhausted() {
	s.runtimeStats.RecordRetryExhausted()
}

// RecordAmbiguousTxCommit records one SQLite commit failure with unknown
// outcome.
func (s *Store) RecordAmbiguousTxCommit() {
	s.runtimeStats.RecordAmbiguousTxCommit()
}

// StatsSnapshot returns the current SQLite runtime counters.
func (s *Store) StatsSnapshot() dbruntime.StatsSnapshot {
	return s.runtimeStats.Snapshot(dberr.BackendSQLite)
}
