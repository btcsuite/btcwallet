package sqlite

import (
	"context"
	"database/sql"
	"fmt"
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

	// Bind one transaction to the existing runtime so outcome accounting
	// and deferred cleanup stay identical for both SQL drivers.
	// Commit marks unknown outcomes before shared error classification.
	_, err := dbruntime.Write(
		ctx, s, dbruntime.WriteTxOps[*sql.Tx, *sqlc.Queries]{
			Begin: func(ctx context.Context) (*sql.Tx, error) {
				return s.db.BeginTx(ctx, nil)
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
				return tx.Rollback()
			},
		},
		func(qtx *sqlc.Queries) (struct{}, error) {
			return struct{}{}, fn(qtx)
		},
	)

	return err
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

// UtxoCacheVersion observes commits on the SQLite Store's fixed connection.
// An empty version indicates there is no observer for this Store.
func (s *Store) UtxoCacheVersion(ctx context.Context) (string, error) {
	if s.utxoCacheReader == nil {
		return "", nil
	}

	// Cached reads must honor the same Store health gate as normal reads.
	err := s.CheckHealthy()
	if err != nil {
		return "", fmt.Errorf("check SQLite Store health: %w", err)
	}

	var version string

	err = s.utxoCacheReader.QueryRowContext(
		ctx, "PRAGMA main.data_version",
	).Scan(&version)
	if err != nil {
		return "", fmt.Errorf("read SQLite UTXO revision: %w", err)
	}

	return version, nil
}

// ListUTXOSnapshot returns a normal list and its revision when the observer
// proves the list and the absence of leases refer to the same committed state.
func (s *Store) ListUTXOSnapshot(ctx context.Context,
	query db.ListUtxosQuery) ([]db.UtxoInfo, string, error) {

	err := query.Validate()
	if err != nil {
		return nil, "", err
	}

	version, err := s.UtxoCacheVersion(ctx)
	if err != nil || version == "" {
		rows, err := s.ListUTXOs(ctx, query)

		return rows, "", err
	}

	// Even expired leases exclude reuse because the lock flag depends on
	// wall time, which can advance without changing the storage revision.
	var hasLeases bool

	proofErr := s.utxoCacheReader.QueryRowContext(ctx,
		"SELECT EXISTS (SELECT 1 FROM utxo_leases WHERE wallet_id = ?)",
		int64(query.WalletID),
	).Scan(&hasLeases)

	rows, err := s.ListUTXOs(ctx, query)
	if err != nil || proofErr != nil || hasLeases {
		return rows, "", err
	}

	after, err := s.UtxoCacheVersion(ctx)
	if err != nil || after != version {
		version = ""
	}

	return rows, version, nil
}
