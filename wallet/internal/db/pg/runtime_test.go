package pg

import (
	"context"
	"io"
	"iter"
	"math"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dberr "github.com/btcsuite/btcwallet/wallet/internal/db/err"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestClassifyErrorReturnsOriginalErrors verifies that PostgreSQL
// classification preserves domain and already-classified errors unchanged.
func TestClassifyErrorReturnsOriginalErrors(t *testing.T) {
	t.Parallel()

	// Arrange: Include an already classified native transaction error among
	// domain errors that must keep their original identity.
	store := &Store{}
	errDup := dberr.NewSQLError(
		dberr.BackendPostgres,
		dberr.ReasonConstraint,
		codeUniqueViolation,
		pgx.ErrTxClosed,
	)
	tests := []struct {
		name string
		err  error
	}{
		{
			name: "wallet not found",
			err:  db.ErrWalletNotFound,
		},
		{
			name: "tx not found",
			err:  db.ErrTxNotFound,
		},
		{
			name: "generic error",
			err:  io.ErrClosedPipe,
		},
		{
			name: "existing sql error",
			err:  errDup,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: Classify each existing passthrough input.
			classifiedErr := store.ClassifyError(test.err)

			// Assert: Callers retain the same domain or classified
			// error rather than receiving another wrapper.
			require.Same(t, test.err, classifiedErr)
		})
	}
}

// TestClassifyErrorTransportError verifies that PostgreSQL transport failures
// are classified as shared unavailable SQL errors.
func TestClassifyErrorTransportError(t *testing.T) {
	t.Parallel()

	store := &Store{}
	classifiedErr := store.ClassifyError(&pgconn.ConnectError{})

	var sqlErr *dberr.SQLError
	require.ErrorAs(t, classifiedErr, &sqlErr)
	require.Equal(t, dberr.ReasonUnavailable, sqlErr.Reason)
}

// TestRollbackTxUsesFreshContext verifies that PostgreSQL rollback cleanup is
// bounded independently of the caller's context.
func TestRollbackTxUsesFreshContext(t *testing.T) {
	t.Parallel()

	// Arrange: Cancel the caller before cleanup and capture the context
	// received by the rollback operation without contacting a database.
	callerCtx, cancelCaller := context.WithCancel(context.Background())
	cancelCaller()
	require.ErrorIs(t, callerCtx.Err(), context.Canceled)

	var (
		cleanupErr  error
		deadline    time.Time
		hasDeadline bool
	)

	// Act: Clean up using that canceled caller context, observing whether
	// rollback receives an independent deadline and a usable context.
	err := rollbackTx(callerCtx, func(ctx context.Context) error {
		cleanupErr = ctx.Err()
		deadline, hasDeadline = ctx.Deadline()

		return nil
	})

	// Assert: Cancellation cannot prevent rollback, and cleanup remains
	// bounded by the existing connection timeout instead of running forever.
	require.NoError(t, err)
	require.NoError(t, cleanupErr)
	require.True(t, hasDeadline)
	require.WithinDuration(
		t, time.Now().Add(db.DefaultConnectionTimeout), deadline,
		time.Second,
	)
}

// TestClassifyErrorBackendErrors verifies that PostgreSQL backend-native
// errors stay wrapped as shared SQL errors for both known and unknown codes.
func TestClassifyErrorBackendErrors(t *testing.T) {
	t.Parallel()

	store := &Store{}
	tests := []struct {
		name       string
		err        error
		wantReason dberr.Reason
	}{
		{
			name: "known code",
			err: &pgconn.PgError{
				Code:    codeUniqueViolation,
				Message: "duplicate key",
			},
			wantReason: dberr.ReasonConstraint,
		},
		{
			name: "unknown code",
			err: &pgconn.PgError{
				Code:    "99999",
				Message: "unknown error",
			},
			wantReason: dberr.ReasonUnknown,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			classifiedErr := store.ClassifyError(test.err)

			var sqlErr *dberr.SQLError
			require.ErrorAs(t, classifiedErr, &sqlErr)
			require.Equal(t, test.wantReason, sqlErr.Reason)
			require.Equal(t, dberr.BackendPostgres, sqlErr.Backend)
		})
	}
}

// TestListSyncedBlocksBuildsBlock verifies that PostgreSQL maps one block row
// into the shared db.Block shape.
func TestListSyncedBlocksBuildsBlock(t *testing.T) {
	t.Parallel()

	// Arrange: Return one block row with a known hash, height and timestamp
	// so generated native scans must populate the shared Block correctly.
	blockHash := chainhash.Hash{11, 12, 13}
	timestamp := time.Unix(1710003600, 0)

	// A single-row range result drives the :many owned-block scan path
	// without standing up a real postgres store.
	rows := &mockRows{}
	rows.On("Next").Return(true).Once()
	rows.On("Scan", mock.Anything).Run(func(args mock.Arguments) {
		dest, ok := args.Get(0).([]any)
		require.True(t, ok)
		require.NoError(t, scanValues([]any{
			int32(144), blockHash[:], timestamp.Unix(),
		}, dest))
	}).Return(nil).Once()
	rows.On("Next").Return(false).Once()
	rows.On("Err").Return(nil).Once()
	rows.On("Close").Return().Once()

	queryDB := &mockDBTX{}
	queryDB.On(
		"Query", mock.Anything, mock.Anything, mock.Anything,
	).Return(rows, nil).Once()

	store := &Store{
		queries: sqlc.New(queryDB),
	}

	// Act: Read the single-height sync range through the public Store method.
	blocks, err := store.ListSyncedBlocks(
		t.Context(), db.ListSyncedBlocksQuery{
			StartHeight: 144,
			EndHeight:   144,
		},
	)

	// Assert: The returned block preserves each stored field and exhausts the
	// native result set with exactly the arranged scan and query calls.
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	require.Equal(t, db.Block{
		Hash:      blockHash,
		Height:    144,
		Timestamp: timestamp,
	}, blocks[0])
	rows.AssertExpectations(t)
	queryDB.AssertExpectations(t)
}

// TestEnsureBlockExistsRejectsConflictingBlock verifies that insert-or-ignore
// block writes still reject a same-height block with different metadata.
func TestEnsureBlockExistsRejectsConflictingBlock(t *testing.T) {
	t.Parallel()

	// Arrange: Make insert-if-absent find a stored block at the same height
	// whose hash differs, requiring validation of the existing row.
	block := &db.Block{
		Hash:      chainhash.Hash{8, 9, 10},
		Height:    144,
		Timestamp: time.Unix(1710003500, 0),
	}
	conflictingHash := chainhash.Hash{10, 9, 8}
	row := &mockRow{}
	row.On("Scan", mock.Anything).Run(func(args mock.Arguments) {
		dest, ok := args.Get(0).([]any)
		require.True(t, ok)
		require.NoError(t, scanValues([]any{
			int32(block.Height), conflictingHash[:],
			block.Timestamp.Unix(),
		}, dest))
	}).Return(nil).Once()

	dbtx := &mockDBTX{}
	dbtx.On(
		"Exec", mock.Anything, mock.Anything, mock.Anything,
	).Return(pgconn.NewCommandTag("INSERT 0 0"), nil).Once()
	dbtx.On(
		"QueryRow", mock.Anything, mock.Anything, mock.Anything,
	).Return(row).Once()
	qtx := sqlc.New(dbtx)

	// Act: Ensure the requested block exists after the insert affects no row.
	err := ensureBlockExists(t.Context(), qtx, 7, block)

	// Assert: Conflicting persisted metadata returns the block-mismatch
	// sentinel after one insert and one verification read.
	require.ErrorIs(t, err, db.ErrBlockMismatch)
	row.AssertExpectations(t)
	dbtx.AssertExpectations(t)
}

// TestListSyncedBlocksRejectsHugeRange verifies that a span that overflows the
// int32 slice-capacity domain fails with a clear casting error before any
// query or allocation. The span range-check returns before execRead, so no
// real postgres store is required.
func TestListSyncedBlocksRejectsHugeRange(t *testing.T) {
	t.Parallel()

	store := &Store{}

	// A full uint32 window is a valid ordered range, but its inclusive span
	// exceeds math.MaxInt32, so the span range-check must reject it before
	// touching the database.
	_, err := store.ListSyncedBlocks(t.Context(), db.ListSyncedBlocksQuery{
		StartHeight: 0,
		EndHeight:   math.MaxInt32 + 1,
	})
	require.ErrorIs(t, err, db.ErrCastingOverflow)
}

// mockUtxoLeaseCommit seeds one cached credit and lets its reservation reach
// the configurable native commit reply.
func mockUtxoLeaseCommit(t *testing.T, commitErr error) (*Store,
	*mockWalletSecretsPool, db.LeaseOutputsParams) {

	t.Helper()

	store, pool, tx, _ := newMockWalletSecretsStore(t)
	reservation := db.LeaseOutputsParams{
		WalletID:  1,
		ID:        db.LockID{3},
		OutPoints: []wire.OutPoint{{Hash: chainhash.Hash{1}}},
		Duration:  time.Minute,
	}
	require.NoError(t, store.cache.Load(t.Context(),
		func(context.Context,
			db.ListWalletsQuery) iter.Seq2[db.WalletInfo, error] {

			return func(yield func(db.WalletInfo, error) bool) {
				yield(db.WalletInfo{ID: reservation.WalletID}, nil)
			}
		},
		func(context.Context, uint32) (db.CacheUpdate, error) {
			return db.CacheUpdate{Rows: []db.UtxoCacheRow{
				{
					Info: db.UtxoInfo{OutPoint: reservation.OutPoints[0]},
				},
			}}, nil
		},
		func(context.Context, uint32) ([]db.AccountInfo, error) {
			return nil, nil
		},
	))

	// The write acquires the lease in SQL before its native reply varies.
	pool.On("Begin", mock.Anything).Return(tx, nil).Once()
	pool.On("Close").Return().Once()
	tx.On("QueryRow", mock.Anything,
		sqlc.GetWalletForAccountCreation, []any{int64(1)},
	).Return(newMockWalletSecretsRow(t, []any{false})).Once()
	tx.On("QueryRow", mock.Anything,
		sqlc.AcquireUtxoLease, mock.Anything,
	).Return(newMockWalletSecretsRow(t, []any{
		time.Now().Add(reservation.Duration),
	})).Once()
	tx.On("Commit", mock.Anything).Return(commitErr).Once()
	tx.On("Rollback", mock.Anything).Return(pgx.ErrTxClosed).Once()

	return store, pool, reservation
}

// TestUtxoCacheRollbackKeepsView checks that a definite rollback leaves the
// cached output available and unleased.
func TestUtxoCacheRollbackKeepsView(t *testing.T) {
	t.Parallel()

	// Arrange: A native rollback reply makes the lease outcome definite.
	store, _, params := mockUtxoLeaseCommit(t, pgx.ErrTxCommitRollback)

	// Act: Reserve the output, then read the surviving cached credit.
	_, err := store.LeaseOutputs(t.Context(), params)
	output, readErr := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: params.WalletID,
		OutPoint: params.OutPoints[0],
	})

	// Assert: SQL rejected the reservation and the cache still has the
	// original output without the attempted lease.
	require.ErrorIs(t, err, pgx.ErrTxCommitRollback)
	require.NoError(t, readErr)
	require.Equal(t, params.OutPoints[0], output.OutPoint)
	require.False(t, output.IsLocked)
}

// TestUtxoCacheLostCommitReplyAllowsRelease checks that an unknown commit
// disables cached operations while its owner can still compensate in SQL.
func TestUtxoCacheLostCommitReplyAllowsRelease(t *testing.T) {
	t.Parallel()

	// Arrange: Lose the reservation's COMMIT reply. Only the compensating
	// release should start a second transaction, and it must match the owner.
	store, pool, params := mockUtxoLeaseCommit(t, io.ErrUnexpectedEOF)
	outPoint := params.OutPoints[0]
	releaseTx := &mockWalletSecretsTx{}
	releaseTx.Test(t)
	t.Cleanup(func() { releaseTx.AssertExpectations(t) })
	pool.On("Begin", mock.Anything).Return(releaseTx, nil).Once()
	releaseTx.On("QueryRow", mock.Anything,
		sqlc.GetUtxoIDByOutpoint, []any{
			int64(1), outPoint.Hash[:], int32(0),
		},
	).Return(newMockWalletSecretsRow(t, []any{int64(7)})).Once()
	releaseTx.On("Exec", mock.Anything, sqlc.ReleaseUtxoLease, []any{
		int64(1), int64(7), params.ID[:],
	}).Return(pgconn.NewCommandTag("DELETE 1"), nil).Once()
	releaseTx.On("Commit", mock.Anything).Return(nil).Once()
	releaseTx.On("Rollback", mock.Anything).Return(pgx.ErrTxClosed).Once()

	// Act: Reserve the input, attempt another reservation, and compensate
	// using the original lock ID. Check the cache after the SQL release.
	_, err := store.LeaseOutputs(t.Context(), params)
	_, nextErr := store.LeaseOutputs(t.Context(), params)
	releaseErr := store.ReleaseOutput(t.Context(), db.ReleaseOutputParams{
		WalletID: params.WalletID,
		ID:       params.ID,
		OutPoint: outPoint,
	})
	_, readErr := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: params.WalletID,
		OutPoint: outPoint,
	})

	// Assert: Only the original reservation has an unknown outcome. The
	// later reservation and cache read fail closed, and SQL releases the lease.
	require.ErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
	require.ErrorIs(t, nextErr, db.ErrUtxoCacheUnavailable)
	require.NotErrorIs(t, nextErr, db.ErrIndeterminateCommit)
	require.NoError(t, releaseErr)
	require.ErrorIs(t, readErr, db.ErrUtxoCacheUnavailable)
}
