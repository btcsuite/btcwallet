//go:build itest && test_db_postgres

package itest

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// TestCreateTxRejectsBlockHeightOverflowPostgres verifies postgres-specific
// block-height conversion failures surface before insert.
func TestCreateTxRejectsBlockHeightOverflowPostgres(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-create-overflow-height-pg")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 1000, PkScript: []byte{0x51}}},
	)
	err := store.CreateTx(
		t.Context(),
		db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710005000, 0),
			Block: &db.Block{
				Height:    ^uint32(0),
				Hash:      RandomHash(),
				Timestamp: time.Unix(1710005001, 0),
			},
			Status: db.TxStatusPublished,
		},
	)
	require.ErrorContains(t, err, "convert block height")
}

// TestListTxnsRejectHeightOverflowPostgres verifies postgres-specific height
// conversion failures for confirmed transaction listings.
func TestListTxnsRejectHeightOverflowPostgres(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-height-overflow-pg")

	_, err := store.ListTxns(
		t.Context(),
		db.ListTxnsQuery{
			WalletID:    walletID,
			StartHeight: ^uint32(0),
			EndHeight:   0,
		},
	)
	require.ErrorContains(t, err, "convert start height")

	_, err = store.ListTxns(
		t.Context(),
		db.ListTxnsQuery{
			WalletID:    walletID,
			StartHeight: 0,
			EndHeight:   ^uint32(0),
		},
	)
	require.ErrorContains(t, err, "convert end height")
}

// TestDisconnectBlockRejectsHeightOverflowPostgres verifies postgres-specific
// DisconnectBlock height conversion failures.
func TestDisconnectBlockRejectsHeightOverflowPostgres(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-disconnect-height-overflow")
	err := store.DisconnectBlock(
		t.Context(), walletID, db.Block{Height: ^uint32(0)}, nil,
		map[uint32]*chainhash.Hash{^uint32(0): nil},
	)
	require.ErrorIs(t, err, db.ErrCastingOverflow)
}

// TestTxGraphChildBeforeConflictPostgres checks that a confirmed conflict also
// removes a child whose write was already in progress.
func TestTxGraphChildBeforeConflictPostgres(t *testing.T) {
	t.Parallel()

	// Arrange: A spends F. B spends A:0 and independent Q. Hold their owned
	// address so B pauses at credit insertion after its graph reads.
	store, childParams, winnerParams := newTxGraphConflict(t)
	walletID := childParams.WalletID
	child := childParams.Tx
	winner := winnerParams.Tx
	f := winner.TxIn[0].PreviousOutPoint
	q := child.TxIn[1].PreviousOutPoint
	rootHash := child.TxIn[0].PreviousOutPoint.Hash
	otherID := newWallet(t, store, "other")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	barrier := lockTxGraphCreditAddress(t, ctx, store.DB(), walletID, q)

	// Act: Pause B at its credit FK, then start W. Another Wallet still
	// accepts a graph write. Release the address and join both calls.
	childCall := startTxGraphCall(
		t, cancel, func() error {
			return store.CreateTx(ctx, childParams)
		},
	)
	waitTxGraphCall(t, ctx, store.DB(), childCall)
	require.NoError(
		t, store.CreateTx(
			ctx, db.CreateTxParams{
				WalletID: otherID,
				Tx:       winner,
				Received: time.Unix(3, 0),
				Status:   db.TxStatusPending,
			},
		),
	)
	waitingCtx, waitForAdmission := trackTxGraphAdmission(t, ctx)
	winnerCall := startTxGraphCall(
		t, cancel, func() error {
			return store.CreateTx(waitingCtx, winnerParams)
		},
	)

	waitForAdmission()
	require.NoError(t, barrier.Rollback())
	require.NoError(t, <-childCall)
	require.NoError(t, <-winnerCall)

	// Assert: W replaces A and fails B. B has no credit, Q is available,
	// and F remains spent by the confirmed winner.
	rootInfo, err := store.GetTx(
		ctx, db.GetTxQuery{
			WalletID: walletID,
			Txid:     rootHash,
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, rootInfo.Status)
	childInfo, err := store.GetTx(
		ctx, db.GetTxQuery{
			WalletID: walletID,
			Txid:     child.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusFailed, childInfo.Status)
	_, err = store.GetUtxo(
		ctx, db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: wire.OutPoint{Hash: child.TxHash()},
		},
	)
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
	_, err = store.GetUtxo(
		ctx, db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: q,
		},
	)
	require.NoError(t, err)
	_, err = store.GetUtxo(
		ctx, db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: f,
		},
	)
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestTxGraphConflictBeforeChildPostgres checks that a child write waits for
// a preceding conflict and then rejects the replaced parent atomically.
func TestTxGraphConflictBeforeChildPostgres(t *testing.T) {
	t.Parallel()

	// Arrange: A spends F and B spends A:0 plus Q. Hold A's row so W stops
	// after descendant discovery while marking the direct root replaced.
	store, childParams, winnerParams := newTxGraphConflict(t)
	walletID := childParams.WalletID
	child := childParams.Tx
	winner := winnerParams.Tx
	f := winner.TxIn[0].PreviousOutPoint
	q := child.TxIn[1].PreviousOutPoint
	childParams.Received = time.Unix(4, 0)
	winnerParams.Received = time.Unix(3, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	barrier := lockTxGraphTransaction(
		t, ctx, store.DB(), walletID, child.TxIn[0].PreviousOutPoint.Hash,
	)

	// Act: Pause W at A's status update, then start B against the same
	// Wallet. Release A and join both calls before reading their results.
	winnerCall := startTxGraphCall(
		t, cancel, func() error {
			return store.CreateTx(ctx, winnerParams)
		},
	)
	waitTxGraphCall(t, ctx, store.DB(), winnerCall)
	waitingCtx, waitForAdmission := trackTxGraphAdmission(t, ctx)
	childCall := startTxGraphCall(
		t, cancel, func() error {
			return store.CreateTx(waitingCtx, childParams)
		},
	)

	waitForAdmission()
	require.NoError(t, barrier.Rollback())
	require.NoError(t, <-winnerCall)

	err := <-childCall

	// Assert: B rejects its replaced parent and leaves no row or credit.
	// Its independent input Q stays available, while W still spends F.
	require.ErrorIs(t, err, db.ErrTxInputInvalidParent)
	_, err = store.GetTx(
		ctx, db.GetTxQuery{
			WalletID: walletID,
			Txid:     child.TxHash(),
		},
	)
	require.ErrorIs(t, err, db.ErrTxNotFound)
	_, err = store.GetUtxo(
		ctx, db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: wire.OutPoint{Hash: child.TxHash()},
		},
	)
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
	_, err = store.GetUtxo(
		ctx, db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: q,
		},
	)
	require.NoError(t, err)
	_, err = store.GetUtxo(
		ctx, db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: f,
		},
	)
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// newTxGraphConflict records funding and unmined A, then builds B and W.
// Both tests share this graph. Each caller controls its barrier and call order.
// Setup uses the test context; callers start operation deadlines afterwards.
func newTxGraphConflict(t *testing.T) (*pgTestStore, db.CreateTxParams,
	db.CreateTxParams) {

	t.Helper()

	// Funding creates F and independent Q. A spends F, B spends A:0 and Q,
	// and confirmed W competes with A for F. Record only funding and A here.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "graph")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()}, []*wire.TxOut{
			{Value: 6000, PkScript: addr.ScriptPubKey},
			{Value: 7000, PkScript: addr.ScriptPubKey},
		},
	)
	f := wire.OutPoint{Hash: funding.TxHash()}
	q := wire.OutPoint{Hash: funding.TxHash(), Index: 1}
	root := newRegularTx(
		[]wire.OutPoint{f},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)
	child := newRegularTx(
		[]wire.OutPoint{{Hash: root.TxHash()}, q},
		[]*wire.TxOut{{Value: 11000, PkScript: addr.ScriptPubKey}},
	)
	winner := newRegularTx(
		[]wire.OutPoint{f},
		[]*wire.TxOut{{Value: 5500, PkScript: []byte{0x51}}},
	)
	block := CreateBlockFixture(t, store.Queries(), walletID, 1)
	require.NoError(
		t, store.CreateTx(
			t.Context(), db.CreateTxParams{
				WalletID: walletID,
				Tx:       funding,
				Received: time.Unix(1, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil, 1: nil},
			},
		),
	)
	require.NoError(
		t, store.CreateTx(
			t.Context(), db.CreateTxParams{
				WalletID: walletID,
				Tx:       root,
				Received: time.Unix(2, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			},
		),
	)

	// Return ordinary Store parameters so each test can admit the same two
	// writes in its own order without a shared scenario runner.
	childParams := db.CreateTxParams{
		WalletID: walletID,
		Tx:       child,
		Received: time.Unix(3, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	}
	winnerParams := db.CreateTxParams{
		WalletID: walletID,
		Tx:       winner,
		Received: time.Unix(4, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
	}

	return store, childParams, winnerParams
}

// TestTxGraphChildBeforeRollbackPostgres checks that rollback waits for a
// child write and removes it with its disconnected coinbase parent.
func TestTxGraphChildBeforeRollbackPostgres(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm coinbase A and fund independent input Q. B spends
	// both. Register a second Wallet to exercise rollback's lock order.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "graph")
	newWallet(t, store, "other")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)
	q := wire.OutPoint{Hash: funding.TxHash()}
	root := newCoinbaseTx(addr.ScriptPubKey)
	child := newRegularTx(
		[]wire.OutPoint{{Hash: root.TxHash()}, q},
		[]*wire.TxOut{{Value: 11000, PkScript: addr.ScriptPubKey}},
	)
	block := CreateBlockFixture(t, store.Queries(), walletID, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	require.NoError(
		t, store.CreateTx(
			ctx, db.CreateTxParams{
				WalletID: walletID,
				Tx:       funding,
				Received: time.Unix(1, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			},
		),
	)
	require.NoError(
		t, store.CreateTx(
			ctx, db.CreateTxParams{
				WalletID: walletID,
				Tx:       root,
				Received: time.Unix(2, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: nil},
			},
		),
	)
	barrier := lockTxGraphCreditAddress(t, ctx, store.DB(), walletID, q)

	// Act: Pause B at its credit FK, then start rollback. Release the address
	// after both calls reach SQL. Cleanup cancels and joins on failure too.
	childCall := startTxGraphCall(
		t, cancel, func() error {
			return store.CreateTx(
				ctx, db.CreateTxParams{
					WalletID: walletID,
					Tx:       child,
					Received: time.Unix(3, 0),
					Status:   db.TxStatusPublished,
					Credits:  map[uint32]address.Address{0: nil},
				},
			)
		},
	)
	waitTxGraphCall(t, ctx, store.DB(), childCall)
	waitingCtx, waitForAdmission := trackTxGraphAdmission(t, ctx)
	rollbackCall := startTxGraphCall(
		t, cancel, func() error {
			return store.DisconnectBlock(
				waitingCtx, walletID, block, nil,
				map[uint32]*chainhash.Hash{block.Height: nil},
			)
		},
	)

	waitForAdmission()
	require.NoError(t, barrier.Rollback())
	require.NoError(t, <-childCall)
	require.NoError(t, <-rollbackCall)

	// Assert: Rollback orphans A and fails B. B's credit is gone and its
	// independent input Q is available after both writes finish.
	rootInfo, err := store.GetTx(
		ctx, db.GetTxQuery{
			WalletID: walletID,
			Txid:     root.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusOrphaned, rootInfo.Status)
	childInfo, err := store.GetTx(
		ctx, db.GetTxQuery{
			WalletID: walletID,
			Txid:     child.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusFailed, childInfo.Status)
	_, err = store.GetUtxo(
		ctx, db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: wire.OutPoint{Hash: child.TxHash()},
		},
	)
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
	_, err = store.GetUtxo(
		ctx, db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: q,
		},
	)
	require.NoError(t, err)
}

// lockTxGraphCreditAddress pauses credit insertion at its existing address FK.
// This remains a write boundary after input claims no longer update UTXO rows.
func lockTxGraphCreditAddress(t *testing.T, ctx context.Context, raw *sql.DB,
	walletID uint32, output wire.OutPoint) *sql.Tx {

	t.Helper()

	// Cleanup releases the row even if the test stops before explicit release.
	barrier, err := raw.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = barrier.Rollback() })

	_, err = barrier.ExecContext(
		ctx, `SELECT a.id FROM utxos AS u
		JOIN transactions AS t ON t.id = u.tx_id
		JOIN addresses AS a ON a.id = u.address_id
		WHERE t.wallet_id = $1 AND t.tx_hash = $2 AND u.output_index = $3
		FOR UPDATE OF a`, walletID, output.Hash[:], output.Index,
	)
	require.NoError(t, err)

	return barrier
}

// lockTxGraphTransaction locks a transaction row, pausing a writer that
// holds the wallet lock. Tests can then start a second call and observe it
// waiting for that wallet lock.
func lockTxGraphTransaction(t *testing.T, ctx context.Context, raw *sql.DB,
	walletID uint32, txHash chainhash.Hash) *sql.Tx {

	t.Helper()

	// Releasing the barrier is safe even when the test fails before its Act.
	barrier, err := raw.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = barrier.Rollback() })

	_, err = barrier.ExecContext(
		ctx,
		`SELECT id FROM transactions WHERE wallet_id=$1 AND tx_hash=$2
		FOR UPDATE`, walletID, txHash[:],
	)
	require.NoError(t, err)

	return barrier
}

// startTxGraphCall runs one graph write and joins it during cleanup. Cancel
// releases SQL waits if the test stops before it reads the result.
func startTxGraphCall(t *testing.T, cancel context.CancelFunc,
	call func() error) <-chan error {

	t.Helper()

	// Buffer the result so cleanup can join even if the test stops reading.
	// A separate signal also lets cleanup join after the result is consumed.
	result := make(chan error, 1)

	finished := make(chan struct{})
	go func() {
		defer close(finished)

		result <- call()
	}()

	t.Cleanup(
		func() {
			cancel()
			<-finished
		},
	)

	return result
}

// txGraphWaitContext signals the test when a Store call begins waiting. The
// context otherwise retains its parent deadline and cancellation behavior.
//
//nolint:containedctx // Wrap the real cancellation channel for test ordering.
type txGraphWaitContext struct {
	context.Context

	waiting func()
}

// Done reports admission's first use of the cancellation channel.
func (c txGraphWaitContext) Done() <-chan struct{} {
	c.waiting()

	return c.Context.Done()
}

// trackTxGraphAdmission lets a test release its SQL barrier after the next
// writer has entered the Store without requiring it to be a SQL lock waiter.
func trackTxGraphAdmission(t *testing.T, ctx context.Context) (
	context.Context, func()) {

	t.Helper()

	waiting := make(chan struct{})
	watched := txGraphWaitContext{
		Context: ctx,
		waiting: sync.OnceFunc(func() { close(waiting) }),
	}

	return watched, func() {
		t.Helper()

		select {
		case <-waiting:
		case <-ctx.Done():
			t.Fatalf("writer did not enter admission: %v", ctx.Err())
		}
	}
}

// waitTxGraphCall uses SQL activity to place overlapping writes. Public graph
// results, rather than lock counts, determine whether the test passes.
func waitTxGraphCall(t *testing.T, ctx context.Context, raw *sql.DB,
	result <-chan error) {

	t.Helper()

	// The unfixed call can finish instead of waiting. Let it reach the
	// public result checks so the regression fails on graph correctness.
	require.Eventually(
		t, func() bool {
			if len(result) != 0 {
				return true
			}

			var count int

			err := raw.QueryRowContext(
				ctx, `SELECT count(*)
			FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock'`,
			).Scan(&count)

			return err == nil && count > 0
		}, 10*time.Second, 10*time.Millisecond,
	)
}

// TestConcurrentTxAdmissionPostgres verifies that overlapping observations of
// one hash replay the first committed row instead of failing its unique key.
func TestConcurrentTxAdmissionPostgres(t *testing.T) {
	t.Parallel()

	for _, method := range []string{
		"CreateTx",
		"ApplyTxBatch",
		"ApplyScanBatch",
	} {
		t.Run(method, func(t *testing.T) {
			// Arrange: Hold an uncommitted matching transaction behind the
			// existing Wallet-row lock. Each public entry point must wait
			// before deciding whether that hash needs a new row.
			store := NewTestStore(t)
			walletID := newWallet(t, store, "concurrent-admission")
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)

			t.Cleanup(cancel)

			tx := newRegularTx(
				[]wire.OutPoint{randomOutPoint()},
				[]*wire.TxOut{
					{
						Value:    1000,
						PkScript: []byte{0x51},
					},
				},
			)

			// The store deletes an unmined transaction that creates
			// and spends no credit unless an owned transaction
			// anchors it, so record a wallet child of tx first. The
			// child puts tx on its owned branch once tx is written.
			child := newRegularTx(
				[]wire.OutPoint{{Hash: tx.TxHash()}},
				[]*wire.TxOut{ownedOutput(t, store, walletID, 900)},
			)
			err := store.CreateTx(t.Context(), db.CreateTxParams{
				WalletID: walletID,
				Tx:       child,
				Received: time.Unix(1710005900, 0).UTC(),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			})
			require.NoError(t, err)

			barrier, err := store.Pool().Begin(ctx)
			require.NoError(t, err)
			t.Cleanup(func() { _ = barrier.Rollback(ctx) })

			queries := store.Queries().WithTx(barrier)
			_, err = queries.GetWalletForAccountCreation(
				ctx, int64(walletID),
			)
			require.NoError(t, err)

			var raw bytes.Buffer
			require.NoError(t, tx.Serialize(&raw))
			hash := tx.TxHash()
			received := time.Unix(1710006000, 0).UTC()
			_, err = queries.InsertTransaction(
				ctx, sqlc.InsertTransactionParams{
					WalletID:     int64(walletID),
					TxHash:       hash[:],
					RawTx:        raw.Bytes(),
					TxStatus:     int16(db.TxStatusPending),
					ReceivedTime: received,
				},
			)
			require.NoError(t, err)

			params := db.CreateTxParams{
				WalletID: walletID,
				Tx:       tx,
				Received: received,
				Status:   db.TxStatusPending,
			}

			// Act: Overlap the public observation with the first writer,
			// using actual SQL lock activity to release it only after the
			// observation reaches the conflicting write boundary.
			result := startTxGraphCall(t, cancel, func() error {
				switch method {
				case "CreateTx":
					return store.CreateTx(ctx, params)
				case "ApplyTxBatch":
					return store.ApplyTxBatch(ctx, db.TxBatchParams{
						WalletID:     walletID,
						Transactions: []db.CreateTxParams{params},
					})
				default:
					return store.ApplyScanBatch(ctx, db.ScanBatchParams{
						WalletID:     walletID,
						Transactions: []db.CreateTxParams{params},
					})
				}
			})
			waitTxGraphCall(t, ctx, store.DB(), result)
			require.NoError(t, barrier.Commit(ctx))

			admissionErr := <-result

			// Assert: The public replay succeeds with exactly one intact
			// transaction; a blocked unique insert must not escape as an
			// error that would stall lnd's chain notification loop.
			require.NoError(t, admissionErr)

			stored, err := store.GetTx(ctx, db.GetTxQuery{
				WalletID: walletID,
				Txid:     hash,
			})
			require.NoError(t, err)
			require.Equal(t, db.TxStatusPending, stored.Status)
			require.Equal(t, raw.Bytes(), stored.SerializedTx)
			require.Equal(t, received, stored.Received)

			var count int

			err = store.DB().QueryRowContext(ctx, `
				SELECT count(*) FROM transactions
				WHERE wallet_id = $1 AND tx_hash = $2`,
				int64(walletID), hash[:],
			).Scan(&count)
			require.NoError(t, err)
			require.Equal(t, 1, count)
		})
	}
}

// TestUpdateTxConcurrentConfirmationPostgres checks that UpdateTx waits for
// a confirming competitor before checking the stored status, then refuses
// to confirm the replaced transaction or change its label.
func TestUpdateTxConcurrentConfirmationPostgres(t *testing.T) {
	t.Parallel()

	// Arrange: Retain pending B and hold its row so confirming C can read the
	// branch but cannot yet replace B. Both calls share a bounded cancellation.
	store, childParams, winnerParams := newTxGraphConflict(t)
	walletID := childParams.WalletID
	rootHash := childParams.Tx.TxIn[0].PreviousOutPoint.Hash
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	barrier := lockTxGraphTransaction(t, ctx, store.DB(), walletID, rootHash)
	label := "racing update"

	// Act: Pause C's confirmation at B's row, then ask UpdateTx to confirm B.
	// The wallet lock makes UpdateTx wait until C commits B's Replaced status,
	// so it cannot confirm B or change B's label.
	winnerCall := startTxGraphCall(
		t, cancel, func() error {
			return store.CreateTx(ctx, winnerParams)
		},
	)
	waitTxGraphCall(t, ctx, store.DB(), winnerCall)
	waitingCtx, waitForAdmission := trackTxGraphAdmission(t, ctx)
	patchCall := startTxGraphCall(
		t, cancel, func() error {
			return store.UpdateTx(
				waitingCtx, db.UpdateTxParams{
					WalletID: walletID, Txid: rootHash, Label: &label,
					State: &db.UpdateTxState{
						Block: winnerParams.Block, Status: db.TxStatusPublished,
					},
				},
			)
		},
	)

	waitForAdmission()
	require.NoError(t, barrier.Rollback())
	require.NoError(t, <-winnerCall)

	patchErr := <-patchCall

	// Assert: C remains the only confirmed claimant. B keeps its replaced
	// status and original label rather than accepting the stale metadata patch.
	require.ErrorIs(t, patchErr, db.ErrInvalidParam)
	root, err := store.GetTx(
		ctx, db.GetTxQuery{
			WalletID: walletID, Txid: rootHash,
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, root.Status)
	require.Nil(t, root.Block)
	require.Empty(t, root.Label)

	winner, err := store.GetTx(
		ctx, db.GetTxQuery{
			WalletID: walletID, Txid: winnerParams.Tx.TxHash(),
		},
	)
	require.NoError(t, err)
	require.NotNil(t, winner.Block)
	require.Equal(t, db.TxStatusPublished, winner.Status)
}

// TestLeaseAcquisitionConcurrentConfirmationPostgres verifies an acquisition
// racing confirmation cannot resurrect a lease after the spend is disconnected.
func TestLeaseAcquisitionConcurrentConfirmationPostgres(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		set  bool
	}{
		{
			name: "single output",
		},
		{
			name: "output set",
			set:  true,
		},
	}
	for _, test := range tests {
		t.Run(
			test.name, func(t *testing.T) {
				// Arrange: Hold a funded credit after eligibility is read.
				// Both public routes use the same history and row barrier.
				store := NewTestStore(t)
				walletID, funding := newLeaseSetFixture(
					t, store, "lease-race", 1,
				)
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				t.Cleanup(cancel)

				barrier, err := store.DB().BeginTx(ctx, nil)
				require.NoError(t, err)
				t.Cleanup(func() { _ = barrier.Rollback() })

				_, err = barrier.ExecContext(
					ctx, `
				SELECT u.id FROM utxos AS u
				JOIN transactions AS t ON t.id = u.tx_id
				WHERE t.wallet_id = $1 AND t.tx_hash = $2
				AND u.output_index = $3 FOR UPDATE OF u
			`, walletID, funding[0].Hash[:], funding[0].Index,
				)
				require.NoError(t, err)

				spend := newRegularTx(
					funding, []*wire.TxOut{
						{Value: 5000, PkScript: []byte{0x51}},
					},
				)
				block := CreateBlockFixture(t, store.Queries(), walletID, 600)

				// Act: Start acquisition before confirmation. Release the
				// credit once recording commits or waits behind acquisition.
				leaseCall := startTxGraphCall(
					t, cancel, func() error {
						if test.set {
							_, err := store.LeaseOutputs(
								ctx, db.LeaseOutputsParams{
									WalletID: walletID, OutPoints: funding,
									ID: db.LockID{1}, NoExpiry: true,
								},
							)

							return err
						}

						_, err := store.LeaseOutput(
							ctx, db.LeaseOutputParams{
								WalletID: walletID, OutPoint: funding[0],
								ID: db.LockID{1}, NoExpiry: true,
							},
						)

						return err
					},
				)
				waitTxGraphCall(t, ctx, store.DB(), leaseCall)
				waitingCtx, waitForAdmission := trackTxGraphAdmission(t, ctx)
				confirmation := startTxGraphCall(
					t, cancel, func() error {
						return store.CreateTx(
							waitingCtx, db.CreateTxParams{
								WalletID: walletID,
								Tx:       spend,
								Received: time.Unix(1, 0),
								Status:   db.TxStatusPublished, Block: &block,
							},
						)
					},
				)

				waitForAdmission()
				require.NoError(t, barrier.Rollback())
				require.NoError(t, <-leaseCall)
				require.NoError(t, <-confirmation)
				require.NoError(t, store.DisconnectBlock(
					ctx, walletID, block, nil,
					map[uint32]*chainhash.Hash{block.Height: nil},
				))
				require.NoError(
					t, store.DeleteTx(
						ctx, db.DeleteTxParams{
							WalletID: walletID, Txid: spend.TxHash(),
						},
					),
				)

				// Assert: Both routes leave available funding without the
				// lease that confirmation already removed.
				require.True(
					t, walletUtxoExists(t, store, walletID, funding[0]),
				)
				require.Empty(t, leasedByID(t, store, walletID))
			},
		)
	}
}

// pgPlanNode holds table-scan metrics extracted from a PostgreSQL JSON plan.
type pgPlanNode struct {
	relation     string
	index        string
	rowsFiltered int64
	loops        int64
}

// acquireLeasePlanConn holds one dedicated pool connection for the test,
// optionally enables force_generic_plan, and prepares
// DeleteUtxoLeasesSpentByConfirmedTx under a session-local statement name.
func acquireLeasePlanConn(t *testing.T, store *pgTestStore,
	forceGeneric bool) *pgxpool.Conn {

	t.Helper()

	conn, err := store.Pool().Acquire(t.Context())
	require.NoError(t, err)
	t.Cleanup(conn.Release)

	if forceGeneric {
		_, err = conn.Exec(
			t.Context(), "SET plan_cache_mode = force_generic_plan",
		)
		require.NoError(t, err)
	}

	stmt := "PREPARE del_spent(bigint, bytea) AS\n" +
		sqlc.DeleteUtxoLeasesSpentByConfirmedTx
	_, err = conn.Exec(t.Context(), stmt, pgx.QueryExecModeSimpleProtocol)
	require.NoError(t, err)

	return conn
}

// execLeasePlanStmt runs EXECUTE del_spent on conn.
func execLeasePlanStmt(t *testing.T, conn *pgxpool.Conn, walletID uint32,
	txHash chainhash.Hash) {

	t.Helper()

	stmt := fmt.Sprintf(
		"EXECUTE del_spent(%d, decode('%x', 'hex'))", walletID, txHash[:],
	)
	_, err := conn.Exec(t.Context(), stmt, pgx.QueryExecModeSimpleProtocol)
	require.NoError(t, err)
}

// requireGenericPlanUsed asserts that del_spent on conn has executed using a
// cached generic plan at least once.
func requireGenericPlanUsed(t *testing.T, conn *pgxpool.Conn) {
	t.Helper()

	var genericPlans int64

	const query = "SELECT generic_plans FROM pg_prepared_statements " +
		"WHERE name = 'del_spent'"
	require.NoError(t, conn.QueryRow(t.Context(), query).Scan(&genericPlans))
	require.GreaterOrEqual(t, genericPlans, int64(1))
}

// explainLeasePlan runs EXPLAIN (ANALYZE, FORMAT JSON) EXECUTE del_spent on
// conn and returns every table-scan node in the plan tree.
func explainLeasePlan(t *testing.T, conn *pgxpool.Conn, walletID uint32,
	txHash chainhash.Hash) []pgPlanNode {

	t.Helper()

	stmt := fmt.Sprintf(
		"EXPLAIN (ANALYZE, FORMAT JSON) "+
			"EXECUTE del_spent(%d, decode('%x', 'hex'))",
		walletID, txHash[:],
	)

	var (
		rawJSON []byte
		entries []map[string]any
		nodes   []pgPlanNode
		walk    func(map[string]any)
	)

	err := conn.QueryRow(
		t.Context(), stmt, pgx.QueryExecModeSimpleProtocol,
	).Scan(&rawJSON)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(rawJSON, &entries))
	require.Len(t, entries, 1)

	root, ok := entries[0]["Plan"].(map[string]any)
	require.True(t, ok)

	walk = func(raw map[string]any) {
		// Only table-scan nodes carry Relation Name, but every child must
		// still be visited so scans nested beneath joins, CTEs, or InitPlans
		// are checked.
		if rel, _ := raw["Relation Name"].(string); rel != "" {
			idx, _ := raw["Index Name"].(string)
			filtered, _ := raw["Rows Removed by Filter"].(float64)
			loops, _ := raw["Actual Loops"].(float64)
			nodes = append(
				nodes, pgPlanNode{rel, idx, int64(filtered), int64(loops)},
			)
		}

		children, _ := raw["Plans"].([]any)
		for _, child := range children {
			if childMap, ok := child.(map[string]any); ok {
				walk(childMap)
			}
		}
	}
	walk(root)

	return nodes
}

// insertConfirmedSpendPair inserts one confirmed 1-input funding/spending pair
// in block for walletID and returns the confirmed spender hash.
func insertConfirmedSpendPair(t *testing.T, store *pgTestStore,
	walletID uint32, block db.Block, pkScript []byte,
	idx int) chainhash.Hash {

	t.Helper()

	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 10_000, PkScript: pkScript}},
	)
	fundParams := db.CreateTxParams{
		WalletID: walletID, Tx: funding, Block: &block,
		Received: time.Unix(int64(1710007000+idx*2), 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	}
	require.NoError(t, store.CreateTx(t.Context(), fundParams))

	spend := newRegularTx(
		[]wire.OutPoint{{Hash: funding.TxHash()}},
		[]*wire.TxOut{{Value: 9_000, PkScript: []byte{0x51}}},
	)
	spendParams := db.CreateTxParams{
		WalletID: walletID, Tx: spend, Block: &block,
		Received: time.Unix(int64(1710007001+idx*2), 0),
		Status:   db.TxStatusPublished,
	}
	require.NoError(t, store.CreateTx(t.Context(), spendParams))

	return spend.TxHash()
}

// TestDeleteSpentLeasesColdPlanUsesSpenderIndexPostgres verifies that caching
// DeleteUtxoLeasesSpentByConfirmedTx on an empty unanalyzed schema uses
// uidx_transactions_hash with zero filtered rows for every transactions scan
// under both force_generic_plan and default plan_cache_mode = auto switchover.
func TestDeleteSpentLeasesColdPlanUsesSpenderIndexPostgres(t *testing.T) {
	t.Parallel()

	// Arrange: Disable autovacuum on the four history/lease tables so
	// background autoanalyze cannot invalidate the empty-table plan mid-test.
	store := NewTestStore(t)
	scope := db.KeyScopeBIP0084
	wID := newWallet(t, store, "wallet-lease-cold-plan-pg")
	createDerivedAccount(t, store, wID, scope, "default")
	addr := newDerivedAddress(t, store, wID, scope, "default", false)
	block := CreateBlockFixture(t, store.Queries(), wID, 1)

	for _, tbl := range []string{
		"transactions", "tx_inputs", "utxos", "utxo_leases",
	} {
		_, err := store.Pool().Exec(
			t.Context(), "ALTER TABLE "+tbl+" SET (autovacuum_enabled = false)",
		)
		require.NoError(t, err)
	}

	// Cache the forced-generic plan on the empty schema before loading history,
	// and prepare an auto-mode session to switch over during growth.
	forced := acquireLeasePlanConn(t, store, true)
	execLeasePlanStmt(t, forced, wID, chainhash.Hash{})
	requireGenericPlanUsed(t, forced)

	auto := acquireLeasePlanConn(t, store, false)

	var lastSpender chainhash.Hash

	for idx := range 20 {
		lastSpender = insertConfirmedSpendPair(
			t, store, wID, block, addr.ScriptPubKey, idx,
		)
		execLeasePlanStmt(t, auto, wID, lastSpender)
	}

	requireGenericPlanUsed(t, auto)

	// Act: Explain both cached generic plans for the final confirmed spender.
	forcedNodes := explainLeasePlan(t, forced, wID, lastSpender)
	autoNodes := explainLeasePlan(t, auto, wID, lastSpender)

	// Assert: Both cached plans scan transactions at least twice (spender and
	// parent) and every scan uses uidx_transactions_hash with zero filtering.
	for _, nodes := range [][]pgPlanNode{forcedNodes, autoNodes} {
		txScans := 0
		for _, node := range nodes {
			if node.relation != "transactions" {
				continue
			}

			txScans++

			require.Equal(t, "uidx_transactions_hash", node.index)
			require.Zero(t, node.rowsFiltered)
		}

		require.GreaterOrEqual(t, txScans, 2)
	}
}

// TestDeleteSpentLeasesAnalyzedPlanMaterializesSpentUtxosPostgres verifies that
// after ANALYZE runs with utxo_leases empty and unrelated leases are later
// added without re-analyzing, the cached generic plan materializes spent_utxos
// once rather than re-executing inner joins once per lease row.
func TestDeleteSpentLeasesAnalyzedPlanMaterializesSpentUtxosPostgres(
	t *testing.T) {

	t.Parallel()

	// Arrange: Populate history and unspent UTXOs with utxo_leases empty, run
	// ANALYZE, warm the auto-mode generic plan, then lease unrelated UTXOs.
	store := NewTestStore(t)
	scope := db.KeyScopeBIP0084
	wID, extraOutPoints := newLeaseSetFixture(
		t, store, "wallet-lease-analyzed-plan-pg", 5,
	)
	addr := newDerivedAddress(t, store, wID, scope, "default", false)
	block := CreateBlockFixture(t, store.Queries(), wID, 1)

	var lastSpender chainhash.Hash

	for idx := range 20 {
		lastSpender = insertConfirmedSpendPair(
			t, store, wID, block, addr.ScriptPubKey, idx,
		)
	}

	_, err := store.Pool().Exec(t.Context(), "ANALYZE")
	require.NoError(t, err)

	conn := acquireLeasePlanConn(t, store, false)
	for range 6 {
		execLeasePlanStmt(t, conn, wID, lastSpender)
	}

	requireGenericPlanUsed(t, conn)

	// Insert unrelated leases without re-analyzing so the outer utxo_leases
	// scan drives multiple rows under the cached empty-lease generic plan.
	for idx, outPoint := range extraOutPoints {
		leaseParams := db.LeaseOutputParams{
			WalletID: wID, ID: db.LockID{byte(idx + 1)},
			OutPoint: outPoint, NoExpiry: true,
		}
		_, err = store.LeaseOutput(t.Context(), leaseParams)
		require.NoError(t, err)
	}

	// Act: Explain the cached generic plan for a 1-input confirmed spender.
	nodes := explainLeasePlan(t, conn, wID, lastSpender)

	// Assert: Every scan of transactions, tx_inputs, and utxos executes at
	// most once instead of once per outer lease row.
	scans := map[string]int{"transactions": 0, "tx_inputs": 0, "utxos": 0}
	for _, node := range nodes {
		if _, ok := scans[node.relation]; !ok {
			continue
		}

		scans[node.relation]++

		require.LessOrEqual(t, node.loops, int64(1))
	}

	for rel, count := range scans {
		require.GreaterOrEqual(t, count, 1, rel)
	}
}

// TestUtxoViewRetainsOverlappingCommits checks that the later write retains
// the wallet credit committed by the earlier in-flight write.
func TestUtxoViewRetainsOverlappingCommits(t *testing.T) {
	t.Parallel()

	// Arrange: Use the existing child-credit barrier. The second write
	// creates a separate credit without spending the first writer's output.
	store, first, second := newTxGraphConflict(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)

	credit := first.Tx.TxIn[1].PreviousOutPoint
	barrier := lockTxGraphCreditAddress(
		t, ctx, store.DB(), first.WalletID, credit,
	)
	second.Tx = newRegularTx([]wire.OutPoint{randomOutPoint()}, first.Tx.TxOut)
	second.Block = nil
	second.Credits = first.Credits

	// Act: Place the first writer at its credit insertion before starting
	// the second writer for the same wallet. Release the first and join both.
	firstCall := startTxGraphCall(t, cancel, func() error {
		return store.CreateTx(ctx, first)
	})
	waitTxGraphCall(t, ctx, store.DB(), firstCall)
	waitingCtx, waitForAdmission := trackTxGraphAdmission(t, ctx)
	secondCall := startTxGraphCall(t, cancel, func() error {
		return store.CreateTx(waitingCtx, second)
	})

	waitForAdmission()
	require.NoError(t, barrier.Rollback())
	require.NoError(t, <-firstCall)
	require.NoError(t, <-secondCall)

	// Assert: Both outputs remain visible from the final committed view.
	for _, params := range []db.CreateTxParams{first, second} {
		_, err := store.GetUtxo(ctx, db.GetUtxoQuery{
			WalletID: params.WalletID,
			OutPoint: wire.OutPoint{Hash: params.Tx.TxHash()},
		})
		require.NoError(t, err)
	}
}
