package wallet

//nolint:staticcheck // Required by the temporary kvdb compatibility path.
import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/btcutil/v2/gcs/builder"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	walletmock "github.com/btcsuite/btcwallet/wallet/internal/bwtest/mock"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/kvdb"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// testScanRecoveryWindow is a small non-zero look-ahead used by the scan tests
// that need a recovery horizon beyond the addresses already on record.
const testScanRecoveryWindow = 20

// newTestSyncer composes the existing publisher with real Wallet notification
// behavior. An unsubscribed Wallet needs no Store reads, so persistence tests
// retain their existing mock expectations without mocking delivery internals.
func newTestSyncer(cfg Config, addrStore waddrmgr.AddrStore,
	txStore wtxmgr.TxStore, publisher txRebroadcaster, store db.Store,
	walletID uint32) *syncer {

	// Keep the existing mock publisher and use a real, empty registry for
	// observations outside these persistence tests' subscription contract.
	manager := struct {
		txRebroadcaster
		txNotifier
	}{
		txRebroadcaster: publisher,
		txNotifier:      &Wallet{},
	}

	return newSyncer(
		cfg, addrStore, txStore, manager, store, walletID,
	)
}

// mockEventSub holds a testify mock EventSubscription alongside its writable
// test channels so tests can configure expectations and inject events cleanly.
type mockEventSub struct {
	sub         *bwmock.EventSubscription
	blockEvents chan chain.Event
	mempoolTxns chan *wtxmgr.TxRecord
	done        chan struct{}
}

// newMockEventSub creates a testify mock EventSubscription backed by buffered
// block/mempool channels and a done channel. When client is non-nil,
// WatchAddrs and WatchOutputs delegate to client.WatchAddrsFromTip and
// client.NotifySpent.
func newMockEventSub(client *bwmock.Chain) mockEventSub {
	blockEvents := make(chan chain.Event, 16)
	mempoolTxns := make(chan *wtxmgr.TxRecord, 16)
	done := make(chan struct{})

	sub := &bwmock.EventSubscription{}
	sub.On("BlockEvents").Return((<-chan chain.Event)(blockEvents)).Maybe()
	sub.On("MempoolTxns").Return((<-chan *wtxmgr.TxRecord)(mempoolTxns)).
		Maybe()
	sub.On("Done").Return((<-chan struct{})(done)).Maybe()
	sub.On("Err").Return(nil).Maybe()
	sub.On("Cancel").Return().Maybe()

	if client != nil {
		sub.On("WatchAddrs", mock.Anything, mock.Anything).Return(
			func(ctx context.Context,
				addrs []address.Address) error {

				return client.WatchAddrsFromTip(ctx, addrs)
			},
		).Maybe()
		sub.On("WatchOutputs", mock.Anything, mock.Anything).Return(
			func(_ context.Context,
				outputs []chain.WatchedOutput) error {

				points := make([]*wire.OutPoint, len(outputs))
				for i := range outputs {
					points[i] = &outputs[i].OutPoint
				}

				return client.NotifySpent(points)
			},
		).Maybe()
	}

	return mockEventSub{
		sub:         sub,
		blockEvents: blockEvents,
		mempoolTxns: mempoolTxns,
		done:        done,
	}
}

// attachTestSubscription binds a mock EventSubscription to s for unit tests
// that drive live event handling or watch refreshes directly without running
// advanceChainSync through openSubscription.
func attachTestSubscription(t *testing.T, s *syncer,
	client *bwmock.Chain) mockEventSub {

	t.Helper()

	ev := newMockEventSub(client)

	var iface chain.EventSubscription = ev.sub
	s.sub.Store(&iface)

	return ev
}

// expectDisconnectHeaders arranges one native batch with explicit parent
// links. Its first header must descend from the lower Wallet block.
func expectDisconnectHeaders(source *bwmock.Chain, low int64,
	parent chainhash.Hash, hashes ...chainhash.Hash) {

	headers := make([]*wire.BlockHeader, len(hashes))
	for i, hash := range hashes {
		headers[i] = &wire.BlockHeader{PrevBlock: parent}
		parent = hash
	}

	source.On("GetBlockHashes", low, low+int64(len(hashes))-1).
		Return(hashes, nil).Once()
	source.On("GetBlockHeaders", hashes).Return(headers, nil).Once()
}

// TestSyncerRollbackRejectsStaleBatch rejects old-branch facts fetched before
// the historical sync commit path applies a Wallet-scoped disconnect.
func TestSyncerRollbackRejectsStaleBatch(t *testing.T) {
	t.Parallel()

	// Arrange: An already fetched batch has an ordered disconnect ahead of
	// its commit. The same worker must rewind before rejecting those facts.
	store := &walletmock.Store{}
	backend := &bwmock.Chain{}
	backend.On("IsCurrent").Return(true).Once()
	s := newTestSyncer(Config{Chain: backend}, nil, nil, nil, store, 7)
	fixture := newStoreScanBatchFixture(t)
	state := NewRecoveryState(0, &chainParams, nil)
	fork := db.Block{}
	disconnected := db.Block{Height: 100}

	ev := attachTestSubscription(t, s, backend)
	ev.blockEvents <- chain.Event{
		Type: chain.EventBlockDisconnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Height: 100},
		},
	}

	store.On("GetWallet", mock.Anything, s.cfg.Name).
		Return(&db.WalletInfo{SyncedTo: &fork}, nil).Once()
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID: 7, StartHeight: 0, EndHeight: 0,
	}).Return([]db.Block{fork}, nil).Once()
	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID: 7, StartHeight: 1, EndHeight: math.MaxInt32,
	}).Return([]db.TxInfo(nil), nil).Once()
	backend.On("GetBestBlock").Return(&fork.Hash, int32(0), nil).Twice()
	backend.On("GetBlockHash", int64(0)).Return(&fork.Hash, nil).Once()
	store.On(
		"DisconnectBlock", mock.Anything, uint32(7), disconnected,
		&fork, map[uint32]*chainhash.Hash{100: nil},
	).Return(nil).Once()

	// The rewind re-registers the persisted watch set on the open
	// subscription, since outputs spent by rewound txns are watch
	// candidates again.
	store.On("LoadWatchSet", mock.Anything, uint32(7)).
		Return(db.WatchSet{}, nil).Once()
	backend.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Once()
	t.Cleanup(func() {
		store.AssertExpectations(t)
		backend.AssertExpectations(t)
	})

	// Act: Attempt persistence on the actual worker commit boundary.
	err := s.putSyncBatch(
		t.Context(), state, []scanResult{fixture.result},
	)

	// Assert: No ApplyScanBatch call is permitted. Old credit and checkpoint
	// facts cannot be reapplied after the worker's own successful rewind.
	require.ErrorIs(t, err, ErrStateChanged)
}

// TestSyncerRollbackRetainedPayment keeps an unmatched live observation from
// skipping the historical scan that discovers a recovery-window payment.
func TestSyncerRollbackRetainedPayment(t *testing.T) {
	t.Parallel()

	// Arrange: The existing real Store fixture has a recovery account whose
	// first address has not been registered for live notifications. Its next
	// block pays that address, so an empty live match set cannot prove absence.
	client := createTestChain(t)
	w := createSQLiteWallet(t, client)
	cfg := w.cfg
	cfg.RecoveryWindow = 1
	cfg.SyncMethod = SyncMethodFullBlocks
	s := newTestSyncer(cfg, nil, nil, w, w.store, w.id)
	s.state.Store(uint32(syncStateSyncing))

	state, err := s.loadFullScanState(t.Context())
	require.NoError(t, err)

	name := "funding"
	info, err := s.store.GetAccount(t.Context(), db.GetAccountQuery{
		WalletID:    w.id,
		Scope:       db.KeyScope(waddrmgr.KeyScopeBIP0084),
		Name:        &name,
		SkipBalance: true,
	})
	require.NoError(t, err)
	require.NotNil(t, info.AccountID)
	deriver, err := state.recoveryDeriver(waddrmgr.BranchScope{
		Scope:   waddrmgr.KeyScopeBIP0084,
		Account: *info.AccountID,
		Branch:  waddrmgr.ExternalBranch,
	})
	require.NoError(t, err)
	addr, _, err := deriver.DeriveAddr(0, waddrmgr.ExternalBranch, 0)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	payment := wire.NewMsgTx(2)
	payment.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Hash: chainhash.Hash{6},
	}, nil, nil))
	payment.AddTxOut(wire.NewTxOut(1000, script))

	first := &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Height: 1, Hash: chainhash.Hash{1}},
		Time:  time.Unix(1, 0),
	}
	second := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: first.Hash,
		Timestamp: time.Unix(2, 0),
	})
	require.NoError(t, second.AddTransaction(payment))

	hash := second.BlockHash()
	ev := attachTestSubscription(t, s, client)

	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").Return(&hash, int32(2), nil).Once()
	client.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{hash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{hash}).
		Return([]*wire.MsgBlock{second}, nil).Once()

	// Act: Commit the fetched first block while the next filtered block is
	// retained by rollback polling. Replay must leave that next height for
	// historical recovery, even though the live event contains no matches.
	ev.blockEvents <- chain.Event{
		Type: chain.EventBlockConnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Height: 2, Hash: hash},
			Time:  second.Header.Timestamp,
		},
	}

	err = s.putSyncBatch(t.Context(), state, []scanResult{
		{
			meta:               first,
			BlockProcessResult: &BlockProcessResult{},
		},
	})
	require.NoError(t, err)

	tip, err := s.syncedTo(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 1, tip.Height)

	finished, err := s.advanceChainSync(t.Context())

	// Assert: The ordinary next sync step fetches block two, discovers the
	// unwatched payment and persists its confirmation and credit through normal
	// catch-up. The wallet must not require an explicit rescan to find it.
	require.NoError(t, err)
	require.False(t, finished)

	tx, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: w.id,
		Txid:     payment.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, tx.Block)
	require.Equal(t, hash, tx.Block.Hash)

	balance, err := s.store.Balance(t.Context(), db.BalanceParams{
		WalletID: w.id,
	})
	require.NoError(t, err)
	require.EqualValues(t, 1000, balance.Total)
}

// TestSyncerRollbackRetainedRequestFailure preserves both historical and live
// failures while keeping the retained event after the historical attempt.
func TestSyncerRollbackRetainedRequestFailure(t *testing.T) {
	t.Parallel()

	// Arrange: Buffer a matched event on the synced tip behind fetched
	// history. Distinct errors expose either lost cause; strict calls keep
	// the live write after the failed historical attempt without advancing
	// its checkpoint.
	eventFailure := errors.New("retained event failed")
	payment := reorgRecord(t, 7)
	store := &walletmock.Store{}
	publisher := &mockTxPublisher{}
	s := newTestSyncer(Config{}, nil, nil, publisher, store, 7)
	ev := attachTestSubscription(t, s, &bwmock.Chain{})
	state := NewRecoveryState(0, &chainParams, nil)
	batchCall := store.On("ApplyScanBatch", mock.Anything,
		mock.Anything).Return(errDBMock).Once()
	tipRead := store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{
			SyncedTo: &db.Block{Height: 1},
		}, nil,
	).Once().NotBefore(batchCall)
	store.On(
		"ApplyTxBatch", mock.Anything, mock.Anything,
	).Return(eventFailure).Once().NotBefore(tipRead)
	t.Cleanup(func() {
		store.AssertExpectations(t)
		publisher.AssertExpectations(t)
	})

	ev.blockEvents <- chain.Event{
		Type: chain.EventBlockConnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Height: 1},
		},
		RelevantTxs: []*wtxmgr.TxRecord{payment},
	}

	// Act: The pre-commit check retains the queued event. Its deferred
	// handler must still run after the historical Store call fails.
	err := s.putSyncBatch(t.Context(), state, []scanResult{
		{
			meta: &wtxmgr.BlockMeta{
				Block: wtxmgr.Block{Height: 1},
			},
		},
	})

	// Assert: The result keeps both errors, and fixture verification checks
	// that the retained event ran exactly once after the failed batch.
	require.ErrorIs(t, err, errDBMock)
	require.ErrorIs(t, err, eventFailure)
}

// TestSyncerInitialization verifies that a new syncer is created with the
// correct default state.
func TestSyncerInitialization(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize mock dependencies for the syncer.
	mockAddrStore := &bwmock.AddrStore{}
	mockTxStore := &bwmock.TxStore{}
	mockPublisher := &mockTxPublisher{}

	// Act: Create a new syncer instance with a recovery window of 1.
	s := newTestSyncer(
		Config{RecoveryWindow: 1}, mockAddrStore, mockTxStore,
		mockPublisher,
		&walletmock.Store{}, 0,
	)

	// Assert: Verify that the syncer is correctly initialized in the
	// backend syncing state.
	require.NotNil(t, s)
	require.Equal(t, syncStateBackendSyncing, s.syncState())
}

// TestSyncerRequestScan verifies that scan requests are correctly accepted
// by the syncer's buffered channel.
func TestSyncerRequestScan(t *testing.T) {
	t.Parallel()

	// Arrange: Create a syncer and a rewind scan request.
	mockAddrStore := &bwmock.AddrStore{}
	mockTxStore := &bwmock.TxStore{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{}, mockAddrStore, mockTxStore, mockPublisher,
		&walletmock.Store{}, 0,
	)

	req := &scanReq{
		typ: scanTypeRewind,
		startBlock: waddrmgr.BlockStamp{
			Height: 100,
		},
	}

	// Act: Submit the rewind request to the syncer.
	err := s.requestScan(t.Context(), req)

	// Assert: Ensure the request is accepted without error and is
	// correctly placed in the scan request channel.
	require.NoError(t, err)

	select {
	case received := <-s.scanReqChan:
		require.Equal(t, req, received)
	default:
		require.Fail(t, "request not received")
	}
}

// TestSyncerRequestScanBlocked verifies that requestScan unblocks with
// context.Canceled when the context cancels while blocked on a full channel.
func TestSyncerRequestScanBlocked(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Initialize a syncer, fill its scan request buffer,
		// and start requestScan with a live context so it enters the
		// blocked select.
		s := newTestSyncer(
			Config{}, nil, nil, nil, &walletmock.Store{}, 0,
		)
		s.scanReqChan <- &scanReq{}

		ctx, cancel := context.WithCancel(t.Context())

		resultChan := make(chan error, 1)
		go func() {
			resultChan <- s.requestScan(ctx, &scanReq{})
		}()

		synctest.Wait()

		// Act: Cancel the context only after requestScan is durably
		// blocked on the full scanReqChan.
		cancel()

		err := <-resultChan

		// Assert: Verify requestScan returns context.Canceled and
		// leaves the originally buffered request intact.
		require.ErrorIs(t, err, context.Canceled)
		require.Len(t, s.scanReqChan, 1)
	})
}

// TestSyncerRequestScanCanceledWithOpenBuffer verifies that an already-canceled
// context is rejected even when scanReqChan has free buffer capacity.
func TestSyncerRequestScanCanceledWithOpenBuffer(t *testing.T) {
	t.Parallel()

	// Arrange: Create a syncer with an empty scanReqChan and cancel ctx up
	// front.
	s := newTestSyncer(Config{}, nil, nil, nil, &walletmock.Store{}, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Attempt to enqueue a rewind scan with the canceled context.
	err := s.requestScan(ctx, &scanReq{typ: scanTypeRewind})

	// Assert: requestScan returns context.Canceled without enqueuing work.
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, s.scanReqChan)
}

// TestSyncerRun verifies the run implementation.
func TestSyncerRun(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and mock its chain and address store.
	mockChain := &bwmock.Chain{}
	mockAddrStore := &bwmock.AddrStore{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{Chain: mockChain}, mockAddrStore, nil, mockPublisher,
		&walletmock.Store{}, 0,
	)

	// context cancellation.
	mockAddrStore.On("Birthday").Return(time.Now()).Maybe()
	mockChain.On("IsCurrent").Return(false).Maybe()
	mockAddrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{}).Maybe()
	mockChain.On("NotifyBlocks").Return(nil).Maybe()

	// Act: Execute the syncer's run loop with a context that is canceled
	// immediately to stop the loop.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Assert: The run loop should exit without error.
	err := s.run(ctx)
	require.NoError(t, err)
}

// TestSyncerRollbackDuringBackendSync keeps rollback admission live before
// watch registration without skipping an unmatched payment's historical scan.
func TestSyncerRollbackDuringBackendSync(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Derive an address in the existing real Store fixture, but
		// leave its live watch unregistered. A filtered observation for its
		// next block therefore has no matches even though that block pays it.
		s, mgr, dbConn := newStoreScanSyncer(t)
		s.cfg.SyncMethod = SyncMethodFullBlocks
		s.cfg.RecoveryWindow = 1
		scoped, err := mgr.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
		require.NoError(t, err)

		var payTo address.Address

		err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
			addrs, err := scoped.NextExternalAddresses(
				tx.ReadWriteBucket(waddrmgrNamespaceKey), 0, 1,
			)
			if err != nil {
				return err
			}

			payTo = addrs[0].Address()

			return nil
		})
		require.NoError(t, err)
		script, err := txscript.PayToAddrScript(payTo)
		require.NoError(t, err)

		payment := wire.NewMsgTx(2)
		payment.AddTxIn(wire.NewTxIn(&wire.OutPoint{
			Hash: chainhash.Hash{6},
		}, nil, nil))
		payment.AddTxOut(wire.NewTxOut(1000, script))

		before, err := s.store.GetWallet(t.Context(), s.cfg.Name)
		require.NoError(t, err)
		require.NotNil(t, before.SyncedTo)
		block := wire.NewMsgBlock(&wire.BlockHeader{
			PrevBlock: before.SyncedTo.Hash,
			Timestamp: time.Unix(1, 0),
		})
		require.NoError(t, block.AddTransaction(payment))
		hash := block.BlockHash()
		client, ok := s.cfg.Chain.(*bwmock.Chain)
		require.True(t, ok)
		client.On("IsCurrent").Unset()
		client.On("IsCurrent").Return(false).Once()
		client.On("IsCurrent").Return(true).Once()
		client.On("GetBestBlock").Unset()
		client.On("GetBestBlock").Return(&hash, int32(1), nil).Once()
		client.On("GetBlockHashes", int64(1), int64(1)).
			Return([]chainhash.Hash{hash}, nil).Once()
		client.On("GetBlocks", []chainhash.Hash{hash}).
			Return([]*wire.MsgBlock{block}, nil).Once()

		initialized := make(chan error, 1)
		workerDone := make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		// Join before the fixture closes Store, including assertion failures
		// while the backend has not reached its tip.
		defer func() {
			cancel()
			<-workerDone
		}()

		// Act: Wait for backend readiness without opening a live
		// subscription, then advance through historical catch-up.
		go func() {
			defer close(workerDone)

			initialized <- s.initChainSync(ctx)
		}()

		synctest.Wait()

		current, err := s.store.GetWallet(t.Context(), s.cfg.Name)
		require.NoError(t, err)
		require.Equal(t, before.SyncedTo, current.SyncedTo)
		require.NoError(t, <-initialized)
		require.Nil(t, s.sub.Load())
		finished, err := s.advanceChainSync(t.Context())

		// Assert: Startup did not checkpoint past an incomplete watch set.
		// The required height-one fetch then recovers and confirms the payment
		// through the normal historical scanner rather than losing it forever.
		require.NoError(t, err)
		require.False(t, finished)
		current, err = s.store.GetWallet(t.Context(), s.cfg.Name)
		require.NoError(t, err)
		require.Equal(t, hash, current.SyncedTo.Hash)
		tx, err := s.store.GetTx(t.Context(), db.GetTxQuery{
			WalletID: s.walletID,
			Txid:     payment.TxHash(),
		})
		require.NoError(t, err)
		require.NotNil(t, tx.Block)
		require.Equal(t, hash, tx.Block.Hash)
	})
}

// TestWaitUntilBackendSynced verifies polling logic.
func TestWaitUntilBackendSynced(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and mock its chain to simulate a
	// delayed synchronization.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	// Simulate the backend not being current on the first check, but
	// becoming current on the second check.
	mockChain.On("IsCurrent").Return(false).Once()
	mockChain.On("IsCurrent").Return(true).Once()

	// Act & Assert: Call waitUntilBackendSynced and verify it waits for
	// the backend to sync before returning successfully.
	err := s.waitUntilBackendSynced(t.Context())
	require.NoError(t, err)
	mockChain.AssertExpectations(t)
}

// TestCheckRollbackNoReorg verifies checkRollback when tips match.
func TestCheckRollbackNoReorg(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and mock chain.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, 0,
	)

	tip := waddrmgr.BlockStamp{Height: 100, Hash: chainhash.Hash{0x01}}
	expectSyncedTip(store, tip)

	// The local and remote hashes agree across the scanned batch, so the
	// tip is on the main chain and no rollback is triggered.
	expectMatchingRollbackBatch(store, mockChain)

	// Act: Compare the stored tip with the current backend branch.
	err := s.checkRollback(t.Context())

	// Assert: Matching hashes need no rollback or worker restart.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// syncReadDBMock delegates wallet storage to a real database while its View
// expectations control which snapshots the startup sync check reads.
type syncReadDBMock struct {
	walletdb.DB
	mock.Mock
}

var _ walletdb.DB = (*syncReadDBMock)(nil)

// View allows a partial block range to be replayed before returning.
func (m *syncReadDBMock) View(read func(walletdb.ReadTx) error,
	reset func()) error {

	args := m.Called(read, reset)

	return args.Error(0)
}

// TestSyncerReadRetryPreservesConfirmation checks that a discarded partial
// hash range cannot cause initial sync to detach a confirmed transaction.
func TestSyncerReadRetryPreservesConfirmation(t *testing.T) {
	t.Parallel()

	// Arrange two snapshots. Only the second contains the mined payment.
	_, _, prefix := newStoreScanSyncer(t)
	s, mgr, conn := newStoreScanSyncer(t)
	genesis := mgr.SyncedTo()
	block := reorgBlock(1)
	record := reorgRecord(t, 1)
	tip := waddrmgr.BlockStamp{
		Height:    block.Height,
		Hash:      block.Hash,
		Timestamp: block.Time,
	}
	err := walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		err := mgr.SetSyncedTo(ns, &tip)
		if err != nil {
			return err
		}

		return s.txStore.InsertTx(
			tx.ReadWriteBucket(wtxmgrNamespaceKey), record, &block,
		)
	})
	require.NoError(t, err)

	reader := &syncReadDBMock{DB: conn}
	t.Cleanup(func() { reader.AssertExpectations(t) })

	// Replay only the second View, where the range stops after genesis.
	for _, discarded := range []walletdb.DB{nil, prefix} {
		run := func(args mock.Arguments) {
			read, ok := args.Get(0).(func(walletdb.ReadTx) error)
			require.True(t, ok)
			reset, ok := args.Get(1).(func())
			require.True(t, ok)

			if discarded != nil {
				err := discarded.View(read, reset)
				require.ErrorIs(t, err, db.ErrBlockNotFound)
			}

			require.NoError(t, conn.View(read, reset))
		}
		reader.On("View", mock.Anything, mock.Anything).
			Run(run).Return(nil).Once()
	}

	// Both remote hashes match the records in the winning snapshot.
	client := &bwmock.Chain{}
	client.Test(t)
	t.Cleanup(func() { client.AssertExpectations(t) })
	client.On("GetBestBlock").Return(&tip.Hash, tip.Height, nil).Once()
	client.On("GetBlockHashes", int64(0), int64(1)).
		Return([]chainhash.Hash{genesis.Hash, tip.Hash}, nil).Once()

	realStore := s.store
	s.store = kvdb.NewStore(reader, s.txStore, mgr)
	s.cfg.Chain = client

	// Act through the rollback check run at the start of sync.
	err = s.checkRollback(t.Context())

	// Assert the transaction retains its mined block and the tip stays put.
	require.NoError(t, err)
	info, err := realStore.GetTx(
		t.Context(), db.GetTxQuery{Txid: record.Hash},
	)
	require.NoError(t, err)
	require.NotNil(t, info.Block)
	require.Equal(t, tip.Hash, info.Block.Hash)
	require.Equal(t, tip, mgr.SyncedTo())
}

// TestCheckRollbackMissingHistoricalBlock verifies that a Store-backed wallet
// accepts its persisted tip when its historical block range is unavailable.
func TestCheckRollbackMissingHistoricalBlock(t *testing.T) {
	t.Parallel()

	// Arrange: The Store has a valid synced tip but cannot provide the oldest
	// block requested by the rollback scan.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(Config{Chain: mockChain}, nil, nil, nil, store, 0)

	tip := waddrmgr.BlockStamp{Height: 100, Hash: chainhash.Hash{0x01}}
	store.On("GetWallet", mock.Anything, s.cfg.Name).Return(
		&db.WalletInfo{SyncedTo: &db.Block{Hash: tip.Hash, Height: 100}}, nil,
	).Once()
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 91,
		EndHeight:   100,
	}).Return(nil, db.ErrBlockNotFound).Once()

	// The individual tip is unavailable too; retain the existing remote
	// identity proof rather than treating the whole range as corrupt.
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 100,
		EndHeight:   100,
	}).Return(nil, db.ErrBlockNotFound).Once()
	mockChain.On("GetBlockHash", int64(100)).Return(&tip.Hash, nil).Once()

	// Act: Resolve the missing range and singleton against the persisted tip.
	err := s.checkRollback(t.Context())

	// Assert: The accepted remote identity keeps the current Wallet usable
	// without submitting any rollback for the missing historical range.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestResolveMissingHistoricalBlockTipMismatch verifies that a mismatched tip
// returns the original missing historical block error.
func TestResolveMissingHistoricalBlockTipMismatch(t *testing.T) {
	t.Parallel()

	// Arrange: The SQL store cannot provide a historical block and the remote
	// synced tip differs from the persisted tip.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(Config{Chain: mockChain}, nil, nil, nil, nil, 0)
	tip := waddrmgr.BlockStamp{Height: 100, Hash: chainhash.Hash{0x01}}
	remoteHash := chainhash.Hash{0x02}
	listErr := db.ErrBlockNotFound

	mockChain.On("GetBlockHash", int64(tip.Height)).Return(
		&remoteHash, nil,
	).Once()

	// Act: Resolve the missing historical block against the mismatched tip.
	err := s.resolveMissingHistoricalBlock(listErr, tip)

	// Assert: The list error is returned without replacement.
	require.Same(t, listErr, err)
	require.ErrorIs(t, err, db.ErrBlockNotFound)
	mockChain.AssertExpectations(t)
}

// TestResolveMissingHistoricalBlockChainLookupError verifies that a chain
// lookup failure is wrapped while resolving a missing historical block.
func TestResolveMissingHistoricalBlockChainLookupError(t *testing.T) {
	t.Parallel()

	// Arrange: The SQL store cannot provide a historical block and the chain
	// backend cannot load the persisted synced tip.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(Config{Chain: mockChain}, nil, nil, nil, nil, 0)
	tip := waddrmgr.BlockStamp{Height: 100, Hash: chainhash.Hash{0x01}}
	mockChain.On("GetBlockHash", int64(tip.Height)).Return(
		nil, errDBFail,
	).Once()

	// Act: Resolve the missing historical block.
	err := s.resolveMissingHistoricalBlock(db.ErrBlockNotFound, tip)

	// Assert: The chain error has context and remains available to callers.
	require.ErrorContains(t, err, "get synced block hash")
	require.ErrorIs(t, err, errDBFail)
	mockChain.AssertExpectations(t)
}

// expectStartupDisconnect requires the captured Wallet tip and fork to reach
// the selective Store write. Heights beyond the returned hashes are absent.
func expectStartupDisconnect(store *walletmock.Store, id uint32, tip db.Block,
	fork db.Block, current []chainhash.Hash) {

	proof := make(map[uint32]*chainhash.Hash)
	for h := fork.Height + 1; h <= tip.Height; h++ {
		i := h - fork.Height - 1

		proof[h] = nil
		if uint64(i) < uint64(len(current)) {
			proof[h] = &current[i]
		}
	}

	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID: id, StartHeight: fork.Height + 1, EndHeight: math.MaxInt32,
	}).Return([]db.TxInfo(nil), nil).Once()
	store.On("DisconnectBlock", mock.Anything, id, tip, &fork, proof).
		Return(nil).Once()
}

// TestCheckRollbackDetected verifies checkRollback when reorg is detected.
func TestCheckRollbackDetected(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and mocks to simulate a
	// chain reorganization.
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, mockPublisher,
		store, 0,
	)

	tip := waddrmgr.BlockStamp{Height: 100, Hash: chainhash.Hash{0x01}}
	expectSyncedTip(store, tip)

	// Mock retrieval of synced block hashes from the store for blocks 91
	// to 100.
	localBlocks := make([]db.Block, 0, 10)
	for i := uint32(91); i <= 100; i++ {
		localBlocks = append(localBlocks, db.Block{
			Hash:   chainhash.Hash{byte(i)},
			Height: i,
		})
	}

	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 91,
		EndHeight:   100,
	}).Return(localBlocks, nil).Once()

	// Mock retrieval of remote block hashes where a fork occurs at
	// height 95.
	remoteHashes := make([]chainhash.Hash, 10)
	for i := range 10 {
		h := 91 + i
		if h > 95 {
			remoteHashes[i] = chainhash.Hash{0xff} // Mismatch
		} else {
			remoteHashes[i] = chainhash.Hash{byte(h)} // Match
		}
	}

	mockChain.On(
		"GetBlockHashes", int64(91), int64(100),
	).Return(remoteHashes, nil).Once()

	mockChain.On("GetBestBlock").
		Return(&remoteHashes[9], int32(100), nil).Twice()

	// Mock header retrieval for the detected fork point at height 95.
	forkHash := chainhash.Hash{byte(95)}
	header := &wire.BlockHeader{Timestamp: time.Now()}
	mockChain.On("GetBlockHeader", &forkHash).Return(header, nil).Once()

	// The Store gets only anchored hashes above the common ancestor.
	expectDisconnectHeaders(mockChain, 96, forkHash, remoteHashes[5:]...)
	expectStartupDisconnect(store, s.walletID,
		db.Block{Height: 100, Hash: tip.Hash}, db.Block{
			Height: 95, Hash: forkHash, Timestamp: header.Timestamp.UTC(),
		}, remoteHashes[5:])

	// Act: Compare the committed Store history against the diverging branch.
	err := s.checkRollback(t.Context())

	// Assert: Recovery synchronously commits the fork boundary through one
	// atomic Store rollback, using only the expected backend reads.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestCheckRollbackSparseFork verifies missing prefixes cannot skip a
// recorded common ancestor while descending through a sparse history.
func TestCheckRollbackSparseFork(t *testing.T) {
	t.Parallel()

	// Arrange: Each requested range lacks its prefix but retains its endpoint.
	// The current branch differs at heights 100 and 99, then matches 98;
	// continuing below the requested start would miss that recorded fork.
	client := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(Config{Chain: client}, nil, nil, nil, store, 0)
	tip := db.Block{Height: 100, Hash: chainhash.Hash{100}}
	forkHash := chainhash.Hash{98}

	store.On("GetWallet", mock.Anything, s.cfg.Name).
		Return(&db.WalletInfo{SyncedTo: &tip}, nil).Once()

	for _, height := range []uint32{100, 99, 98} {
		store.On("ListSyncedBlocks", mock.Anything,
			db.ListSyncedBlocksQuery{
				WalletID:    s.walletID,
				StartHeight: height - 9,
				EndHeight:   height,
			}).Return([]db.Block(nil), db.ErrBlockNotFound).Once()
		store.On("ListSyncedBlocks", mock.Anything,
			db.ListSyncedBlocksQuery{
				WalletID:    s.walletID,
				StartHeight: height,
				EndHeight:   height,
			}).Return([]db.Block{
			{
				Hash:   chainhash.Hash{byte(height)},
				Height: height,
			},
		}, nil).Once()
		client.On("GetBlockHashes", int64(height), int64(height)).
			Return([]chainhash.Hash{forkHash}, nil).Once()
	}

	client.On("GetBestBlock").Return(&forkHash, int32(100), nil).Times(4)
	client.On("GetBlockHeader", &forkHash).
		Return(&wire.BlockHeader{Timestamp: time.Unix(98, 0)}, nil).Once()
	current := []chainhash.Hash{forkHash, forkHash}
	expectDisconnectHeaders(client, 99, forkHash, current...)
	expectStartupDisconnect(store, s.walletID, tip, db.Block{
		Height: 98, Hash: forkHash, Timestamp: time.Unix(98, 0).UTC(),
	}, current)

	// Act: Recover against the diverging sparse history using Store reads.
	err := s.checkRollback(t.Context())

	// Assert: Recovery reaches the recorded ancestor and synchronously rewinds
	// once at its exclusive boundary, with remote reads aligned to each row.
	require.NoError(t, err)
	store.AssertExpectations(t)
	client.AssertExpectations(t)
}

// TestCheckRollbackShorterTip verifies recovery resumes below an entire local
// batch that the shorter backend branch cannot serve.
func TestCheckRollbackShorterTip(t *testing.T) {
	t.Parallel()

	// Arrange: The saved tip is one hundred but the backend ends at ninety.
	// Both local batches exist; only the second lies within the backend range.
	client := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(Config{Chain: client}, nil, nil, nil, store, 0)
	tip := db.Block{Height: 100, Hash: chainhash.Hash{100}}
	forkHash := chainhash.Hash{90}

	store.On("GetWallet", mock.Anything, s.cfg.Name).
		Return(&db.WalletInfo{SyncedTo: &tip}, nil).Once()

	for _, end := range []uint32{100, 90} {
		blocks := make([]db.Block, 0, 10)
		for height := end - 9; height <= end; height++ {
			blocks = append(blocks, db.Block{
				Hash:   chainhash.Hash{byte(height)},
				Height: height,
			})
		}

		store.On("ListSyncedBlocks", mock.Anything,
			db.ListSyncedBlocksQuery{
				WalletID:    s.walletID,
				StartHeight: end - 9,
				EndHeight:   end,
			}).Return(blocks, nil).Once()
	}

	remoteHashes := make([]chainhash.Hash, 0, 10)
	for height := byte(81); height <= 90; height++ {
		remoteHashes = append(remoteHashes, chainhash.Hash{height})
	}

	client.On("GetBestBlock").Return(&forkHash, int32(90), nil).Times(3)
	client.On("GetBlockHashes", int64(81), int64(90)).
		Return(remoteHashes, nil).Once()
	client.On("GetBlockHeader", &forkHash).
		Return(&wire.BlockHeader{Timestamp: time.Unix(90, 0)}, nil).Once()
	expectStartupDisconnect(store, s.walletID, tip, db.Block{
		Height: 90, Hash: forkHash, Timestamp: time.Unix(90, 0).UTC(),
	}, nil)

	// Act: Compare the stored tip against the shorter current chain.
	err := s.checkRollback(t.Context())

	// Assert: The first batch is skipped without an above-tip RPC and the
	// second proves the backend tip as the synchronous rollback boundary.
	require.NoError(t, err)
	store.AssertExpectations(t)
	client.AssertExpectations(t)
}

// TestCheckRollbackGenesisFork verifies a search that exhausts a complete
// ten-height batch still considers the separately recorded genesis block.
func TestCheckRollbackGenesisFork(t *testing.T) {
	t.Parallel()

	// Arrange: Heights one through ten all diverge, leaving genesis as the
	// only matching recorded ancestor outside the initial backwards batch.
	client := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(Config{Chain: client}, nil, nil, nil, store, 0)
	tip := db.Block{Height: 10, Hash: chainhash.Hash{10}}
	store.On("GetWallet", mock.Anything, s.cfg.Name).
		Return(&db.WalletInfo{SyncedTo: &tip}, nil).Once()

	blocks := make([]db.Block, 0, 10)
	for height := uint32(1); height <= 10; height++ {
		blocks = append(blocks, db.Block{
			Hash:   chainhash.Hash{byte(height)},
			Height: height,
		})
	}

	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 1,
		EndHeight:   10,
	}).Return(blocks, nil).Once()
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 0,
		EndHeight:   0,
	}).Return([]db.Block{
		{
			Hash: *chainParams.GenesisHash,
		},
	}, nil).Once()
	client.On("GetBestBlock").Return(&chainhash.Hash{}, int32(10), nil).Times(3)
	client.On("GetBlockHashes", int64(1), int64(10)).
		Return(make([]chainhash.Hash, 10), nil).Once()
	client.On("GetBlockHashes", int64(0), int64(0)).
		Return([]chainhash.Hash{*chainParams.GenesisHash}, nil).Once()
	client.On("GetBlockHeader", chainParams.GenesisHash).
		Return(&chainParams.GenesisBlock.Header, nil).Once()

	current := make([]chainhash.Hash, 10)
	expectDisconnectHeaders(client, 1, *chainParams.GenesisHash, current...)
	expectStartupDisconnect(store, s.walletID, tip, db.Block{
		Hash:      *chainParams.GenesisHash,
		Timestamp: chainParams.GenesisBlock.Header.Timestamp.UTC(),
	}, current)

	// Act: Search backwards beyond the mismatching first batch.
	err := s.checkRollback(t.Context())

	// Assert: Genesis is considered and its match rewinds synchronously rather
	// than treating an unsearched height zero as successful recovery.
	require.NoError(t, err)
	store.AssertExpectations(t)
	client.AssertExpectations(t)
}

// TestCheckRollbackNoRecordedAncestor verifies exhausted recorded history
// returns the Store error instead of silently accepting a mismatched chain.
func TestCheckRollbackNoRecordedAncestor(t *testing.T) {
	t.Parallel()

	// Arrange: Both the initial ten heights and the recorded genesis differ
	// from the backend. No rollback write is expected without a proven match.
	client := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(Config{Chain: client}, nil, nil, nil, store, 0)
	tip := db.Block{Height: 10, Hash: chainhash.Hash{10}}
	store.On("GetWallet", mock.Anything, s.cfg.Name).
		Return(&db.WalletInfo{SyncedTo: &tip}, nil).Once()

	blocks := make([]db.Block, 0, 10)
	for height := uint32(1); height <= 10; height++ {
		blocks = append(blocks, db.Block{
			Hash:   chainhash.Hash{byte(height)},
			Height: height,
		})
	}

	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 1,
		EndHeight:   10,
	}).Return(blocks, nil).Once()
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 0,
		EndHeight:   0,
	}).Return([]db.Block{
		{
			Hash: *chainParams.GenesisHash,
		},
	}, nil).Once()
	client.On("GetBestBlock").Return(&tip.Hash, int32(10), nil).Twice()
	client.On("GetBlockHashes", int64(1), int64(10)).
		Return(make([]chainhash.Hash, 10), nil).Once()
	client.On("GetBlockHashes", int64(0), int64(0)).
		Return([]chainhash.Hash{{0xff}}, nil).Once()

	// Act: Exhaust the recorded history without finding a common ancestor.
	err := s.checkRollback(t.Context())

	// Assert: The caller receives the missing-ancestor sentinel and the strict
	// Store mock rejects any attempt to rewind without that identity proof.
	require.ErrorIs(t, err, db.ErrBlockNotFound)
	store.AssertExpectations(t)
	client.AssertExpectations(t)
}

// TestInitChainSync verifies the initial synchronization sequence.
func TestInitChainSync(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and mock its dependencies
	// for the initial synchronization sequence.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, mockPublisher,
		store, 0,
	)

	// Mock backend synchronization check.
	mockChain.On("IsCurrent").Return(true).Once()

	// The synced tip read at the start of the rollback check. A height of 0
	// means checkRollback reads the tip and returns without scanning any
	// block ranges.
	store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{}, nil).Once()

	// Act: Initialize against the matching Store tip; watch installation
	// and block notifications are deferred until openSubscription at tip.
	err := s.initChainSync(t.Context())

	// Assert: Initialization checks backend sync and rollback without
	// enrolling a live subscription prematurely.
	require.NoError(t, err)
	require.Nil(t, s.sub.Load())

	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestScanBatchHeadersOnly verifies header-only scan logic.
func TestScanBatchHeadersOnly(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and mock block and header retrieval.
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, mockPublisher,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}, {0x02}}
	mockChain.On(
		"GetBlockHashes", int64(10), int64(11),
	).Return(hashes, nil).Once()

	headers := []*wire.BlockHeader{
		{Timestamp: time.Unix(100, 0)},
		{Timestamp: time.Unix(200, 0)},
	}
	mockChain.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	// Act: Perform a header-only scan for blocks 10 and 11.
	results, err := s.scanBatchHeadersOnly(t.Context(), 10, 11)

	// Assert: Verify that the correct block results are returned with
	// expected heights.
	require.NoError(t, err)
	require.Len(t, results, 2)
	require.Equal(t, int32(10), results[0].meta.Height)
	require.Equal(t, int32(11), results[1].meta.Height)
}

// TestSyncerLoadScanState verifies full scan state loading.
func TestSyncerLoadScanState(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and set up mock
	// expectations for loading wallet scan data. Scan-data loading reads
	// account horizons, addresses, and watch outputs through the store,
	// while the recovery state still derives the lookahead window through
	// the legacy address manager.
	const walletID uint32 = 21

	store := &walletmock.Store{}
	mockAddrStore := &bwmock.AddrStore{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{
			RecoveryWindow: 10,
			ChainParams:    &chainParams,
		},
		mockAddrStore, nil, mockPublisher,
		store, walletID,
	)

	// The store returns one derived BIP0084 account, used for both the
	// horizon and address loads.
	accountNumber0 := uint32(0)
	// Require scan-only selection at the Store boundary before loading rows.
	store.On("ListAccounts", mock.Anything, mock.MatchedBy(
		func(query db.ListAccountsQuery) bool {
			return query.WalletID == walletID && query.SkipBalance &&
				query.ChainSyncOnly
		},
	)).Return([]db.AccountInfo{{
		AccountID:     &accountNumber0,
		AccountNumber: &accountNumber0,
		KeyScope:      db.KeyScopeBIP0084,
	}}, nil).Twice()

	store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter()).Maybe()

	store.On(
		"ListOutputsToWatch", mock.Anything, walletID,
	).Return([]db.UtxoInfo(nil), nil).Once()

	// The recovery state derives the lookahead window for the account's
	// branches through the legacy address manager.
	scopedMgr := &bwmock.AccountStore{}
	mockAddrStore.On(
		"FetchScopedKeyManager", mock.Anything,
	).Return(scopedMgr, nil).Maybe()

	mockAddr := &bwmock.Address{}
	mockAddr.On("EncodeAddress").Return("addr")
	mockAddr.On("ScriptAddress").Return([]byte{0x00})
	scopedMgr.On(
		"DeriveAddr", mock.Anything, mock.Anything, mock.Anything,
	).Return(
		mockAddr, []byte{0x00}, nil,
	).Maybe()

	// Act: Load the full scan state.
	state, err := s.loadFullScanState(t.Context())

	// Assert: Verify that the scan state is correctly loaded and not nil.
	require.NoError(t, err)
	require.NotNil(t, state)
	store.AssertExpectations(t)
}

// TestScanBatchWithFullBlocks verifies fallback scan logic.
func TestScanBatchWithFullBlocks(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and a recovery state for scanning.
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, mockPublisher,
		&walletmock.Store{}, 0,
	)

	mockAddrStore := &bwmock.AddrStore{}
	scanState := NewRecoveryState(
		10, &chainParams, mockAddrStore,
	)

	hashes := []chainhash.Hash{{0x01}}

	// Create a mock block message for testing.
	blockTime := time.Unix(1710004500, 0)
	msgBlock := wire.NewMsgBlock(wire.NewBlockHeader(
		1, &chainhash.Hash{}, &chainhash.Hash{}, 0, 0,
	))
	msgBlock.Header.Timestamp = blockTime
	blocks := []*wire.MsgBlock{msgBlock}
	mockChain.On(
		"GetBlocks", hashes,
	).Return(blocks, nil).Once()

	// Act: Perform a batch scan using full blocks.
	results, err := s.scanBatchWithFullBlocks(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify that the scan returned the expected block result.
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, int32(10), results[0].meta.Height)
	require.Equal(t, blockTime, results[0].meta.Time)
}

// TestScanBatchWithCFilters verifies CFilter-based scan logic.
func TestScanBatchWithCFilters(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and set up a recovery state.
	dbConn, cleanup := setupTestDB(t)
	defer cleanup()

	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{Chain: mockChain, DB: dbConn}, nil, nil,
		mockPublisher,
		&walletmock.Store{}, 0,
	)

	mockAddrStore := &bwmock.AddrStore{}
	scanState := NewRecoveryState(
		10, &chainParams, mockAddrStore,
	)

	hashes := []chainhash.Hash{{0x01}}

	// Mock retrieval of compact filters for the block batch.
	filter, err := gcs.BuildGCSFilter(
		builder.DefaultP, builder.DefaultM, [16]byte{}, nil,
	)
	require.NoError(t, err)
	mockChain.On(
		"GetCFilters", hashes, wire.GCSFilterRegular,
	).Return([]*gcs.Filter{filter}, nil).Once()

	// Mock retrieval of block headers for the batch.
	headers := []*wire.BlockHeader{{Timestamp: time.Unix(100, 0)}}
	mockChain.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	// Mock retrieval of full blocks for the batch (simulating a filter
	// match).
	msgBlock := wire.NewMsgBlock(wire.NewBlockHeader(
		1, &chainhash.Hash{}, &chainhash.Hash{}, 0, 0,
	))
	mockChain.On("GetBlocks", hashes).Return(
		[]*wire.MsgBlock{msgBlock}, nil,
	).Once()

	// Mock address store failures to simplify the test path and avoid
	// deep derivation logic.
	mockAddrStore.On(
		"Address", mock.Anything, mock.Anything,
	).Return(nil, waddrmgr.ErrAddressNotFound).Maybe()
	mockAddrStore.On(
		"FetchScopedKeyManager", mock.Anything,
	).Return(nil, waddrmgr.ErrAddressNotFound).Maybe()

	// Act: Perform a batch scan using CFilters.
	results, err := s.scanBatchWithCFilters(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify that the scan results are correct.
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, int32(10), results[0].meta.Height)
}

// TestDispatchScanStrategy verifies strategy selection.
func TestDispatchScanStrategy(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and mock dependencies.
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, mockPublisher,
		&walletmock.Store{}, 0,
	)

	scanState := NewRecoveryState(10, &chainParams, nil)
	hashes := []chainhash.Hash{{0x01}}

	// 1. Test the SyncMethodFullBlocks strategy.
	s.cfg.SyncMethod = SyncMethodFullBlocks
	msgBlock := wire.NewMsgBlock(wire.NewBlockHeader(
		1, &chainhash.Hash{}, &chainhash.Hash{}, 0, 0,
	))
	mockChain.On(
		"GetBlocks", hashes,
	).Return([]*wire.MsgBlock{msgBlock}, nil).Once()

	// Act: Dispatch the scan strategy for full blocks.
	results, err := s.dispatchScanStrategy(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify that full blocks strategy was used.
	require.NoError(t, err)
	require.Len(t, results, 1)

	// 2. Test the SyncMethodCFilters strategy.
	s.cfg.SyncMethod = SyncMethodCFilters
	filter, err := gcs.BuildGCSFilter(
		builder.DefaultP, builder.DefaultM, [16]byte{}, nil,
	)
	require.NoError(t, err)

	mockChain.On(
		"GetCFilters", hashes, wire.GCSFilterRegular,
	).Return([]*gcs.Filter{filter}, nil).Once()
	mockChain.On(
		"GetBlockHeaders", hashes,
	).Return([]*wire.BlockHeader{{}}, nil).Once()

	// Simulate a filter match (N=0) to force a full block download.
	mockChain.On(
		"GetBlocks", hashes,
	).Return([]*wire.MsgBlock{msgBlock}, nil).Once()

	// Act: Dispatch the scan strategy for CFilters.
	results, err = s.dispatchScanStrategy(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify that CFilters strategy was used.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestScanBatch verifies the batch scanning entry point.
func TestScanBatch(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and set up mocks for the
	// batch scan. Scan data (one derived account, no addresses, no watch
	// outputs) is loaded through the store.
	mockAddrStore := &bwmock.AddrStore{}
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, mockAddrStore, nil, mockPublisher,
		store, uint32(0),
	)

	scanAccountID := uint32(0)
	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		[]db.AccountInfo{{
			AccountID: &scanAccountID,
			KeyScope:  db.KeyScopeBIP0084,
		}}, nil,
	).Twice()
	store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter()).Twice()
	store.On("ListOutputsToWatch", mock.Anything, mock.Anything).Return(
		[]db.UtxoInfo(nil), nil,
	).Once()

	// Mock expectations for header-only scanning when no targets are
	// present.
	hashes := []chainhash.Hash{{0x01}}
	timestamp := time.Unix(123456, 0).UTC()

	mockChain.On(
		"GetBlockHashes", int64(11), int64(11),
	).Return(hashes, nil).Once()
	mockChain.On(
		"GetBlockHeaders", hashes,
	).Return([]*wire.BlockHeader{{Timestamp: timestamp}}, nil).Once()

	// Even without matches the full scan must retain the complete block
	// identity and advance synchronization without transaction/horizon writes.
	store.On("ApplyScanBatch", mock.Anything, db.ScanBatchParams{
		Horizons: []db.ScanHorizon{},
		SyncedBlocks: []db.Block{
			{
				Hash:      hashes[0],
				Height:    11,
				Timestamp: timestamp,
			},
		},
	}).Return(nil).Once()

	// Act: Perform a batch scan from height 10 to 11.
	err := s.scanBatch(t.Context(), waddrmgr.BlockStamp{Height: 10}, 11)

	// Assert: The exact Store batch proves no-match blocks retain their
	// hash, height, and timestamp despite having no relevant transactions.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
	mockAddrStore.AssertExpectations(t)
}

// TestFetchAndFilterBlocks verifies the block fetching and filtering helper.
func TestFetchAndFilterBlocks(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and mock chain for block fetching.
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, mockPublisher,
		&walletmock.Store{}, 0,
	)

	// Create an empty recovery state for testing.
	scanState := NewRecoveryState(10, &chainParams, nil)
	hashes := []chainhash.Hash{{0x01}}

	// Mock expectations for header-only scanning when the recovery state
	// is empty.
	mockChain.On(
		"GetBlockHashes", int64(10), int64(11),
	).Return(hashes, nil).Once()
	mockChain.On(
		"GetBlockHeaders", hashes,
	).Return([]*wire.BlockHeader{{}}, nil).Once()

	// Act: Fetch and filter blocks for heights 10 to 11.
	results, err := s.fetchAndFilterBlocks(t.Context(), scanState, 10, 11)

	// Assert: Verify that the block results are correct.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestAdvanceChainSync verifies advancement logic.
func TestAdvanceChainSync(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and mocks to test the
	// chain synchronization advancement logic.
	const walletID uint32 = 22

	mockChain := &bwmock.Chain{}
	mockAddrStore := &bwmock.AddrStore{}
	mockPublisher := &mockTxPublisher{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, mockAddrStore, nil, mockPublisher,
		store, walletID,
	)

	// The synced tip is read from the store as height 100 for both the
	// already-synced case and the behind case.
	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})

	// Case 1: Test advancement when the wallet is already synced to the
	// best block. The first call opens the live subscription and returns
	// false for one tip recheck; the second call transitions to Synced.
	mockChain.On(
		"GetBestBlock",
	).Return(&chainhash.Hash{}, int32(100), nil).Twice()
	ev := newMockEventSub(mockChain)
	mockChain.On("SubscribeChainEvents", mock.Anything).
		Return(ev.sub).Once()
	store.On("LoadWatchSet", mock.Anything, walletID).
		Return(db.WatchSet{}, nil).Once()
	mockChain.On(
		"WatchAddrsFromTip", mock.Anything, []address.Address(nil),
	).Return(nil).Once()
	mockChain.On("NotifyBlocks").Return(nil).Once()

	// Act & Assert: First call opens the subscription and requests a tip
	// recheck; second call observes the active subscription and enters
	// Synced.
	finished, err := s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.False(t, finished)
	require.NotNil(t, s.sub.Load())

	finished, err = s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.True(t, finished)
	require.Equal(t, syncStateSynced, s.syncState())

	// Case 2: Test advancement when the wallet is behind and needs to
	// trigger a scan.
	mockChain.On("GetBestBlock").Return(
		&chainhash.Hash{}, int32(105), nil,
	).Once()

	// Set up mocks for the batch scan triggered by advancement. Scan data
	// is loaded through the store: one derived BIP0084 account, no active
	// addresses, and no watch outputs.
	accountNumber0 := uint32(0)
	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		[]db.AccountInfo{{
			AccountID:     &accountNumber0,
			AccountNumber: &accountNumber0,
			KeyScope:      db.KeyScopeBIP0084,
		}}, nil,
	).Twice()
	store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter()).Maybe()
	store.On("ListOutputsToWatch", mock.Anything, walletID).Return(
		[]db.UtxoInfo(nil), nil,
	).Once()

	// The recovery state resolves the account's branches through the legacy
	// address manager. With a zero recovery window no lookahead addresses
	// are derived, so DeriveAddr is optional.
	scopedMgr := &bwmock.AccountStore{}
	mockAddrStore.On(
		"FetchScopedKeyManager", mock.Anything,
	).Return(scopedMgr, nil).Maybe()
	scopedMgr.On(
		"DeriveAddr", mock.Anything, mock.Anything, mock.Anything,
	).Return(
		&bwmock.Address{}, []byte{}, nil,
	).Maybe()

	// Mock fetching and filtering of blocks for the missing height range.
	// Mock retrieval of block hashes when scan targets are present.
	hashes := []chainhash.Hash{{0x01}, {0x02}, {0x03}, {0x04}, {0x05}}
	mockChain.On(
		"GetBlockHashes", int64(101), int64(105),
	).Return(hashes, nil).Once()

	// Mock the scan strategy dispatch for the block batch.
	filter, err := gcs.BuildGCSFilter(
		builder.DefaultP, builder.DefaultM, [16]byte{}, nil,
	)
	require.NoError(t, err)

	filters := make([]*gcs.Filter, 5)
	for i := range 5 {
		filters[i] = filter
	}

	mockChain.On(
		"GetCFilters", hashes, wire.GCSFilterRegular,
	).Return(filters, nil).Once()

	// Keep the mocked batch connected so this case exercises successful
	// advancement rather than the rollback path for inconsistent ancestry.
	headers := make([]*wire.BlockHeader, 5)

	parent := chainhash.Hash{}
	for i := range 5 {
		headers[i] = &wire.BlockHeader{PrevBlock: parent}
		parent = hashes[i]
	}

	mockChain.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	// Simulate filter matches for all blocks to force full block downloads.
	msgBlock := wire.NewMsgBlock(wire.NewBlockHeader(
		1, &chainhash.Hash{}, &chainhash.Hash{}, 0, 0,
	))

	blocks := make([]*wire.MsgBlock, 5)
	for i := range 5 {
		blocks[i] = msgBlock
	}

	mockChain.On("GetBlocks", hashes).Return(blocks, nil).Once()

	// Expect the batch scan results to be written through the store, which
	// advances the synced tip for the batch.
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).Return(
		nil).Once()

	// Act & Assert: Advance the chain sync and verify that it triggers
	// the expected batch scan.
	finished, err = s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.False(t, finished)
	store.AssertExpectations(t)
}

// liveMatches builds parsed tx match entries for syncer tests using the real
// output parser without subscribing a chain source.
func liveMatches(recs ...*wtxmgr.TxRecord) TxEntries {
	return prepareTxMatches(recs, &chainParams)
}

// TestHandleChainUpdate verifies processBlockEvent unknown-event handling and
// processMempoolTx persistence.
func TestHandleChainUpdate(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer for handling chain
	// updates.
	const walletID uint32 = 23

	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain, ChainParams: &chainParams}, nil, nil,
		mockPublisher,
		store, walletID,
	)

	// Case 1: Test handling of an unknown block event type, which is a
	// safe no-op.
	err := s.processBlockEvent(t.Context(), chain.Event{})
	require.NoError(t, err)

	// Case 2: Test handling of a mempool transaction, which records the
	// transaction through the store batch path.
	tx := wire.NewMsgTx(1)
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Now())
	require.NoError(t, err)
	store.On("ApplyTxBatch", mock.Anything, mock.Anything).Return(
		nil).Once()

	// Act & Assert: Verify that a mempool tx notification is correctly
	// processed.
	err = s.processMempoolTx(t.Context(), rec)
	require.NoError(t, err)
	store.AssertExpectations(t)
}

// newBareMultisigCreditScript returns one member address, that member's own
// P2PK script, and a bare-multisig output script containing that member.
func newBareMultisigCreditScript(t *testing.T) (
	*address.AddressPubKey, []byte, []byte) {

	t.Helper()

	memberKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	foreignKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	memberAddr, err := address.NewAddressPubKey(
		memberKey.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	memberScript, err := txscript.PayToAddrScript(memberAddr)
	require.NoError(t, err)

	multiSigScript, err := txscript.NewScriptBuilder().
		AddInt64(1).
		AddData(memberKey.PubKey().SerializeCompressed()).
		AddData(foreignKey.PubKey().SerializeCompressed()).
		AddInt64(2).
		AddOp(txscript.OP_CHECKMULTISIG).
		Script()
	require.NoError(t, err)

	return memberAddr, memberScript, multiSigScript
}

// matchRelevantTxParams reports whether the single batched transaction carries
// the expected wallet, hash, receive time, credit candidate, status, and label.
// Block confirmation is validated separately by the caller.
func matchRelevantTxParams(txParams db.CreateTxParams, walletID uint32,
	tx *wire.MsgTx, addr address.Address, received time.Time,
	status db.TxStatus, label string) bool {

	if len(txParams.Credits) != 0 || txParams.Tx == nil {
		return false
	}

	var hasCandidate bool
	for _, candidate := range txParams.CreditCandidates[0] {
		if candidate.EncodeAddress() == addr.EncodeAddress() {
			hasCandidate = true
			break
		}
	}

	if !hasCandidate {
		return false
	}

	return txParams.WalletID == walletID &&
		txParams.Tx.TxHash() == tx.TxHash() &&
		txParams.Received.Equal(received) &&
		txParams.Status == status &&
		txParams.Label == label
}

// matchUnminedTxBatchState returns a matcher asserting an unmined relevant
// transaction is written as a single store batch with the expected metadata.
func matchUnminedTxBatchState(walletID uint32, tx *wire.MsgTx,
	addr address.Address, received time.Time, status db.TxStatus,
	label string) any {

	return mock.MatchedBy(func(params db.TxBatchParams) bool {
		if params.WalletID != walletID ||
			len(params.Transactions) != 1 {

			return false
		}

		txParams := params.Transactions[0]
		if txParams.Block != nil {
			return false
		}

		return matchRelevantTxParams(
			txParams, walletID, tx, addr, received, status, label,
		)
	})
}

// matchUnminedTxBatch returns a matcher asserting an unmined relevant
// transaction is written as a single store batch with the expected credit and
// no confirming block.
func matchUnminedTxBatch(walletID uint32, tx *wire.MsgTx,
	addr address.Address, received time.Time) any {

	return matchUnminedTxBatchState(
		walletID, tx, addr, received, db.TxStatusPublished, "",
	)
}

// initStoreScanState loads a Store scan-account snapshot into a fresh recovery
// state exactly as the production newStoreScanState does: identities first,
// then Initialize.
func initStoreScanState(t *testing.T, rs *RecoveryState,
	accounts []storeScanAccount) {

	t.Helper()

	props := make([]*waddrmgr.AccountProperties, 0, len(accounts))
	for _, account := range accounts {
		require.NoError(t, rs.setStoreAccount(
			account.props, account.accountID,
			account.derivedAccountNumber,
		))

		props = append(props, account.props)
	}

	require.NoError(t, rs.Initialize(props, nil, nil))
}

// scanAccountProps extracts the horizon snapshots from a Store scan-account
// slice for assertions that only care about account properties.
func scanAccountProps(
	accounts []storeScanAccount) []*waddrmgr.AccountProperties {

	props := make([]*waddrmgr.AccountProperties, 0, len(accounts))
	for _, account := range accounts {
		props = append(props, account.props)
	}

	return props
}

// expectSyncedTip mocks Store.GetWallet so syncedTip returns the given synced
// tip for any wallet name. A height of -1 is encoded as a nil SyncedTo,
// matching how an unsynced wallet is represented; any other height is encoded
// as a stored block.
func expectSyncedTip(store *walletmock.Store, tip waddrmgr.BlockStamp) {
	var info db.WalletInfo
	if tip.Height >= 0 {
		info.SyncedTo = &db.Block{
			Hash:      tip.Hash,
			Height:    uint32(tip.Height),
			Timestamp: tip.Timestamp,
		}
	}

	store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&info, nil).Maybe()
}

// serializeTx returns the wire encoding of tx, for stubbing TxInfo.SerializedTx
// in store-backed unmined-transaction reads.
func serializeTx(t *testing.T, tx *wire.MsgTx) []byte {
	t.Helper()

	var buf bytes.Buffer

	require.NoError(t, tx.Serialize(&buf))

	return buf.Bytes()
}

// TestProcessRelevantTxUsesStore verifies that relevant transaction
// notifications are routed through the store when store wiring is available.
func TestProcessRelevantTxUsesStore(t *testing.T) {
	t.Parallel()

	// Arrange: Create a syncer with store wiring and a transaction paying to a
	// wallet-owned address.
	const walletID uint32 = 7

	store := &walletmock.Store{}
	mockChain := &bwmock.Chain{}
	publisher := &mockTxPublisher{}
	s := newTestSyncer(
		Config{Chain: mockChain, ChainParams: &chainParams},
		nil, nil, publisher, store, walletID,
	)

	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	tx := wire.NewMsgTx(1)
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: pkScript})

	received := time.Unix(123, 0).UTC()
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, received)
	require.NoError(t, err)

	ev := attachTestSubscription(t, s, &bwmock.Chain{})
	ev.mempoolTxns <- rec

	store.On("ApplyTxBatch", mock.Anything,
		matchUnminedTxBatch(walletID, tx, addr, received),
	).Return(nil).Once()

	// The recorded payment is owned but has no inputs, so its branch adds
	// no live watches.
	store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	}).Return(&db.TxDetailInfo{
		Hash:         tx.TxHash(),
		Status:       db.TxStatusPublished,
		OwnedOutputs: []db.TxOwnedOutput{{Index: 0, Amount: 1000}},
	}, nil).Once()

	// Act: Consume an unconfirmed transaction from MempoolTxns through the
	// SQL processor event loop.
	err = s.waitForEvent(t.Context())

	// Assert: The notification was written through the store batch API.
	require.NoError(t, err)
	store.AssertExpectations(t)
}

// TestProcessMempoolTxWatchesInputs verifies that recording an unconfirmed
// payment to the wallet from the mempool stream watches its foreign inputs on
// the active subscription, once per subscription. The watch lets a confirmed
// competitor that spends the same coin reach the store while the wallet stays
// live. Bitcoin Core answers a new outpoint watch by redelivering the mempool
// spender, so a repeated delivery must not register the inputs again, while a
// fresh subscription must.
func TestProcessMempoolTxWatchesInputs(t *testing.T) {
	t.Parallel()

	// Arrange: A real store and a payment that spends a coin the wallet
	// does not own. Expect one input watch for each of two subscriptions.
	w, client, script := subscriptionWallet(t)
	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	tx := subscriptionTx(script, 31)
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Unix(123, 0))
	require.NoError(t, err)

	client.On("NotifySpent", []*wire.OutPoint{
		&tx.TxIn[0].PreviousOutPoint,
	}).Return(nil).Twice()

	// Act: Deliver the transaction twice on one subscription, as Bitcoin
	// Core's redelivery does, then once more after resubscribing.
	attachTestSubscription(t, s, client)
	require.NoError(t, s.processMempoolTx(t.Context(), rec))
	require.NoError(t, s.processMempoolTx(t.Context(), rec))

	s.closeSubscription()
	attachTestSubscription(t, s, client)
	require.NoError(t, s.processMempoolTx(t.Context(), rec))

	// Assert: Each subscription registered the input exactly once.
	client.AssertNumberOfCalls(t, "NotifySpent", 2)
}

// spendTx returns an unmined transaction that spends ins and pays value to
// script.
func spendTx(script []byte, ins ...wire.OutPoint) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	for i := range ins {
		tx.AddTxIn(wire.NewTxIn(&ins[i], nil, nil))
	}

	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: script})

	return tx
}

// processMempoolTxs records each tx through the mempool path.
func processMempoolTxs(t *testing.T, s *syncer, txs ...*wire.MsgTx) {
	t.Helper()

	for _, tx := range txs {
		rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Unix(123, 0))
		require.NoError(t, err)
		require.NoError(t, s.processMempoolTx(t.Context(), rec))
	}
}

// TestProcessMempoolTxBoundsReplacementChain verifies that a chain of
// replacements off a watched foreign input does not extend the live watch set.
// Each hop spends the previous hop's extra coin plus a fresh one and pays the
// payer, so it has no wallet-adjacent input and is recorded only because it
// spends a watched one. If every recorded hop had its inputs watched, the next
// hop would be delivered and recorded in turn, and the earlier hops would stay
// eligible and be rebroadcast although they never change a coin's status.
func TestProcessMempoolTxBoundsReplacementChain(t *testing.T) {
	t.Parallel()

	// Arrange: A payment to the wallet that spends a foreign coin, and 20
	// replacement hops that pay a foreign script.
	const hops = 20

	w, client, script := subscriptionWallet(t)
	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	payerScript := []byte{0x51}
	coin := func(i uint32) wire.OutPoint {
		return wire.OutPoint{Hash: chainhash.Hash{2}, Index: i}
	}

	payment := spendTx(script, coin(0))
	client.On("NotifySpent", []*wire.OutPoint{
		&payment.TxIn[0].PreviousOutPoint,
	}).Return(nil).Once()

	attachTestSubscription(t, s, client)

	// Act: Record the payment, then every hop.
	processMempoolTxs(t, s, payment)

	for i := uint32(1); i <= hops; i++ {
		processMempoolTxs(t, s, spendTx(payerScript, coin(i-1), coin(i)))
	}

	// Assert: Only the payment's input was registered live, and the stored
	// watch set holds the payment's credit and its one foreign input.
	client.AssertNumberOfCalls(t, "NotifySpent", 1)

	watches, err := w.store.LoadWatchSet(t.Context(), w.id)
	require.NoError(t, err)
	require.ElementsMatch(t, []db.WatchedOutput{
		{OutPoint: wire.OutPoint{Hash: payment.TxHash()}, PkScript: script},
		{OutPoint: coin(0)},
	}, watches.Outputs)
}

// watchedForeignOutPoints returns the outpoints in LoadWatchSet excluding the
// given wallet credits.
func watchedForeignOutPoints(t *testing.T, w *Wallet,
	credits ...wire.OutPoint) map[wire.OutPoint]struct{} {

	t.Helper()

	watches, err := w.store.LoadWatchSet(t.Context(), w.id)
	require.NoError(t, err)

	stored := make(map[wire.OutPoint]struct{}, len(watches.Outputs))
	for _, output := range watches.Outputs {
		if !slices.Contains(credits, output.OutPoint) {
			stored[output.OutPoint] = struct{}{}
		}
	}

	return stored
}

// TestProcessMempoolTxWatchesOwnedAncestors verifies that a payment to the
// wallet that spends a recorded unmined competitor also watches the
// competitor's foreign inputs. The payer first pays the wallet with t0 {A, B2},
// replaces it with d1 {A, B1}, and then pays the wallet again from d1's change
// with t3. If B1 is never watched, a confirmed spend of B1 that kills d1 and t3
// is not delivered, and t3 stays a phantom coin.
func TestProcessMempoolTxWatchesOwnedAncestors(t *testing.T) {
	t.Parallel()

	// Arrange: The three transactions of the trace.
	w, client, script := subscriptionWallet(t)
	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	coinA := wire.OutPoint{Hash: chainhash.Hash{3}, Index: 0}
	coinB1 := wire.OutPoint{Hash: chainhash.Hash{3}, Index: 1}
	coinB2 := wire.OutPoint{Hash: chainhash.Hash{3}, Index: 2}

	t0 := spendTx(script, coinA, coinB2)
	d1 := spendTx([]byte{0x51}, coinA, coinB1)
	d1Change := wire.OutPoint{Hash: d1.TxHash()}
	t3 := spendTx(script, d1Change)

	client.On("NotifySpent", []*wire.OutPoint{&coinA, &coinB2}).
		Return(nil).Once()
	client.On("NotifySpent", []*wire.OutPoint{&d1Change, &coinB1}).
		Return(nil).Once()

	attachTestSubscription(t, s, client)

	// Act: Record the payment, its replacement, and the second payment.
	processMempoolTxs(t, s, t0, d1, t3)

	// Assert: The replacement alone registered nothing, and the second
	// payment registered its own input plus the replacement's B1.
	client.AssertNumberOfCalls(t, "NotifySpent", 2)

	stored := watchedForeignOutPoints(
		t, w, wire.OutPoint{Hash: t0.TxHash()},
		wire.OutPoint{Hash: t3.TxHash()},
	)
	require.Equal(t, stored, s.liveOutPoints)
	require.Contains(t, stored, coinB1)
}

// TestProcessMempoolTxWatchesOutOfOrderOwnedAncestor verifies that when an
// owned child payment arrives from the mempool stream before its recorded
// foreign parent, the parent's other foreign input is still registered once
// the parent arrives so live watches match LoadWatchSet.
func TestProcessMempoolTxWatchesOutOfOrderOwnedAncestor(t *testing.T) {
	t.Parallel()

	// Arrange: Build a payment spending coinA, a foreign competitor parent
	// spending coinA and coinB1, and a second wallet payment spending the
	// parent's change output.
	w, client, script := subscriptionWallet(t)
	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	coinA := wire.OutPoint{Hash: chainhash.Hash{4}, Index: 0}
	coinB1 := wire.OutPoint{Hash: chainhash.Hash{4}, Index: 1}

	payment := spendTx(script, coinA)
	parent := spendTx([]byte{0x51}, coinA, coinB1)
	parentOut := wire.OutPoint{Hash: parent.TxHash()}
	child := spendTx(script, parentOut)

	client.On("NotifySpent", []*wire.OutPoint{&coinA}).Return(nil).Once()
	client.On("NotifySpent", []*wire.OutPoint{&parentOut}).Return(nil).Once()
	client.On("NotifySpent", []*wire.OutPoint{&coinB1}).Return(nil).Once()

	attachTestSubscription(t, s, client)

	// Act: Deliver the owned child before its unmined foreign parent.
	processMempoolTxs(t, s, payment, child, parent)

	// Assert: Both the persisted watch set and the live watch set include
	// coinB1, and NotifySpent was called once for each new foreign input.
	client.AssertNumberOfCalls(t, "NotifySpent", 3)

	stored := watchedForeignOutPoints(
		t, w, wire.OutPoint{Hash: payment.TxHash()},
		wire.OutPoint{Hash: child.TxHash()},
	)
	require.Equal(t, stored, s.liveOutPoints)
	require.Contains(t, stored, coinB1)
}

// TestProcessMempoolTxSkipsForeignParentOfInvalidatedChild verifies that a
// late foreign parent does not inherit a stale liveOutPoints watch from an
// already-invalidated owned child.
func TestProcessMempoolTxSkipsForeignParentOfInvalidatedChild(t *testing.T) {
	t.Parallel()

	// Arrange: Record a payment spending coinA and an owned child spending
	// parentOut, then invalidate the child before parent arrives.
	w, client, script := subscriptionWallet(t)
	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	coinA := wire.OutPoint{Hash: chainhash.Hash{5}, Index: 0}
	coinB := wire.OutPoint{Hash: chainhash.Hash{5}, Index: 1}

	payment := spendTx(script, coinA)
	parent := spendTx([]byte{0x51}, coinA, coinB)
	parentOut := wire.OutPoint{Hash: parent.TxHash()}
	child := spendTx(script, parentOut)

	client.On("NotifySpent", []*wire.OutPoint{&coinA}).Return(nil).Once()
	client.On("NotifySpent", []*wire.OutPoint{&parentOut}).Return(nil).Once()

	attachTestSubscription(t, s, client)
	processMempoolTxs(t, s, payment, child)

	err := w.store.InvalidateUnminedTx(t.Context(),
		db.InvalidateUnminedTxParams{
			WalletID: w.id,
			Txid:     child.TxHash(),
		})
	require.NoError(t, err)

	// Act: Deliver the late foreign parent after its owned child is gone.
	processMempoolTxs(t, s, parent)

	// Assert: Neither the store's watch set nor liveOutPoints includes
	// coinB, and no extra NotifySpent call occurred for parent.
	client.AssertNumberOfCalls(t, "NotifySpent", 2)

	stored := watchedForeignOutPoints(
		t, w, wire.OutPoint{Hash: payment.TxHash()},
	)
	require.NotContains(t, stored, coinB)
	require.NotContains(t, s.liveOutPoints, coinB)
}

// TestProcessRelevantTxPreservesUnminedMetadata verifies that a mempool echo
// retains a published row's label edited before batch admission.
func TestProcessRelevantTxPreservesUnminedMetadata(t *testing.T) {
	t.Parallel()

	// Arrange: Seed labeled published history with the real SQLite fixture.
	// The Store mock delegates the batch after a user edit, making the
	// metadata change deterministic without adding a worker or another fixture.
	w, _, script := subscriptionWallet(t)
	tx := subscriptionTx(script, 94)
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Unix(456, 0).UTC())
	require.NoError(t, err)
	require.NoError(t, w.store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: w.id,
		Tx:       tx,
		Received: rec.Received,
		Status:   db.TxStatusPublished,
		Label:    "pending label",
		Credits:  map[uint32]address.Address{0: nil},
	}))

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, nil, store, w.id,
	)
	label := "edited label"
	store.On("ApplyTxBatch", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			require.NoError(t, w.store.UpdateTx(
				t.Context(), db.UpdateTxParams{
					WalletID: w.id,
					Txid:     rec.Hash,
					Label:    &label,
				},
			))
			params, ok := args.Get(1).(db.TxBatchParams)
			require.True(t, ok)
			require.NoError(t, w.store.ApplyTxBatch(t.Context(), params))
		}).Return(nil).Once()

	// Act: Replay the mempool observation through the existing syncer
	// boundary; only the batch transaction reconciles current user metadata.
	err = s.processMempoolTx(t.Context(), rec)

	// Assert: Replay and the user edit both survive through public reads.
	// This literal mock has no constructor cleanup, so verify it once here.
	require.NoError(t, err)
	info, err := w.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: w.id,
		Txid:     rec.Hash,
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, info.Status)
	require.Equal(t, label, info.Label)
	store.AssertExpectations(t)
}

// TestProcessRelevantTxUsesBareMultisigMember verifies store-backed relevant
// transaction notifications keep bare-multisig credit candidates when the
// wallet owns a member pubkey address but not the full multisig output script.
func TestProcessRelevantTxUsesBareMultisigMember(t *testing.T) {
	t.Parallel()

	const walletID uint32 = 8

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, nil,
		store, walletID,
	)

	memberAddr, memberScript, multiSigScript :=
		newBareMultisigCreditScript(t)
	require.NotEqual(t, memberScript, multiSigScript)

	tx := wire.NewMsgTx(1)
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: multiSigScript})

	received := time.Unix(124, 0).UTC()
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, received)
	require.NoError(t, err)

	store.On("ApplyTxBatch", mock.Anything,
		matchUnminedTxBatch(walletID, tx, memberAddr, received),
	).Return(nil).Once()

	err = s.processMempoolTx(t.Context(), rec)
	require.NoError(t, err)
	store.AssertExpectations(t)
}

// matchConfirmedTxBatchNoSyncTip returns a matcher asserting a confirmed
// relevant transaction is written as one store batch whose transaction carries
// the confirming block, while SyncedTo stays nil so the standalone
// notification does not advance the wallet sync tip.
func matchConfirmedTxBatchNoSyncTip(walletID uint32, tx *wire.MsgTx,
	addr address.Address, received time.Time, block *wtxmgr.BlockMeta) any {

	return mock.MatchedBy(func(params db.TxBatchParams) bool {
		if params.WalletID != walletID ||
			len(params.Transactions) != 1 ||
			params.SyncedTo != nil {

			return false
		}

		txParams := params.Transactions[0]
		if txParams.Block == nil ||
			!matchStoreBlockFields(txParams.Block, block) {

			return false
		}

		return matchRelevantTxParams(
			txParams, walletID, tx, addr, received,
			db.TxStatusPublished, "",
		)
	})
}

// TestProcessRelevantTxUsesStoreConfirmedBlock verifies that a confirmed
// relevant transaction notification (one carrying a block) builds an
// ApplyTxBatch with the transaction's confirming block set but SyncedTo left
// nil, so the standalone notification records the confirmed tx without
// advancing the wallet sync tip. The Store block row is then ensured by the
// SQL applyBatchTransaction path (covered separately on the Store-layer fix).
func TestProcessRelevantTxUsesStoreConfirmedBlock(t *testing.T) {
	t.Parallel()

	// Arrange: A store-backed syncer and a transaction paying a
	// wallet-owned address, confirmed in a block.
	const walletID uint32 = 8

	store := &walletmock.Store{}
	mockChain := &bwmock.Chain{}
	publisher := &mockTxPublisher{}
	s := newTestSyncer(
		Config{Chain: mockChain, ChainParams: &chainParams},
		nil, nil, publisher, store, walletID,
	)

	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	tx := wire.NewMsgTx(1)
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: pkScript})

	received := time.Unix(456, 0).UTC()
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, received)
	require.NoError(t, err)

	block := &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{
			Hash:   chainhash.Hash{0x0c},
			Height: 222,
		},
		Time: time.Unix(789, 0).UTC(),
	}

	store.On("ApplyTxBatch", mock.Anything,
		matchConfirmedTxBatchNoSyncTip(
			walletID, tx, addr, received, block,
		),
	).Return(nil).Once()

	// Act: Process a confirmed relevant transaction notification.
	err = s.putTxNotifications(t.Context(), liveMatches(rec), block)

	// Assert: The batch carries the confirming block but leaves the sync
	// tip untouched. The mock registers only ApplyTxBatch (and address
	// lookups), so any sync-tip write would fail AssertExpectations.
	require.NoError(t, err)
	store.AssertExpectations(t)
}

// matchStoreBlockFields reports whether a store block matches the wtxmgr block
// metadata's hash, height, and timestamp.
func matchStoreBlockFields(b *db.Block, block *wtxmgr.BlockMeta) bool {
	return b.Hash == block.Hash &&
		b.Height == uint32(block.Height) &&
		b.Timestamp.Equal(block.Time)
}

// matchBlockTxBatch returns a matcher asserting a filtered block transaction is
// written as one store batch together with the matching sync-tip update.
func matchBlockTxBatch(walletID uint32, tx *wire.MsgTx, addr address.Address,
	received time.Time, block *wtxmgr.BlockMeta) any {

	return mock.MatchedBy(func(params db.TxBatchParams) bool {
		if params.WalletID != walletID ||
			len(params.Transactions) != 1 ||
			params.SyncedTo == nil {

			return false
		}

		txParams := params.Transactions[0]
		if txParams.Block == nil ||
			!matchStoreBlockFields(txParams.Block, block) {

			return false
		}

		if !matchStoreBlockFields(params.SyncedTo, block) {
			return false
		}

		return matchRelevantTxParams(
			txParams, walletID, tx, addr, received,
			db.TxStatusPublished, "",
		)
	})
}

// newBareMultisigScript builds a 1-of-2 bare-multisig output script and returns
// the two member pubkey addresses it pays to.
func newBareMultisigScript(t *testing.T) ([]address.Address, []byte) {
	t.Helper()

	firstKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	secondKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	firstAddr, err := address.NewAddressPubKey(
		firstKey.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	secondAddr, err := address.NewAddressPubKey(
		secondKey.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	builder := txscript.NewScriptBuilder()
	builder.AddInt64(1)
	builder.AddData(firstKey.PubKey().SerializeCompressed())
	builder.AddData(secondKey.PubKey().SerializeCompressed())
	builder.AddInt64(2)
	builder.AddOp(txscript.OP_CHECKMULTISIG)

	script, err := builder.Script()
	require.NoError(t, err)

	return []address.Address{firstAddr, secondAddr}, script
}

// matchMultisigCandidateBatch returns a matcher asserting a filtered block
// transaction is written as one store batch whose index-0 credit candidates
// carry one of the bare-multisig member addresses.
func matchMultisigCandidateBatch(walletID uint32, tx *wire.MsgTx,
	members []address.Address, block *wtxmgr.BlockMeta) any {

	want := make(map[string]struct{}, len(members))
	for _, member := range members {
		want[member.EncodeAddress()] = struct{}{}
	}

	return mock.MatchedBy(func(params db.TxBatchParams) bool {
		if params.WalletID != walletID ||
			len(params.Transactions) != 1 ||
			params.SyncedTo == nil {

			return false
		}

		return matchMultisigCandidateTx(
			params.Transactions[0], tx, block, want,
		)
	})
}

// matchMultisigCandidateTx reports whether the batched transaction params
// record the expected multisig transaction with one of the wanted member
// addresses carried as a credit candidate.
func matchMultisigCandidateTx(txParams db.CreateTxParams, tx *wire.MsgTx,
	block *wtxmgr.BlockMeta, want map[string]struct{}) bool {

	if txParams.Tx == nil ||
		txParams.Tx.TxHash() != tx.TxHash() ||
		txParams.Block == nil ||
		len(txParams.Credits) != 0 ||
		!matchStoreBlockFields(txParams.Block, block) {

		return false
	}

	var found bool
	for _, candidate := range txParams.CreditCandidates[0] {
		if _, ok := want[candidate.EncodeAddress()]; ok {
			found = true
			break
		}
	}

	return found
}

// TestProcessFilteredBlockBareMultisigCandidate verifies that a bare-multisig
// output carries its member pubkeys through the applyStoreTxBatch path.
// PayToAddrScript(member) does not equal the multisig output script, so the
// removed GetAddress(outputScript) lookup would have missed the wallet-owned
// candidate; the Store must instead receive the matched member addresses.
func TestProcessFilteredBlockBareMultisigCandidate(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer and a filtered block containing a
	// bare-multisig output.
	const walletID uint32 = 11

	store := &walletmock.Store{}
	mockChain := &bwmock.Chain{}
	publisher := &mockTxPublisher{}
	s := newTestSyncer(
		Config{Chain: mockChain, ChainParams: &chainParams},
		nil, nil, publisher, store, walletID,
	)

	members, pkScript := newBareMultisigScript(t)

	tx := wire.NewMsgTx(1)
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: pkScript})

	received := time.Unix(456, 0).UTC()
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, received)
	require.NoError(t, err)

	blockTime := time.Unix(789, 0).UTC()
	block := &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{
			Hash:   chainhash.Hash{0x0c},
			Height: 102,
		},
		Time: blockTime,
	}

	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 101})
	store.On("ApplyTxBatch", mock.Anything,
		matchMultisigCandidateBatch(walletID, tx, members, block),
	).Return(nil).Once()

	// Act: Process a block connected event.
	err = s.processBlockEvent(t.Context(), chain.Event{
		Type:        chain.EventBlockConnected,
		Block:       block,
		RelevantTxs: []*wtxmgr.TxRecord{rec},
	})

	// Assert: The member credit candidates were written through the store batch
	// API instead of being dropped.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// matchCandidateTxShape reports whether the batch carries exactly the one
// expected wallet transaction confirmed in the expected block, ignoring its
// credit candidates. Pulling the transaction-shape checks out of the matcher
// keeps the matcher's cyclomatic complexity within bounds.
func matchCandidateTxShape(params db.TxBatchParams, walletID uint32,
	tx *wire.MsgTx, block *wtxmgr.BlockMeta) bool {

	if params.WalletID != walletID ||
		len(params.Transactions) != 1 ||
		params.SyncedTo == nil {

		return false
	}

	txParams := params.Transactions[0]

	return txParams.Tx != nil &&
		txParams.Tx.TxHash() == tx.TxHash() &&
		txParams.Block != nil &&
		matchStoreBlockFields(txParams.Block, block)
}

// matchCandidateBatch returns a matcher asserting a filtered block transaction
// is written as one store batch whose CreditCandidates carry every output
// address candidate and whose Credits stay unresolved for the Store to fill.
func matchCandidateBatch(walletID uint32, tx *wire.MsgTx,
	want map[uint32]address.Address, block *wtxmgr.BlockMeta) any {

	return mock.MatchedBy(func(params db.TxBatchParams) bool {
		if !matchCandidateTxShape(params, walletID, tx, block) {
			return false
		}

		txParams := params.Transactions[0]
		if len(txParams.Credits) != 0 ||
			len(txParams.CreditCandidates) != len(want) {

			return false
		}

		for index, addr := range want {
			candidates := txParams.CreditCandidates[index]
			if len(candidates) != 1 || candidates[0] == nil {
				return false
			}

			if candidates[0].EncodeAddress() != addr.EncodeAddress() {
				return false
			}
		}

		return true
	})
}

// TestProcessFilteredBlockPassesCreditCandidates verifies that a relevant
// transaction carrying multiple output addresses passes all candidates to the
// Store. The Store resolves ownership inside ApplyTxBatch so syncer-side
// filtering cannot race account/address updates.
func TestProcessFilteredBlockPassesCreditCandidates(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer and a filtered block whose single
	// relevant transaction pays two different output addresses.
	const walletID uint32 = 13

	store := &walletmock.Store{}
	mockChain := &bwmock.Chain{}
	publisher := &mockTxPublisher{}
	s := newTestSyncer(
		Config{Chain: mockChain, ChainParams: &chainParams},
		nil, nil, publisher, store, walletID,
	)

	firstAddr, err := address.NewAddressPubKeyHash(
		bytes.Repeat([]byte{0x01}, 20), &chainParams,
	)
	require.NoError(t, err)

	firstScript, err := txscript.PayToAddrScript(firstAddr)
	require.NoError(t, err)

	secondAddr, err := address.NewAddressPubKeyHash(
		bytes.Repeat([]byte{0x02}, 20), &chainParams,
	)
	require.NoError(t, err)

	secondScript, err := txscript.PayToAddrScript(secondAddr)
	require.NoError(t, err)

	tx := wire.NewMsgTx(1)
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: firstScript})
	tx.AddTxOut(&wire.TxOut{Value: 2000, PkScript: secondScript})

	received := time.Unix(456, 0).UTC()
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, received)
	require.NoError(t, err)

	block := &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{
			Hash:   chainhash.Hash{0x0d},
			Height: 103,
		},
		Time: time.Unix(789, 0).UTC(),
	}

	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 102})

	wantCandidates := map[uint32]address.Address{
		0: firstAddr,
		1: secondAddr,
	}
	store.On("ApplyTxBatch", mock.Anything,
		matchCandidateBatch(walletID, tx, wantCandidates, block),
	).Return(nil).Once()

	// Act: Process a block connected event.
	err = s.processBlockEvent(t.Context(), chain.Event{
		Type:        chain.EventBlockConnected,
		Block:       block,
		RelevantTxs: []*wtxmgr.TxRecord{rec},
	})

	// Assert: All output addresses were carried as candidates and left
	// unresolved for the Store batch.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestProcessFilteredBlockUsesStore verifies that a next-height filtered block
// notification atomically advances the tip when its PrevBlock matches the
// committed tip hash, then retains later payloads at or below that tip with
// confirming metadata and without another checkpoint.
func TestProcessFilteredBlockUsesStore(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer at a non-zero height-100 tip
	// hash and a height-101 filtered block carrying a wallet-owned output
	// and a matching PrevBlock so the positive parent-continuity check does
	// not pass by zero-value coincidence.
	const walletID uint32 = 9

	store := &walletmock.Store{}
	mockChain := &bwmock.Chain{}
	publisher := &mockTxPublisher{}
	s := newTestSyncer(
		Config{Chain: mockChain, ChainParams: &chainParams},
		nil, nil, publisher, store, walletID,
	)

	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	tx := wire.NewMsgTx(1)
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: pkScript})

	received := time.Unix(456, 0).UTC()
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, received)
	require.NoError(t, err)

	blockTime := time.Unix(789, 0).UTC()
	block := &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{
			Hash:   chainhash.Hash{0x09},
			Height: 101,
		},
		Time: blockTime,
	}

	// Use an explicit non-zero height-100 tip hash matched by PrevBlock so
	// omitting parent propagation would fail to advance SyncedTo.
	tipHash := chainhash.Hash{0x08}
	store.On("GetWallet", mock.Anything, s.cfg.Name).Return(
		&db.WalletInfo{
			SyncedTo: &db.Block{
				Height: 100,
				Hash:   tipHash,
			},
		}, nil,
	).Once()
	store.On("ApplyTxBatch", mock.Anything,
		matchBlockTxBatch(walletID, tx, addr, received, block),
	).Return(nil).Once()

	ev := attachTestSubscription(t, s, mockChain)
	ev.blockEvents <- chain.Event{
		Type:        chain.EventBlockConnected,
		Block:       block,
		PrevBlock:   tipHash,
		RelevantTxs: []*wtxmgr.TxRecord{rec},
	}

	// Act: Apply a connected block event on the subscription path,
	// preserving its atomic transaction/checkpoint boundary.
	err = s.waitForEvent(t.Context())

	// Assert: The first representation writes effects and checkpoint together.
	require.NoError(t, err)

	// Arrange: Copy the transaction with a new value and return the committed
	// tip so this second representation must retain effects without progress.
	lateTx := tx.Copy()
	lateTx.TxOut[0].Value++
	late, err := wtxmgr.NewTxRecordFromMsgTx(lateTx, received)
	require.NoError(t, err)
	store.On("GetWallet", mock.Anything, s.cfg.Name).Return(
		&db.WalletInfo{SyncedTo: &db.Block{Height: 101, Hash: block.Hash}}, nil,
	).Once()
	store.On("ApplyTxBatch", mock.Anything,
		matchConfirmedTxBatchNoSyncTip(
			walletID, lateTx, addr, received, block,
		),
	).Return(nil).Once()

	// Act: Deliver the second representation through the same subscription
	// after its block has become the committed tip.
	ev.blockEvents <- chain.Event{
		Type:        chain.EventBlockConnected,
		Block:       block,
		RelevantTxs: []*wtxmgr.TxRecord{late},
	}

	err = s.waitForEvent(t.Context())

	// Assert: Its distinct transaction commits without another checkpoint.
	require.NoError(t, err)

	// Arrange: A third distinct transaction arrives after catch-up reaches
	// 102, so only recorded history can identify its confirming block at 101.
	historicalTx := lateTx.Copy()
	historicalTx.TxOut[0].Value++
	historical, err := wtxmgr.NewTxRecordFromMsgTx(historicalTx, received)
	require.NoError(t, err)
	store.On("GetWallet", mock.Anything, s.cfg.Name).Return(
		&db.WalletInfo{SyncedTo: &db.Block{Height: 102}}, nil,
	).Once()
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 101,
		EndHeight:   101,
	}).Return([]db.Block{
		{
			Height: 101,
			Hash:   block.Hash,
		},
	}, nil).Once()
	store.On("ApplyTxBatch", mock.Anything,
		matchConfirmedTxBatchNoSyncTip(
			walletID, historicalTx, addr, received, block,
		),
	).Return(nil).Once()

	// Act: Deliver the older representation after the mocked catch-up; the
	// worker must resolve its identity from recorded history instead of tip102.
	ev.blockEvents <- chain.Event{
		Type:        chain.EventBlockConnected,
		Block:       block,
		RelevantTxs: []*wtxmgr.TxRecord{historical},
	}

	err = s.waitForEvent(t.Context())

	// Assert: The older confirmed payload also leaves progress untouched;
	// every exact read and transaction-only batch must have been consumed.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestProcessFilteredBlockOrder verifies that stale empty metadata, gaps,
// same-height wrong-branch payloads, and disjoint-parent next-height blocks
// cannot change the committed checkpoint or record transactions.
func TestProcessFilteredBlockOrder(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		current      int32
		currentHash  chainhash.Hash
		notification int32
		prevBlock    chainhash.Hash
		txs          []*wtxmgr.TxRecord
	}{
		{
			name:         "stale",
			current:      102,
			notification: 101,
		},
		{
			name:         "wrong branch",
			current:      102,
			notification: 102,
			txs: []*wtxmgr.TxRecord{
				{
					MsgTx: *wire.NewMsgTx(1),
				},
			},
		},
		{
			name:         "gap",
			current:      100,
			notification: 102,
		},
		{
			name:         "disjoint parent",
			current:      100,
			currentHash:  chainhash.Hash{0x0a},
			notification: 101,
			prevBlock:    chainhash.Hash{0xff},
			txs: []*wtxmgr.TxRecord{
				reorgRecord(t, 1),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Permit only the tip read; mismatched same-height
			// and disjoint-parent next-height payloads carry a tx so any
			// unexpected ApplyTxBatch write fails the strict Store mock.
			store := &walletmock.Store{}
			s := newTestSyncer(
				Config{ChainParams: &chainParams},
				nil, nil, nil, store, 0,
			)
			store.On("GetWallet", mock.Anything, s.cfg.Name).Return(
				&db.WalletInfo{
					SyncedTo: &db.Block{
						Height: uint32(test.current),
						Hash:   test.currentHash,
					},
				}, nil,
			).Once()

			// Act: Apply the block event through the normal processor
			// with the test case's height, parent hash, and payloads.
			err := s.processBlockEvent(
				t.Context(), chain.Event{
					Type: chain.EventBlockConnected,
					Block: &wtxmgr.BlockMeta{
						Block: wtxmgr.Block{
							Hash:   chainhash.Hash{1},
							Height: test.notification,
						},
					},
					PrevBlock:   test.prevBlock,
					RelevantTxs: test.txs,
				},
			)

			// Assert: Reconciliation stays with catch-up rather than forcing a
			// checkpoint; the strict Store mock permits only the tip read.
			require.NoError(t, err)
			store.AssertExpectations(t)
		})
	}
}

// TestProcessFilteredBlockHistoryIdentity verifies that older payloads cannot
// add effects without a matching recorded hash, preserving read failures while
// treating either backend's missing history as unavailable authorization.
func TestProcessFilteredBlockHistoryIdentity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		blocks     []db.Block
		historyErr error
		wantErr    error
	}{
		{
			name: "wrong branch",
			blocks: []db.Block{
				{
					Height: 101,
					Hash:   chainhash.Hash{2},
				},
			},
		},
		{
			name:       "SQL missing history",
			historyErr: db.ErrBlockNotFound,
		},
		{
			name: "legacy missing history",
			historyErr: fmt.Errorf("missing recorded hash: %w",
				waddrmgr.ManagerError{
					ErrorCode: waddrmgr.ErrBlockNotFound,
				}),
		},
		{
			name:       "read failure",
			historyErr: errDBMock,
			wantErr:    errDBMock,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Require the current tip and the older height's hash
			// read, with no batch expectation to permit unauthorised effects.
			store := &walletmock.Store{}
			s := newTestSyncer(
				Config{ChainParams: &chainParams}, nil, nil, nil, store, 0,
			)
			store.On("GetWallet", mock.Anything, s.cfg.Name).Return(
				&db.WalletInfo{SyncedTo: &db.Block{Height: 102}}, nil,
			).Once()
			store.On("ListSyncedBlocks", mock.Anything,
				db.ListSyncedBlocksQuery{
					WalletID:    s.walletID,
					StartHeight: 101,
					EndHeight:   101,
				},
			).Return(test.blocks, test.historyErr).Once()

			// Act: Process a nonempty older payload on the usual event path;
			// the supplied block identity must be checked before any batch.
			err := s.processBlockEvent(t.Context(), chain.Event{
				Type: chain.EventBlockConnected,
				Block: &wtxmgr.BlockMeta{
					Block: wtxmgr.Block{
						Hash:   chainhash.Hash{1},
						Height: 101,
					},
				},
				RelevantTxs: []*wtxmgr.TxRecord{{
					MsgTx: *wire.NewMsgTx(1),
				}},
			})

			// Assert: Only unexpected read errors propagate; wrong or missing
			// identities leave both transaction effects and progress untouched.
			require.ErrorIs(t, err, test.wantErr)
			store.AssertExpectations(t)
		})
	}
}

// storeScanBatchFixture contains expected values for store scan batch tests.
type storeScanBatchFixture struct {
	accountID uint32
	result    scanResult
	tx        *wire.MsgTx
	addr      address.Address
	scope     waddrmgr.BranchScope
	block     *wtxmgr.BlockMeta
	received  time.Time
}

// newStoreScanBatchFixture builds one scan result with a horizon and wallet
// transaction output.
func newStoreScanBatchFixture(t *testing.T) storeScanBatchFixture {
	t.Helper()

	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	tx := wire.NewMsgTx(1)
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: pkScript})

	rec, err := wtxmgr.NewTxRecordFromMsgTx(
		tx, time.Unix(1, 0).UTC(),
	)
	require.NoError(t, err)

	scope := waddrmgr.BranchScope{
		Scope:   waddrmgr.KeyScopeBIP0084,
		Account: 2,
		Branch:  waddrmgr.InternalBranch,
	}

	blockTime := time.Unix(789, 0).UTC()
	block := &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{
			Hash:   chainhash.Hash{0x0b},
			Height: 111,
		},
		Time: blockTime,
	}

	return storeScanBatchFixture{
		accountID: 33,
		result: scanResult{
			BlockProcessResult: &BlockProcessResult{
				FoundHorizons: map[waddrmgr.BranchScope]uint32{
					scope: 12,
				},
				RelevantOutputs: TxEntries{{
					Rec: rec,
					Entries: []AddrEntry{{
						Address: addr,
						Credit: wtxmgr.CreditEntry{
							Index: 0,
						},
					}},
				}},
			},
			meta: block,
		},
		tx:       tx,
		addr:     addr,
		scope:    scope,
		block:    block,
		received: blockTime,
	}
}

// matchStoreScanHorizon reports whether a scan horizon matches the fixture's
// branch scope at the expected discovered index.
func matchStoreScanHorizon(horizon db.ScanHorizon,
	fixture storeScanBatchFixture) bool {

	return horizon.Scope == db.KeyScope(fixture.scope.Scope) &&
		horizon.AccountID != nil &&
		*horizon.AccountID == fixture.accountID &&
		horizon.Account == fixture.scope.Account &&
		horizon.Branch == fixture.scope.Branch &&
		horizon.Index == 12
}

// seedScanStateAccountID records the fixture's stable account ID in the scan
// state, mirroring loadFullScanState/loadTargetedScanState.
func seedScanStateAccountID(scanState *RecoveryState,
	fixture storeScanBatchFixture) {

	accountID := fixture.accountID
	scanState.setAccountID(
		fixture.scope.Scope, fixture.scope.Account, &accountID,
	)
}

// matchStoreScanSyncedBlocks reports whether the batch's synced blocks match
// the expectation implied by wantSynced: exactly one fixture block when
// syncing, or none otherwise.
func matchStoreScanSyncedBlocks(params db.ScanBatchParams, wantSynced bool,
	fixture storeScanBatchFixture) bool {

	if !wantSynced {
		return len(params.SyncedBlocks) == 0
	}

	return len(params.SyncedBlocks) == 1 &&
		matchStoreScanBlock(&params.SyncedBlocks[0], fixture)
}

// matchStoreScanTx reports whether the batched scan transaction carries the
// fixture's wallet, hash, time, candidate, status, and confirming block.
func matchStoreScanTx(txParams db.CreateTxParams, walletID uint32,
	fixture storeScanBatchFixture) bool {

	// Scans defer credit admission to the Store, just like live observations.
	// Check lengths first so the next case can safely index the candidate.
	candidates := txParams.CreditCandidates[0]
	switch {
	case len(txParams.Credits) != 0, len(candidates) != 1:
		return false
	case candidates[0] == nil, txParams.Tx == nil, txParams.Block == nil:
		return false
	}

	if !matchStoreScanBlock(txParams.Block, fixture) {
		return false
	}

	return txParams.WalletID == walletID &&
		txParams.Tx.TxHash() == fixture.tx.TxHash() &&
		txParams.Received.Equal(fixture.received) &&
		txParams.Status == db.TxStatusPublished &&
		candidates[0].EncodeAddress() == fixture.addr.EncodeAddress()
}

// matchStoreScanBatch matches the store scan batch produced by scan routing.
func matchStoreScanBatch(walletID uint32, fixture storeScanBatchFixture,
	wantSynced bool) any {

	return mock.MatchedBy(func(params db.ScanBatchParams) bool {
		if params.WalletID != walletID || len(params.Horizons) != 1 ||
			len(params.Transactions) != 1 {

			return false
		}

		if !matchStoreScanSyncedBlocks(params, wantSynced, fixture) {
			return false
		}

		if !matchStoreScanHorizon(params.Horizons[0], fixture) {
			return false
		}

		return matchStoreScanTx(
			params.Transactions[0], walletID, fixture,
		)
	})
}

// matchStoreScanBlock reports whether a store block matches the scan fixture.
func matchStoreScanBlock(block *db.Block,
	fixture storeScanBatchFixture) bool {

	return block.Hash == fixture.block.Hash &&
		block.Height == uint32(fixture.block.Height) &&
		block.Timestamp.Equal(fixture.block.Time)
}

// TestPutSyncBatchStore verifies sync scan writes use the store batch API.
func TestPutSyncBatchStore(t *testing.T) {
	t.Parallel()

	// Arrange: Give the Store one matched output and a discovered horizon
	// so it resolves automatic credits after persisting that horizon.
	const walletID uint32 = 11

	store := &walletmock.Store{}
	client := createTestChain(t)
	s := newTestSyncer(
		Config{Chain: client}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)
	attachTestSubscription(t, s, client)
	fixture := newStoreScanBatchFixture(t)
	scanState := NewRecoveryState(0, &chainParams, nil)
	seedScanStateAccountID(scanState, fixture)

	store.On(
		"ApplyScanBatch", mock.Anything,
		matchStoreScanBatch(walletID, fixture, true),
	).Return(nil).Once()

	// The committed scan refreshes the Store's current watch set. This
	// fixture tests the batch shape; watch contents have separate coverage.
	store.On("LoadWatchSet", mock.Anything, walletID).
		Return(db.WatchSet{}, nil).Once()

	// Act: Submit the normal sync batch with unresolved address candidates;
	// the Store owns receiving admission within its atomic write.
	err := s.putSyncBatch(
		t.Context(), scanState, []scanResult{fixture.result},
	)

	// Assert: The candidates and horizon reach the Store together with
	// processed blocks, keeping scan and live admission aligned.
	require.NoError(t, err)
	store.AssertExpectations(t)
}

// TestPutTargetedBatchStore verifies targeted scan writes use the store batch
// API without advancing synced blocks.
func TestPutTargetedBatchStore(t *testing.T) {
	t.Parallel()

	// Arrange: Reuse the matched output and discovered horizon fixture;
	// targeted recovery must resolve credits without advancing the tip.
	const walletID uint32 = 12

	store := &walletmock.Store{}
	client := createTestChain(t)
	s := newTestSyncer(
		Config{Chain: client}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)
	attachTestSubscription(t, s, client)
	fixture := newStoreScanBatchFixture(t)
	scanState := NewRecoveryState(0, &chainParams, nil)
	seedScanStateAccountID(scanState, fixture)

	store.On(
		"ApplyScanBatch", mock.Anything,
		matchStoreScanBatch(walletID, fixture, false),
	).Return(nil).Once()

	// The committed scan refreshes the Store's current watch set. This
	// fixture tests the batch shape; watch contents have separate coverage.
	store.On("LoadWatchSet", mock.Anything, walletID).
		Return(db.WatchSet{}, nil).Once()

	// Act: Submit targeted recovery through the account rescan batch
	// boundary without converting matched addresses into explicit credits.
	params, err := s.storeScanBatchParams(
		scanState, []scanResult{fixture.result}, false,
	)
	require.NoError(t, err)

	err = s.commitAccountRescanBatch(t.Context(), params)

	// Assert: The Store receives candidates and horizons but no synced
	// blocks, preserving live-tip ownership and receiving policy.
	require.NoError(t, err)
	store.AssertExpectations(t)
}

// TestScanHorizonParamsStampsAccountIdentity verifies that scanHorizonParams
// stamps every emitted horizon with the stable account ID and account name
// resolved from the recovery state.
func TestScanHorizonParamsStampsAccountIdentity(t *testing.T) {
	t.Parallel()

	// Arrange: A recovery state that knows the identity of one account but not
	// another, and a horizon map covering a branch in each.
	rs := NewRecoveryState(0, &chainParams, nil)

	named := waddrmgr.AccountScope{
		Scope:   waddrmgr.KeyScopeBIP0084,
		Account: 5,
	}
	accountID := uint32(55)
	rs.accountNames[named] = "imported-xpub"
	rs.setAccountID(named.Scope, named.Account, &accountID)

	namedBranch := waddrmgr.BranchScope{
		Scope:   named.Scope,
		Account: named.Account,
		Branch:  waddrmgr.ExternalBranch,
	}
	unnamedBranch := waddrmgr.BranchScope{
		Scope:   waddrmgr.KeyScopeBIP0084,
		Account: 9,
		Branch:  waddrmgr.InternalBranch,
	}
	horizons := map[waddrmgr.BranchScope]uint32{
		namedBranch:   3,
		unnamedBranch: 7,
	}

	// Act: Flatten the horizon map into store params.
	params := scanHorizonParams(rs, horizons)

	// Assert: The known account's horizon carries its stable identity, while
	// the unknown account's horizon falls back to no account ID or name.
	require.Len(t, params, 2)

	byAccount := make(map[uint32]db.ScanHorizon, len(params))
	for _, horizon := range params {
		byAccount[horizon.Account] = horizon
	}

	require.Equal(t, "imported-xpub", byAccount[5].AccountName)
	require.NotNil(t, byAccount[5].AccountID)
	require.Equal(t, accountID, *byAccount[5].AccountID)
	require.Equal(t, uint32(3), byAccount[5].Index)
	require.Empty(t, byAccount[9].AccountName)
	require.Nil(t, byAccount[9].AccountID)
	require.Equal(t, uint32(7), byAccount[9].Index)
}

// TestFullScanRecoverySeparatesStoreIDAndAccountNumber is the collision
// regression for the untargeted full scan, which keys recovery state on the
// durable store row ID. It exercises two accounts in the same scope where one
// account's store AccountID equals the other's BIP44 account number:
//
//   - an imported xpub account with store AccountID 3 and no BIP44 number, and
//   - a derived account with BIP44 number 3 and a distinct store AccountID 1.
//
// Before the fix the recovery state keyed on a bare number that mixed derived
// BIP44 numbers and synthetic store IDs, so the imported account (keyed by its
// store ID 3) and the derived account (keyed by its BIP44 number 3) collided
// under waddrmgr.AccountScope{scope, 3} and one overwrote the other's deriver,
// name, and horizons. Keying every recovery-state map on the stable store
// AccountID keeps them separate. Targeted scans are unaffected: they select and
// key by account number, so this test never resolves a targeted selector.
func TestFullScanRecoverySeparatesStoreIDAndAccountNumber(t *testing.T) {
	t.Parallel()

	const walletID uint32 = 71

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{}, nil, nil, &mockTxPublisher{}, store, walletID,
	)

	scope := waddrmgr.KeyScopeBIP0084
	pubKey := storeDerivationAccountPubKey(t)

	// The imported account: store AccountID 3, masked BIP44 number (nil). Its
	// store AccountID collides numerically with the derived account's BIP44
	// number below.
	importedID := uint32(3)

	// The derived account: BIP44 number 3, but a distinct store AccountID 1.
	derivedBIP44 := uint32(3)
	derivedID := uint32(1)

	addrSchema := db.ScopeAddrSchema{
		ExternalAddrType: db.WitnessPubKey,
		InternalAddrType: db.WitnessPubKey,
	}
	accounts := []db.AccountInfo{
		{
			AccountID:        &importedID,
			AccountNumber:    nil,
			AccountName:      "imported-a",
			IsImported:       true,
			ExternalKeyCount: 1,
			InternalKeyCount: 1,
			KeyScope:         db.KeyScope(scope),
			AddrSchema:       addrSchema,
			PublicKey:        []byte(pubKey.String()),
		},
		{
			AccountID:        &derivedID,
			AccountNumber:    &derivedBIP44,
			AccountName:      "derived-b",
			ExternalKeyCount: 1,
			InternalKeyCount: 1,
			KeyScope:         db.KeyScope(scope),
			AddrSchema:       addrSchema,
			PublicKey:        []byte(pubKey.String()),
		},
	}

	// Require scan-only selection at the Store boundary before loading rows.
	store.On("ListAccounts", mock.Anything, mock.MatchedBy(
		func(query db.ListAccountsQuery) bool {
			return query.WalletID == walletID && query.SkipBalance &&
				query.ChainSyncOnly
		},
	)).Return(accounts, nil).Once()

	// Act: build the recovery horizon snapshot and load it into a fresh
	// recovery state. addrMgr is nil so accounts derive through their
	// store-native public material.
	scanAccounts, err := s.storeScanHorizons(t.Context(), nil)
	require.NoError(t, err)

	props := scanAccountProps(scanAccounts)
	require.Len(t, props, 2)

	rs := NewRecoveryState(testScanRecoveryWindow, &chaincfg.SimNetParams, nil)
	initStoreScanState(t, rs, scanAccounts)

	// Assert: each account keeps its own identity under its distinct store
	// AccountID key; neither overwrote the other despite the shared number 3.
	importedName, ok := rs.AccountName(scope, importedID)
	require.True(t, ok)
	require.Equal(t, "imported-a", importedName)

	derivedName, ok := rs.AccountName(scope, derivedID)
	require.True(t, ok)
	require.Equal(t, "derived-b", derivedName)

	gotImportedID, ok := rs.AccountID(scope, importedID)
	require.True(t, ok)
	require.Equal(t, importedID, *gotImportedID)

	gotDerivedID, ok := rs.AccountID(scope, derivedID)
	require.True(t, ok)
	require.Equal(t, derivedID, *gotDerivedID)

	// Both accounts have their own external-branch recovery state keyed by
	// their store AccountID, and each derived a distinct lookahead address.
	importedBranch, err := rs.GetBranchState(waddrmgr.BranchScope{
		Scope:   scope,
		Account: importedID,
		Branch:  waddrmgr.ExternalBranch,
	})
	require.NoError(t, err)

	derivedBranch, err := rs.GetBranchState(waddrmgr.BranchScope{
		Scope:   scope,
		Account: derivedID,
		Branch:  waddrmgr.ExternalBranch,
	})
	require.NoError(t, err)

	require.NotSame(t, importedBranch, derivedBranch)

	store.AssertExpectations(t)
}

// TestStoreScanHorizonsListAccounts verifies full scan horizon reads use the
// store account list.
func TestStoreScanHorizonsListAccounts(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer with two scan accounts.
	const walletID uint32 = 13

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)
	accountNumber2 := uint32(2)
	accountID := uint32(41)
	masterFingerprint := uint32(9)

	accounts := []db.AccountInfo{{
		AccountID:            &accountID,
		AccountNumber:        &accountNumber2,
		AccountName:          waddrmgr.DefaultAccountName,
		ExternalKeyCount:     5,
		InternalKeyCount:     3,
		ImportedKeyCount:     1,
		MasterKeyFingerprint: &masterFingerprint,
		KeyScope:             db.KeyScopeBIP0084,
		IsWatchOnly:          true,
	}}

	// Require scan-only selection at the Store boundary before loading rows.
	store.On("ListAccounts", mock.Anything, mock.MatchedBy(
		func(query db.ListAccountsQuery) bool {
			return query.WalletID == walletID && query.SkipBalance &&
				query.ChainSyncOnly
		},
	)).Return(accounts, nil).Once()

	// Act: Load all scan horizons from the store.
	scanAccounts, err := s.storeScanHorizons(t.Context(), nil)

	// Assert: The store account row was converted for RecoveryState, keyed on
	// the stable store AccountID rather than the BIP44 account number.
	require.NoError(t, err)

	props := scanAccountProps(scanAccounts)
	require.Len(t, props, 1)
	require.Equal(t, *accounts[0].AccountID, props[0].AccountNumber)
	require.Equal(t, accounts[0].ExternalKeyCount, props[0].ExternalKeyCount)
	require.Equal(t, accounts[0].InternalKeyCount, props[0].InternalKeyCount)
	require.Equal(t, waddrmgr.KeyScopeBIP0084, props[0].KeyScope)
	require.True(t, props[0].IsWatchOnly)
	store.AssertExpectations(t)
}

// newSQLRecoverySyncer creates ordinary and NoChainSync accounts with one
// persisted address each. Accounts and scripts are returned in that order so
// tests can observe recovery policy without background synchronization.
func newSQLRecoverySyncer(t *testing.T) (*syncer, []db.AccountInfo, [][]byte) {
	t.Helper()

	// Use public account creation with the real SQL vault, admitting the
	// Wallet without background synchronization so recovery remains observable.
	m := testSQLiteManager(t)
	params := sqliteCreateParams(t)
	params.Name = t.Name()
	w, err := m.Create(t.Context(), params)
	require.NoError(t, err)
	require.NoError(t, w.keyVault.Unlock(t.Context(), params.PrivatePassphrase))
	// Admit signing requests while background synchronization stays disabled.
	w.state.toUnlocked()

	// Reuse the seeded BIP-84 "default" account (account 0) as the
	// ordinary synced account and create a chain-excluded peer at vacant
	// account 1; materializing an address on each also tests the
	// non-lookahead watch source.
	excludedNum := AccountNumber(1)

	const excludedName = "recovery-key-only"

	_, err = w.NewAccount(t.Context(), NewAccountParams{
		Scope:         waddrmgr.KeyScopeBIP0084,
		Name:          excludedName,
		AccountNumber: &excludedNum,
		NoChainSync:   true,
	})
	require.NoError(t, err)

	names := []string{waddrmgr.DefaultAccountName, excludedName}
	accounts := make([]db.AccountInfo, 0, len(names))
	scripts := make([][]byte, 0, len(names))

	for _, name := range names {
		addr, err := w.store.NewDerivedAddress(
			t.Context(), db.NewDerivedAddressParams{
				WalletID:    w.id,
				Scope:       db.KeyScopeBIP0084,
				AccountName: name,
			},
		)
		require.NoError(t, err)

		// Snapshot the post-derivation counts for the rejection test's
		// before/after comparison through the same Store read boundary.
		account, err := w.store.GetAccount(t.Context(), db.GetAccountQuery{
			WalletID:    w.id,
			Scope:       db.KeyScopeBIP0084,
			Name:        &name,
			SkipBalance: true,
		})
		require.NoError(t, err)

		accounts = append(accounts, *account)
		scripts = append(scripts, addr.ScriptPubKey)
	}

	// A positive window forces recovery to derive beyond stored addresses;
	// nil legacy stores select the existing SQL recovery derivation path.
	s := newTestSyncer(Config{
		RecoveryWindow: testScanRecoveryWindow,
		ChainParams:    &chainParams,
	}, nil, nil, &mockTxPublisher{}, w.store, w.id)

	return s, accounts, scripts
}

// TestSyncerRecoveryExcludesNoChainSyncAccounts verifies that full SQL recovery
// watches only the ordinary account, with the same count as ordinary targeting.
func TestSyncerRecoveryExcludesNoChainSyncAccounts(t *testing.T) {
	t.Parallel()

	// Check the same admission policy at both lookahead depths, using a
	// separate fixture so each subtest starts from independent account
	// data.
	for _, window := range []uint32{0, testScanRecoveryWindow} {
		t.Run(fmt.Sprintf("window %d", window), func(t *testing.T) {
			t.Parallel()

			// Arrange: Persist both policies and their addresses so
			// full recovery must filter horizon admission as well
			// as already-materialized watches.
			s, accounts, scripts := newSQLRecoverySyncer(t)
			s.cfg.RecoveryWindow = window
			targets := []AccountSelector{
				NewAccountSelectorByNumber(
					waddrmgr.KeyScopeBIP0084,
					AccountNumber(*accounts[0].AccountNumber),
				),
			}

			allDefaultTargets := make(
				[]AccountSelector, 0,
				len(waddrmgr.DefaultKeyScopes),
			)
			for _, scope := range waddrmgr.DefaultKeyScopes {
				allDefaultTargets = append(
					allDefaultTargets,
					NewAccountSelectorByNumber(
						scope,
						waddrmgr.DefaultAccountNum,
					),
				)
			}

			// Act: Initialize full recovery, single-account
			// ordinary targeting, and all-defaults targeting from
			// the same persisted snapshot.
			full, err := s.loadFullScanState(t.Context())
			require.NoError(t, err)
			targeted, err := s.loadTargetedScanState(
				t.Context(), &scanReq{targets: targets},
			)
			require.NoError(t, err)
			allDefaults, err := s.loadTargetedScanState(
				t.Context(),
				&scanReq{targets: allDefaultTargets},
			)
			require.NoError(t, err)
			fullScripts, err := full.BuildCFilterData()
			require.NoError(t, err)
			targetedScripts, err := targeted.BuildCFilterData()
			require.NoError(t, err)
			allDefaultScripts, err := allDefaults.BuildCFilterData()
			require.NoError(t, err)

			// Assert: Single-account targeting watches only the
			// ordinary BIP-84 account, while full recovery watches
			// all four seeded default accounts and excludes the
			// NoChainSync account completely.
			wantTargetedCount := int(
				2*window + accounts[0].ExternalKeyCount +
					accounts[0].InternalKeyCount,
			)
			wantFullCount := int(
				uint32(len(waddrmgr.DefaultKeyScopes))*2*window +
					accounts[0].ExternalKeyCount +
					accounts[0].InternalKeyCount,
			)
			require.Equal(t, wantFullCount, full.WatchListSize())
			require.Equal(
				t, wantTargetedCount, targeted.WatchListSize(),
			)
			require.Contains(t, fullScripts, scripts[0])
			require.NotContains(t, fullScripts, scripts[1])
			require.ElementsMatch(
				t, fullScripts, allDefaultScripts,
			)

			for _, script := range targetedScripts {
				require.Contains(t, fullScripts, script)
			}
		})
	}
}

// TestSyncerRecoveryRejectsPersistedNoChainSync verifies SQL exclusion uses
// normal target resolution without changing persisted recovery horizons.
func TestSyncerRecoveryRejectsPersistedNoChainSync(t *testing.T) {
	t.Parallel()

	// Check the same admission policy at both lookahead depths, using a
	// separate fixture so each subtest starts from independent account
	// data.
	for _, window := range []uint32{0, testScanRecoveryWindow} {
		t.Run(fmt.Sprintf("window %d", window), func(t *testing.T) {
			t.Parallel()

			// Arrange: Use the real stored policy and retain the
			// key counts after fixture derivation, so a partial
			// recovery mutation remains observable.
			s, accounts, _ := newSQLRecoverySyncer(t)
			s.cfg.RecoveryWindow = window
			before := accounts[1]
			targets := []AccountSelector{
				NewAccountSelectorByNumber(
					waddrmgr.KeyScopeBIP0084,
					AccountNumber(*before.AccountNumber),
				),
			}

			// Act: Request recovery for the excluded account at
			// this window size.
			state, err := s.loadTargetedScanState(
				t.Context(), &scanReq{targets: targets},
			)

			// Assert: SQL excludes the account from target resolution,
			// which returns the normal missing-account error without
			// exposing state or advancing either stored branch count.
			require.ErrorIs(t, err, db.ErrAccountNotFound)
			require.Nil(t, state)
			after, err := s.store.GetAccount(
				t.Context(), db.GetAccountQuery{
					WalletID:    s.walletID,
					Scope:       before.KeyScope,
					Name:        &before.AccountName,
					SkipBalance: true,
				},
			)
			require.NoError(t, err)
			require.Equal(
				t, before.ExternalKeyCount, after.ExternalKeyCount,
			)
			require.Equal(
				t, before.InternalKeyCount, after.InternalKeyCount,
			)
		})
	}
}

// TestStoreScanHorizonsGetAccountKeepsImportedXpub verifies that targeted scan
// horizon reads skip only keyless targets while preserving both derived and
// imported xpub targets matched by immutable (Scope, AccountID).
func TestStoreScanHorizonsGetAccountKeepsImportedXpub(t *testing.T) {
	t.Parallel()

	// Arrange: Build one derived account, one keyless target, and one
	// imported xpub account with distinct immutable store IDs.
	const walletID uint32 = 22

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{}, nil, nil, &mockTxPublisher{}, store, walletID,
	)

	derivedID := uint32(1)
	derivedNum := uint32(0)
	importedID := uint32(5)

	derivedInfo := db.AccountInfo{
		AccountID:        &derivedID,
		AccountNumber:    &derivedNum,
		AccountName:      waddrmgr.DefaultAccountName,
		ExternalKeyCount: 8,
		InternalKeyCount: 4,
		KeyScope:         db.KeyScope(waddrmgr.KeyScopeBIP0084),
	}
	importedXpubInfo := db.AccountInfo{
		AccountID:        &importedID,
		AccountNumber:    nil,
		AccountName:      "imported-xpub",
		ExternalKeyCount: 6,
		InternalKeyCount: 2,
		KeyScope:         db.KeyScope(waddrmgr.KeyScopeBIP0084),
		IsImported:       true,
		PublicKey:        []byte(storeDerivationAccountPubKey(t).String()),
	}

	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:      walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	}).Return([]db.AccountInfo{derivedInfo, importedXpubInfo}, nil).Once()

	// Act: Load targeted scan horizons across derived, keyless, and imported
	// xpub targets.
	scanAccounts, err := s.storeScanHorizons(t.Context(), []scanTarget{
		{
			Scope:     waddrmgr.KeyScopeBIP0084,
			AccountID: &derivedID,
		},
		{
			Scope:   waddrmgr.KeyScopeBIP0084,
			Keyless: true,
		},
		{
			Scope:     waddrmgr.KeyScopeBIP0084,
			AccountID: &importedID,
		},
	})

	// Assert: The keyless target was skipped while both keyed accounts emitted
	// horizons under their immutable AccountIDs.
	require.NoError(t, err)

	props := scanAccountProps(scanAccounts)
	require.Len(t, props, 2)

	byName := make(map[string]*waddrmgr.AccountProperties, len(props))
	for _, prop := range props {
		byName[prop.AccountName] = prop
	}

	defaultProps := byName[derivedInfo.AccountName]
	require.NotNil(t, defaultProps)
	require.Equal(t, derivedID, defaultProps.AccountNumber)
	require.Equal(t, waddrmgr.KeyScopeBIP0084, defaultProps.KeyScope)
	require.Equal(t, derivedInfo.ExternalKeyCount,
		defaultProps.ExternalKeyCount)
	require.Equal(t, derivedInfo.InternalKeyCount,
		defaultProps.InternalKeyCount)

	importedProps := byName[importedXpubInfo.AccountName]
	require.NotNil(t, importedProps)
	require.Equal(t, importedID, importedProps.AccountNumber)
	require.Equal(t, waddrmgr.KeyScopeBIP0084, importedProps.KeyScope)
	require.Equal(t, importedXpubInfo.ExternalKeyCount,
		importedProps.ExternalKeyCount)
	require.Equal(t, importedXpubInfo.InternalKeyCount,
		importedProps.InternalKeyCount)

	store.AssertExpectations(t)
}

// TestStoreScanHorizonsListAccountsKeepsImportedXpub verifies untargeted scan
// horizon reads skip only the keyless imported-address bucket while preserving
// a true imported xpub account's lookahead horizon under its non-masked
// waddrmgr account number.
func TestStoreScanHorizonsListAccountsKeepsImportedXpub(t *testing.T) {
	t.Parallel()

	// Arrange: a real store-backed syncer with the default derived account at
	// number 0 and an imported-xpub account whose Store AccountNumber is
	// masked but whose waddrmgr account number is distinct.
	s, mgr, dbConn := newStoreScanSyncer(t)

	scope := waddrmgr.KeyScopeBIP0084
	importedNumber := createImportedXpubAccount(
		t, s, mgr, dbConn, scope, "imported-xpub",
	)

	// Act: load all scan horizons from the store.
	scanAccounts, err := s.storeScanHorizons(t.Context(), nil)

	// Assert: the imported xpub is preserved with its non-masked derivation
	// number rather than colliding with the default account at number 0.
	require.NoError(t, err)

	props := scanAccountProps(scanAccounts)

	byName := make(map[string]*waddrmgr.AccountProperties, len(props))
	for _, prop := range props {
		byName[prop.AccountName] = prop
	}

	defaultProps := byName[waddrmgr.DefaultAccountName]
	require.NotNil(t, defaultProps)
	require.Equal(t, uint32(waddrmgr.DefaultAccountNum),
		defaultProps.AccountNumber)

	importedProps := byName["imported-xpub"]
	require.NotNil(t, importedProps)
	require.Equal(t, importedNumber, importedProps.AccountNumber)
	require.Equal(t, scope, importedProps.KeyScope)
	require.True(t, importedProps.IsWatchOnly)
}

// newStoreScanSyncer builds a store-backed syncer over a real, freshly created
// and unlocked waddrmgr-backed wallet. It returns the syncer and the open
// *waddrmgr.Manager so tests can resolve internal (non-masked) account numbers
// the same way production identity resolution does. resolveScanTargets reads
// one Store account snapshot; on kvdb the row IDs in that snapshot are those
// internal numbers, so a real manager is required to exercise it.
func newStoreScanSyncer(t *testing.T) (*syncer, *waddrmgr.Manager,
	walletdb.DB) {

	t.Helper()

	dbConn, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)

	const (
		pubPass  = "pub"
		privPass = "priv"
	)

	seed := bytes.Repeat([]byte{0x5A}, hdkeychain.RecommendedSeedLen)
	rootKey, err := hdkeychain.NewMaster(seed, &chaincfg.SimNetParams)
	require.NoError(t, err)

	var mgr *waddrmgr.Manager

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		err := waddrmgr.Create(
			ns, rootKey, []byte(pubPass), []byte(privPass),
			&chaincfg.SimNetParams, &waddrmgr.FastScryptOptions,
			time.Time{},
		)
		if err != nil {
			return err
		}

		mgr, err = waddrmgr.Open(
			ns, []byte(pubPass), &chaincfg.SimNetParams,
		)

		return err
	})
	require.NoError(t, err)

	// Unlock the manager so scoped key managers can derive new accounts.
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgrNamespaceKey)
		return mgr.Unlock(ns, []byte(privPass))
	})
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	// Create and open a real transaction store so the full targeted-scan
	// flow (active addresses and watched outputs) can read through the
	// Store rather than relying on mocks.
	var txStore *wtxmgr.Store

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)

		err := wtxmgr.Create(ns)
		if err != nil {
			return err
		}

		txStore, err = wtxmgr.Open(ns, &chaincfg.SimNetParams)

		return err
	})
	require.NoError(t, err)

	store := kvdb.NewStore(dbConn, txStore, mgr)
	s := newTestSyncer(
		Config{
			// Scans register their stored results through this chain mock.
			Chain:       createTestChain(t),
			DB:          dbConn,
			ChainParams: &chaincfg.SimNetParams,
		}, mgr,
		txStore, &mockTxPublisher{}, store, 0,
	)

	return s, mgr, dbConn
}

// createImportedXpubAccount imports a watch-only xpub account into the real
// manager-backed store and returns its non-masked internal waddrmgr account
// number. The Store masks an imported account's public AccountNumber to 0, so
// tests need the internal number to address the imported account distinctly
// from the default derived account that also owns number 0.
func createImportedXpubAccount(t *testing.T, s *syncer, mgr *waddrmgr.Manager,
	dbConn walletdb.DB, scope waddrmgr.KeyScope, name string) uint32 {

	t.Helper()

	seed := bytes.Repeat([]byte{0xC1}, hdkeychain.RecommendedSeedLen)
	master, err := hdkeychain.NewMaster(seed, &chaincfg.SimNetParams)
	require.NoError(t, err)

	masterPub, err := master.Neuter()
	require.NoError(t, err)

	_, err = s.store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			Scope:     db.KeyScope(scope),
			Name:      name,
			PublicKey: []byte(masterPub.String()),
		},
	)
	require.NoError(t, err)

	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	var internalNumber uint32

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgrNamespaceKey)

		internalNumber, err = scopedMgr.LookupAccount(ns, name)

		return err
	})
	require.NoError(t, err)

	return internalNumber
}

// TestStoreScanHorizonsTargetedImportedBucketSkipped verifies that a targeted
// rescan for the keyless legacy imported-address bucket, addressed by the
// reserved waddrmgr.ImportedAddrAccount AccountID, produces no horizon for the
// bucket. The bucket has no account row, so it is carried through unresolved
// and skipped before any horizon load; a passing run (no error, no horizon)
// proves it was skipped rather than mis-resolved.
func TestStoreScanHorizonsTargetedImportedBucketSkipped(t *testing.T) {
	t.Parallel()

	// Arrange: a store-backed syncer over a real manager and a single target
	// for the keyless imported-address bucket.
	s, _, _ := newStoreScanSyncer(t)

	targets := []AccountSelector{
		NewAccountSelectorByNumber(
			waddrmgr.KeyScopeBIP0084,
			AccountNumber(waddrmgr.ImportedAddrAccount),
		),
	}

	// Act: resolve the targets and load their horizons through the Store.
	resolved, initialHorizons, err := s.resolveScanTargets(
		t.Context(), targets,
	)
	require.NoError(t, err)
	require.Empty(t, initialHorizons)

	scanAccounts, err := s.storeScanHorizons(t.Context(), resolved)

	// Assert: the keyless bucket produced no horizon and no error.
	require.NoError(t, err)

	props := scanAccountProps(scanAccounts)
	require.Empty(t, props)
}

// TestStoreScanHorizonsTargetedImportedNotResolvedAsDerived checks a targeted
// rescan selects the derived default account by number and imported XPub by
// name, while rejecting numeric selection of the imported internal slot.
func TestStoreScanHorizonsTargetedImportedNotResolvedAsDerived(t *testing.T) {
	t.Parallel()

	// Arrange: a real KVDB-backed syncer with the default derived account at
	// number 0 and an imported-xpub account at a distinct internal slot.
	s, mgr, dbConn := newStoreScanSyncer(t)

	scope := waddrmgr.KeyScopeBIP0084
	importedNumber := createImportedXpubAccount(
		t, s, mgr, dbConn, scope, "imported-xpub",
	)

	// The imported account's internal slot differs from derived slot 0.
	require.NotEqual(t, uint32(waddrmgr.DefaultAccountNum), importedNumber)

	// Target the derived default account by number and the imported-xpub
	// account by name, and prepare a numeric probe of the internal slot.
	targets := []AccountSelector{
		NewAccountSelectorByNumber(scope, waddrmgr.DefaultAccountNum),
		NewAccountSelectorByName(scope, "imported-xpub"),
	}
	numericProbe := []AccountSelector{
		NewAccountSelectorByNumber(scope, AccountNumber(importedNumber)),
	}

	// Act: resolve both valid targets and probe the imported internal slot
	// numerically, then load horizons for the resolved targets.
	resolved, initialHorizons, err := s.resolveScanTargets(
		t.Context(), targets,
	)
	require.NoError(t, err)

	_, _, errNumImported := s.resolveScanTargets(t.Context(), numericProbe)
	require.ErrorIs(t, errNumImported, db.ErrAccountNotFound)

	// Both targets must resolve to their distinct immutable IDs before loading
	// tail-pass horizons.
	require.Len(t, resolved, 2)
	require.Len(t, initialHorizons, 2)
	require.Equal(t, uint32(waddrmgr.DefaultAccountNum),
		*resolved[0].AccountID)
	require.Equal(t, importedNumber, *resolved[1].AccountID)

	scanAccounts, err := s.storeScanHorizons(t.Context(), resolved)
	require.NoError(t, err)

	props := scanAccountProps(scanAccounts)

	// Assert: both horizons are emitted under distinct derivation numbers,
	// proving the imported target was resolved by name and not mis-resolved as
	// the default derived account at the shared masked number 0.
	require.Len(t, props, 2)

	byName := make(map[string]*waddrmgr.AccountProperties, len(props))
	for _, prop := range props {
		byName[prop.AccountName] = prop
	}

	defaultProps := byName[waddrmgr.DefaultAccountName]
	require.NotNil(t, defaultProps)
	require.Equal(t, uint32(waddrmgr.DefaultAccountNum),
		defaultProps.AccountNumber)
	require.False(t, defaultProps.IsWatchOnly)

	importedProps := byName["imported-xpub"]
	require.NotNil(t, importedProps)
	require.Equal(t, importedNumber, importedProps.AccountNumber)
	require.True(t, importedProps.IsWatchOnly)
}

// expectImportedScanAddresses expects the Store scan path to load raw imports
// using the accountless imported-address query shape.
func expectImportedScanAddresses(store *walletmock.Store,
	walletID uint32, items ...db.AddressInfo) {

	store.On("IterAddresses", mock.Anything, mock.MatchedBy(
		func(query db.ListAddressesQuery) bool {
			return query.WalletID == walletID &&
				query.AccountName == nil &&
				query.Scope == nil &&
				query.Page.Limit() == scanAddressPageLimit
		},
	)).Return(addressIter(items...)).Once()
}

// TestResolveScanTargetsDoesNotUseSQLAccountID verifies that a matching SQL
// row ID cannot stand in for a missing or different BIP44 account number.
func TestResolveScanTargetsDoesNotUseSQLAccountID(t *testing.T) {
	t.Parallel()

	// Arrange: both rows share the requested number as their SQL identity,
	// while their known path component is absent or different. These data-only
	// cases share the refusal fixture and assertions.
	otherNumber := uint32(12)

	tests := []struct {
		name   string
		number *uint32
	}{
		{
			name: "numberless import",
		},
		{
			name:   "mismatched number",
			number: &otherNumber,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: the bare Store mock supplies one imported row to a
			// SQL syncer; no legacy manager can translate its internal ID.
			number := uint32(7)
			scope := waddrmgr.KeyScopeBIP0084
			store := &walletmock.Store{}
			s := newTestSyncer(Config{}, nil, nil, nil, store, 3)
			store.On("ListAccounts", t.Context(), db.ListAccountsQuery{
				WalletID:      3,
				SkipBalance:   true,
				ChainSyncOnly: true,
			}).Return([]db.AccountInfo{
				{
					AccountID:     &number,
					AccountNumber: tc.number,
					AccountName:   "imported-xpub",
					KeyScope:      db.KeyScope(scope),
					IsImported:    true,
				},
			}, nil).Once()

			// Act: request that coincident row ID as a numeric selector.
			resolved, horizons, err := s.resolveScanTargets(
				t.Context(), []AccountSelector{
					NewAccountSelectorByNumber(
						scope, AccountNumber(number),
					),
				},
			)

			// Assert: neither row's ID becomes a path, so no target resolves.
			// The bare mock has no cleanup; verify its one read here.
			require.ErrorIs(t, err, db.ErrAccountNotFound)
			require.Nil(t, resolved)
			require.Nil(t, horizons)
			store.AssertExpectations(t)
		})
	}
}

// testSyncerAccount builds a minimal BIP84 AccountInfo fixture for syncer
// tests.
func testSyncerAccount(id, num *uint32, name string, imported bool,
	pubKey []byte) db.AccountInfo {

	return db.AccountInfo{
		AccountID:     id,
		AccountNumber: num,
		AccountName:   name,
		KeyScope:      db.KeyScope(waddrmgr.KeyScopeBIP0084),
		IsImported:    imported,
		PublicKey:     pubKey,
	}
}

// TestResolveScanTargetsSQLDerivedOnly verifies SQL numeric selectors match
// derived accounts only while named selectors resolve coexisting imported rows
// into immutable (Scope, AccountID) scan targets from one ListAccounts call.
func TestResolveScanTargetsSQLDerivedOnly(t *testing.T) {
	t.Parallel()

	// Arrange: Build one derived account 0 and two imported accounts in the
	// same scope (one at account 0, one at 5) with addrStore == nil for SQL.
	derivedID := uint32(1)
	derivedNum := uint32(0)
	importedID := uint32(2)
	importedNum := uint32(0)
	importedFiveID := uint32(3)
	importedFiveNum := uint32(5)
	scope := waddrmgr.KeyScopeBIP0084
	pubKey := []byte(storeDerivationAccountPubKey(t).String())
	store := &walletmock.Store{}
	s := newTestSyncer(Config{}, nil, nil, nil, store, 3)

	snapshot := []db.AccountInfo{
		testSyncerAccount(
			&derivedID, &derivedNum, waddrmgr.DefaultAccountName,
			false, nil,
		),
		testSyncerAccount(
			&importedID, &importedNum, "ext-zero", true, pubKey,
		),
		testSyncerAccount(
			&importedFiveID, &importedFiveNum, "ext-five", true,
			pubKey,
		),
	}

	store.On("ListAccounts", t.Context(), db.ListAccountsQuery{
		WalletID:      3,
		SkipBalance:   true,
		ChainSyncOnly: true,
	}).Return(snapshot, nil).Twice()

	// Act: Resolve derived 0 and imported "ext-zero", then probe numeric 5.
	resolved, horizons, err := s.resolveScanTargets(
		t.Context(), []AccountSelector{
			NewAccountSelectorByNumber(scope, 0),
			NewAccountSelectorByName(scope, "ext-zero"),
		},
	)
	_, _, errNumImported := s.resolveScanTargets(
		t.Context(), []AccountSelector{
			NewAccountSelectorByNumber(scope, 5),
		},
	)

	// Assert: Numeric 0 resolves derivedID, named "ext-zero" resolves
	// importedID preserving its real AccountNumber, and numeric 5 rejects the
	// imported account.
	require.NoError(t, err)
	require.Len(t, resolved, 2)
	require.Len(t, horizons, 2)
	require.Equal(t, derivedID, *resolved[0].AccountID)
	require.Equal(t, importedID, *resolved[1].AccountID)
	require.Equal(t, &derivedNum, horizons[0].derivedAccountNumber)
	require.Equal(t, &importedNum, horizons[1].derivedAccountNumber)
	require.ErrorIs(t, errNumImported, db.ErrAccountNotFound)
	store.AssertExpectations(t)
}

// TestLoadTargetedScanDataTailPassTracksRenamedID verifies Pass 1 calls
// ListAccounts once for horizon resolution and tail passes match by immutable
// (Scope, AccountID) even after the account is renamed and its prior name is
// reused by another account.
func TestLoadTargetedScanDataTailPassTracksRenamedID(t *testing.T) {
	t.Parallel()

	// Arrange: Pass 1 snapshot contains "alpha" (ID 10) and "beta" (ID 20);
	// Pass 2 renames ID 10 to "gamma" and assigns "alpha" to ID 20.
	const walletID uint32 = 19

	idOne := uint32(10)
	idTwo := uint32(20)
	scope := waddrmgr.KeyScopeBIP0084
	pubKey := []byte(storeDerivationAccountPubKey(t).String())

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)

	passOneAccounts := []db.AccountInfo{
		testSyncerAccount(&idOne, nil, "alpha", true, pubKey),
		testSyncerAccount(&idTwo, nil, "beta", true, pubKey),
	}
	passTwoAccounts := []db.AccountInfo{
		testSyncerAccount(&idOne, nil, "gamma", true, pubKey),
		testSyncerAccount(&idTwo, nil, "alpha", true, pubKey),
	}

	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:      walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	}).Return(passOneAccounts, nil).Twice()
	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:      walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	}).Return(passTwoAccounts, nil).Twice()

	for range 4 {
		store.On("IterAddresses", mock.Anything, mock.MatchedBy(
			func(query db.ListAddressesQuery) bool {
				return query.WalletID == walletID &&
					query.AccountName != nil
			},
		)).Return(addressIter()).Once()
	}

	expectImportedScanAddresses(store, walletID)
	expectImportedScanAddresses(store, walletID)
	store.On("ListOutputsToWatch", mock.Anything, walletID).Return(
		[]db.UtxoInfo(nil), nil,
	).Twice()

	req := &scanReq{
		typ:     scanTypeTargeted,
		targets: []AccountSelector{NewAccountSelectorByName(scope, "alpha")},
	}

	// Act: Execute Pass 1, then Pass 2 on the mutated account table.
	horizonsPass1, _, _, errPass1 := s.loadTargetedScanData(t.Context(), req)
	horizonsPass2, _, _, errPass2 := s.loadTargetedScanData(t.Context(), req)

	// Assert: Both passes follow immutable ID 10 ("gamma" on tail pass) rather
	// than switching to ID 20 ("alpha" after reuse).
	require.NoError(t, errPass1)
	require.NoError(t, errPass2)
	require.Len(t, req.resolvedTargets, 1)
	require.Equal(t, idOne, *req.resolvedTargets[0].AccountID)
	require.Len(t, horizonsPass1, 1)
	require.Equal(t, "alpha", horizonsPass1[0].props.AccountName)
	require.Len(t, horizonsPass2, 1)
	require.Equal(t, idOne, *horizonsPass2[0].accountID)
	require.Equal(t, "gamma", horizonsPass2[0].props.AccountName)
	store.AssertExpectations(t)
}

// TestStampRecoveryAccountIDsCarriesStableID verifies that the scan state keeps
// the stable account ID registered from the loaded account snapshot, so horizon
// emission does not need a later name lookup that could race an account rename.
// setStoreAccount registers that identity before Initialize; this asserts an
// emitted horizon still carries it after the account is renamed.
func TestStampRecoveryAccountIDsCarriesStableID(t *testing.T) {
	t.Parallel()

	scanState := NewRecoveryState(0, &chainParams, nil)

	// The untargeted full scan keys recovery state on the durable row ID,
	// deliberately unequal to the account's real BIP44 number.
	const (
		storeID       uint32 = 77
		accountNumber uint32 = 5
	)

	props := &waddrmgr.AccountProperties{
		KeyScope:      waddrmgr.KeyScopeBIP0084,
		AccountNumber: storeID,
		AccountName:   "before-rename",
		AccountPubKey: storeDerivationAccountPubKey(t),
		AddrSchema: &waddrmgr.ScopeAddrSchema{
			ExternalAddrType: waddrmgr.WitnessPubKey,
			InternalAddrType: waddrmgr.WitnessPubKey,
		},
	}
	scanState.accountNames[waddrmgr.AccountScope{
		Scope:   props.KeyScope,
		Account: props.AccountNumber,
	}] = props.AccountName

	id, number := storeID, accountNumber
	require.NoError(t, scanState.setStoreAccount(props, &id, &number))

	// A later rename must not change what an emitted horizon carries.
	props.AccountName = "after-rename"
	horizons := scanHorizonParams(scanState, map[waddrmgr.BranchScope]uint32{
		{
			Scope:   props.KeyScope,
			Account: props.AccountNumber,
			Branch:  waddrmgr.ExternalBranch,
		}: 3,
	})
	require.Len(t, horizons, 1)
	require.NotNil(t, horizons[0].AccountID)
	require.Equal(t, storeID, *horizons[0].AccountID)
	require.Equal(t, "before-rename", horizons[0].AccountName)
}

// TestRefreshLiveWatches verifies one persisted snapshot supplies the receiving
// addresses and outpoints installed by the Wallet's existing live refresh.
func TestRefreshLiveWatches(t *testing.T) {
	t.Parallel()

	// Arrange: Return one receiving script and output from the combined Store
	// read. Strict mocks require their converted identities at the native
	// boundary and reject the former separately timed recovery reads.
	const walletID uint32 = 1

	store := &walletmock.Store{}
	chainSource := &bwmock.Chain{}
	s := newTestSyncer(
		Config{
			Chain:       chainSource,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, walletID,
	)
	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)
	paymentScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	outpoint := wire.OutPoint{
		Hash:  chainhash.Hash{1},
		Index: 1,
	}
	store.On("LoadWatchSet", mock.Anything, walletID).Return(
		db.WatchSet{
			AddressScripts: [][]byte{
				paymentScript,
			},
			Outputs: []db.WatchedOutput{{
				OutPoint: outpoint,
				PkScript: paymentScript,
			}},
		}, nil,
	).Once()
	chainSource.On(
		"WatchAddrsFromTip", mock.Anything, []address.Address{addr},
	).Return(nil).Once()
	chainSource.On("NotifySpent", []*wire.OutPoint{&outpoint}).
		Return(nil).Once()

	// Act: Refresh through the same method used by openSubscription and by
	// the worker after committed scan results introduce new interests.
	ev := newMockEventSub(chainSource)
	err = s.refreshLiveWatches(t.Context(), ev.sub)

	// Assert: Both native calls preserve the Store-selected identities;
	// expectations verify one coherent read and one installation per group.
	require.NoError(t, err)
	store.AssertExpectations(t)
	chainSource.AssertExpectations(t)
}

// TestRefreshLiveWatchesStoreError verifies a failed coherent read preserves
// its causal error before either native subscription group is installed.
func TestRefreshLiveWatchesStoreError(t *testing.T) {
	t.Parallel()

	// Arrange: Fail the combined Store read. Leave all other reads and native
	// calls without expectations so installation cannot follow a failed read.
	const walletID uint32 = 1

	store := &walletmock.Store{}
	chainSource := &bwmock.Chain{}
	s := newTestSyncer(
		Config{
			Chain:       chainSource,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, walletID,
	)
	store.On("LoadWatchSet", mock.Anything, walletID).
		Return(db.WatchSet{}, errDBMock).Once()

	// Act: Attempt the worker's refresh against the failed snapshot lookup.
	ev := newMockEventSub(chainSource)
	err := s.refreshLiveWatches(t.Context(), ev.sub)

	// Assert: Callers can identify the Store failure through error wrapping,
	// and the strict mocks verify the single read without native activation.
	require.ErrorIs(t, err, errDBMock)
	store.AssertExpectations(t)
	chainSource.AssertExpectations(t)
}

// TestRefreshLiveWatchesInvalidScript verifies a persisted script without an
// address is rejected before native interests can be incompletely installed.
func TestRefreshLiveWatchesInvalidScript(t *testing.T) {
	t.Parallel()

	// Arrange: Return a non-address imported script from the combined read.
	// Store returns scripts without decoding their receiving addresses, so the
	// Wallet must reject this row before any registration can begin.
	const walletID uint32 = 1

	store := &walletmock.Store{}
	chainSource := &bwmock.Chain{}
	s := newTestSyncer(
		Config{
			Chain:       chainSource,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, walletID,
	)
	script := []byte{txscript.OP_RETURN}
	store.On("LoadWatchSet", mock.Anything, walletID).Return(
		db.WatchSet{
			AddressScripts: [][]byte{
				script,
			},
		}, nil,
	).Once()

	// Act: Refresh from the snapshot containing no receiving address.
	ev := newMockEventSub(chainSource)
	err := s.refreshLiveWatches(t.Context(), ev.sub)

	// Assert: Preserve the scan reader's identifiable missing-address failure;
	// strict mocks verify one snapshot read and forbid native activation.
	require.ErrorIs(t, err, db.ErrAddressNotFound)
	store.AssertExpectations(t)
	chainSource.AssertExpectations(t)
}

// TestStoreScanAddresses verifies scan address reads use paginated store
// address queries.
func TestStoreScanAddresses(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer and one stored address script.
	const walletID uint32 = 15

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)

	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	accounts := []db.AccountInfo{{
		AccountName: waddrmgr.DefaultAccountName,
		KeyScope:    db.KeyScopeBIP0084,
	}}
	// Require scan-only selection at the Store boundary before loading rows.
	store.On("ListAccounts", mock.Anything, mock.MatchedBy(
		func(query db.ListAccountsQuery) bool {
			return query.WalletID == walletID && query.SkipBalance &&
				query.ChainSyncOnly
		},
	)).Return(accounts, nil).Once()

	store.On("IterAddresses", mock.Anything, mock.MatchedBy(
		func(query db.ListAddressesQuery) bool {
			return query.WalletID == walletID &&
				query.AccountName != nil &&
				*query.AccountName == waddrmgr.DefaultAccountName &&
				query.Scope != nil &&
				*query.Scope == db.KeyScopeBIP0084 &&
				query.Page.Limit() == scanAddressPageLimit
		},
	)).Return(addressIter(db.AddressInfo{ScriptPubKey: pkScript})).Once()
	expectImportedScanAddresses(store, walletID)

	// Act: Load scan addresses from the store.
	addrs, err := s.storeScanAddresses(t.Context())

	// Assert: The stored script was converted into a scan address.
	require.NoError(t, err)
	require.Len(t, addrs, 1)
	require.Equal(t, addr.EncodeAddress(), addrs[0].EncodeAddress())
	store.AssertExpectations(t)
}

// TestStoreScanAddressesIncludesImportedAlias verifies raw imported addresses
// are loaded from the reserved imported account alias even though ListAccounts
// does not materialize that pseudo-account.
func TestStoreScanAddressesIncludesImportedAlias(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer with one materialized scope and a
	// raw imported address exposed only through the imported alias.
	const walletID uint32 = 24

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)

	addr, err := address.NewAddressPubKeyHash(
		bytes.Repeat([]byte{0x24}, 20), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	accounts := []db.AccountInfo{{
		AccountName: waddrmgr.DefaultAccountName,
		KeyScope:    db.KeyScopeBIP0084,
	}}
	// Require scan-only selection at the Store boundary before loading rows.
	store.On("ListAccounts", mock.Anything, mock.MatchedBy(
		func(query db.ListAccountsQuery) bool {
			return query.WalletID == walletID && query.SkipBalance &&
				query.ChainSyncOnly
		},
	)).Return(accounts, nil).Once()

	store.On("IterAddresses", mock.Anything, mock.MatchedBy(
		func(query db.ListAddressesQuery) bool {
			return query.WalletID == walletID &&
				query.AccountName != nil &&
				*query.AccountName == waddrmgr.DefaultAccountName &&
				query.Scope != nil &&
				*query.Scope == db.KeyScopeBIP0084
		},
	)).Return(addressIter()).Once()
	expectImportedScanAddresses(
		store, walletID, db.AddressInfo{ScriptPubKey: pkScript},
	)

	// Act: Load scan addresses from the store.
	addrs, err := s.storeScanAddresses(t.Context())

	// Assert: The raw imported address was included in the scan set.
	require.NoError(t, err)
	require.Len(t, addrs, 1)
	require.Equal(t, addr.EncodeAddress(), addrs[0].EncodeAddress())
	store.AssertExpectations(t)
}

// TestStoreScanAddressesIncludesRawImportOnlyScope verifies raw imports are
// watched even when their key scope has no materialized account rows.
func TestStoreScanAddressesIncludesRawImportOnlyScope(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer where ListAccounts returns no
	// account rows, but the default BIP84 raw-import alias has one address.
	const walletID uint32 = 25

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)

	addr, err := address.NewAddressPubKeyHash(
		bytes.Repeat([]byte{0x25}, 20), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	// Require scan-only selection at the Store boundary before loading rows.
	store.On("ListAccounts", mock.Anything, mock.MatchedBy(
		func(query db.ListAccountsQuery) bool {
			return query.WalletID == walletID && query.SkipBalance &&
				query.ChainSyncOnly
		},
	)).Return([]db.AccountInfo(nil), nil).Once()

	expectImportedScanAddresses(
		store, walletID, db.AddressInfo{ScriptPubKey: pkScript},
	)

	// Act: Load scan addresses from the store.
	addrs, err := s.storeScanAddresses(t.Context())

	// Assert: The raw imported-only scope was probed and included.
	require.NoError(t, err)
	require.Len(t, addrs, 1)
	require.Equal(t, addr.EncodeAddress(), addrs[0].EncodeAddress())
	store.AssertExpectations(t)
}

// TestStoreScanAddressesNonDefaultScope verifies that SQL recovery watches
// both branches of an eligible custom scope.
func TestStoreScanAddressesNonDefaultScope(t *testing.T) {
	t.Parallel()

	// Arrange: Store one external and one internal address in a custom scope.
	const walletID uint32 = 23

	// A purpose outside waddrmgr.DefaultKeyScopes is a non-default scope.
	nonDefault := db.KeyScope{Purpose: 1017, Coin: 0}

	externalAddr, err := address.NewAddressPubKeyHash(
		bytes.Repeat([]byte{0x01}, 20), &chainParams,
	)
	require.NoError(t, err)
	externalScript, err := txscript.PayToAddrScript(externalAddr)
	require.NoError(t, err)

	internalAddr, err := address.NewAddressPubKeyHash(
		bytes.Repeat([]byte{0x02}, 20), &chainParams,
	)
	require.NoError(t, err)
	internalScript, err := txscript.PayToAddrScript(internalAddr)
	require.NoError(t, err)

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil,
		&mockTxPublisher{}, store, walletID,
	)

	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:      walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	}).Return([]db.AccountInfo{{
		AccountName: "custom",
		KeyScope:    nonDefault,
	}}, nil).Once()

	store.On("IterAddresses", mock.Anything, mock.MatchedBy(
		func(query db.ListAddressesQuery) bool {
			return query.WalletID == walletID &&
				query.AccountName != nil &&
				*query.AccountName == "custom" &&
				query.Scope != nil && *query.Scope == nonDefault
		},
	)).Return(addressIter(
		db.AddressInfo{
			ScriptPubKey: externalScript,
			Branch:       waddrmgr.ExternalBranch,
		},
		db.AddressInfo{
			ScriptPubKey: internalScript,
			Branch:       waddrmgr.InternalBranch,
		},
	)).Once()
	expectImportedScanAddresses(store, walletID)

	// Act: Load persisted recovery watches.
	addrs, err := s.storeScanAddresses(t.Context())

	// Assert: Both branches are watched.
	require.NoError(t, err)
	require.ElementsMatch(
		t, []address.Address{externalAddr, internalAddr}, addrs,
	)
	store.AssertExpectations(t)
}

// TestStoreScanAddressesKVDBCustomScope verifies that recovery uses KVDB's
// watch selection: custom scopes include change and raw imports but exclude
// external derived addresses.
func TestStoreScanAddressesKVDBCustomScope(t *testing.T) {
	t.Parallel()

	// Arrange: Commit an external child, a change child and an imported key
	// in one custom scope of a real wallet.
	s, mgr, dbConn := newStoreScanSyncer(t)

	key, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	wif, err := btcutil.NewWIF(key, mgr.ChainParams(), true)
	require.NoError(t, err)

	var want []address.Address

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		scope, err := mgr.NewScopedKeyManager(
			ns, waddrmgr.KeyScope{Purpose: 1017},
			waddrmgr.ScopeAddrMap[waddrmgr.KeyScopeBIP0084],
		)
		if err != nil {
			return err
		}

		_, err = scope.NextExternalAddresses(
			ns, waddrmgr.DefaultAccountNum, 1,
		)
		if err != nil {
			return err
		}

		change, err := scope.NextInternalAddresses(
			ns, waddrmgr.DefaultAccountNum, 1,
		)
		if err != nil {
			return err
		}

		stamp := mgr.SyncedTo()

		imported, err := scope.ImportPrivateKey(ns, wif, &stamp)
		if err != nil {
			return err
		}

		want = []address.Address{change[0].Address(), imported.Address()}

		return nil
	})
	require.NoError(t, err)

	// Act: Load the addresses used to initialize recovery.
	addrs, err := s.storeScanAddresses(t.Context())

	// Assert: The external child is not part of the recovery set.
	require.NoError(t, err)
	require.ElementsMatch(t, want, addrs)
}

// TestStoreScanStateZeroLookahead verifies that persisted child counts do not
// trigger rederivation when recovery is restricted to already stored targets.
func TestStoreScanStateZeroLookahead(t *testing.T) {
	t.Parallel()

	// Arrange: Supply nonzero child counts with no expected address-manager
	// calls, so reconstructing existing account horizons would fail the mock.
	addrStore := &bwmock.AddrStore{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, addrStore, nil,
		&mockTxPublisher{}, &walletmock.Store{}, 0,
	)

	accounts := []storeScanAccount{
		{
			props: &waddrmgr.AccountProperties{
				KeyScope:         waddrmgr.KeyScopeBIP0084,
				ExternalKeyCount: 3,
				InternalKeyCount: 2,
			},
		},
	}

	// Act: Initialize zero-lookahead recovery with persisted child counts
	// through the same recovery-state constructor used by scan loading.
	_, err := s.newStoreScanState(accounts, nil, nil)

	// Assert: Initialization succeeds without consulting the deriver, even
	// though the existing account children would normally seed its horizons.
	require.NoError(t, err)
	addrStore.AssertExpectations(t)
}

// TestStoreScanUnspent verifies scan UTXO reads use the store watch-output API.
func TestStoreScanUnspent(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer and one watch output.
	const walletID uint32 = 16

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)

	outpoint := wire.OutPoint{Hash: chainhash.Hash{0x16}, Index: 2}
	received := time.Unix(987, 0).UTC()
	utxos := []db.UtxoInfo{{
		OutPoint:     outpoint,
		Amount:       btcutil.Amount(1234),
		PkScript:     []byte{0x51},
		Received:     received,
		FromCoinBase: true,
		Height:       42,
	}}

	store.On(
		"ListOutputsToWatch", mock.Anything, walletID,
	).Return(utxos, nil).Once()

	// Act: Load scan UTXOs from the store.
	credits, err := s.storeScanUnspent(t.Context())

	// Assert: The store UTXO row was converted into a recovery credit.
	require.NoError(t, err)
	require.Len(t, credits, 1)
	require.Equal(t, outpoint, credits[0].OutPoint)
	require.Equal(t, utxos[0].Amount, credits[0].Amount)
	require.Equal(t, utxos[0].PkScript, credits[0].PkScript)
	require.Equal(t, received, credits[0].Received)
	require.Equal(t, int32(42), credits[0].Height)
	require.True(t, credits[0].FromCoinBase)
	store.AssertExpectations(t)
}

// TestLoadStoreScanDataTargetedWalletWide verifies an address-only rescan
// retains wallet-wide persisted inputs without an account horizon.
func TestLoadStoreScanDataTargetedWalletWide(t *testing.T) {
	t.Parallel()

	// Arrange: Request the raw-import bucket while the wallet also owns an
	// eligible account address and an output needing historical recovery.
	const walletID uint32 = 18

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)
	target := NewAccountSelectorByNumber(
		waddrmgr.KeyScopeBIP0084,
		AccountNumber(waddrmgr.ImportedAddrAccount),
	)
	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:      walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	}).Return([]db.AccountInfo{
		{
			AccountName: "eligible",
			KeyScope:    db.KeyScopeBIP0084,
		},
	}, nil).Twice()

	// Distinct scripts identify the eligible account address and raw import.
	var addresses []address.Address

	var scripts [][]byte

	for i := byte(1); i <= 2; i++ {
		addr, err := address.NewAddressPubKeyHash(
			bytes.Repeat([]byte{i}, 20), &chainParams,
		)
		require.NoError(t, err)
		script, err := txscript.PayToAddrScript(addr)
		require.NoError(t, err)

		addresses = append(addresses, addr)
		scripts = append(scripts, script)
	}

	store.On("IterAddresses", mock.Anything, mock.MatchedBy(
		func(query db.ListAddressesQuery) bool {
			return query.WalletID == walletID &&
				query.AccountName != nil &&
				*query.AccountName == "eligible" &&
				query.Scope != nil && *query.Scope == db.KeyScopeBIP0084
		},
	)).Return(addressIter(db.AddressInfo{ScriptPubKey: scripts[0]})).Once()
	expectImportedScanAddresses(
		store, walletID, db.AddressInfo{ScriptPubKey: scripts[1]},
	)

	outpoint := wire.OutPoint{Hash: chainhash.Hash{0x18}, Index: 1}
	store.On("ListOutputsToWatch", mock.Anything, walletID).Return(
		[]db.UtxoInfo{
			{
				OutPoint: outpoint,
				PkScript: scripts[0],
				Height:   db.UnminedHeight,
			},
		}, nil,
	).Once()

	// Act: Resolve the address-only selection and load its scan inputs;
	// having no derivation horizon must not narrow the persisted wallet reads.
	horizons, addrs, unspent, err := s.loadTargetedScanData(
		t.Context(), &scanReq{
			typ:     scanTypeTargeted,
			targets: []AccountSelector{target},
		},
	)

	// Assert: Both wallet addresses and the watched output survive despite
	// the requested raw-import bucket having no horizon to derive from.
	require.NoError(t, err)
	require.Empty(t, horizons)
	require.ElementsMatch(t, addresses, addrs)
	require.Len(t, unspent, 1)
	require.Equal(t, outpoint, unspent[0].OutPoint)
	store.AssertExpectations(t)
}

// TestLoadWalletScanDataStore verifies wallet scan-data loading uses the store
// when store wiring is available.
func TestLoadWalletScanDataStore(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store-backed syncer with one account, address, and
	// watch output.
	const walletID uint32 = 17

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, &mockTxPublisher{},
		store, walletID,
	)

	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	accountNumber3 := uint32(3)
	accountID3 := uint32(3)
	accounts := []db.AccountInfo{{
		AccountID:        &accountID3,
		AccountNumber:    &accountNumber3,
		AccountName:      waddrmgr.DefaultAccountName,
		ExternalKeyCount: 4,
		InternalKeyCount: 5,
		KeyScope:         db.KeyScopeBIP0084,
	}}
	// Require scan-only selection at the Store boundary before loading rows.
	store.On("ListAccounts", mock.Anything, mock.MatchedBy(
		func(query db.ListAccountsQuery) bool {
			return query.WalletID == walletID && query.SkipBalance &&
				query.ChainSyncOnly
		},
	)).Return(accounts, nil).Twice()

	store.On("IterAddresses", mock.Anything, mock.MatchedBy(
		func(query db.ListAddressesQuery) bool {
			return query.WalletID == walletID &&
				query.AccountName != nil &&
				*query.AccountName == waddrmgr.DefaultAccountName &&
				query.Scope != nil &&
				*query.Scope == db.KeyScopeBIP0084
		},
	)).Return(addressIter(db.AddressInfo{ScriptPubKey: pkScript})).Once()
	expectImportedScanAddresses(store, walletID)

	store.On(
		"ListOutputsToWatch", mock.Anything, walletID,
	).Return([]db.UtxoInfo{{
		OutPoint: wire.OutPoint{Hash: chainhash.Hash{0x17}, Index: 1},
		PkScript: pkScript,
		Height:   db.UnminedHeight,
	}}, nil).Once()

	// Act: Load wallet scan data through the store-backed path.
	horizons, addrs, unspent, err := s.loadWalletScanData(t.Context())

	// Assert: All scan initialization groups came from the store.
	require.NoError(t, err)
	require.Len(t, horizons, 1)
	require.Equal(t, uint32(3), horizons[0].props.AccountNumber)
	require.Len(t, addrs, 1)
	require.Equal(t, addr.EncodeAddress(), addrs[0].EncodeAddress())
	require.Len(t, unspent, 1)
	require.Equal(t, int32(-1), unspent[0].Height)
	store.AssertExpectations(t)
}

// TestExtractAddrEntries verifies address extraction from outputs.
func TestExtractAddrEntries(t *testing.T) {
	t.Parallel()

	// Arrange: Create a standard P2PKH output whose address and credit index
	// can be checked without any processor or persistence dependencies.
	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	txOut := &wire.TxOut{Value: 1000, PkScript: pkScript}

	// Act: Extract address entries from the output.
	entries := extractAddrEntries([]*wire.TxOut{txOut}, &chainParams)

	// Assert: Verify that the correct address was extracted.
	require.Len(t, entries, 1)
	require.Equal(t, addr.String(), entries[0].Address.String())
	require.Equal(t, uint32(0), entries[0].Credit.Index)
}

// matchRewindWalletParams returns a matcher for one wallet-scoped manual
// rescan rewind target.
func matchRewindWalletParams(walletID uint32,
	block waddrmgr.BlockStamp) any {

	return mock.MatchedBy(func(params db.RewindWalletParams) bool {
		if block.Height < 0 {
			return false
		}

		return params.WalletID == walletID &&
			params.Block.Height == uint32(block.Height) &&
			params.Block.Hash == block.Hash &&
			params.Block.Timestamp.Equal(block.Timestamp.UTC())
	})
}

// TestHandleScanReq verifies scan request handling.
func TestHandleScanReq(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and mocks to test handling
	// of different scan request types.
	mockAddrStore := &bwmock.AddrStore{}
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}
	mockTxStore := &bwmock.TxStore{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, mockAddrStore,
		mockTxStore, mockPublisher,
		store, 0,
	)

	// Case 1: Test handling of a rewind scan request. The current tip is at
	// height 100, so rewinding to height 50 uses the wallet-scoped Store
	// rewind while the decision also comes from the Store tip.
	start := waddrmgr.BlockStamp{Height: 50}
	req := &scanReq{
		typ:        scanTypeRewind,
		startBlock: start,
		done:       make(chan error, 1),
	}

	rewindHash := chainhash.Hash{50}
	rewindHeader := &wire.BlockHeader{
		Timestamp: time.Unix(50, 0).UTC(),
	}
	rewindBlock := waddrmgr.BlockStamp{
		Height:    start.Height,
		Hash:      rewindHash,
		Timestamp: rewindHeader.Timestamp,
	}

	preRewindTip := waddrmgr.BlockStamp{Height: 100}
	expectSyncedTip(store, preRewindTip)
	mockChain.On("GetBlockHash", int64(start.Height)).Return(
		&rewindHash, nil,
	).Once()
	mockChain.On("GetBlockHeader", &rewindHash).Return(
		rewindHeader, nil,
	).Once()
	store.On(
		"RewindWallet", mock.Anything,
		matchRewindWalletParams(0, rewindBlock),
	).Return(nil).Once()

	// Act: Dispatch the rewind scan request through handleScanReq so
	// syncer rewinds the wallet's synced tip via the Store.
	err := s.handleScanReq(t.Context(), req)

	// Assert: Rewind handling succeeds, transitions to syncing, resolves
	// req.done, and satisfies the Store rewind mock.
	require.NoError(t, err)
	require.Equal(t, syncStateSyncing, s.syncState())
	require.NoError(t, <-req.done)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// waitForAccountRescan drives single-shot waitForEvent calls until a queued
// account rescan has started and finished (or returned an error).
func waitForAccountRescan(ctx context.Context, s *syncer) error {
	err := s.waitForEvent(ctx)
	if err != nil {
		return err
	}

	for s.activeAccountRescan != nil {
		err = s.waitForEvent(ctx)
		if err != nil {
			return err
		}
	}

	return nil
}

// TestWaitForEvent verifies event loop idling and dispatch.
func TestWaitForEvent(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer for testing the event loop.
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, mockPublisher,
		store, uint32(0),
	)

	// Attach an active subscription to feed events into waitForEvent.
	ev := attachTestSubscription(t, s, mockChain)

	// Case 1: Test event handling when a chain notification arrives.
	ev.blockEvents <- chain.Event{}

	// Act & Assert: Call waitForEvent and verify it correctly processes
	// the arriving notification.
	err := s.waitForEvent(t.Context())
	require.NoError(t, err)

	// Case 2: Test event handling when a scan request arrives while synced
	// in live mode. The requested rewind start is at or beyond the current
	// synced tip, so the rewind is a no-op and live mode stays active.
	s.state.Store(uint32(syncStateSynced))

	s.inLiveMode = true
	s.scanReqChan <- &scanReq{typ: scanTypeRewind}

	expectSyncedTip(store, waddrmgr.BlockStamp{})

	// Act: Process the no-op rewind scan request through waitForEvent.
	err = s.waitForEvent(t.Context())

	// Assert: The no-op rewind succeeds without exiting live mode.
	require.NoError(t, err)
	require.True(t, s.inLiveMode)
}

// TestWaitForEventTargetedScanErrors verifies propagation of wrapped shutdown
// errors from mailbox account rescans after restoring syncStateSynced.
func TestWaitForEventTargetedScanErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
	}{
		{
			name: "scan canceled",
			err:  context.Canceled,
		},
		{
			name: "wallet shuts down",
			err:  ErrWalletShuttingDown,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Load real targets at the fixture's genesis
			// checkpoint and fail the first hash fetch with nil
			// hashes while state is rescanning.
			s, _, _ := newStoreScanSyncer(t)
			s.state.Store(uint32(syncStateSynced))

			mockChain := &bwmock.Chain{}
			s.cfg.Chain = mockChain
			s.cfg.SyncMethod = SyncMethodFullBlocks
			attachTestSubscription(t, s, mockChain)

			var observedState syncState

			mockChain.On("GetBlockHashes", int64(0), int64(0)).
				Run(func(mock.Arguments) {
					observedState = s.syncState()
				}).Return(([]chainhash.Hash)(nil), test.err).Once()
			require.NoError(t, s.requestScan(t.Context(), &scanReq{
				typ:        scanTypeTargeted,
				startBlock: waddrmgr.BlockStamp{Height: 0},
				targets: []AccountSelector{
					NewAccountSelectorByNumber(
						waddrmgr.KeyScopeBIP0084, 0,
					),
				},
			}))

			// Act: Drive the queued account rescan through
			// single-shot waitForEvent calls until completion.
			err := waitForAccountRescan(t.Context(), s)

			// Assert: Shutdown errors escape after restoring
			// syncStateSynced.
			require.ErrorIs(t, err, test.err)
			require.Equal(t, syncStateRescanning, observedState)
			require.Equal(t, syncStateSynced, s.syncState())
			mockChain.AssertExpectations(t)
		})
	}
}

// TestWaitForEventRewindFailure verifies that full-rewind failures still
// escape the mailbox instead of being treated as targeted-scan failures.
func TestWaitForEventRewindFailure(t *testing.T) {
	t.Parallel()

	// Arrange: Queue a full rewind whose Store write fails.
	store := &walletmock.Store{}
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(Config{Chain: mockChain}, nil, nil, nil, store, 0)
	s.state.Store(uint32(syncStateSynced))
	attachTestSubscription(t, s, mockChain)

	start := waddrmgr.BlockStamp{
		Hash:      chainhash.Hash{50},
		Height:    50,
		Timestamp: time.Unix(50, 0).UTC(),
	}
	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})
	store.On("RewindWallet", mock.Anything,
		matchRewindWalletParams(0, start),
	).Return(errDBMockSync).Once()
	require.NoError(t, s.requestScan(t.Context(), &scanReq{
		typ:        scanTypeRewind,
		startBlock: start,
	}))

	// Act: Process the accepted rewind through the mailbox.
	err := s.waitForEvent(t.Context())

	// Assert: The worker's caller receives the persistence failure.
	require.ErrorIs(t, err, errDBMockSync)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestSyncerFullRun verifies the full run loop coordination.
func TestSyncerFullRun(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and set up extensive mocks
	// to simulate a full run loop execution. The synced tip and unmined
	// transactions are read through the Store, keeping initialization on
	// the same committed metadata boundary as recovery.
	mockChain := &bwmock.Chain{}
	mockAddrStore := &bwmock.AddrStore{}
	mockPublisher := &mockTxPublisher{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, mockAddrStore, nil, mockPublisher,
		store, uint32(0),
	)

	// Mock initial chain sync sequence.
	mockChain.On("IsCurrent").Return(true).Once()
	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})

	// Mock rollback check dependencies. The store and the remote chain agree
	// across the scanned batch, so no rollback occurs.
	expectMatchingRollbackBatch(store, mockChain)

	// openSubscription enrolls a live subscription, reads an empty watch
	// set, registers it, and enables blocks, then advanceChainSync rechecks
	// the tip before entering Synced.
	ev := newMockEventSub(mockChain)
	mockChain.On("SubscribeChainEvents", mock.Anything).
		Return(ev.sub).Once()
	store.On("LoadWatchSet", mock.Anything, uint32(0)).
		Return(db.WatchSet{}, nil).Once()
	mockChain.On(
		"WatchAddrsFromTip", mock.Anything, []address.Address(nil),
	).Return(nil).Once()

	mockChain.On("NotifyBlocks").Return(nil).Once()

	// Mock advancement to the current best block (once to open the
	// subscription, once for the post-subscribe tip recheck).
	mockChain.On(
		"GetBestBlock",
	).Return(&chainhash.Hash{}, int32(100), nil).Twice()

	// Reading the unmined transactions to rebroadcast is the last step
	// before the loop waits for events. Cancel from that read, so the loop
	// stops in its event wait however long the earlier steps take, instead
	// of after a fixed delay that a slow machine can outlast.
	ctx, cancel := context.WithCancel(t.Context())
	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID:    0,
		UnminedOnly: true,
	}).Run(
		func(mock.Arguments) { cancel() },
	).Return([]db.TxInfo(nil), nil).Once()

	// Act: Execute the run loop through initialization and its next state
	// transition, using the persisted Store tip for the rollback check.
	err := s.run(ctx)

	// Assert: Initialization and idle processing finish cleanly when the
	// context ends, consuming each required Store and backend operation.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

var (
	errDBMockSync = errors.New("db error")
	errCFilter    = errors.New("not supported")
)

// expectMatchingRollbackBatch programs one checkRollback batch whose local and
// remote hashes agree, so the scan concludes no reorg occurred.
func expectMatchingRollbackBatch(store *walletmock.Store,
	mockChain *bwmock.Chain) {

	const (
		start uint32 = 91
		end   uint32 = 100
	)

	mockChain.On("GetBestBlock").
		Return(&chainhash.Hash{}, int32(end), nil).Once()

	localBlocks := make([]db.Block, 0, end-start+1)
	remoteHashes := make([]chainhash.Hash, 0, end-start+1)

	for i := start; i <= end; i++ {
		localBlocks = append(localBlocks, db.Block{
			Hash:   chainhash.Hash{byte(i)},
			Height: i,
		})
		remoteHashes = append(remoteHashes, chainhash.Hash{byte(i)})
	}

	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		StartHeight: start,
		EndHeight:   end,
	}).Return(localBlocks, nil).Once()

	mockChain.On(
		"GetBlockHashes", int64(start), int64(end),
	).Return(remoteHashes, nil).Once()
}

// TestBroadcastUnminedTxns_Error verifies error handling.
func TestBroadcastUnminedTxns_Error(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a store-backed syncer and mock an error during
	// unmined transaction retrieval.
	store := &walletmock.Store{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{}, nil, nil, mockPublisher,
		store, uint32(0),
	)

	store.On("ListTxns", mock.Anything, mock.Anything).Return(
		([]db.TxInfo)(nil), errDBMockSync,
	).Once()

	// Act & Assert: Verify that broadcasting unmined transactions
	// returns the expected database error.
	err := s.broadcastUnminedTxns(t.Context())
	require.Error(t, err)
}

// TestInitChainSync_BackendNotSynced verifies it waits/errors.
func TestInitChainSync_BackendNotSynced(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and mock the backend as not being
	// current to test initialization timeout.
	mockChain := &bwmock.Chain{}
	mockAddrStore := &bwmock.AddrStore{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{Chain: mockChain}, mockAddrStore, nil, mockPublisher,
		&walletmock.Store{}, 0,
	)

	mockChain.On("IsCurrent").Return(false).Once()

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	// Act: Initialize while the backend remains behind, letting the
	// context deadline end the existing readiness wait.
	err := s.initChainSync(ctx)

	// Assert: Readiness waiting preserves the caller's deadline rather
	// than progressing to rollback or watch registration.
	require.ErrorIs(t, err, context.DeadlineExceeded)
	mockChain.AssertExpectations(t)
}

// TestDispatchScanStrategy_CFilterFail verifies fallback.
func TestDispatchScanStrategy_CFilterFail(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a syncer and mock a CFilter retrieval failure
	// to test fallback to full block scanning.
	mockChain := &bwmock.Chain{}
	mockPublisher := &mockTxPublisher{}
	s := newTestSyncer(
		Config{Chain: mockChain, SyncMethod: SyncMethodAuto}, nil, nil,
		mockPublisher,
		&walletmock.Store{}, 0,
	)
	mockAddrStore := &bwmock.AddrStore{}
	scanState := NewRecoveryState(
		10, &chainParams, mockAddrStore,
	)
	hashes := []chainhash.Hash{{0x01}}

	mockChain.On(
		"GetCFilters", hashes, wire.GCSFilterRegular,
	).Return(([]*gcs.Filter)(nil), errCFilter).Once()

	msgBlock := wire.NewMsgBlock(wire.NewBlockHeader(
		1, &chainhash.Hash{}, &chainhash.Hash{}, 0, 0,
	))
	mockChain.On(
		"GetBlocks", hashes,
	).Return([]*wire.MsgBlock{msgBlock}, nil).Once()

	// Act: Dispatch the scan strategy when CFilters are not supported.
	results, err := s.dispatchScanStrategy(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify that the scan fell back to full blocks successfully.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestFilterBatch_MatchFound verifies logic when CFilter matches.
func TestFilterBatch_MatchFound(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer configured for CFilter scanning.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain, SyncMethod: SyncMethodCFilters},
		nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	// Create a filter that matches "data".
	data := []byte("match_me")
	filter, err := gcs.BuildGCSFilter(
		builder.DefaultP, builder.DefaultM, [16]byte{}, [][]byte{data},
	)
	require.NoError(t, err)

	// Setup scan state watching the data.
	scanState := NewRecoveryState(10, &chainParams, nil)

	mockAddr := &bwmock.Address{}
	mockAddr.On("ScriptAddress").Return(data)
	mockAddr.On("String").Return("addr")

	scopeState := scanState.StateForScope(waddrmgr.KeyScopeBIP0084)
	scopeState.ExternalBranch.AddAddr(0, mockAddr)

	hashes := []chainhash.Hash{{0x01}}
	mockChain.On(
		"GetCFilters", hashes, wire.GCSFilterRegular,
	).Return([]*gcs.Filter{filter}, nil).Once()

	// Expect full block fetch due to filter match.
	msgBlock := wire.NewMsgBlock(wire.NewBlockHeader(
		1, &chainhash.Hash{}, &chainhash.Hash{}, 0, 0,
	))
	mockChain.On("GetBlocks", hashes).Return(
		[]*wire.MsgBlock{msgBlock}, nil,
	).Once()

	mockChain.On("GetBlockHeaders", hashes).Return(
		[]*wire.BlockHeader{{}}, nil,
	).Once()

	// Act: Perform the scan.
	results, err := s.scanBatchWithCFilters(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify results.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestScanBatchWithCFilters_GetHeadersFail verifies error handling.
func TestScanBatchWithCFilters_GetHeadersFail(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer and mock CFilter success but header retrieval
	// failure.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(10, &chainParams, nil)
	hashes := []chainhash.Hash{{0x01}}

	filter, err := gcs.BuildGCSFilter(
		builder.DefaultP, builder.DefaultM, [16]byte{}, nil,
	)
	require.NoError(t, err)

	mockChain.On(
		"GetCFilters", hashes, wire.GCSFilterRegular,
	).Return([]*gcs.Filter{filter}, nil).Once()

	mockChain.On(
		"GetBlockHeaders", hashes,
	).Return(([]*wire.BlockHeader)(nil), errHeaders).Once()

	// Act: Attempt to scan the batch.
	results, err := s.scanBatchWithCFilters(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify error propagation.
	require.Nil(t, results)
	require.ErrorContains(t, err, "headers fail")
}

// TestFetchAndFilterBlocks_NonEmpty verifies block fetching and filtering
// when the scan state is NOT empty.
func TestFetchAndFilterBlocks_NonEmpty(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer with a non-empty scan state.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	scanState := NewRecoveryState(10, &chainParams, nil)
	scanState.AddWatchedOutPoint(&wire.OutPoint{Index: 0}, nil)

	hashes := []chainhash.Hash{{0x01}}
	mockChain.On(
		"GetBlockHashes", int64(10), int64(11),
	).Return(hashes, nil).Once()

	filter, err := gcs.BuildGCSFilter(
		builder.DefaultP, builder.DefaultM, [16]byte{}, nil,
	)
	require.NoError(t, err)
	mockChain.On(
		"GetCFilters", hashes, wire.GCSFilterRegular,
	).Return([]*gcs.Filter{filter}, nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(
		[]*wire.BlockHeader{{}}, nil).Once()

	// Act: Fetch and filter blocks.
	results, err := s.fetchAndFilterBlocks(
		t.Context(), scanState, 10, 11,
	)

	// Assert: Verify results.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestFetchAndFilterBlocks_Errors verifies error paths.
func TestFetchAndFilterBlocks_Errors(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer with a non-empty scan state and mock a hash
	// fetch failure.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(10, &chainParams, nil)
	scanState.AddWatchedOutPoint(&wire.OutPoint{Index: 0}, nil)

	mockChain.On(
		"GetBlockHashes", int64(10), int64(11),
	).Return([]chainhash.Hash(nil), errChainMock).Once()

	// Act: Attempt to fetch and filter blocks.
	results, err := s.fetchAndFilterBlocks(
		t.Context(), scanState, 10, 11,
	)

	// Assert: Verify error propagation.
	require.Nil(t, results)
	require.ErrorContains(t, err, "chain error")
}

// TestScanBatch_Empty verifies error when fetchAndFilterBlocks returns 0.
func TestScanBatch_Empty(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer that returns empty blocks during
	// a batch scan.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, uint32(0),
	)

	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		([]db.AccountInfo)(nil), nil).Twice()
	store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter()).Maybe()
	store.On("ListOutputsToWatch", mock.Anything, mock.Anything).Return(
		([]db.UtxoInfo)(nil), nil).Once()

	mockChain.On("GetBlockHashes", mock.Anything, mock.Anything).Return(
		[]chainhash.Hash{}, nil).Once()
	mockChain.On("GetBlockHeaders", []chainhash.Hash{}).Return(
		[]*wire.BlockHeader{}, nil).Once()

	// Act: Attempt to scan the batch.
	err := s.scanBatch(
		t.Context(), waddrmgr.BlockStamp{Height: 10}, 11,
	)

	// Assert: Verify that the empty batch error is returned.
	require.ErrorIs(t, err, ErrScanBatchEmpty)
}

// TestInitChainSync_Errors verifies initChainSync error paths.
func TestInitChainSync_Errors(t *testing.T) {
	t.Parallel()

	t.Run("CheckRollback_Failure", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a store-backed syncer where the synced-block
		// read fails during the rollback check.
		mockChain := &bwmock.Chain{}
		store := &walletmock.Store{}

		s := newTestSyncer(
			Config{Chain: mockChain}, nil, nil, nil,
			store, 0,
		)

		mockChain.On("IsCurrent").Return(true).Maybe()
		expectSyncedTip(store, waddrmgr.BlockStamp{
			Hash:   chainhash.Hash{0x01},
			Height: 100,
		})
		store.On(
			"ListSyncedBlocks", mock.Anything, mock.Anything,
		).Return(([]db.Block)(nil), errDBMock).Once()

		// Act: Attempt initialization.
		err := s.initChainSync(t.Context())

		// Assert: Verify error.
		require.ErrorContains(t, err, "db error")
	})
}

// TestHandleScanReq_Errors verifies handleScanReq error paths.
func TestHandleScanReq_Errors(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer already in syncing state.
	s := newTestSyncer(Config{}, nil, nil, nil, &walletmock.Store{}, 0)
	s.state.Store(uint32(syncStateSyncing))

	// Act: Attempt to handle a rewind scan request with a done channel.
	req := &scanReq{
		typ:  scanTypeRewind,
		done: make(chan error, 1),
	}
	err := s.handleScanReq(t.Context(), req)

	// Assert: Both return value and done channel report ErrStateForbidden.
	require.ErrorIs(t, err, ErrStateForbidden)
	require.ErrorIs(t, <-req.done, ErrStateForbidden)
}

// TestHandleScanReqRewindErrorDone verifies that handleScanReq resolves
// req.done with the terminal rewind error when scanWithRewind fails.
func TestHandleScanReqRewindErrorDone(t *testing.T) {
	t.Parallel()

	// Arrange: Fail chain hash lookup during scanWithRewind.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil, store, 0,
	)
	s.state.Store(uint32(syncStateSynced))

	hashErr := errors.New("block hash unavailable")

	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})
	mockChain.On("GetBlockHash", int64(50)).Return(
		(*chainhash.Hash)(nil), hashErr,
	).Once()

	req := &scanReq{
		typ:        scanTypeRewind,
		startBlock: waddrmgr.BlockStamp{Height: 50},
		done:       make(chan error, 1),
	}

	// Act: Handle the failing rewind request.
	err := s.handleScanReq(t.Context(), req)

	// Assert: Both return value and done channel carry the rewind error.
	require.ErrorIs(t, err, hashErr)
	require.ErrorIs(t, <-req.done, hashErr)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestSyncerRun_InitError verifies run failure when initChainSync fails.
func TestSyncerRun_InitError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer where initialization fails
	// because the synced-block read errors during the rollback check.
	mockChain := &bwmock.Chain{}
	addrStore := &bwmock.AddrStore{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, addrStore, nil, nil,
		store, uint32(0),
	)

	mockChain.On("IsCurrent").Return(true).Once()

	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})
	store.On("ListSyncedBlocks", mock.Anything, mock.Anything).Return(
		([]db.Block)(nil), errDBMock).Once()

	// Act: Run initialization until its first recorded-history read fails.
	err := s.run(t.Context())

	// Assert: The initialization failure retains its cause and consumes
	// only the expected tip and history reads.
	require.ErrorIs(t, err, errDBMock)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestDispatchScanStrategy_AutoFallback verifies fallback to full blocks
// when watchlist is too large.
func TestDispatchScanStrategy_AutoFallback(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer with a low filter item threshold to force
	// fallback.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{
			Chain:           mockChain,
			SyncMethod:      SyncMethodAuto,
			MaxCFilterItems: 1,
		}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(10, &chainParams, nil)

	// Add 2 items (threshold 1).
	credits := make([]wtxmgr.Credit, 2)
	for i := range credits {
		credits[i] = wtxmgr.Credit{
			OutPoint: wire.OutPoint{Index: uint32(i)},
			PkScript: []byte{0x00},
		}
	}

	err := scanState.Initialize(nil, nil, credits)
	require.NoError(t, err)

	hashes := []chainhash.Hash{{0x01}}
	msgBlock := wire.NewMsgBlock(wire.NewBlockHeader(
		1, &chainhash.Hash{}, &chainhash.Hash{}, 0, 0,
	))
	mockChain.On(
		"GetBlocks", hashes,
	).Return([]*wire.MsgBlock{msgBlock}, nil).Once()

	// Act: Dispatch the scan strategy.
	results, err := s.dispatchScanStrategy(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify results.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestBroadcastUnminedTxns_Success verifies successful broadcast.
func TestBroadcastUnminedTxns_Success(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer and mock successful unmined
	// transaction retrieval and broadcast.
	store := &walletmock.Store{}
	mockPublisher := &mockTxPublisher{}

	s := newTestSyncer(
		Config{}, nil, nil, mockPublisher,
		store, uint32(0),
	)

	tx := wire.NewMsgTx(1)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{0x10},
	}})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	store.On("ListTxns", mock.Anything, mock.Anything).Return(
		[]db.TxInfo{{
			Status:       db.TxStatusPublished,
			SerializedTx: serializeTx(t, tx),
		}}, nil,
	).Once()
	mockPublisher.On(
		"rebroadcast", mock.Anything, mock.Anything,
	).Return(nil).Once()

	// Act: Run the syncer retry loop against the single stored Published row.
	err := s.broadcastUnminedTxns(t.Context())

	// Assert: The active retry completes and both declared dependencies run
	// once; Pending filtering and ordering have their existing focused cases.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockPublisher.AssertExpectations(t)
}

// TestFilterBatch_EmptyFilter verifies that empty filters force download.
func TestFilterBatch_EmptyFilter(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer and mock an empty filter response.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain, SyncMethod: SyncMethodCFilters},
		nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	emptyFilter, err := gcs.BuildGCSFilter(
		builder.DefaultP, builder.DefaultM, [16]byte{}, nil,
	)
	require.NoError(t, err)

	scanState := NewRecoveryState(10, &chainParams, nil)
	hashes := []chainhash.Hash{{0x01}}
	mockChain.On(
		"GetCFilters", hashes, wire.GCSFilterRegular,
	).Return([]*gcs.Filter{emptyFilter}, nil).Once()

	msgBlock := wire.NewMsgBlock(wire.NewBlockHeader(
		1, &chainhash.Hash{}, &chainhash.Hash{}, 0, 0,
	))
	mockChain.On("GetBlocks", hashes).Return(
		[]*wire.MsgBlock{msgBlock}, nil,
	).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(
		[]*wire.BlockHeader{{}}, nil,
	).Once()

	// Act: Scan the batch with CFilters.
	results, err := s.scanBatchWithCFilters(
		t.Context(), scanState, 10, hashes,
	)

	// Assert: Verify that the block was fetched.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestWaitForEvent_ContextCancelled verifies exit on context cancellation.
func TestWaitForEvent_ContextCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer with a blocking notification channel and a
	// cancelled context.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	attachTestSubscription(t, s, mockChain)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Attempt to wait for events.
	err := s.waitForEvent(ctx)

	// Assert: Verify cancellation error.
	require.ErrorIs(t, err, context.Canceled)
}

// TestFetchMatchedBlocks_ShortReply verifies that a fetch fails when the
// backend returns fewer blocks than it was asked for, rather than leaving the
// missing matched blocks unprocessed.
func TestFetchMatchedBlocks_ShortReply(t *testing.T) {
	t.Parallel()

	// Arrange: Two matched blocks, and a backend that returns only one.
	mockChain := &bwmock.Chain{}
	t.Cleanup(func() { mockChain.AssertExpectations(t) })

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}, {0x02}}
	results := []scanResult{
		{meta: &wtxmgr.BlockMeta{Block: wtxmgr.Block{Hash: hashes[0]}}},
		{meta: &wtxmgr.BlockMeta{Block: wtxmgr.Block{Hash: hashes[1]}}},
	}
	matched := map[chainhash.Hash]struct{}{
		hashes[0]: {},
		hashes[1]: {},
	}
	blocks := make(map[chainhash.Hash]*wire.MsgBlock)

	mockChain.On("GetBlocks", hashes).Return(
		[]*wire.MsgBlock{wire.NewMsgBlock(&wire.BlockHeader{})}, nil,
	).Once()

	// Act: Fetch the matched blocks.
	err := s.fetchMatchedBlocks(results, matched, blocks)

	// Assert: The fetch fails with errShortBlocksReply and leaves blocks
	// empty so no partial chunk is cached.
	require.ErrorIs(t, err, errShortBlocksReply)
	require.Empty(t, blocks)
}

// TestFilterBatch_ContextCancelled verifies early exit.
func TestFilterBatch_ContextCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer and a cancelled context.
	s := newTestSyncer(Config{}, nil, nil, nil, &walletmock.Store{}, 0)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Attempt to filter a batch.
	results := []scanResult{{}}
	matched, err := s.filterBatch(ctx, results, nil, nil, nil)

	// Assert: Verify failure.
	require.Nil(t, matched)
	require.ErrorIs(t, err, context.Canceled)
}

// TestFilterBatch_BlockAlreadyMatched verifies skipping.
func TestFilterBatch_BlockAlreadyMatched(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer where the target block has already
	// matched.
	s := newTestSyncer(Config{}, nil, nil, nil, &walletmock.Store{}, 0)

	hash := chainhash.Hash{0x01}
	results := []scanResult{
		{meta: &wtxmgr.BlockMeta{Block: wtxmgr.Block{Hash: hash}}},
	}
	already := map[chainhash.Hash]struct{}{
		hash: {},
	}

	// Act: Filter the batch.
	matched, err := s.filterBatch(t.Context(), results, nil, already, nil)

	// Assert: Verify that the block was skipped.
	require.NoError(t, err)
	require.Empty(t, matched)
}

// TestInitChainSync_WaitUntilSyncedError verifies error propagation.
func TestInitChainSync_WaitUntilSyncedError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where the backend is not current,
	// then cancel the context.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	mockChain.On("IsCurrent").Return(false).Maybe()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Attempt chain sync initialization.
	err := s.initChainSync(ctx)

	// Assert: Verify failure.
	require.ErrorContains(t, err, "unable to wait for backend sync")
}

// TestScanBatchHeadersOnly_ContextCancelled verifies early exit.
func TestScanBatchHeadersOnly_ContextCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations and a cancelled context.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	mockChain.On("GetBlockHashes", mock.Anything, mock.Anything).Return(
		[]chainhash.Hash{}, context.Canceled).Maybe()

	// Act: Attempt header-only scan.
	results, err := s.scanBatchHeadersOnly(ctx, 0, 0)

	// Assert: Verify failure.
	require.Nil(t, results)
	require.ErrorIs(t, err, context.Canceled)
}

// TestBroadcastUnminedTxns_BroadcastError verifies warning log (no error
// returned).
func TestBroadcastUnminedTxns_BroadcastError(t *testing.T) {
	t.Parallel()

	// Arrange: Return one Published transaction and reject its single
	// background relay; the sync pass must continue despite that send result.
	mockPublisher := &mockTxPublisher{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{}, nil, nil, mockPublisher,
		store, uint32(0),
	)

	tx := wire.NewMsgTx(1)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{0x10},
	}})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	store.On("ListTxns", mock.Anything, mock.Anything).Return(
		[]db.TxInfo{{
			Status:       db.TxStatusPublished,
			SerializedTx: serializeTx(t, tx),
		}}, nil).Once()
	mockPublisher.On(
		"rebroadcast", mock.Anything, mock.Anything,
	).Return(errBroadcast).Once()

	// Act: Run the real syncer retry loop over the stored snapshot.
	err := s.broadcastUnminedTxns(t.Context())

	// Assert: A per-transaction failure is logged without failing the sync
	// pass, and both required dependency calls have occurred exactly once.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockPublisher.AssertExpectations(t)
}

// TestCheckRollback_DBError verifies error propagation.
func TestCheckRollback_DBError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer where the synced-block read
	// fails during a rollback check.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil, store, 0,
	)

	expectSyncedTip(store, waddrmgr.BlockStamp{
		Hash:   chainhash.Hash{0x01},
		Height: 100,
	})
	store.On("ListSyncedBlocks", mock.Anything, mock.Anything).Return(
		([]db.Block)(nil), errBlockHash).Once()

	// Act: Perform a rollback check.
	err := s.checkRollback(t.Context())

	// Assert: Verify failure.
	require.ErrorIs(t, err, errBlockHash)
}

// TestCheckRollback_RemoteError verifies error propagation from
// GetBlockHashes.
func TestCheckRollback_RemoteError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer where the remote hash lookup
	// fails during a rollback check.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, 0,
	)

	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})

	// The local batch resolves first; the remote lookup for the same range
	// is what fails.
	localBlocks := make([]db.Block, 0, 10)
	for i := uint32(91); i <= 100; i++ {
		localBlocks = append(localBlocks, db.Block{
			Hash:   chainhash.Hash{byte(i)},
			Height: i,
		})
	}

	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 91,
		EndHeight:   100,
	}).Return(localBlocks, nil).Once()

	mockChain.On("GetBlockHashes", int64(91), int64(100)).Return(
		([]chainhash.Hash)(nil), errRemote).Once()

	mockChain.On("GetBestBlock").
		Return(&chainhash.Hash{}, int32(100), nil).Once()

	// Act: Compare the saved batch with source hashes to exercise its error.
	err := s.checkRollback(t.Context())

	// Assert: Preserve the lookup error and verify both stop reading at it.
	require.ErrorIs(t, err, errRemote)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestFilterBatch_NilFilter verifies logging and forcing download.
func TestFilterBatch_NilFilter(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a batch with a nil filter.
	s := newTestSyncer(Config{}, nil, nil, nil, &walletmock.Store{}, 0)

	hash := chainhash.Hash{0x01}
	results := []scanResult{
		{meta: &wtxmgr.BlockMeta{Block: wtxmgr.Block{Hash: hash}}},
	}
	filters := []*gcs.Filter{nil}
	already := make(map[chainhash.Hash]struct{})

	// Act: Filter the batch.
	matched, err := s.filterBatch(
		t.Context(), results, filters, already, nil,
	)

	// Assert: Verify that the block is matched to force download.
	require.NoError(t, err)
	require.Len(t, matched, 1)
	require.Equal(t, hash, matched[0])
}

// TestOpenSubscriptionNotifyBlocksError verifies error propagation and
// subscription teardown when NotifyBlocks fails.
func TestOpenSubscriptionNotifyBlocksError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer whose block-notification request
	// fails while opening a live subscription.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, 0,
	)

	ev := newMockEventSub(mockChain)
	ev.sub.On("Cancel").Unset()
	ev.sub.On("Cancel").Return().Once()
	mockChain.On("SubscribeChainEvents", mock.Anything).
		Return(ev.sub).Once()

	// Registration reads an empty watch set before enabling blocks.
	store.On("LoadWatchSet", mock.Anything, uint32(0)).
		Return(db.WatchSet{}, nil).Once()
	mockChain.On(
		"WatchAddrsFromTip", mock.Anything, []address.Address(nil),
	).Return(nil).Once()

	mockChain.On("NotifyBlocks").Return(errNotify).Once()

	// Act: Attempt to open the live subscription.
	err := s.openSubscription(t.Context())

	// Assert: Verify failure surfaces the block-notification error and
	// leaves no active subscription.
	require.ErrorContains(t, err, "unable to start block notifications")
	require.Nil(t, s.sub.Load())
	ev.sub.AssertExpectations(t)
	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestScanBatchHeadersOnly_Errors verifies error paths.
func TestScanBatchHeadersOnly_Errors(t *testing.T) {
	t.Parallel()

	t.Run("GetBlockHashes_Failure", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup mock expectations where GetBlockHashes fails.
		mockChain := &bwmock.Chain{}
		s := newTestSyncer(
			Config{Chain: mockChain}, nil, nil, nil,
			&walletmock.Store{}, 0,
		)

		mockChain.On("GetBlockHashes", mock.Anything,
			mock.Anything).Return(([]chainhash.Hash)(nil),
			errHashes).Once()

		// Act: Perform header-only scan.
		results, err := s.scanBatchHeadersOnly(t.Context(), 0, 0)

		// Assert: Verify failure.
		require.Nil(t, results)
		require.ErrorIs(t, err, errHashes)
	})

	t.Run("GetBlockHeaders_Failure", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup mock expectations where GetBlockHeaders fails.
		mockChain := &bwmock.Chain{}
		s := newTestSyncer(
			Config{Chain: mockChain}, nil, nil, nil,
			&walletmock.Store{}, 0,
		)

		mockChain.On("GetBlockHashes", mock.Anything,
			mock.Anything).Return([]chainhash.Hash{{}}, nil).Once()
		mockChain.On("GetBlockHeaders", mock.Anything).Return(
			([]*wire.BlockHeader)(nil), errHeaders).Once()

		// Act: Perform header-only scan again.
		results, err := s.scanBatchHeadersOnly(t.Context(), 0, 0)

		// Assert: Verify failure.
		require.Nil(t, results)
		require.ErrorIs(t, err, errHeaders)
	})
}

// TestCheckRollback_HeaderError verifies error when fetching fork header.
func TestCheckRollback_HeaderError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer for a rollback check where a
	// header fetch failure occurs at the fork point.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, 0,
	)

	hashA := chainhash.Hash{0x0A}
	hashB := chainhash.Hash{0x0B}
	hashC := chainhash.Hash{0x0C}

	expectSyncedTip(store, waddrmgr.BlockStamp{
		Hash:   hashB,
		Height: 101,
	})

	// The store returns the local synced blocks for the range [92, 101]
	// ascending: heights 92..99 are unique fillers, height 100 is hashA and
	// height 101 is hashB.
	localBlocks := make([]db.Block, 0, 10)
	for h := uint32(92); h <= 101; h++ {
		block := db.Block{Hash: chainhash.Hash{byte(h)}, Height: h}
		switch h {
		case 100:
			block.Hash = hashA
		case 101:
			block.Hash = hashB
		}

		localBlocks = append(localBlocks, block)
	}

	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 92,
		EndHeight:   101,
	}).Return(localBlocks, nil).Once()

	// The remote chain agrees up to height 100 (hashA at index 8) but
	// diverges at the tip (hashC at index 9), so the fork point is height
	// 100 and the syncer fetches that block's header.
	remoteHashes := make([]chainhash.Hash, 10)
	remoteHashes[8] = hashA
	remoteHashes[9] = hashC
	mockChain.On("GetBlockHashes", int64(92), int64(101)).Return(
		remoteHashes, nil).Once()
	mockChain.On("GetBlockHeader", &hashA).Return(
		(*wire.BlockHeader)(nil), errHeader).Once()

	mockChain.On("GetBestBlock").
		Return(&chainhash.Hash{}, int32(101), nil).Once()

	// Act: Resolve the common ancestor and request its failing source header.
	err := s.checkRollback(t.Context())

	// Assert: Retain the header error and verify reads stop at that failure.
	require.ErrorIs(t, err, errHeader)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestFilterBatch_Match verifies positive match logic.
func TestFilterBatch_Match(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a batch with a matching filter.
	s := newTestSyncer(Config{}, nil, nil, nil, &walletmock.Store{}, 0)

	hash := chainhash.Hash{0x01}
	results := []scanResult{
		{meta: &wtxmgr.BlockMeta{Block: wtxmgr.Block{Hash: hash}}},
	}
	already := make(map[chainhash.Hash]struct{})

	key := builder.DeriveKey(&hash)
	filter, err := gcs.BuildGCSFilter(
		builder.DefaultP, builder.DefaultM, key, [][]byte{{0x01}},
	)
	require.NoError(t, err)

	filters := []*gcs.Filter{filter}
	watchList := [][]byte{{0x01}}

	// Act: Filter the batch.
	matched, err := s.filterBatch(
		t.Context(), results, filters, already, watchList,
	)

	// Assert: Verify the match.
	require.NoError(t, err)
	require.Len(t, matched, 1)
	require.Equal(t, hash, matched[0])
}

// TestScanWithTargetsPreservesLiveSyncState verifies that targeted scans leave
// committed tips unchanged while SyncInfo observes any source advancement.
func TestScanWithTargetsPreservesLiveSyncState(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		advanceTip bool
	}{
		{
			name: "unchanged tip",
		},
		{
			name:       "source advances during rescan",
			advanceTip: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Start two independent Wallets at the same live
			// tip.
			s, _, _ := newStoreScanSyncer(t)
			other, _, _ := newStoreScanSyncer(t)

			mockChain := &bwmock.Chain{}
			defer mockChain.AssertExpectations(t)

			s.cfg.Chain = mockChain
			attachTestSubscription(t, s, mockChain)
			s.cfg.SyncMethod = SyncMethodAuto
			s.cfg.MaxCFilterItems = 100
			s.cfg.RecoveryWindow = testScanRecoveryWindow
			other.cfg.Chain = mockChain
			attachTestSubscription(t, other, mockChain)

			syncedToBefore, err := s.syncedTo(t.Context())
			require.NoError(t, err)

			bestBlock := mockChain.On("GetBestBlock").Return(
				&syncedToBefore.Hash, syncedToBefore.Height, nil,
			)
			bestStamp := mockChain.On(
				"GetBestBlockStamp", mock.Anything,
			).Return(&syncedToBefore, nil).Times(6)

			wallets := make([]*Wallet, 0, 2)
			for _, syncer := range []*syncer{s, other} {
				finished, err := syncer.advanceChainSync(
					t.Context(),
				)
				require.NoError(t, err)
				require.True(t, finished)

				w, _ := createTestWalletWithMocks(t)
				w.cfg = syncer.cfg
				w.store = syncer.store
				w.sync = syncer
				w.state = newWalletState(syncer)
				startLoadedWalletForTest(t, w)
				wallets = append(wallets, w)
			}

			assertLiveStatus := func(synced bool) {
				t.Helper()

				for _, w := range wallets {
					info, err := w.SyncInfo(t.Context())
					require.NoError(t, err)
					require.Equal(t, synced, info.Synced)
					require.Equal(
						t, syncedToBefore, info.SyncedTo,
					)
				}
			}
			assertLiveStatus(true)

			req := &scanReq{
				typ:        scanTypeTargeted,
				startBlock: syncedToBefore,
				targets: []AccountSelector{
					NewAccountSelectorByNumber(
						waddrmgr.KeyScopeBIP0084,
						waddrmgr.DefaultAccountNum,
					),
				},
			}

			blockHashes := []chainhash.Hash{syncedToBefore.Hash}
			filter, err := gcs.BuildGCSFilter(
				builder.DefaultP, builder.DefaultM,
				[16]byte{}, nil,
			)
			require.NoError(t, err)

			ctx := t.Context()

			var (
				midState      uint32
				midOtherState uint32
				midInfos      = make([]*SyncInfo, len(wallets))
				midErrs       = make([]error, len(wallets))
			)

			height := int64(syncedToBefore.Height)
			mockChain.On("GetBlockHashes", height, height).Return(
				blockHashes, nil,
			).Once()
			mockChain.On(
				"GetCFilters", blockHashes, wire.GCSFilterRegular,
			).Return([]*gcs.Filter{filter}, nil).Run(
				func(_ mock.Arguments) {
					// Capture worker observations without
					// calling t.FailNow off the test
					// goroutine; assert after join below.
					midState = s.state.Load()
					midOtherState = other.state.Load()

					if tc.advanceTip {
						nextHash := chainhash.Hash{1}
						nextHeight := syncedToBefore.Height + 1
						bestBlock.Return(
							&nextHash, nextHeight, nil,
						)
						bestStamp.Return(
							&waddrmgr.BlockStamp{
								Hash:   nextHash,
								Height: nextHeight,
							}, nil,
						)
					}

					for i, w := range wallets {
						info, err := w.SyncInfo(ctx)
						midInfos[i] = info
						midErrs[i] = err
					}
				},
			).Once()
			mockChain.On("GetBlockHeaders", blockHashes).Return(
				[]*wire.BlockHeader{
					&chaincfg.SimNetParams.GenesisBlock.Header,
				}, nil,
			).Once()
			mockChain.On("GetBlocks", blockHashes).Return(
				[]*wire.MsgBlock{chaincfg.SimNetParams.GenesisBlock},
				nil,
			).Once()
			mockChain.On("GetBlockHash", height).Return(
				&syncedToBefore.Hash, nil,
			).Once()

			t.Cleanup(s.stopAccountRescan)

			// Act: Complete an async account rescan while the
			// source may advance independently of either Wallet.
			require.NoError(t, s.requestScan(ctx, req))
			err = waitForAccountRescan(ctx, s)

			// Assert: Only source advancement changes SyncInfo.Synced.
			require.NoError(t, err)
			require.Equal(t, uint32(syncStateRescanning), midState)
			require.Equal(t, uint32(syncStateSynced), midOtherState)

			for i := range wallets {
				require.NoError(t, midErrs[i])
				require.Equal(
					t, !tc.advanceTip, midInfos[i].Synced,
				)
				require.Equal(
					t, syncedToBefore, midInfos[i].SyncedTo,
				)
			}

			syncedToAfter, err := s.syncedTo(t.Context())
			require.NoError(t, err)
			require.Equal(t, syncedToBefore, syncedToAfter)
			require.Equal(t, uint32(syncStateSynced), s.state.Load())
			require.Equal(t, uint32(syncStateSynced), other.state.Load())
			assertLiveStatus(!tc.advanceTip)
		})
	}
}

// TestFetchAndFilterBlocks_HeaderScan verifies the optimization for empty scan
// state.
func TestFetchAndFilterBlocks_HeaderScan(t *testing.T) {
	t.Parallel()

	// Arrange: Create a syncer with an empty scan state.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	scanState := NewRecoveryState(10, nil, nil)

	// Expect hash and header fetching for the empty scan state.
	mockChain.On("GetBlockHashes", int64(100), int64(100)).Return(
		[]chainhash.Hash{{0x01}}, nil,
	).Once()
	mockChain.On("GetBlockHeaders", mock.Anything).Return(
		[]*wire.BlockHeader{{Timestamp: time.Unix(12345, 0)}}, nil,
	).Once()

	// Act: Perform the fetch and filter operation.
	results, err := s.fetchAndFilterBlocks(
		t.Context(), scanState, 100, 100,
	)

	// Assert: Verify results.
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, int32(100), results[0].meta.Height)
}

// TestScanBatchWithFullBlocks_ProcessError verifies error from ProcessBlock.
func TestScanBatchWithFullBlocks_ProcessError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations to simulate an expansion failure
	// during full block scanning.
	db, cleanup := setupTestDB(t)
	defer cleanup()

	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain, DB: db}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	addrStore := &bwmock.AccountStore{}
	rs := NewRecoveryState(10, &chainParams, nil)
	rs.addrFilters = make(map[string]AddrEntry)
	rs.outpoints = make(map[wire.OutPoint][]byte)
	rs.branchStates[waddrmgr.BranchScope{}] = NewBranchRecoveryState(
		10, addrStore,
	)

	// Force expansion by finding an address.
	addr, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	rs.addrFilters[addr.EncodeAddress()] = AddrEntry{
		Address:     addr,
		IsLookahead: true,
		addrScope:   waddrmgr.AddrScope{Index: 0},
	}
	block := wire.NewMsgBlock(&wire.BlockHeader{})
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	tx := wire.NewMsgTx(1)
	tx.AddTxOut(wire.NewTxOut(100, pkScript))
	require.NoError(t, block.AddTransaction(tx))

	hashes := []chainhash.Hash{{0x01}}
	mockChain.On("GetBlocks", hashes).Return([]*wire.MsgBlock{block},
		nil).Once()
	addrStore.On("DeriveAddr", mock.Anything, mock.Anything,
		mock.Anything).Return(nil, nil, errDeriveFail).Once()

	// Act: Execute the scan.
	results, err := s.scanBatchWithFullBlocks(
		t.Context(), rs, 100, hashes,
	)

	// Assert: Verify derivation failure.
	require.Nil(t, results)
	require.ErrorContains(t, err, "derive fail")
}

// TestScanBatchWithFullBlocksChunkedExpansion verifies that chunked block
// fetching keeps block-by-block discovery: a horizon expansion in one chunk
// must find payments in the next chunk without refetching or reordering.
func TestScanBatchWithFullBlocksChunkedExpansion(t *testing.T) {
	t.Parallel()

	// Arrange: Watch one external child. Block i pays child i, so each
	// block only becomes relevant after the previous block expanded the
	// horizon, including across the chunk boundaries.
	mockChain := &bwmock.Chain{}
	t.Cleanup(func() { mockChain.AssertExpectations(t) })

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	scope := waddrmgr.KeyScopeBIP0084
	schema := waddrmgr.ScopeAddrMap[scope]
	props := &waddrmgr.AccountProperties{
		AccountPubKey: storeDerivationAccountPubKey(t),
		KeyScope:      scope,
		AddrSchema:    &schema,
	}
	scanState := NewRecoveryState(1, &chainParams, nil)
	require.NoError(t, scanState.setStoreAccount(props, nil, nil))
	require.NoError(t, scanState.Initialize(
		[]*waddrmgr.AccountProperties{props}, nil, nil,
	))

	count := 2*blockChunkLen + 1
	hashes, headers := linkedDisconnectHeaders(
		*chainParams.GenesisHash, count, 1,
	)

	blocks := make([]*wire.MsgBlock, count)
	for i := range hashes {
		_, script, _ := expectedStoreAddress(
			t, props.AccountPubKey, db.WitnessPubKey,
			waddrmgr.ExternalBranch, uint32(i),
		)
		blocks[i] = wire.NewMsgBlock(headers[i])
		err := blocks[i].AddTransaction(subscriptionTx(script, uint32(i)))
		require.NoError(t, err)
	}

	// Each chunk is fetched exactly once, in height order.
	first := blockChunkLen
	second := 2 * blockChunkLen
	mock.InOrder(
		mockChain.On("GetBlocks", hashes[:first]).
			Return(slices.Clone(blocks[:first]), nil).Once(),
		mockChain.On("GetBlocks", hashes[first:second]).
			Return(slices.Clone(blocks[first:second]), nil).Once(),
		mockChain.On("GetBlocks", hashes[second:]).
			Return(slices.Clone(blocks[second:]), nil).Once(),
	)

	// Act: Scan every block in one batch.
	results, err := s.scanBatchWithFullBlocks(
		t.Context(), scanState, 1, hashes,
	)

	// Assert: Every block, in order, carries its own payment.
	require.NoError(t, err)
	require.Len(t, results, count)

	for i, result := range results {
		require.Equal(t, int32(1+i), result.meta.Height)
		require.Equal(t, hashes[i], result.meta.Hash)
		require.Len(t, result.RelevantTxs, 1, "block %d", i)
		require.Equal(
			t, blocks[i].Transactions[0].TxHash(),
			*result.RelevantTxs[0].Hash(),
		)
	}
}

// TestScanBatchWithFullBlocksChunkError verifies that a failed chunk fetch
// fails the batch and stops fetching the remaining chunks.
func TestScanBatchWithFullBlocksChunkError(t *testing.T) {
	t.Parallel()

	// Arrange: The second of three chunks fails. The mock has no
	// expectation for the third, so fetching it would fail the test.
	count := 3 * blockChunkLen
	hashes, headers := linkedDisconnectHeaders(
		*chainParams.GenesisHash, count, 1,
	)

	blocks := make([]*wire.MsgBlock, count)
	for i := range headers {
		blocks[i] = wire.NewMsgBlock(headers[i])
	}

	first := blockChunkLen
	second := 2 * blockChunkLen

	mockChain := &bwmock.Chain{}
	t.Cleanup(func() { mockChain.AssertExpectations(t) })

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(1, &chainParams, nil)

	mock.InOrder(
		mockChain.On("GetBlocks", hashes[:first]).
			Return(slices.Clone(blocks[:first]), nil).Once(),
		mockChain.On("GetBlocks", hashes[first:second]).
			Return([]*wire.MsgBlock(nil), errGetBlocks).Once(),
	)

	// Act: Scan the batch.
	results, err := s.scanBatchWithFullBlocks(
		t.Context(), scanState, 1, hashes,
	)

	// Assert: The batch fails with the chunk's error.
	require.Nil(t, results)
	require.ErrorIs(t, err, errGetBlocks)
}

// TestScanBatchWithFullBlocksContextCancelled verifies that a cancelled
// context stops a full-block scan before it requests any block.
func TestScanBatchWithFullBlocksContextCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Cancel the context before scanning. The mock has no
	// GetBlocks expectation, so any block request fails the test.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(1, &chainParams, nil)

	hashes, _ := linkedDisconnectHeaders(
		*chainParams.GenesisHash, blockChunkLen, 1,
	)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Scan with the cancelled context.
	results, err := s.scanBatchWithFullBlocks(ctx, scanState, 1, hashes)

	// Assert: The scan reports the cancellation without fetching.
	require.Nil(t, results)
	require.ErrorIs(t, err, context.Canceled)
	mockChain.AssertNotCalled(t, "GetBlocks", mock.Anything)
}

// TestDispatchScanStrategy_Auto verifies heuristics.
func TestDispatchScanStrategy_Auto(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations for the auto dispatch strategy.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{
			Chain:           mockChain,
			SyncMethod:      SyncMethodAuto,
			MaxCFilterItems: 1,
		}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(10, nil, nil)

	scanState.outpoints = make(map[wire.OutPoint][]byte)
	for i := range 5 {
		scanState.outpoints[wire.OutPoint{Index: uint32(i)}] = []byte{}
	}

	hashes := []chainhash.Hash{{0x01}}
	mockChain.On("GetBlocks", hashes).Return(
		[]*wire.MsgBlock{wire.NewMsgBlock(&wire.BlockHeader{})}, nil,
	).Once()

	// Act: Dispatch the scan strategy.
	results, err := s.dispatchScanStrategy(
		t.Context(), scanState, 100, hashes,
	)

	// Assert: Verify successful dispatch.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestDispatchScanStrategy_AutoFallback_Final verifies fallback on
// ErrCFiltersUnavailable.
func TestDispatchScanStrategy_AutoFallback_Final(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where CFilters are unavailable,
	// triggering a fallback to full blocks.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{
			Chain:      mockChain,
			SyncMethod: SyncMethodAuto,
		}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	scanState := NewRecoveryState(10, nil, nil)
	scanState.outpoints = make(map[wire.OutPoint][]byte)
	scanState.outpoints[wire.OutPoint{}] = []byte{}
	hashes := []chainhash.Hash{{0x01}}

	mockChain.On("GetCFilters", hashes, mock.Anything).Return(
		[]*gcs.Filter(nil), ErrCFiltersUnavailable).Once()
	mockChain.On("GetBlocks", hashes).Return(
		[]*wire.MsgBlock{wire.NewMsgBlock(&wire.BlockHeader{})}, nil,
	).Once()

	// Act: Dispatch the strategy.
	results, err := s.dispatchScanStrategy(
		t.Context(), scanState, 100, hashes,
	)

	// Assert: Verify successful fallback.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestScanWithTargets_Errors verifies worker error paths for account rescans.
func TestScanWithTargets_Errors(t *testing.T) {
	t.Parallel()

	t.Run("GetBlockHashes_Failure", func(t *testing.T) {
		t.Parallel()

		// Arrange: a real-backend syncer where GetBlockHashes fails after
		// the targeted scan state has loaded through the Store.
		s, _, _ := newStoreScanSyncer(t)

		mockChain := &bwmock.Chain{}
		s.cfg.Chain = mockChain
		attachTestSubscription(t, s, mockChain)
		s.cfg.RecoveryWindow = testScanRecoveryWindow

		req := &scanReq{
			startBlock: waddrmgr.BlockStamp{Height: 100},
			targets: []AccountSelector{
				NewAccountSelectorByNumber(
					waddrmgr.KeyScopeBIP0084,
					waddrmgr.DefaultAccountNum,
				),
			},
		}

		mockChain.On("GetBlockHashes", mock.Anything,
			mock.Anything).Return([]chainhash.Hash(nil),
			errHashes).Once()

		// Act: Start the account rescan worker and receive its
		// batch-hash error from the worker result channel.
		s.startAccountRescan(t.Context(), req, 100, 200, nil)
		t.Cleanup(s.stopAccountRescan)

		res := <-s.activeAccountRescan.results

		// Assert: The worker surfaces the GetBlockHashes error cleanly.
		require.ErrorContains(t, res.err, "hashes fail")
	})

	t.Run("unknown scope not found", func(t *testing.T) {
		t.Parallel()

		// Arrange: a real-backend syncer targeting an account in a scope
		// with no registered accounts. resolveScanTargets resolves every
		// non-imported target through the Store up front, so the missing
		// account surfaces there -- before any Store horizon lookup.
		s, _, _ := newStoreScanSyncer(t)

		targets := []AccountSelector{
			NewAccountSelectorByNumber(
				waddrmgr.KeyScope{Purpose: 99, Coin: 0},
				waddrmgr.DefaultAccountNum,
			),
		}

		// Act: Start the account rescan worker and receive its
		// target-lookup error from the worker result channel.
		s.startAccountRescan(t.Context(), &scanReq{
			targets:    targets,
			startBlock: waddrmgr.BlockStamp{Height: 100},
		}, 100, 100, nil)
		t.Cleanup(s.stopAccountRescan)

		res := <-s.activeAccountRescan.results

		// Assert: The failure surfaces as not-found from target lookup.
		require.ErrorIs(t, res.err, db.ErrAccountNotFound)
	})
}

// TestScanBatchWithCFilters_InitResultsError verifies error propagation.
func TestScanBatchWithCFilters_InitResultsError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where header retrieval fails during
	// initialization for a CFilter scan.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{
			Chain:      mockChain,
			SyncMethod: SyncMethodCFilters,
		}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}}
	mockChain.On("GetCFilters", hashes, mock.Anything).Return(
		[]*gcs.Filter{{}}, nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(
		[]*wire.BlockHeader(nil), errHeaders).Once()

	// Act: Attempt batch scan with CFilters.
	results, err := s.scanBatchWithCFilters(
		t.Context(), nil, 100, hashes,
	)

	// Assert: Verify failure.
	require.Nil(t, results)
	require.ErrorContains(t, err, "headers fail")
}

// TestAdvanceChainSyncUsesStoreSyncedTo verifies Store-backed synchronization
// reads the current sync tip from the Store instead of the legacy address
// manager once scan batches are also committed through the Store.
func TestAdvanceChainSyncUsesStoreSyncedTo(t *testing.T) {
	t.Parallel()

	const (
		walletID   uint32 = 78
		walletName        = "store-sync-tip"
	)

	store := &walletmock.Store{}
	chain := &bwmock.Chain{}
	syncedTo := &db.Block{
		Hash:      chainhash.Hash{78},
		Height:    144,
		Timestamp: time.Unix(1710003900, 0),
	}

	s := newTestSyncer(
		Config{Name: walletName, Chain: chain}, nil, nil, nil,
		store, walletID,
	)
	attachTestSubscription(t, s, chain)

	chain.On("GetBestBlock").Return(
		&syncedTo.Hash, int32(syncedTo.Height), nil,
	).Once()
	store.On("GetWallet", mock.Anything, walletName).Return(
		&db.WalletInfo{SyncedTo: syncedTo}, nil,
	).Once()

	syncFinished, err := s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.True(t, syncFinished)
	chain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestBroadcastUnminedTxnsRoutesStore verifies rebroadcast reads active unmined
// transactions from the runtime store and publishes the decoded transaction.
func TestBroadcastUnminedTxnsRoutesStore(t *testing.T) {
	t.Parallel()

	// Arrange: Return one Published row and one Pending row; only existing
	// publication intent may reach the narrow background capability.
	store := &walletmock.Store{}
	publisher := &mockTxPublisher{}
	s := newTestSyncer(Config{}, nil, nil, publisher, &walletmock.Store{}, 0)
	s.store = store
	s.walletID = 66

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{66},
	}})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})

	var txBytes bytes.Buffer

	err := tx.Serialize(&txBytes)
	require.NoError(t, err)

	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID:    s.walletID,
		UnminedOnly: true,
	}).Return([]db.TxInfo{
		{
			Hash:         tx.TxHash(),
			Status:       db.TxStatusPublished,
			SerializedTx: txBytes.Bytes(),
		},
		{
			Hash:         chainhash.Hash{67},
			Status:       db.TxStatusPending,
			SerializedTx: txBytes.Bytes(),
		},
	}, nil).Once()
	publisher.On(
		"rebroadcast", mock.Anything, mock.MatchedBy(
			func(got *wire.MsgTx) bool {
				return got.TxHash() == tx.TxHash()
			},
		),
	).Return(nil).Once()

	// Act: Retry the actual stored snapshot through the syncer loop.
	err = s.broadcastUnminedTxns(t.Context())

	// Assert: Exactly the Published transaction was retried; no expectation
	// permits automatic publication of the Pending row.
	require.NoError(t, err)
	store.AssertExpectations(t)
	publisher.AssertExpectations(t)
}

// TestBroadcastUnminedTxnsStoreSortsDependencies verifies store-backed
// rebroadcast publishes an unmined parent before its in-store child even when
// the store query returns the child first.
func TestBroadcastUnminedTxnsStoreSortsDependencies(t *testing.T) {
	t.Parallel()

	// Arrange: Supply child before parent so the retry must reuse the existing
	// dependency sort instead of trusting Store row order.
	store := &walletmock.Store{}
	publisher := &mockTxPublisher{}
	s := newTestSyncer(Config{}, nil, nil, publisher, store, 67)

	parent := wire.NewMsgTx(2)
	parent.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{67}, Index: 0,
	}})
	parent.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})

	child := wire.NewMsgTx(2)
	child.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: parent.TxHash(), Index: 0,
	}})
	child.AddTxOut(&wire.TxOut{Value: 900, PkScript: []byte{0x51}})

	var parentBytes bytes.Buffer

	err := parent.Serialize(&parentBytes)
	require.NoError(t, err)

	var childBytes bytes.Buffer

	err = child.Serialize(&childBytes)
	require.NoError(t, err)

	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID:    s.walletID,
		UnminedOnly: true,
	}).Return([]db.TxInfo{
		{
			Hash:         child.TxHash(),
			Status:       db.TxStatusPublished,
			SerializedTx: childBytes.Bytes(),
		},
		{
			Hash:         parent.TxHash(),
			Status:       db.TxStatusPublished,
			SerializedTx: parentBytes.Bytes(),
		},
	}, nil).Once()

	var published []chainhash.Hash
	publisher.On(
		"rebroadcast", mock.Anything, mock.AnythingOfType("*wire.MsgTx"),
	).Return(nil).Run(func(args mock.Arguments) {
		tx, ok := args.Get(1).(*wire.MsgTx)
		require.True(t, ok)

		published = append(published, tx.TxHash())
	}).Twice()

	// Act: Retry both rows through the same narrow publication capability.
	err = s.broadcastUnminedTxns(t.Context())

	// Assert: Both retries occur in spend order, independently of row order.
	require.NoError(t, err)
	require.Equal(t, []chainhash.Hash{
		parent.TxHash(), child.TxHash(),
	}, published)

	store.AssertExpectations(t)
	publisher.AssertExpectations(t)
}

// TestSyncedBlockHashesRoutesStore verifies rollback reads consult the runtime
// store when it is available.
func TestSyncedBlockHashesRoutesStore(t *testing.T) {
	t.Parallel()

	// Arrange: Store owns the ascending recorded range and exact read.
	store := &walletmock.Store{}
	s := newTestSyncer(Config{}, nil, nil, nil, &walletmock.Store{}, 0)
	s.store = store
	s.walletID = 88

	blocks := []db.Block{
		{
			Hash:   chainhash.Hash{88},
			Height: 100,
		},
		{
			Hash:   chainhash.Hash{89},
			Height: 101,
		},
	}
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 100,
		EndHeight:   101,
	}).Return(blocks, nil).Once()

	// Act: Read hashes and their aligned starting height through Store.
	hashes, startHeight, err := s.syncedBlockHashes(t.Context(), 100, 101)

	// Assert: The returned origin and hash order match the recorded range.
	require.NoError(t, err)
	require.Equal(t, int32(100), startHeight)
	require.Len(t, hashes, 2)
	require.Equal(t, blocks[0].Hash, *hashes[0])
	require.Equal(t, blocks[1].Hash, *hashes[1])
	store.AssertExpectations(t)
}

// TestScanWithRewindRoutesStoreRewind verifies manual rescans route through
// the wallet-scoped Store rewind API when Store-backed sync reads are enabled.
func TestScanWithRewindRoutesStoreRewind(t *testing.T) {
	t.Parallel()

	const walletName = "manual-rewind-wallet"

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Name: walletName}, nil, nil, nil, store, 100,
	)

	current := &db.Block{Hash: chainhash.Hash{100}, Height: 100}
	store.On("GetWallet", mock.Anything, walletName).Return(
		&db.WalletInfo{SyncedTo: current}, nil,
	).Once()

	start := waddrmgr.BlockStamp{
		Hash:      chainhash.Hash{50},
		Height:    50,
		Timestamp: time.Unix(1710004100, 0),
	}

	store.On(
		"RewindWallet", mock.Anything,
		matchRewindWalletParams(100, start),
	).Return(nil).Once()

	err := s.scanWithRewind(t.Context(), &scanReq{
		typ:        scanTypeRewind,
		startBlock: start,
	})
	require.NoError(t, err)

	store.AssertExpectations(t)
}

// TestSyncStateString verifies String representations.
func TestSyncStateString(t *testing.T) {
	t.Parallel()

	// Arrange: Define test cases for syncState string conversion.
	tests := []struct {
		state syncState
		want  string
	}{
		{syncStateBackendSyncing, "backend-syncing"},
		{syncStateSyncing, "syncing"},
		{syncStateSynced, "synced"},
		{syncStateRescanning, "rescanning"},
		{syncStateLiveSyncing, "live-syncing"},
		{syncState(99), "unknown sync state"},
	}

	// Act & Assert: Execute test cases.
	for _, tt := range tests {
		require.Equal(t, tt.want, tt.state.String())
	}
}

// TestFetchAndFilterBlocks_BatchCapping verifies endHeight calculation.
func TestFetchAndFilterBlocks_BatchCapping(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a syncer with expectations for batch capping.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(10, nil, nil)

	// Expect GetBlockHashes with a capped range based on recoveryBatchSize.
	mockChain.On("GetBlockHashes", int64(100), int64(2099)).Return(
		[]chainhash.Hash{{0x01}}, nil,
	).Once()
	mockChain.On("GetBlockHeaders", mock.Anything).Return(
		[]*wire.BlockHeader{{}}, nil,
	).Once()

	// Act: Perform the fetch.
	results, err := s.fetchAndFilterBlocks(
		t.Context(), scanState, 100, 5000,
	)

	// Assert: Verify success.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestRunSyncStep_Unfinished verifies the early return if sync not finished.
func TestRunSyncStep_Unfinished(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer with an incomplete sync state.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, uint32(0),
	)

	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 90})
	mockChain.On("GetBestBlock").Return(&chainhash.Hash{}, int32(100),
		nil).Once()

	// The scan over the gap reads empty scan data through the store and
	// advances the synced tip through the store batch.
	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		([]db.AccountInfo)(nil), nil).Maybe()
	store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter()).Maybe()
	store.On("ListOutputsToWatch", mock.Anything, mock.Anything).Return(
		([]db.UtxoInfo)(nil), nil).Maybe()
	mockChain.On("GetBlockHashes", int64(91), int64(100)).Return(
		[]chainhash.Hash{{0x01}}, nil).Once()
	mockChain.On("GetBlockHeaders", mock.Anything).Return(
		[]*wire.BlockHeader{{}}, nil).Once()
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).Return(
		nil).Maybe()

	// Act: Execute a sync step.
	err := s.runSyncStep(t.Context())

	// Assert: Verify success.
	require.NoError(t, err)

	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestDispatchScanStrategy_OtherMethods verifies FullBlocks, CFilters and
// Default.
func TestDispatchScanStrategy_OtherMethods(t *testing.T) {
	t.Parallel()

	hashes := []chainhash.Hash{{0x01}}

	t.Run("FullBlocks", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a syncer for FullBlocks strategy. Each subtest
		// owns its RecoveryState so the parallel dispatches do not race
		// on its shared mutable state.
		scanState := NewRecoveryState(10, nil, nil)
		mockChain := &bwmock.Chain{}
		s := newTestSyncer(
			Config{
				Chain:      mockChain,
				SyncMethod: SyncMethodFullBlocks,
			}, nil, nil, nil,
			&walletmock.Store{}, 0,
		)
		mockChain.On("GetBlocks", hashes).Return([]*wire.MsgBlock{
			wire.NewMsgBlock(&wire.BlockHeader{})}, nil).Once()

		// Act: Dispatch the strategy.
		results, err := s.dispatchScanStrategy(
			t.Context(), scanState, 100, hashes,
		)

		// Assert: Verify success.
		require.NoError(t, err)
		require.Len(t, results, 1)
	})

	t.Run("CFilters", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a syncer for CFilters strategy. Each subtest
		// owns its RecoveryState so the parallel dispatches do not race
		// on its shared mutable state.
		scanState := NewRecoveryState(10, nil, nil)
		mockChain := &bwmock.Chain{}
		s := newTestSyncer(
			Config{
				Chain:      mockChain,
				SyncMethod: SyncMethodCFilters,
			}, nil, nil, nil,
			&walletmock.Store{}, 0,
		)
		mockChain.On("GetCFilters", hashes, mock.Anything).Return(
			[]*gcs.Filter{{}}, nil).Once()
		mockChain.On("GetBlockHeaders", hashes).Return(
			[]*wire.BlockHeader{{}}, nil).Once()
		mockChain.On("GetBlocks", mock.Anything).Return(
			[]*wire.MsgBlock{wire.NewMsgBlock(&wire.BlockHeader{})},
			nil).Once()

		// Act: Dispatch the strategy.
		results, err := s.dispatchScanStrategy(
			t.Context(), scanState, 100, hashes,
		)

		// Assert: Verify success.
		require.NoError(t, err)
		require.Len(t, results, 1)
	})

	t.Run("Default_Unknown", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a syncer with an unknown method. Each subtest
		// owns its RecoveryState so the parallel dispatches do not race
		// on its shared mutable state.
		scanState := NewRecoveryState(10, nil, nil)
		mockChain := &bwmock.Chain{}
		s := newTestSyncer(
			Config{
				Chain:      mockChain,
				SyncMethod: 99,
			}, nil, nil, nil,
			&walletmock.Store{}, 0,
		)

		// Act: Dispatch the strategy.
		results, err := s.dispatchScanStrategy(
			t.Context(), scanState, 100, hashes,
		)

		// Assert: Verify failure for unknown method.
		require.Nil(t, results)
		require.ErrorContains(t, err, "unknown sync method")
	})
}

// TestRunSyncStep_Success verifies the idle path in runSyncStep.
func TestRunSyncStep_Success(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer and mock a notification arrival
	// to trigger the idle processing path.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, uint32(0),
	)

	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})
	mockChain.On("GetBestBlock").Return(&chainhash.Hash{}, int32(100),
		nil).Once()

	store.On("ListTxns", mock.Anything, mock.Anything).Return(
		[]db.TxInfo{}, nil).Once()

	ev := attachTestSubscription(t, s, mockChain)
	ev.blockEvents <- chain.Event{}

	// Act: Execute a sync step.
	err := s.runSyncStep(t.Context())

	// Assert: Verify success.
	require.NoError(t, err)

	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestScanBatchWithCFiltersHorizonExpansion verifies that a new witness
// watch makes a later block eligible for download within the same batch.
func TestScanBatchWithCFiltersHorizonExpansion(t *testing.T) {
	t.Parallel()

	// Arrange: Seed one child per branch with the native Store deriver.
	// Each block pays the next external child, so initially only block 1
	// can match the watch set.
	mockChain := &bwmock.Chain{}
	t.Cleanup(func() { mockChain.AssertExpectations(t) })

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	scope := waddrmgr.KeyScopeBIP0084
	schema := waddrmgr.ScopeAddrMap[scope]
	props := &waddrmgr.AccountProperties{
		AccountPubKey: storeDerivationAccountPubKey(t),
		KeyScope:      scope,
		AddrSchema:    &schema,
	}
	scanState := NewRecoveryState(1, &chainParams, nil)
	require.NoError(t, scanState.setStoreAccount(props, nil, nil))
	require.NoError(t, scanState.Initialize(
		[]*waddrmgr.AccountProperties{props}, nil, nil,
	))

	// Give each filter only its block's script and use the corresponding
	// block hash as its key so the second fetch depends on a real rematch.
	hashes, headers := linkedDisconnectHeaders(*chainParams.GenesisHash, 2, 1)
	blocks := make([]*wire.MsgBlock, len(hashes))

	filters := make([]*gcs.Filter, len(hashes))
	for i := range hashes {
		_, script, _ := expectedStoreAddress(
			t, props.AccountPubKey, db.WitnessPubKey,
			waddrmgr.ExternalBranch, uint32(i),
		)
		blocks[i] = wire.NewMsgBlock(headers[i])
		err := blocks[i].AddTransaction(subscriptionTx(script, uint32(i)))
		require.NoError(t, err)

		filter, err := gcs.BuildGCSFilter(
			builder.DefaultP, builder.DefaultM,
			builder.DeriveKey(&hashes[i]), [][]byte{script},
		)
		require.NoError(t, err)

		filters[i] = filter
	}

	// The block source should fetch the original hit and then the newly
	// matched block, never both before the watch set grows.
	mockChain.On("GetCFilters", hashes, wire.GCSFilterRegular).
		Return(filters, nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(headers, nil).Once()
	mock.InOrder(
		mockChain.On("GetBlocks", hashes[:1]).Return(blocks[:1], nil).Once(),
		mockChain.On("GetBlocks", hashes[1:]).Return(blocks[1:], nil).Once(),
	)

	// Act: Scan both filters in a single batch from the initial watch set.
	results, err := s.scanBatchWithCFilters(
		t.Context(), scanState, 1, hashes,
	)

	// Assert: The rematched block contains the second child's payment in
	// the batch result, ready for the caller's existing Store commit.
	require.NoError(t, err)
	require.Len(t, results, 2)
	require.Len(t, results[1].RelevantTxs, 1)
	require.Equal(
		t, blocks[1].Transactions[0].TxHash(),
		*results[1].RelevantTxs[0].Hash(),
	)
}

// TestRunSyncStep_AdvanceError verifies that runSyncStep returns errors
// from advanceChainSync.
func TestRunSyncStep_AdvanceError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer where loading the scan state
	// fails within runSyncStep.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, uint32(0),
	)

	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})

	mockChain.On("GetBestBlock").Return(
		&chainhash.Hash{}, int32(101), nil).Once()

	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		([]db.AccountInfo)(nil), errLoadStateFail).Once()

	// Act: Execute a single sync step.
	err := s.runSyncStep(t.Context())

	// Assert: Verify error propagation.
	require.ErrorContains(t, err, "load state fail")
}

// TestLoadFullScanState_Error verifies error propagation.
func TestLoadFullScanState_Error(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer where loading scan data fails.
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{}, nil, nil, nil, store, uint32(0),
	)

	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		([]db.AccountInfo)(nil), errDBMock).Once()

	// Act: Attempt to load the full scan state.
	state, err := s.loadFullScanState(t.Context())

	// Assert: Verify failure.
	require.Nil(t, state)
	require.ErrorContains(t, err, "db error")
}

// TestScanWithRewind_Error verifies error propagation from the Store rewind.
func TestScanWithRewind_Error(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer for a rewind scan where the Store
	// rewind fails.
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{}, nil, nil, nil, store, 0,
	)

	rewindTip := waddrmgr.BlockStamp{
		Height:    90,
		Hash:      chainhash.Hash{90},
		Timestamp: time.Unix(90, 0).UTC(),
	}

	store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: &db.Block{Height: 100}}, nil,
	).Once()
	store.On(
		"RewindWallet", mock.Anything,
		matchRewindWalletParams(0, rewindTip),
	).Return(errRollbackFail).Once()

	// Act: Attempt to perform a scan with rewind.
	err := s.scanWithRewind(
		t.Context(), &scanReq{
			startBlock: rewindTip,
		},
	)

	// Assert: Verify the rewind failure is propagated.
	require.ErrorContains(t, err, "rollback fail")
}

// TestScanBatchWithCFilters_GetBlocksError verifies that a compact filter scan
// fails when fetching a matched block fails.
func TestScanBatchWithCFilters_GetBlocksError(t *testing.T) {
	t.Parallel()

	// Arrange: Return a nil filter to force a match, bypassing complex
	// filter logic, then mock a block fetch failure.
	mockChain := &bwmock.Chain{}
	t.Cleanup(func() { mockChain.AssertExpectations(t) })

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}}
	mockChain.On("GetCFilters", hashes, wire.GCSFilterRegular).Return(
		[]*gcs.Filter{nil}, nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(
		[]*wire.BlockHeader{{}}, nil).Once()
	mockChain.On("GetBlocks", hashes).Return(
		[]*wire.MsgBlock(nil), errGetBlocks).Once()

	state := NewRecoveryState(10, nil, nil)

	// Act: Attempt a batch scan using CFilters.
	results, err := s.scanBatchWithCFilters(t.Context(), state, 1, hashes)

	// Assert: Verify failure.
	require.Nil(t, results)
	require.ErrorIs(t, err, errGetBlocks)
}

// TestScanBatchWithCFiltersContextCancelled verifies that a compact filter
// scan stops before fetching a second chunk when the context is cancelled
// during the first GetBlocks call.
func TestScanBatchWithCFiltersContextCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Build one more block than a single chunk so scanning all
	// matches requires two GetBlocks calls. Return nil filters to force
	// every block to match, cancel the context during the first chunk
	// fetch, and expect GetBlocks to be called only once for that chunk.
	count := blockChunkLen + 1
	hashes, headers := linkedDisconnectHeaders(
		*chainParams.GenesisHash, count, 1,
	)

	chunkBlocks := make([]*wire.MsgBlock, blockChunkLen)
	for i := range blockChunkLen {
		chunkBlocks[i] = wire.NewMsgBlock(headers[i])
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	mockChain := &bwmock.Chain{}
	t.Cleanup(func() {
		mockChain.AssertExpectations(t)
	})

	mockChain.On("GetCFilters", hashes, wire.GCSFilterRegular).
		Return(make([]*gcs.Filter, count), nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(headers, nil).Once()
	mockChain.On("GetBlocks", hashes[:blockChunkLen]).
		Run(func(mock.Arguments) {
			cancel()
		}).
		Return(chunkBlocks, nil).Once()

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(1, &chainParams, nil)

	// Act: Run the compact-filter batch scan across the multi-chunk batch.
	results, err := s.scanBatchWithCFilters(ctx, scanState, 1, hashes)

	// Assert: The scan exits with context.Canceled without requesting the
	// second chunk; mock cleanup verifies GetBlocks ran exactly once.
	require.Nil(t, results)
	require.ErrorIs(t, err, context.Canceled)
}

// TestScanBatchWithCFilters_FilterBatchError verifies error propagation.
func TestScanBatchWithCFilters_FilterBatchError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where CFilter retrieval fails.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}}

	mockChain.On("GetCFilters", hashes, wire.GCSFilterRegular).Return(
		[]*gcs.Filter(nil), errCFilterFail).Once()

	// Act: Attempt a batch scan using CFilters.
	results, err := s.scanBatchWithCFilters(
		t.Context(), nil, 100, hashes,
	)

	// Assert: Verify failure.
	require.Nil(t, results)
	require.ErrorContains(t, err, "cfilter fail")
}

// TestScanBatch_GetScanDataError verifies scanBatch failure.
func TestScanBatch_GetScanDataError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer where scan data loading fails
	// during a batch scan.
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{}, nil, nil, nil, store, uint32(0),
	)

	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		([]db.AccountInfo)(nil), errActiveMgrsFail).Once()

	// Act: Attempt to execute scanBatch.
	err := s.scanBatch(
		t.Context(), waddrmgr.BlockStamp{Height: 100}, 105,
	)

	// Assert: Verify error propagation.
	require.ErrorContains(t, err, "active managers fail")
}

// TestInitResultsForCFilterScan_Error verifies basic error propagation (e.g.
// GetBlockHeader).
func TestInitResultsForCFilterScan_Error(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where header retrieval fails during
	// initialization for a CFilter scan.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}}

	mockChain.On("GetBlockHeaders", hashes).Return(
		[]*wire.BlockHeader(nil), errHeaders).Once()

	// Act: Initialize results for a CFilter scan.
	results, err := s.initResultsForCFilterScan(t.Context(), 100, hashes)

	// Assert: Verify failure.
	require.Nil(t, results)
	require.ErrorContains(t, err, "headers fail")
}

// TestDispatchScanStrategy_AutoError verifies error return in Auto mode.
func TestDispatchScanStrategy_AutoError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where header retrieval fails during
	// an auto-dispatch scan.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain, SyncMethod: SyncMethodAuto},
		nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}}
	scanState := NewRecoveryState(1, nil, nil)

	mockChain.On("GetCFilters", hashes, mock.Anything).Return(
		[]*gcs.Filter{{}}, nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(
		([]*wire.BlockHeader)(nil), errOther).Once()

	// Act: Dispatch the scan strategy.
	results, err := s.dispatchScanStrategy(
		t.Context(), scanState, 100, hashes,
	)

	// Assert: Verify failure.
	require.Nil(t, results)
	require.ErrorIs(t, err, errOther)
}

// TestAdvanceChainSync_SmallGap verifies the silent sync path retains the
// active subscription handle across a small gap.
func TestAdvanceChainSync_SmallGap(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer that is currently ready with an
	// active subscription and one block behind. The wallet has no accounts
	// to scan, so the scan batch only advances the synced tip.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, uint32(0),
	)
	s.state.Store(uint32(syncStateSynced))

	ev := attachTestSubscription(t, s, mockChain)

	tipHash := chainhash.Hash{0x10}
	hashes, headers := linkedDisconnectHeaders(tipHash, 1, 1)

	mockChain.On("GetBestBlock").Return(&hashes[0], int32(101),
		nil).Once()
	expectSyncedTip(store, waddrmgr.BlockStamp{
		Height: 100,
		Hash:   tipHash,
	})
	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		([]db.AccountInfo)(nil), nil).Twice()
	store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter()).Once()
	store.On("ListOutputsToWatch", mock.Anything, mock.Anything).Return(
		([]db.UtxoInfo)(nil), nil).Once()
	mockChain.On("GetBlockHashes", int64(101), int64(101)).Return(
		hashes, nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(
		headers, nil).Once()
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).Return(
		nil).Once()

	// Act: Advance chain sync.
	finished, err := s.advanceChainSync(t.Context())

	// Assert: A one-block gap keeps operation admission and retains the
	// same active subscription handle.
	require.NoError(t, err)
	require.False(t, finished)
	require.Equal(t, syncStateSynced, s.syncState())
	require.NotNil(t, s.sub.Load())
	require.Same(t, ev.sub, *s.sub.Load())
	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestRunSyncStep_BroadcastError verifies error propagation.
func TestRunSyncStep_BroadcastError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer where the unmined-transaction
	// read fails during a sync step.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, uint32(0),
	)
	attachTestSubscription(t, s, mockChain)

	mockChain.On("GetBestBlock").Return(&chainhash.Hash{}, int32(100),
		nil).Once()
	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})

	store.On("ListTxns", mock.Anything, mock.Anything).Return(
		([]db.TxInfo)(nil), errBroadcast).Once()

	// Act: Execute a sync step.
	err := s.runSyncStep(t.Context())

	// Assert: Verify failure.
	require.ErrorIs(t, err, errBroadcast)

	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestFetchAndFilterBlocks_DispatchError verifies error from
// dispatchScanStrategy.
func TestFetchAndFilterBlocks_DispatchError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where an invalid sync method is
	// encountered during block filtering.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain, SyncMethod: 99}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}}
	mockChain.On("GetBlockHashes", mock.Anything, mock.Anything).Return(
		hashes, nil).Once()

	scanState := NewRecoveryState(1, nil, nil)
	scanState.outpoints = make(map[wire.OutPoint][]byte)
	scanState.outpoints[wire.OutPoint{}] = []byte{}

	// Act: Attempt to fetch and filter blocks.
	results, err := s.fetchAndFilterBlocks(t.Context(), scanState, 100, 100)

	// Assert: Verify unknown sync method error.
	require.Nil(t, results)
	require.ErrorContains(t, err, "unknown sync method")
}

// TestAdvanceChainSync_ScanBatchError verifies error propagation.
func TestAdvanceChainSync_ScanBatchError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where address iteration fails
	// during chain sync advancement.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, uint32(0),
	)

	mockChain.On("GetBestBlock").Return(&chainhash.Hash{}, int32(105),
		nil).Once()
	expectSyncedTip(store, waddrmgr.BlockStamp{Height: 100})
	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		([]db.AccountInfo)(nil), errScan).Once()

	// Act: Advance chain sync.
	finished, err := s.advanceChainSync(t.Context())

	// Assert: Verify failure.
	require.False(t, finished)
	require.ErrorIs(t, err, errScan)
}

// TestDispatchScanStrategy_FullBlocksError verifies error propagation.
func TestDispatchScanStrategy_FullBlocksError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where block retrieval fails during
	// a full-block scan.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain, SyncMethod: SyncMethodFullBlocks},
		nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	hashes := []chainhash.Hash{{0x01}}
	scanState := NewRecoveryState(1, nil, nil)

	mockChain.On("GetBlocks", hashes).Return([]*wire.MsgBlock(nil),
		errBlocks).Once()

	// Act: Dispatch the strategy.
	results, err := s.dispatchScanStrategy(
		t.Context(), scanState, 100, hashes,
	)

	// Assert: Verify failure.
	require.Nil(t, results)
	require.ErrorIs(t, err, errBlocks)
}

// TestExtractAddrEntries_NonStd verifies non-standard script handling.
func TestExtractAddrEntries_NonStd(t *testing.T) {
	t.Parallel()

	// Arrange: Mix malformed, OP_RETURN, and standard scripts to verify the
	// shared parser retains only outputs that provide address candidates.
	pkh, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(pkh)
	require.NoError(t, err)

	txOuts := []*wire.TxOut{
		{
			// OP_DATA_1 but no data byte follows. (Error path)
			PkScript: []byte{0x01},
		},
		{
			// OP_RETURN (Empty addrs, no error)
			PkScript: []byte{0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef},
		},
		{
			// Standard P2PKH (Success path)
			PkScript: pkScript,
		},
	}

	// Act: Extract address entries.
	entries := extractAddrEntries(txOuts, &chainParams)

	// Assert: Verify that only the standard P2PKH output was extracted.
	require.Len(t, entries, 1)
}

// TestAdvanceChainSync_GetBestBlockError verifies error propagation.
func TestAdvanceChainSync_GetBestBlockError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where GetBestBlock fails during
	// chain sync advancement.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		&walletmock.Store{}, 0,
	)

	mockChain.On("GetBestBlock").Return((*chainhash.Hash)(nil), int32(0),
		errBestBlock).Once()

	// Act: Advance chain sync.
	finished, err := s.advanceChainSync(t.Context())

	// Assert: Verify failure.
	require.False(t, finished)
	require.ErrorIs(t, err, errBestBlock)
}

// TestAdvanceChainSyncStoreSyncedTip verifies that store-backed advancement
// reads the synced tip from the Store rather than the legacy addrStore. A nil
// addrStore is passed so any accidental addrStore.SyncedTo() call would panic.
func TestAdvanceChainSyncStoreSyncedTip(t *testing.T) {
	t.Parallel()

	// Arrange: a store-backed syncer whose Store reports a synced tip at
	// the chain's best height.
	const walletID uint32 = 21

	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain, Name: "store-sync"}, nil, nil,
		&mockTxPublisher{},
		store, walletID,
	)
	attachTestSubscription(t, s, mockChain)

	mockChain.On("GetBestBlock").Return(
		&chainhash.Hash{0x01}, int32(100), nil,
	).Once()
	store.On("GetWallet", mock.Anything, "store-sync").Return(
		&db.WalletInfo{
			SyncedTo: &db.Block{
				Hash:   chainhash.Hash{0x01},
				Height: 100,
			},
		}, nil,
	).Once()

	// Act: advance the chain sync.
	finished, err := s.advanceChainSync(t.Context())

	// Assert: the store tip matched the chain tip, so we are synced and
	// the addrStore was never consulted.
	require.NoError(t, err)
	require.True(t, finished)
	require.Equal(t, syncStateSynced, s.syncState())
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestDispatchScanStrategy_AutoDefaultThreshold verifies threshold=0 branch.
func TestDispatchScanStrategy_AutoDefaultThreshold(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations for auto strategy with a zero
	// threshold for compact filters.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(Config{
		Chain:           mockChain,
		SyncMethod:      SyncMethodAuto,
		MaxCFilterItems: 0,
	}, nil, nil, nil, &walletmock.Store{}, 0)

	hashes := []chainhash.Hash{{0x01}}
	scanState := NewRecoveryState(1, nil, nil)

	mockChain.On("GetCFilters", hashes, mock.Anything).Return(
		[]*gcs.Filter{{}}, nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(
		[]*wire.BlockHeader{{}}, nil).Once()
	mockChain.On("GetBlocks", mock.Anything).Return(
		[]*wire.MsgBlock{
			wire.NewMsgBlock(&wire.BlockHeader{})}, nil).Once()

	// Act: Dispatch the strategy.
	results, err := s.dispatchScanStrategy(
		t.Context(), scanState, 100, hashes,
	)

	// Assert: Verify success.
	require.NoError(t, err)
	require.Len(t, results, 1)
}

// TestAdvanceChainSync_LargeGap verifies the explicit syncing state and
// subscription retirement across a large gap.
func TestAdvanceChainSync_LargeGap(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a store-backed syncer with an active subscription for
	// a large sync gap (10 > syncStateSwitchThreshold) where the
	// subscription is retired and syncing state is set before scanning.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}

	s := newTestSyncer(
		Config{Chain: mockChain}, nil, nil, nil,
		store, uint32(0),
	)
	s.state.Store(uint32(syncStateSynced))

	ev := attachTestSubscription(t, s, mockChain)
	ev.sub.On("Cancel").Unset()
	ev.sub.On("Cancel").Return().Once()

	tipHash := chainhash.Hash{0x10}
	hashes, headers := linkedDisconnectHeaders(tipHash, 10, 1)

	mockChain.On("GetBestBlock").Return(&hashes[len(hashes)-1], int32(110),
		nil).Once()
	expectSyncedTip(store, waddrmgr.BlockStamp{
		Height: 100,
		Hash:   tipHash,
	})
	store.On("ListAccounts", mock.Anything, mock.Anything).Return(
		([]db.AccountInfo)(nil), nil).Twice()
	store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter()).Once()
	store.On("ListOutputsToWatch", mock.Anything, mock.Anything).Return(
		([]db.UtxoInfo)(nil), nil).Once()
	mockChain.On("GetBlockHashes", int64(101), int64(110)).Return(
		hashes, nil).Once()
	mockChain.On("GetBlockHeaders", hashes).Return(
		headers, nil).Once()
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).Return(
		nil).Once()

	// Act: Advance chain sync.
	finished, err := s.advanceChainSync(t.Context())

	// Assert: Verify subscription closure and transition to syncing.
	require.NoError(t, err)
	require.False(t, finished)
	require.Nil(t, s.sub.Load())
	require.Equal(t, uint32(syncStateSyncing), s.state.Load())
	ev.sub.AssertExpectations(t)

	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestCheckRollbackStoreSyncedTip verifies a Store tip above a shorter backend
// tip compares only the available prefix and synchronously rewinds to that
// matching backend tip. This guards against above-tip hash requests while
// retaining the Store as the tip source: the legacy addrStore is nil.
func TestCheckRollbackStoreSyncedTip(t *testing.T) {
	t.Parallel()

	// Arrange: a store-backed syncer whose Store reports a current tip at
	// height 100. The legacy addrStore is nil so any SyncedTo() read panics.
	const walletID uint32 = 31

	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{Chain: mockChain, Name: "rollback-store"}, nil, nil,
		&mockTxPublisher{},
		store, walletID,
	)

	// syncedTip reads the current tip (height 100) from the Store.
	store.On("GetWallet", mock.Anything, "rollback-store").Return(
		&db.WalletInfo{
			SyncedTo: &db.Block{
				Hash:   chainhash.Hash{0x01},
				Height: 100,
			},
		}, nil,
	).Once()

	// Local hashes for heights 91..100 come from the Store, ascending.
	localBlocks := make([]db.Block, 0, 10)
	for i := uint32(91); i <= 100; i++ {
		localBlocks = append(localBlocks, db.Block{
			Hash:   chainhash.Hash{byte(i)},
			Height: i,
		})
	}

	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: 91,
		EndHeight:   100,
	}).Return(localBlocks, nil).Once()

	// The backend branch ends at ninety-five, below the saved tip. Only
	// the available prefix can be compared, even though all local rows exist.
	remoteHashes := make([]chainhash.Hash, 0, 5)
	for h := uint32(91); h <= 95; h++ {
		remoteHashes = append(remoteHashes, chainhash.Hash{byte(h)})
	}

	mockChain.On("GetBestBlock").
		Return(&chainhash.Hash{95}, int32(95), nil).Twice()
	mockChain.On("GetBlockHashes", int64(91), int64(95)).
		Return(remoteHashes, nil).Once()

	forkHash := chainhash.Hash{byte(95)}
	header := &wire.BlockHeader{Timestamp: time.Unix(95, 0).UTC()}
	mockChain.On("GetBlockHeader", &forkHash).Return(header, nil).Once()

	// The source ends at the fork. Every higher committed row must carry
	// explicit absence into the same Wallet-scoped write.
	expectStartupDisconnect(store, s.walletID, db.Block{
		Height: 100, Hash: chainhash.Hash{1},
	}, db.Block{
		Height: 95, Hash: forkHash, Timestamp: header.Timestamp.UTC(),
	}, nil)

	// Act: Check the saved tip against the shorter current branch.
	err := s.checkRollback(t.Context())

	// Assert: Recovery synchronously rewinds to the matching backend tip
	// through Store, without an above-tip RPC or legacy metadata read.
	require.NoError(t, err)
	store.AssertExpectations(t)
	mockChain.AssertExpectations(t)
}

// TestScanWithRewindStoreSyncedTip verifies that scanWithRewind decides whether
// to rewind using the Store tip rather than the legacy addrStore. This guards a
// Store-backed backend whose stale legacy tip could otherwise make a needed
// full rescan wrongly conclude there is nothing to rewind.
func TestScanWithRewindStoreSyncedTip(t *testing.T) {
	t.Parallel()

	t.Run("rewinds when start is below store tip", func(t *testing.T) {
		t.Parallel()

		// Arrange: a store-backed syncer whose Store tip is current at
		// height 100 and a rescan requesting a start at height 50.
		const walletID uint32 = 32

		store := &walletmock.Store{}
		s := newTestSyncer(
			Config{Name: "rewind-store"}, nil, nil, &mockTxPublisher{},
			store, walletID,
		)

		store.On("GetWallet", mock.Anything, "rewind-store").Return(
			&db.WalletInfo{
				SyncedTo: &db.Block{
					Hash:   chainhash.Hash{0x01},
					Height: 100,
				},
			}, nil,
		).Once()

		start := waddrmgr.BlockStamp{
			Height:    50,
			Hash:      chainhash.Hash{byte(50)},
			Timestamp: time.Unix(50, 0).UTC(),
		}

		// Because the Store tip (100) is above the requested start (50),
		// the manual rewind rewinds this wallet's tx state and sync metadata
		// without deleting shared block rows.
		store.On(
			"RewindWallet", mock.Anything,
			matchRewindWalletParams(walletID, start),
		).Return(nil).Once()

		// Act: request a rewind rescan.
		err := s.scanWithRewind(
			t.Context(), &scanReq{
				typ:        scanTypeRewind,
				startBlock: start,
			},
		)

		// Assert: both the rewind decision and write used the Store path.
		require.NoError(t, err)
		store.AssertExpectations(t)
	})

	t.Run("no rewind when start is at store tip", func(t *testing.T) {
		t.Parallel()

		// Arrange: a store-backed syncer whose Store tip is at height 50
		// and a rescan requesting a start at the same height.
		const walletID uint32 = 33

		store := &walletmock.Store{}
		s := newTestSyncer(
			Config{Name: "rewind-noop"}, nil, nil,
			&mockTxPublisher{},
			store, walletID,
		)

		store.On("GetWallet", mock.Anything, "rewind-noop").Return(
			&db.WalletInfo{
				SyncedTo: &db.Block{
					Hash:   chainhash.Hash{0x01},
					Height: 50,
				},
			}, nil,
		).Once()

		start := waddrmgr.BlockStamp{
			Height: 50,
			Hash:   chainhash.Hash{byte(50)},
		}

		// Act: request a rewind rescan whose start is not below the
		// Store tip.
		err := s.scanWithRewind(
			t.Context(), &scanReq{
				typ:        scanTypeRewind,
				startBlock: start,
			},
		)

		// Assert: the decision came from the Store tip, so no rewind write was
		// issued and the legacy addrStore was never read.
		require.NoError(t, err)
		store.AssertExpectations(t)
		store.AssertNotCalled(
			t, "RewindWallet", mock.Anything, mock.Anything,
		)
	})
}

// TestLiveWatchSyncBatchCancellation verifies that registration after
// a committed sync batch remains cancellable when the wallet shuts down.
func TestLiveWatchSyncBatchCancellation(t *testing.T) {
	t.Parallel()

	// Arrange: Cancel the worker context as its scan commits,
	// matching shutdown before watch registration begins.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	store := &walletmock.Store{}
	client := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: client}, nil, nil, nil, store, 0,
	)
	ev := attachTestSubscription(t, s, nil)
	fixture := newStoreScanBatchFixture(t)
	scanState := NewRecoveryState(0, &chainParams, nil)
	seedScanStateAccountID(scanState, fixture)

	store.On("ApplyScanBatch", ctx, mock.Anything).
		Run(func(mock.Arguments) {
			cancel()
		}).Return(nil).Once()

	// The snapshot read may finish despite cancellation; its context must
	// still retain the worker shutdown signal so sub.WatchAddrs cancels
	// before reaching the chain client.
	canceled := mock.MatchedBy(func(ctx context.Context) bool {
		return errors.Is(ctx.Err(), context.Canceled)
	})
	store.On("LoadWatchSet", canceled, uint32(0)).
		Return(db.WatchSet{}, nil).Once()
	ev.sub.On("WatchAddrs", canceled, []address.Address(nil)).
		Return(context.Canceled).Once()

	// Act: Commit the batch and attempt its watch registration
	// using the same context that the sync worker receives.
	err := s.putSyncBatch(
		ctx, scanState, []scanResult{fixture.result},
	)

	// Assert: Cancellation reaches the caller after the commit,
	// and strict mocks permit no address or outpoint registration.
	require.ErrorIs(t, err, context.Canceled)
	ev.sub.AssertExpectations(t)
	store.AssertExpectations(t)
	client.AssertExpectations(t)
}

// TestPutSyncBatchLiveSyncingAdmission verifies the state transitions of a
// watch-adding catch-up batch across successful runs. An already-synced wallet
// moves to syncStateLiveSyncing so tx creation remains admitted across both
// batch commit and live watch registration, while live readiness stays revoked.
// A wallet that was not synced must transition to syncStateSyncing and gain no
// tx admission.
func TestPutSyncBatchLiveSyncingAdmission(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// start is the state before the batch runs.
		start syncState

		// expected is the state expected while ApplyScanBatch and
		// WatchAddrs run and once putSyncBatch returns.
		expected syncState
	}{
		{
			name:     "synced keeps admission",
			start:    syncStateSynced,
			expected: syncStateLiveSyncing,
		},
		{
			name:     "second batch keeps admission",
			start:    syncStateLiveSyncing,
			expected: syncStateLiveSyncing,
		},
		{
			name:     "syncing gains no admission",
			start:    syncStateSyncing,
			expected: syncStateSyncing,
		},
		{
			name:     "rescanning gains no admission",
			start:    syncStateRescanning,
			expected: syncStateSyncing,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Create a syncer in tt.start with an active
			// live subscription and a batch fixture that carries a
			// matched tx requiring watch refresh. Record the sync
			// state during both ApplyScanBatch and WatchAddrs.
			store := &walletmock.Store{}
			s := newTestSyncer(Config{}, nil, nil, nil, store, 0)
			s.state.Store(uint32(tt.start))
			ev := attachTestSubscription(t, s, nil)
			fixture := newStoreScanBatchFixture(t)
			scanState := NewRecoveryState(0, &chainParams, nil)
			seedScanStateAccountID(scanState, fixture)

			var duringCommit, duringRegister syncState
			store.On(
				"ApplyScanBatch", mock.Anything, mock.Anything,
			).Run(func(mock.Arguments) {
				duringCommit = s.syncState()
			}).Return(nil).Once()
			store.On(
				"LoadWatchSet", mock.Anything, uint32(0),
			).Return(db.WatchSet{}, nil).Once()
			ev.sub.On(
				"WatchAddrs", mock.Anything,
				[]address.Address(nil),
			).Run(func(mock.Arguments) {
				duringRegister = s.syncState()
			}).Return(nil).Once()

			// Act: Commit the watch-adding batch and refresh the
			// subscription watches.
			err := s.putSyncBatch(
				t.Context(), scanState,
				[]scanResult{fixture.result},
			)

			// Assert: Confirm putSyncBatch succeeds and commit,
			// watch registration, and return all observe the
			// expected state with live readiness revoked.
			require.NoError(t, err)
			require.Equal(t, tt.expected, duringCommit)
			require.False(t, duringCommit.isLiveReady())
			require.Equal(t, tt.expected, duringRegister)
			require.False(t, duringRegister.isLiveReady())
			require.Equal(t, tt.expected, s.syncState())
			ev.sub.AssertExpectations(t)
			store.AssertExpectations(t)
		})
	}
}

// TestPutSyncBatchLiveSyncingCommitError verifies that a store commit failure
// during a watch-adding batch revokes syncStateLiveSyncing back to
// syncStateSyncing so tx creation is no longer admitted.
func TestPutSyncBatchLiveSyncingCommitError(t *testing.T) {
	t.Parallel()

	// Arrange: Create a synced syncer with an active subscription whose
	// ApplyScanBatch call captures the pre-commit state and fails.
	errCommit := errors.New("commit failed")
	store := &walletmock.Store{}
	s := newTestSyncer(Config{}, nil, nil, nil, store, 0)
	s.state.Store(uint32(syncStateSynced))
	ev := attachTestSubscription(t, s, nil)
	fixture := newStoreScanBatchFixture(t)
	scanState := NewRecoveryState(0, &chainParams, nil)
	seedScanStateAccountID(scanState, fixture)

	var duringCommit syncState
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Run(func(mock.Arguments) {
			duringCommit = s.syncState()
		}).Return(errCommit).Once()

	// Act: Attempt to commit the watch-adding catch-up batch.
	err := s.putSyncBatch(
		t.Context(), scanState, []scanResult{fixture.result},
	)

	// Assert: Confirm the commit error propagates, commit ran under
	// syncStateLiveSyncing with live readiness revoked, and deferred cleanup
	// dropped state back to syncStateSyncing.
	require.ErrorIs(t, err, errCommit)
	require.Equal(t, syncStateLiveSyncing, duringCommit)
	require.False(t, duringCommit.isLiveReady())
	require.Equal(t, syncStateSyncing, s.syncState())
	ev.sub.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestPutSyncBatchLiveSyncingRegisterError verifies that a live watch
// registration failure after batch commit revokes syncStateLiveSyncing back to
// syncStateSyncing so tx creation is no longer admitted.
func TestPutSyncBatchLiveSyncingRegisterError(t *testing.T) {
	t.Parallel()

	// Arrange: Create a synced syncer with an active subscription where
	// ApplyScanBatch succeeds and WatchAddrs fails while recording the
	// observed state at both phases.
	errRegister := errors.New("register failed")
	store := &walletmock.Store{}
	s := newTestSyncer(Config{}, nil, nil, nil, store, 0)
	s.state.Store(uint32(syncStateSynced))
	ev := attachTestSubscription(t, s, nil)
	fixture := newStoreScanBatchFixture(t)
	scanState := NewRecoveryState(0, &chainParams, nil)
	seedScanStateAccountID(scanState, fixture)

	var duringCommit, duringRegister syncState
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Run(func(mock.Arguments) {
			duringCommit = s.syncState()
		}).Return(nil).Once()
	store.On("LoadWatchSet", mock.Anything, uint32(0)).
		Return(db.WatchSet{}, nil).Once()
	ev.sub.On("WatchAddrs", mock.Anything, []address.Address(nil)).
		Run(func(mock.Arguments) {
			duringRegister = s.syncState()
		}).Return(errRegister).Once()

	// Act: Commit the batch and attempt to register its watches.
	err := s.putSyncBatch(
		t.Context(), scanState, []scanResult{fixture.result},
	)

	// Assert: Confirm the registration error propagates, both commit and
	// watch registration ran under syncStateLiveSyncing with live readiness
	// revoked, and deferred cleanup dropped state back to syncStateSyncing.
	require.ErrorIs(t, err, errRegister)
	require.Equal(t, syncStateLiveSyncing, duringCommit)
	require.False(t, duringCommit.isLiveReady())
	require.Equal(t, syncStateLiveSyncing, duringRegister)
	require.False(t, duringRegister.isLiveReady())
	require.Equal(t, syncStateSyncing, s.syncState())
	ev.sub.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestLiveWatchTargetedBatchCancellation verifies readiness is revoked at the
// commit boundary and watch registration remains cancellable during shutdown.
func TestLiveWatchTargetedBatchCancellation(t *testing.T) {
	t.Parallel()

	// Arrange: Cancel the worker context as its scan commits,
	// matching shutdown before watch registration begins.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	w, deps := createTestWalletWithMocks(t)
	store, client := deps.store, deps.chain

	notifier := &mockTxNotifier{}
	s := newSyncer(
		w.cfg, nil, nil,
		struct {
			txRebroadcaster
			txNotifier
		}{
			txNotifier: notifier,
		},
		store, w.id,
	)
	w.sync = s
	w.state = newWalletState(s)
	s.state.Store(uint32(syncStateRescanning))
	ev := attachTestSubscription(t, s, nil)
	startLoadedWalletForTest(t, w)

	// Matching tips would report live readiness during rescanning. Read
	// SyncInfo inside the commit, before watch registration can mask a gap.
	store.On("GetWallet", mock.Anything, "").
		Return(&db.WalletInfo{
			SyncedTo: &db.Block{},
		}, nil).Once()
	client.On("GetBestBlockStamp", mock.Anything).
		Return(&waddrmgr.BlockStamp{}, nil).Once()

	fixture := newStoreScanBatchFixture(t)
	scanState := NewRecoveryState(0, &chainParams, nil)
	seedScanStateAccountID(scanState, fixture)

	var committing *SyncInfo

	applyCall := store.On("ApplyScanBatch", ctx, mock.Anything).
		Run(func(mock.Arguments) {
			var err error
			committing, err = w.SyncInfo(t.Context())
			require.NoError(t, err)
			cancel()
		}).Return(nil).Once()

	// The snapshot read may finish despite cancellation; its context must
	// still retain the worker shutdown signal so sub.WatchAddrs cancels
	// before reaching the chain client.
	canceled := mock.MatchedBy(func(ctx context.Context) bool {
		return errors.Is(ctx.Err(), context.Canceled)
	})
	store.On("LoadWatchSet", canceled, uint32(0)).
		Return(db.WatchSet{}, nil).Once().NotBefore(applyCall)
	ev.sub.On("WatchAddrs", canceled, []address.Address(nil)).
		Return(context.Canceled).Once()

	params, err := s.storeScanBatchParams(
		scanState, []scanResult{fixture.result}, false,
	)
	require.NoError(t, err)

	// Act: Commit the batch and attempt its watch registration using the
	// same context that the sync worker receives.
	err = s.commitAccountRescanBatch(ctx, params)

	// Assert: Readiness is already false at the commit, the committed tx
	// hash is queued for deferred delivery rather than announced early,
	// cancellation reaches registration, and strict mocks reject backend
	// watch registration.
	require.False(t, committing.Synced)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(
		t, []chainhash.Hash{fixture.tx.TxHash()},
		s.pendingTxNotifications,
	)
	notifier.AssertExpectations(t)
	ev.sub.AssertExpectations(t)
}

// TestLiveWatchTargetedCommitUncertainty keeps readiness revoked when the
// Store cannot determine whether a scan's new watch obligations committed.
func TestLiveWatchTargetedCommitUncertainty(t *testing.T) {
	t.Parallel()

	// Arrange: Start with matching tips and a targeted scan's live-ready
	// state, then make its Store write report an unknown commit outcome.
	w, deps := createTestWalletWithMocks(t)
	s := newTestSyncer(w.cfg, nil, nil, nil, deps.store, w.id)
	w.sync = s
	w.state = newWalletState(s)
	s.state.Store(uint32(syncStateRescanning))
	attachTestSubscription(t, s, deps.chain)
	startLoadedWalletForTest(t, w)

	fixture := newStoreScanBatchFixture(t)
	scanState := NewRecoveryState(0, &chainParams, nil)
	seedScanStateAccountID(scanState, fixture)
	deps.store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Return(&dbruntime.AmbiguousTxCommitError{
			Err: errDBMock,
		}).Once()

	// Equal tips isolate live readiness from the independent height check.
	deps.store.On("GetWallet", mock.Anything, "").Return(&db.WalletInfo{
		SyncedTo: &db.Block{},
	}, nil).Once()
	deps.chain.On("GetBestBlockStamp", mock.Anything).
		Return(&waddrmgr.BlockStamp{}, nil).Once()

	params, err := s.storeScanBatchParams(
		scanState, []scanResult{fixture.result}, false,
	)
	require.NoError(t, err)

	// Act: Attempt the targeted write without retrying an uncertain commit.
	err = s.commitAccountRescanBatch(t.Context(), params)

	// Assert: Preserve the classified failure for the worker and keep public
	// readiness false until initialization rereads the durable watch set.
	require.ErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
	info, err := w.SyncInfo(t.Context())
	require.NoError(t, err)
	require.False(t, info.Synced)
}

// newLiveWatchManager creates a SQLite wallet with mocked chain event
// subscriptions so tests can control registration and event delivery.
func newLiveWatchManager(t *testing.T) (*Manager, *bwmock.Chain, *Wallet) {
	t.Helper()
	client := createTestChain(t)
	manager := testSQLiteManagerWithChain(t, client)
	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).Unset()
	client.On("NotifySpent", mock.Anything).Unset()

	params := sqliteCreateParams(t)
	w, err := manager.Create(t.Context(), params)
	require.NoError(t, err)

	return manager, client, w
}

// TestLiveWatchScanRetry restores a watch whose registration failed after its
// funding block committed, without reporting readiness before registration.
func TestLiveWatchScanRetry(t *testing.T) {
	t.Parallel()

	// Arrange: Keep the real sync worker waiting for backend readiness while
	// preparing one funding block and an external spend of its only credit.
	manager, client, w := newLiveWatchManager(t)

	evOne := newMockEventSub(client)
	evTwo := newMockEventSub(client)
	enrolledOne := make(chan struct{})
	enrolledTwo := make(chan struct{})

	client.On("SubscribeChainEvents", mock.Anything).Unset()
	client.On("SubscribeChainEvents", mock.Anything).Run(
		func(mock.Arguments) {
			close(enrolledOne)
		},
	).Return(evOne.sub).Once()
	client.On("SubscribeChainEvents", mock.Anything).Run(
		func(mock.Arguments) {
			close(enrolledTwo)
		},
	).Return(evTwo.sub).Once()

	recv, err := w.NewAddress(
		t.Context(), NewAccountSelectorByName(
			waddrmgr.KeyScopeBIP0084, waddrmgr.DefaultAccountName,
		), false,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(recv.Addr)
	require.NoError(t, err)

	funding := wire.NewMsgTx(2)
	funding.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Hash: chainhash.Hash{6},
	}, nil, nil))
	funding.AddTxOut(&wire.TxOut{Value: 1000, PkScript: script})
	block := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: time.Now(),
	})
	require.NoError(t, block.AddTransaction(funding))
	hash := block.BlockHash()
	block2 := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: hash,
		Timestamp: block.Header.Timestamp.Add(time.Second),
	})
	hash2 := block2.BlockHash()
	point := wire.OutPoint{Hash: funding.TxHash()}
	external, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{9}, 20), &chainParams,
	)
	require.NoError(t, err)
	externalScript, err := txscript.PayToAddrScript(external)
	require.NoError(t, err)

	spend := wire.NewMsgTx(2)
	spend.AddTxIn(wire.NewTxIn(&point, nil, nil))
	spend.AddTxOut(&wire.TxOut{Value: 900, PkScript: externalScript})
	record, err := wtxmgr.NewTxRecordFromMsgTx(spend, time.Now())
	require.NoError(t, err)

	// Hold registration after the new tip commits so SyncInfo can observe
	// the gap before retry. Cleanup releases the hold if an assertion fails.
	registering := make(chan struct{})

	release := make(chan struct{})
	defer close(release)

	// Registration rejects the committed credit once. Only its successful
	// replay admits the spend notification; no receiving output can match it.
	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Times(3)
	client.On("NotifyBlocks").Return(nil).Twice()
	client.On("NotifySpent", []*wire.OutPoint{&point}).
		Run(func(mock.Arguments) {
			close(registering)
			<-release
		}).Return(errors.New("registration rejected")).Once()
	client.On("NotifySpent", []*wire.OutPoint{&point}).
		Run(func(mock.Arguments) {
			<-enrolledTwo
			evTwo.mempoolTxns <- record
		}).Return(nil).Once()
	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").Return(chainParams.GenesisHash, int32(0), nil)
	client.On("GetBestBlockStamp", mock.Anything).Unset()
	client.On("GetBestBlockStamp", mock.Anything).Return(
		&waddrmgr.BlockStamp{
			Hash:   *chainParams.GenesisHash,
			Height: 0,
		}, nil,
	)
	client.On("GetBlockHashes", int64(1), int64(2)).
		Return([]chainhash.Hash{hash, hash2}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{hash, hash2}).
		Return([]*wire.MsgBlock{block, block2}, nil).Once()
	client.On("GetBlockHashes", int64(0), int64(2)).
		Return(
			[]chainhash.Hash{
				*chainParams.GenesisHash, hash, hash2,
			}, nil,
		).Once()

	// Delivery can race Stop before its normal rebroadcast. Keep that
	// optional call local to the existing publisher mock, without writing
	// the spend through the Wallet's publish API before the assertion.
	publisher := &mockTxPublisher{}
	publisher.On(
		"rebroadcast", mock.Anything, mock.MatchedBy(
			func(tx *wire.MsgTx) bool {
				return tx.TxHash() == record.Hash
			},
		),
	).Return(nil).Maybe()

	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	s.cfg.SyncMethod = SyncMethodFullBlocks

	// Preserve real Wallet notification while replacing only rebroadcast
	// for this retry scenario's existing publication mock.
	s.txManager = struct {
		txRebroadcaster
		txNotifier
	}{
		txRebroadcaster: publisher,
		txNotifier:      w,
	}

	// Declare both initChainSync readiness calls before releasing the
	// worker; the retry uses the same already-open gate and existing
	// backoff path.
	ready := make(chan struct{})

	client.On("IsCurrent").Unset()
	client.On("IsCurrent").Run(func(mock.Arguments) {
		<-ready
	}).Return(true).Twice()

	// Finish initial synchronization at genesis before introducing the small
	// gap; a startup-only test would never begin in the ready state.
	close(ready)

	<-enrolledOne

	require.Eventually(t, func() bool {
		info, err := w.SyncInfo(t.Context())
		return err == nil && info.Synced
	}, 5*time.Second, time.Millisecond)

	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").Return(&hash2, int32(2), nil)
	client.On("GetBestBlockStamp", mock.Anything).Unset()
	client.On("GetBestBlockStamp", mock.Anything).Return(
		&waddrmgr.BlockStamp{Hash: hash2, Height: 2}, nil,
	).Twice()

	// Act: Deliver a 2-block forward-gap connect event matching the new
	// chain tip so live mode exits back to advanceChainSync, which scans
	// heights 1..2 and holds registration after its commit. The small-gap
	// path must revoke readiness despite reaching the new tip.
	evOne.blockEvents <- chain.Event{
		Type: chain.EventBlockConnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Hash:   hash2,
				Height: 2,
			},
			Time: block2.Header.Timestamp,
		},
		PrevBlock: hash,
	}

	<-registering

	// Assert: Matching tips do not imply live readiness while the new watch
	// is pending. Release the failed registration to exercise normal retry.
	info, err := w.SyncInfo(t.Context())
	require.NoError(t, err)
	require.Equal(t, hash2, info.SyncedTo.Hash)
	require.False(t, info.Synced)

	release <- struct{}{}

	// The public transaction view eventually receives the unmined
	// external spend through replay. Stop joins the worker before the shared
	// fixture checks expectations, including the single historical block read.
	require.Eventually(t, func() bool {
		_, err := w.GetTx(t.Context(), record.Hash)
		return err == nil
	}, 5*time.Second, time.Millisecond)
	got, err := w.GetTx(t.Context(), record.Hash)
	require.NoError(t, err)
	require.Nil(t, got.Block)
	info, err = w.SyncInfo(t.Context())
	require.NoError(t, err)
	require.True(t, info.Synced)
	require.NoError(t, manager.Stop())
	publisher.AssertExpectations(t)
}

// TestLiveWatchTargetedScanFailure keeps readiness revoked when registration
// fails after a targeted scan commits a previously unknown wallet output.
func TestLiveWatchTargetedScanFailure(t *testing.T) {
	t.Parallel()

	// Arrange: Keep the worker waiting for backend readiness and prepare a
	// historical payment that only the explicitly driven rescan discovers.
	_, client, w := newLiveWatchManager(t)

	recv, err := w.NewAddress(
		t.Context(), NewAccountSelectorByName(
			waddrmgr.KeyScopeBIP0084, waddrmgr.DefaultAccountName,
		), false,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(recv.Addr)
	require.NoError(t, err)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Hash: chainhash.Hash{7},
	}, nil, nil))
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: script})
	block := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: time.Now(),
	})
	require.NoError(t, block.AddTransaction(tx))
	hash := block.BlockHash()

	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	s.cfg.SyncMethod = SyncMethodFullBlocks

	// Seed the already-scanned tip without the payment, as when its address
	// was imported later. Targeted recovery must preserve this live tip.
	require.NoError(t, s.store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: w.id,
		SyncedBlocks: []db.Block{
			{
				Hash:      hash,
				Height:    1,
				Timestamp: block.Header.Timestamp,
			},
		},
	}))
	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").Return(&hash, int32(1), nil)
	client.On("GetBestBlockStamp", mock.Anything).Unset()
	client.On("GetBestBlockStamp", mock.Anything).Return(
		&waddrmgr.BlockStamp{Hash: hash, Height: 1}, nil,
	).Twice()
	attachTestSubscription(t, s, client)

	finished, err := s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.True(t, finished)

	client.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{hash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{hash}).
		Return([]*wire.MsgBlock{block}, nil).Once()
	client.On("GetBlockHash", int64(1)).
		Return(&hash, nil).Once()
	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Once()

	// Capture public readiness inside the synchronous registration call,
	// before returning its error; no extra worker or timing gate is needed.
	var pending *SyncInfo
	client.On("NotifySpent", []*wire.OutPoint{{Hash: tx.TxHash()}}).
		Run(func(mock.Arguments) {
			var err error
			pending, err = w.SyncInfo(t.Context())
			require.NoError(t, err)
		}).Return(errChainMock).Once()

	// Queue the scan through the worker mailbox so a registration failure
	// cannot be swallowed as an ordinary targeted-scan execution failure.
	require.NoError(t, s.requestScan(t.Context(), &scanReq{
		typ:        scanTypeTargeted,
		startBlock: waddrmgr.BlockStamp{Height: 1},
		targets: []AccountSelector{
			NewAccountSelectorByNumber(
				waddrmgr.KeyScopeBIP0084,
				waddrmgr.DefaultAccountNum,
			),
		},
	}))

	// Act: Drive the queued account rescan through single-shot
	// waitForEvent calls until watch registration fails.
	err = waitForAccountRescan(t.Context(), s)

	// Assert: The registration error escapes for retry, and neither pending
	// registration nor cleanup can report readiness or admit transactions.
	require.ErrorIs(t, err, errAccountRescanWatchRefresh)
	require.ErrorIs(t, err, errChainMock)
	require.False(t, pending.Synced)
	info, err := w.SyncInfo(t.Context())
	require.NoError(t, err)
	require.Equal(t, hash, info.SyncedTo.Hash)
	require.False(t, info.Synced)
	_, err = w.CreateTransaction(t.Context(), &TxIntent{})
	require.ErrorIs(t, err, ErrStateForbidden)
}

// TestScanBatchAncestry preserves rollback evidence and rejects broken interior
// ancestry before allowing a connected retry to confirm the same transaction.
func TestScanBatchAncestry(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm a real transaction on the old branch, then expose a
	// higher backend tip whose next block extends a replacement height one.
	// The existing worker stays behind its mocked backend-readiness gate.
	w, client, script := subscriptionWallet(t)

	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	s.cfg.SyncMethod = SyncMethodFullBlocks

	tx := subscriptionTx(script, 460)
	record, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Now())
	require.NoError(t, err)

	// Credit the payment so the rewind keeps it as unmined history.
	matches := TxEntries{
		{
			Rec:     record,
			Entries: extractAddrEntries(tx.TxOut, &chainParams),
		},
	}
	oldBlock := &db.Block{
		Hash:      chainhash.Hash{47},
		Height:    1,
		Timestamp: time.Now().Truncate(time.Second),
	}
	require.NoError(t, s.applyStoreTxBatch(
		t.Context(), matches, oldBlock, oldBlock,
	))

	newHash := chainhash.Hash{48}
	next := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: newHash,
		Timestamp: oldBlock.Timestamp,
	})
	nextHash := next.BlockHash()

	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").Return(&nextHash, int32(2), nil).Times(4)
	client.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{nextHash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{nextHash}).
		Return([]*wire.MsgBlock{next}, nil).Once()
	client.On("GetBlockHashes", int64(0), int64(1)).Return(
		[]chainhash.Hash{*chainParams.GenesisHash, newHash}, nil,
	).Once()
	client.On("GetBlockHeader", chainParams.GenesisHash).Unset()
	client.On("GetBlockHeader", chainParams.GenesisHash).
		Return(&chainParams.GenesisBlock.Header, nil).Once()

	expectDisconnectHeaders(client, 1, *chainParams.GenesisHash,
		newHash, nextHash)

	// Arrange: After rollback, the first block extends genesis, but the
	// second still names a different parent. A later fetch returns a connected
	// replacement. Both batches contain the same previously detached payment.
	first := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: oldBlock.Timestamp,
	})
	require.NoError(t, first.AddTransaction(tx))
	firstHash := first.BlockHash()

	connected := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: firstHash,
		Timestamp: oldBlock.Timestamp,
	})
	connectedHash := connected.BlockHash()
	mixedHashes := []chainhash.Hash{firstHash, nextHash}
	connectedHashes := []chainhash.Hash{firstHash, connectedHash}

	client.On("GetBlockHashes", int64(1), int64(2)).
		Return(mixedHashes, nil).Once()
	client.On("GetBlocks", mixedHashes).
		Return([]*wire.MsgBlock{first, next}, nil).Once()
	client.On("GetBestBlock").
		Return(&connectedHash, int32(2), nil).Once()
	client.On("GetBlockHashes", int64(1), int64(2)).
		Return(connectedHashes, nil).Once()
	client.On("GetBlocks", connectedHashes).
		Return([]*wire.MsgBlock{first, connected}, nil).Once()

	// The first advance rewinds the old branch, which re-registers the
	// watch set on the active subscription: the unmined payment's credit
	// and its foreign input. The connected retry commits the payment again
	// and refreshes its live watch, which now holds only the credit; the
	// fixture verifies these calls on cleanup.
	attachTestSubscription(t, s, client)
	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Twice()
	client.On("NotifySpent", []*wire.OutPoint{
		{
			Hash: tx.TxHash(),
		},
		&tx.TxIn[0].PreviousOutPoint,
	}).Return(nil).Once()
	client.On("NotifySpent", []*wire.OutPoint{
		{
			Hash: tx.TxHash(),
		},
	}).Return(nil).Once()

	// Act: Advance before delivering any disconnect notification. The first
	// fetched parent must trigger the existing rollback instead of committing
	// a replacement tip that hides the old transaction's detached block.
	finished, err := s.advanceChainSync(t.Context())

	// Assert: Public Wallet state still exposes the fork point and a detached
	// transaction before any new branch can overwrite the fork evidence.
	require.NoError(t, err)
	require.False(t, finished)
	info, err := w.Info(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 0, info.SyncedTo.Height)
	detail, err := w.GetTx(t.Context(), tx.TxHash())
	require.NoError(t, err)
	require.Nil(t, detail.Block)

	// Act: Refetch from genesis while the backend returns a mixed batch. Its
	// valid first parent must not hide the disconnected second block.
	finished, err = s.advanceChainSync(t.Context())

	// Assert: Neither the tip nor the payment's confirmation changes. This
	// catches committing an old-branch payment behind a new-branch tip.
	require.NoError(t, err)
	require.False(t, finished)
	info, err = w.Info(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 0, info.SyncedTo.Height)
	require.Equal(t, *chainParams.GenesisHash, info.SyncedTo.Hash)
	detail, err = w.GetTx(t.Context(), tx.TxHash())
	require.NoError(t, err)
	require.Nil(t, detail.Block)

	// Act: Retry the same heights with a batch whose links now connect. The
	// existing scan loop needs no additional recovery state to make progress.
	finished, err = s.advanceChainSync(t.Context())

	// Assert: The connected batch advances the public tip and confirms the
	// payment in its actual containing block, rather than discarding all work.
	require.NoError(t, err)
	require.False(t, finished)
	info, err = w.Info(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 2, info.SyncedTo.Height)
	require.Equal(t, connectedHash, info.SyncedTo.Hash)
	detail, err = w.GetTx(t.Context(), tx.TxHash())
	require.NoError(t, err)
	require.NotNil(t, detail.Block)
	require.Equal(t, firstHash, detail.Block.Hash)
}

// TestTxSubscriptionPostCommitRead verifies delivery depends on reading the
// committed details without changing the successful write or stream lifetime.
func TestTxSubscriptionPostCommitRead(t *testing.T) {
	t.Parallel()

	// Arrange: Both cases commit the same transaction and perform the same
	// detail read; only the read result and expected public event differ.
	tx := subscriptionTx([]byte{txscript.OP_TRUE}, 4)

	testCases := []struct {
		name       string
		detail     *db.TxDetailInfo
		readErr    error
		wantHashes []chainhash.Hash
	}{
		{
			name: "successful detail read",
			detail: &db.TxDetailInfo{
				Hash:   tx.TxHash(),
				MsgTx:  tx,
				Status: db.TxStatusPublished,
			},
			wantHashes: []chainhash.Hash{tx.TxHash()},
		},
		{
			name:    "failed detail read",
			readErr: errDBMock,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Subscribe on an admitted Wallet and accept its Store
			// commit. Inject the detail-read result through the same calls
			// in both rows; fixture cleanup verifies each expectation once.
			w, deps := createStartedWalletWithMocks(t)
			s := newSyncer(
				w.cfg, w.addrStore, w.txStore, w,
				deps.store, w.id,
			)
			events, _, err := w.SubscribeTxns(t.Context())
			require.NoError(t, err)

			record, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Now())
			require.NoError(t, err)
			deps.store.On("ApplyTxBatch", mock.Anything, mock.Anything).
				Return(nil).Once()
			deps.syncer.On("syncedTo", t.Context()).Return(
				waddrmgr.BlockStamp{}, nil,
			).Once()
			deps.store.On("GetTxDetail", mock.Anything,
				db.GetTxDetailQuery{
					WalletID: w.id,
					Txid:     tx.TxHash(),
				}).Return(tc.detail, tc.readErr).Once()

			// Act: Drive the real syncer's commit boundary, which attempts
			// notification after persistence has already succeeded.
			err = s.applyStoreTxBatch(t.Context(), TxEntries{
				{
					Rec: record,
				},
			}, nil, nil)

			// Assert: The write succeeds for either read outcome. Inspect
			// the public channel without waiting, checking that preparation
			// failure neither invents an event nor closes the stream.
			require.NoError(t, err)

			var hashes []chainhash.Hash

			select {
			case event, open := <-events:
				require.True(t, open)
				require.NotNil(t, event)
				require.NotNil(t, event.Detail)
				hashes = append(hashes, event.Detail.Hash)

			default:
			}

			require.Equal(t, tc.wantHashes, hashes)
		})
	}
}

// TestTxSubscriptionCommitFailure verifies a failed Store commit preserves its
// error and never attempts notification reads or closes the public stream.
func TestTxSubscriptionCommitFailure(t *testing.T) {
	t.Parallel()

	// Arrange: Subscribe before injecting a failed Store commit. Expect only
	// the write; fixture cleanup checks it once and
	// any unexpected notification read fails through the existing Store mock.
	w, deps := createStartedWalletWithMocks(t)
	s := newSyncer(
		w.cfg, w.addrStore, w.txStore, w,
		deps.store, w.id,
	)
	events, _, err := w.SubscribeTxns(t.Context())
	require.NoError(t, err)

	tx := subscriptionTx([]byte{txscript.OP_TRUE}, 5)
	record, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Now())
	require.NoError(t, err)
	deps.store.On("ApplyTxBatch", mock.Anything, mock.Anything).
		Return(errDBMock).Once()

	// Act: Attempt the batch through the existing syncer path, stopping at its
	// failed persistence boundary before notification preparation can begin.
	err = s.applyStoreTxBatch(t.Context(), TxEntries{
		{
			Rec: record,
		},
	}, nil, nil)

	// Assert: The caller receives the original write error and the live public
	// stream has no event for the transaction that failed to commit.
	require.ErrorIs(t, err, errDBMock)

	select {
	case notification := <-events:
		t.Fatalf("failed commit delivered or closed stream: %v", notification)
	default:
	}
}

// TestManagerRollbackKvdbSparseFork resolves a canonical retained header
// across missing manager hashes and detaches older orphaned history.
func TestManagerRollbackKvdbSparseFork(t *testing.T) {
	t.Parallel()

	// Arrange manager hashes only at 1 and 4, with orphaned history
	// at 2. Only the proven canonical fork's header is available.
	s, mgr, conn := newStoreScanSyncer(t)
	fork := waddrmgr.BlockStamp{
		Height:    1,
		Hash:      chainhash.Hash{1},
		Timestamp: time.Unix(1, 0).UTC(),
	}
	tip := fork
	tip.Height, tip.Hash = 4, chainhash.Hash{4}
	err := walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		err := mgr.SetSyncedTo(ns, &fork)
		if err != nil {
			return err
		}

		return mgr.SetSyncedTo(ns, &tip)
	})
	require.NoError(t, err)

	// Credit the record so the disconnect keeps it as unmined history. A
	// rewound record that pays and spends nothing the wallet owns is removed
	// instead, since no watch would see it confirm again.
	old := reorgBlock(2)
	record := reorgRecord(t, 82)
	err = walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)

		err := s.txStore.InsertTx(ns, record, &old)
		if err != nil {
			return err
		}

		return s.txStore.AddCredit(ns, record, &old, 0, false)
	})
	require.NoError(t, err)

	client := &bwmock.Chain{}
	client.On("IsCurrent").Return(true).Once()
	t.Cleanup(func() { client.AssertExpectations(t) })

	s.cfg.Chain = client
	client.On("GetBestBlock").Return(&chainhash.Hash{44}, int32(4), nil).Twice()
	client.On("GetBlockHash", int64(1)).Return(&fork.Hash, nil).Once()
	client.On("GetBlockHeader", &fork.Hash).Return(
		&wire.BlockHeader{Timestamp: fork.Timestamp}, nil,
	).Once()
	expectDisconnectHeaders(client, 2, fork.Hash, chainhash.Hash{22},
		chainhash.Hash{33}, chainhash.Hash{44})

	// Act on a known empty disconnected tip. Missing hashes must not hide
	// the older mined orphan or require any discarded orphan header.
	err = s.processBlockEvent(t.Context(), chain.Event{
		Type: chain.EventBlockDisconnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Height: 4, Hash: tip.Hash},
			Time:  tip.Timestamp,
		},
	})

	// Assert the full canonical fork stamp is retained and the older mined
	// notification is already unmined before the wallet scans replacements.
	require.NoError(t, err)
	require.Equal(t, fork, mgr.SyncedTo())
	info, err := s.store.GetTx(
		t.Context(), db.GetTxQuery{Txid: record.Hash},
	)
	require.NoError(t, err)
	require.Nil(t, info.Block)
}

// TestManagerRollbackKvdbHeaderFailure leaves history and the live manager
// unchanged when the backend cannot supply the proven canonical fork header.
func TestManagerRollbackKvdbHeaderFailure(t *testing.T) {
	t.Parallel()

	// Arrange the same sparse real history with a required header lookup
	// that fails before canonical history can be classified or written.
	s, mgr, conn := newStoreScanSyncer(t)
	fork := waddrmgr.BlockStamp{
		Height:    1,
		Hash:      chainhash.Hash{1},
		Timestamp: time.Unix(1, 0).UTC(),
	}
	tip := fork
	tip.Height, tip.Hash = 4, chainhash.Hash{4}
	err := walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		err := mgr.SetSyncedTo(ns, &fork)
		if err != nil {
			return err
		}

		return mgr.SetSyncedTo(ns, &tip)
	})
	require.NoError(t, err)

	old := reorgBlock(2)
	record := reorgRecord(t, 82)
	err = walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		return s.txStore.InsertTx(
			tx.ReadWriteBucket(wtxmgrNamespaceKey), record, &old,
		)
	})
	require.NoError(t, err)

	client := &bwmock.Chain{}
	client.On("IsCurrent").Return(true).Once()
	t.Cleanup(func() { client.AssertExpectations(t) })

	s.cfg.Chain = client
	client.On("GetBestBlock").Return(&tip.Hash, int32(4), nil).Once()
	client.On("GetBlockHash", int64(1)).Return(&fork.Hash, nil).Once()

	headerFailure := errors.New("fork header unavailable")
	client.On("GetBlockHeader", &fork.Hash).Return(
		&wire.BlockHeader{Timestamp: fork.Timestamp}, headerFailure,
	).Once()

	// Act on a known empty disconnected tip. Missing hashes must not hide
	// the older mined orphan or require any discarded orphan header.
	err = s.processBlockEvent(t.Context(), chain.Event{
		Type: chain.EventBlockDisconnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Height: 4, Hash: tip.Hash},
			Time:  tip.Timestamp,
		},
	})

	// Assert the original causal error escapes and neither persistence nor
	// the complete live stamp changes when classification fails.
	require.ErrorIs(t, err, headerFailure)
	require.Equal(t, tip, mgr.SyncedTo())
	info, err := s.store.GetTx(
		t.Context(), db.GetTxQuery{Txid: record.Hash},
	)
	require.NoError(t, err)
	require.NotNil(t, info.Block)
	require.Equal(t, old.Hash, info.Block.Hash)
}

// TestManagerRollbackKvdbEmptyAboveTip requires the later correct identity
// when the highest abandoned block has no mined or manager record.
func TestManagerRollbackKvdbEmptyAboveTip(t *testing.T) {
	t.Parallel()

	// Arrange a tip at 1 and wallet history at 2, with an empty orphan at 3.
	// The separate producer regression proves these descending hashes arrive.
	s, mgr, conn := newStoreScanSyncer(t)
	stamp := waddrmgr.BlockStamp{
		Height:    1,
		Hash:      chainhash.Hash{1},
		Timestamp: time.Unix(1, 0).UTC(),
	}
	// Credit the record so the disconnect keeps it as unmined history.
	old := reorgBlock(2)
	record := reorgRecord(t, 83)
	err := walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		err := mgr.SetSyncedTo(
			tx.ReadWriteBucket(waddrmgrNamespaceKey), &stamp,
		)
		if err != nil {
			return err
		}

		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)

		err = s.txStore.InsertTx(ns, record, &old)
		if err != nil {
			return err
		}

		return s.txStore.AddCredit(ns, record, &old, 0, false)
	})
	require.NoError(t, err)

	client := &bwmock.Chain{}
	client.On("IsCurrent").Return(true).Twice()
	t.Cleanup(func() { client.AssertExpectations(t) })

	s.cfg.Chain = client
	client.On("GetBestBlock").Return(&chainhash.Hash{33}, int32(3), nil).
		Times(4)
	client.On("GetBlockHash", int64(1)).Return(&stamp.Hash, nil).Twice()

	for range 2 {
		expectDisconnectHeaders(client, 2, stamp.Hash,
			chainhash.Hash{22}, chainhash.Hash{33})
	}

	// Act on the unknown empty block first, then on the actual mined orphan.
	block3 := reorgBlock(3)
	require.NoError(t, s.processBlockEvent(t.Context(), chain.Event{
		Type:  chain.EventBlockDisconnected,
		Block: &block3,
	}))
	require.NoError(t, s.processBlockEvent(t.Context(), chain.Event{
		Type:  chain.EventBlockDisconnected,
		Block: &old,
	}))

	// Assert the lower matching notification detached its history without
	// inventing any manager history or changing the earlier full stamp.
	info, err := s.store.GetTx(
		t.Context(), db.GetTxQuery{Txid: record.Hash},
	)
	require.NoError(t, err)
	require.Nil(t, info.Block)
	require.Equal(t, stamp, mgr.SyncedTo())
}

// TestManagerRollbackKvdbCoinbaseDescendants preserves canonical coinbase
// credits and their valid pending spend chains during mixed-history recovery.
func TestManagerRollbackKvdbCoinbaseDescendants(t *testing.T) {
	t.Parallel()

	// Arrange an orphan at 1 beneath a canonical credited coinbase at 2.
	// Its pending descendants are absent from the chain, so rescan alone
	// cannot recover them if a broad Rollback deletes them recursively.
	s, mgr, conn := newStoreScanSyncer(t)
	old, canonical := reorgBlock(1), reorgBlock(2)
	coinbase := reorgCoinbase(t, 84)
	parent := reorgSpend(t, coinbase, 900)
	child := reorgSpend(t, parent, 800)
	orphan := reorgRecord(t, 85)
	stamp := waddrmgr.BlockStamp{
		Height: 2, Hash: canonical.Hash, Timestamp: canonical.Time.UTC(),
	}
	err := walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		err := mgr.SetSyncedTo(
			tx.ReadWriteBucket(waddrmgrNamespaceKey), &stamp,
		)
		if err != nil {
			return err
		}

		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)

		err = s.txStore.InsertTx(ns, orphan, &old)
		if err != nil {
			return err
		}

		err = s.txStore.InsertTx(ns, coinbase, &canonical)
		if err != nil {
			return err
		}

		err = s.txStore.AddCredit(ns, coinbase, &canonical, 0, false)
		if err != nil {
			return err
		}

		for _, rec := range []*wtxmgr.TxRecord{parent, child} {
			err := s.txStore.InsertTx(ns, rec, nil)
			if err != nil {
				return err
			}

			err = s.txStore.AddCredit(ns, rec, nil, 0, false)
			if err != nil {
				return err
			}
		}

		return nil
	})
	require.NoError(t, err)

	client := &bwmock.Chain{}
	client.On("IsCurrent").Return(true).Once()
	t.Cleanup(func() { client.AssertExpectations(t) })

	s.cfg.Chain = client
	client.On("GetBestBlock").Return(&canonical.Hash, int32(2), nil).Twice()
	client.On("GetBlockHash", int64(0)).Return(
		chaincfg.SimNetParams.GenesisHash, nil,
	).Once()
	client.On("GetBlockHeader", chaincfg.SimNetParams.GenesisHash).Return(
		&chaincfg.SimNetParams.GenesisBlock.Header, nil,
	).Once()
	expectDisconnectHeaders(client, 1, *chaincfg.SimNetParams.GenesisHash,
		chainhash.Hash{11}, canonical.Hash)

	// Act through the owning worker, which resolves and persists its rewind.
	require.NoError(t, s.processBlockEvent(t.Context(), chain.Event{
		Type:  chain.EventBlockDisconnected,
		Block: &old,
	}))

	// Assert pending records and credits survive immediately, the canonical
	// manager stamp stays put, and one history query still resolves its block.
	require.Equal(t, stamp, mgr.SyncedTo())

	for _, rec := range []*wtxmgr.TxRecord{coinbase, parent, child} {
		info, err := s.store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
			Txid: rec.Hash,
		})
		require.NoError(t, err)
		require.Len(t, info.OwnedOutputs, 1)

		if rec == coinbase {
			require.NotNil(t, info.Block)
			require.Equal(t, canonical.Hash, info.Block.Hash)
		} else {
			require.Nil(t, info.Block)
		}
	}

	history, err := s.store.ListTxns(
		t.Context(), db.ListTxnsQuery{EndHeight: 2},
	)
	require.NoError(t, err)
	require.Len(t, history, 1)
	require.Equal(t, coinbase.Hash, history[0].Hash)
}

// TestFindDisconnectForkDenseRanges finds the ancestor immediately below a
// complete window without skipping or rereading the boundary height.
func TestFindDisconnectForkDenseRanges(t *testing.T) {
	t.Parallel()

	// Arrange: The first window is orphaned; the next contains the ancestor.
	// Exact range and header calls expose a skipped or overlapping boundary.
	store := &walletmock.Store{}
	client := &bwmock.Chain{}
	t.Cleanup(func() {
		store.AssertExpectations(t)
		client.AssertExpectations(t)
	})

	s := newTestSyncer(
		Config{Chain: client}, nil, nil, nil, store, 7,
	)
	fork := waddrmgr.BlockStamp{
		Height:    1,
		Hash:      chainhash.Hash{1},
		Timestamp: time.Unix(1, 0),
	}
	query := db.ListSyncedBlocksQuery{
		WalletID:    7,
		StartHeight: 2,
		EndHeight:   11,
	}

	blocks := make([]db.Block, 0, 12)
	for height := range uint32(12) {
		blocks = append(blocks, db.Block{
			Height: height,
			Hash:   chainhash.Hash{byte(height)},
		})
	}

	store.On("ListSyncedBlocks", mock.Anything, query).
		Return(blocks[2:12], nil).Once()

	query.StartHeight, query.EndHeight = 0, 1
	store.On("ListSyncedBlocks", mock.Anything, query).
		Return(blocks[:2], nil).Once()

	for height := int64(11); height > 1; height-- {
		client.On("GetBlockHash", height).
			Return(&chainhash.Hash{99}, nil).Once()
	}

	client.On("GetBlockHash", int64(1)).Return(&fork.Hash, nil).Once()
	client.On("GetBlockHeader", &fork.Hash).Return(
		&wire.BlockHeader{Timestamp: fork.Timestamp}, nil,
	).Once()

	// Act: Search beyond the first window with an older retained ancestor,
	// with the saved tip one height above the latest eligible fork.
	found, err := s.findDisconnectFork(
		t.Context(), 11, 12, waddrmgr.BlockStamp{Height: 12},
	)

	// Assert: Both windows are read once and the boundary ancestor wins.
	// Cleanup verifies the exact Store and native proof calls.
	require.NoError(t, err)
	require.Equal(t, fork, found)
}

// TestFindDisconnectForkHashLookupFailure checks how a failed fork hash
// lookup is classified. A btcd reorg can briefly shorten the chain below a
// height read moments earlier, which is a chain state change the sync loop
// restarts on at once. A failure the fresh tip cannot explain, or a backend
// that cannot answer at all, must stay a plain error that keeps the backoff.
func TestFindDisconnectForkHashLookupFailure(t *testing.T) {
	t.Parallel()

	lookupErr := errors.New("block number out of range")
	tipErr := errors.New("connection refused")

	tests := []struct {
		name      string
		tipHeight int32
		tipErr    error
		changed   bool
	}{
		{
			name:      "chain shortened below lookup",
			tipHeight: 4,
			changed:   true,
		},
		{
			name:      "chain still covers lookup",
			tipHeight: 5,
		},
		{
			name:   "tip read fails",
			tipErr: tipErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: The wallet retains height five, whose hash
			// lookup fails, followed by one fresh tip read.
			store := &walletmock.Store{}
			client := &bwmock.Chain{}
			t.Cleanup(func() {
				store.AssertExpectations(t)
				client.AssertExpectations(t)
			})

			s := newTestSyncer(
				Config{Chain: client}, nil, nil, nil, store, 7,
			)

			blocks := make([]db.Block, 0, 6)
			for height := range uint32(6) {
				blocks = append(blocks, db.Block{
					Height: height,
					Hash:   chainhash.Hash{byte(height)},
				})
			}

			store.On("ListSyncedBlocks", mock.Anything,
				db.ListSyncedBlocksQuery{
					WalletID:    7,
					StartHeight: 0,
					EndHeight:   5,
				}).Return(blocks, nil).Once()
			client.On("GetBlockHash", int64(5)).
				Return((*chainhash.Hash)(nil), lookupErr).Once()
			client.On("GetBestBlock").Return(
				&chainhash.Hash{9}, tc.tipHeight, tc.tipErr,
			).Once()

			// Act: Search for the fork from height five.
			_, err := s.findDisconnectFork(
				t.Context(), 5, 6, waddrmgr.BlockStamp{Height: 6},
			)

			// Assert: The lookup error is always kept, and only a
			// proven shorter chain marks a state change.
			require.ErrorIs(t, err, lookupErr)

			if tc.changed {
				require.ErrorIs(t, err, ErrStateChanged)
			} else {
				require.NotErrorIs(t, err, ErrStateChanged)
			}
		})
	}
}

// TestFindDisconnectForkGappedRanges bounds singleton fallback to each failed
// window while retaining the ancestor immediately below the first window.
func TestFindDisconnectForkGappedRanges(t *testing.T) {
	t.Parallel()

	// Arrange: Only height one is retained across two incomplete windows.
	// Each failed range permits one singleton probe per examined height.
	store := &walletmock.Store{}
	client := &bwmock.Chain{}
	t.Cleanup(func() {
		store.AssertExpectations(t)
		client.AssertExpectations(t)
	})

	s := newTestSyncer(
		Config{Chain: client}, nil, nil, nil, store, 7,
	)
	fork := waddrmgr.BlockStamp{
		Height:    1,
		Hash:      chainhash.Hash{1},
		Timestamp: time.Unix(1, 0),
	}
	query := db.ListSyncedBlocksQuery{
		WalletID:    7,
		StartHeight: 2,
		EndHeight:   11,
	}

	store.On("ListSyncedBlocks", mock.Anything, query).
		Return([]db.Block(nil), db.ErrBlockNotFound).Once()

	for height := uint32(11); height > 1; height-- {
		query.StartHeight, query.EndHeight = height, height
		store.On("ListSyncedBlocks", mock.Anything, query).
			Return([]db.Block(nil), db.ErrBlockNotFound).Once()
	}

	query.StartHeight, query.EndHeight = 0, 1
	store.On("ListSyncedBlocks", mock.Anything, query).
		Return([]db.Block(nil), db.ErrBlockNotFound).Once()

	query.StartHeight, query.EndHeight = 1, 1
	store.On("ListSyncedBlocks", mock.Anything, query).
		Return([]db.Block{
			{
				Height: 1,
				Hash:   fork.Hash,
			},
		}, nil).Once()
	client.On("GetBlockHash", int64(1)).Return(&fork.Hash, nil).Once()
	client.On("GetBlockHeader", &fork.Hash).Return(
		&wire.BlockHeader{Timestamp: fork.Timestamp}, nil,
	).Once()

	// Act: Cross the missing first window and find the next retained row,
	// without retrying overlapping ranges or requesting pruned headers.
	found, err := s.findDisconnectFork(
		t.Context(), 11, 12, waddrmgr.BlockStamp{Height: 11},
	)

	// Assert: The singleton boundary is visited exactly once and returned.
	// Cleanup rejects extra Store probes and any missing-height RPC.
	require.NoError(t, err)
	require.Equal(t, fork, found)
}

// TestManagerRollbackKvdbOrphanCoinbaseSpends preserves a detached spend of
// a canonical coinbase while removing the orphaned coinbase's pending graph.
func TestManagerRollbackKvdbOrphanCoinbaseSpends(t *testing.T) {
	t.Parallel()

	// Arrange two coinbase branches with owned credits. The valid spend was
	// mined at maturity on the abandoned chain; both branches have pending
	// children that a rescan cannot reconstruct after removing their parents.
	s, mgr, conn := newStoreScanSyncer(t)
	old, canonical, mined := reorgBlock(1), reorgBlock(2), reorgBlock(102)
	orphan, coinbase := reorgCoinbase(t, 86), reorgCoinbase(t, 87)
	spend, invalid := reorgSpend(t, coinbase, 900), reorgSpend(t, orphan, 700)
	child := reorgSpend(t, spend, 800)
	invalidChild := reorgSpend(t, invalid, 600)
	stamp := waddrmgr.BlockStamp{
		Height:    2,
		Hash:      canonical.Hash,
		Timestamp: canonical.Time.UTC(),
	}
	err := walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		err := mgr.SetSyncedTo(
			tx.ReadWriteBucket(waddrmgrNamespaceKey), &stamp,
		)
		if err != nil {
			return err
		}

		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		// Insert parents before children; only the canonical branch's first
		// spend was mined, so the replay must save it from orphan history.
		for _, rec := range []*wtxmgr.TxRecord{
			orphan, coinbase, spend, child, invalid, invalidChild,
		} {
			var block *wtxmgr.BlockMeta
			switch rec {
			case orphan:
				block = &old
			case coinbase:
				block = &canonical
			case spend:
				block = &mined
			}

			err := s.txStore.InsertTx(ns, rec, block)
			if err != nil {
				return err
			}

			err = s.txStore.AddCredit(ns, rec, block, 0, false)
			if err != nil {
				return err
			}
		}

		return nil
	})
	require.NoError(t, err)

	client := &bwmock.Chain{}
	client.On("IsCurrent").Return(true).Once()
	t.Cleanup(func() { client.AssertExpectations(t) })

	s.cfg.Chain = client
	client.On("GetBestBlock").Return(
		&chainhash.Hash{99}, int32(102), nil,
	).Twice()
	client.On("GetBlockHash", int64(0)).Return(
		chaincfg.SimNetParams.GenesisHash, nil,
	).Once()
	client.On("GetBlockHeader", chaincfg.SimNetParams.GenesisHash).Return(
		&chaincfg.SimNetParams.GenesisBlock.Header, nil,
	).Once()

	// Fill the chain up to the mined spend so its header and the lower
	// reward are both proven from the same captured tip.
	hashes := make([]chainhash.Hash, 102)

	hashes[0], hashes[1], hashes[101] = chainhash.Hash{11}, canonical.Hash,
		chainhash.Hash{99}
	expectDisconnectHeaders(client, 1, *chaincfg.SimNetParams.GenesisHash,
		hashes...)

	// Act through the Wallet worker so partitioning and replay
	// must distinguish the two branches within the same atomic recovery.
	err = s.processBlockEvent(t.Context(), chain.Event{
		Type:  chain.EventBlockDisconnected,
		Block: &old,
	})

	// Assert the full manager stamp survives, the canonical coinbase stays
	// mined, and its detached spend/child retain owned credits as unmined.
	require.NoError(t, err)
	require.Equal(t, stamp, mgr.SyncedTo())
	info, err := s.store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		Txid: coinbase.Hash,
	})
	require.NoError(t, err)
	require.Len(t, info.OwnedOutputs, 1)
	require.NotNil(t, info.Block)
	require.Equal(t, canonical.Hash, info.Block.Hash)

	for _, rec := range []*wtxmgr.TxRecord{spend, child} {
		info, err := s.store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
			Txid: rec.Hash,
		})
		require.NoError(t, err)
		require.Len(t, info.OwnedOutputs, 1)
		require.Nil(t, info.Block)
	}

	// An orphaned coinbase cannot fund a valid pending branch. Neither its
	// spend nor its child may be resurrected while saving the canonical one.
	for _, rec := range []*wtxmgr.TxRecord{orphan, invalid, invalidChild} {
		_, err := s.store.GetTx(t.Context(), db.GetTxQuery{
			Txid: rec.Hash,
		})
		require.ErrorIs(t, err, db.ErrTxNotFound)
	}

	history, err := s.store.ListTxns(t.Context(), db.ListTxnsQuery{
		EndHeight: 102,
	})
	require.NoError(t, err)
	require.Len(t, history, 1)
	require.Equal(t, coinbase.Hash, history[0].Hash)
}

// linkedDisconnectHeaders builds real header identities from a given parent.
// Distinct nonces model two valid branches sharing the same fork.
func linkedDisconnectHeaders(parent chainhash.Hash, count int,
	nonce uint32) ([]chainhash.Hash, []*wire.BlockHeader) {

	hashes := make([]chainhash.Hash, count)
	headers := make([]*wire.BlockHeader, count)

	// Hash each header before constructing its child so a batch can also
	// be verified against a parent supplied by a different RPC call.
	for i := range hashes {
		headers[i] = &wire.BlockHeader{
			PrevBlock: parent,
			Nonce:     nonce,
			Timestamp: time.Unix(int64(i), 0),
		}
		parent = headers[i].BlockHash()
		hashes[i] = parent
	}

	return hashes, headers
}

// TestSyncerCollectsDisconnectEvidence verifies the proof covers this Wallet's
// committed blocks and mined payments across two native header batches.
func TestSyncerCollectsDisconnectEvidence(t *testing.T) {
	t.Parallel()

	// Arrange a fork at genesis. The Wallet scanned height one, learned of
	// a payment at the source tip, and observed a disconnect above it.
	// The tip and scanned block are far enough apart to require two RPCs.
	const (
		tipHeight = recoveryBatchSize + 2
		observed  = tipHeight + 1
	)

	hashes, headers := linkedDisconnectHeaders(
		chainhash.Hash{}, tipHeight+1, 1,
	)
	fork := waddrmgr.BlockStamp{Hash: hashes[0]}
	tip := waddrmgr.BlockStamp{Hash: hashes[tipHeight], Height: tipHeight}
	store := &walletmock.Store{}
	source := &bwmock.Chain{}
	t.Cleanup(func() {
		store.AssertExpectations(t)
		source.AssertExpectations(t)
	})

	s := newTestSyncer(Config{Chain: source}, nil, nil, nil, store, 7)
	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID: 7, StartHeight: 1, EndHeight: math.MaxInt32,
	}).Return([]db.TxInfo{
		{
			Block: &db.Block{Height: tipHeight},
		},
	}, nil).Once()

	// The newest window ends at height three going backwards. Only its
	// parent can authenticate the older window containing the scanned block.
	source.On("GetBlockHashes", int64(3), int64(tipHeight)).
		Return(hashes[3:], nil).Once()
	newerHeaders := source.On("GetBlockHeaders", hashes[3:]).
		Return(headers[3:], nil).Once()
	source.On("GetBlockHashes", int64(1), int64(2)).
		Return(hashes[1:3], nil).Once()
	olderHeaders := source.On("GetBlockHeaders", hashes[1:3]).
		Return(headers[1:3], nil).Once()

	// The tip recheck protects the proof only after both batches return.
	source.On("GetBestBlock").Return(&tip.Hash, int32(tipHeight), nil).
		Once().NotBefore(newerHeaders, olderHeaders)

	// Act on the Wallet checkpoint and captured tip. The unrelated headers
	// bridge the RPC boundary but contribute no Wallet history to rewind.
	got, err := s.findCanonicalBlockHashes(
		t.Context(), observed, 1, fork, tip,
	)

	// Assert that both stored heights retain their linked identities, the
	// higher disconnect is explicitly absent, and no other row is selected.
	require.NoError(t, err)
	require.Equal(t, map[uint32]*chainhash.Hash{
		1:         &hashes[1],
		tipHeight: &hashes[tipHeight],
		observed:  nil,
	}, got)
}

// TestSyncerRejectsMismatchedDisconnectFork verifies that a valid header
// from the captured tip cannot prove a different Wallet fork.
func TestSyncerRejectsMismatchedDisconnectFork(t *testing.T) {
	t.Parallel()

	// Arrange a one-block source window whose header names a different
	// predecessor from the Wallet's proposed fork. No mined payment is
	// needed because the observed block already selects that window.
	const tipHeight = 5

	hashes, headers := linkedDisconnectHeaders(chainhash.Hash{1}, 1, 1)
	fork := waddrmgr.BlockStamp{
		Height: tipHeight - 1,
		Hash:   chainhash.Hash{2},
	}
	tip := waddrmgr.BlockStamp{Height: tipHeight, Hash: hashes[0]}
	store := &walletmock.Store{}
	source := &bwmock.Chain{}
	t.Cleanup(func() {
		store.AssertExpectations(t)
		source.AssertExpectations(t)
	})

	s := newTestSyncer(Config{Chain: source}, nil, nil, nil, store, 7)
	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID: 7, StartHeight: tipHeight, EndHeight: math.MaxInt32,
	}).Return([]db.TxInfo(nil), nil).Once()
	source.On("GetBlockHashes", int64(tipHeight), int64(tipHeight)).
		Return(hashes, nil).Once()
	source.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	// Act through the collector so it verifies the captured header and
	// checks its parent against the proposed fork.
	_, err := s.findCanonicalBlockHashes(
		t.Context(), tipHeight, fork.Height, fork, tip,
	)

	// Assert that the fork mismatch stops evidence collection before the
	// final tip recheck. The chain mock expects only the header window.
	require.Error(t, err)
	require.ErrorIs(t, err, ErrStateChanged)
}

// TestSyncerReadsOwnedSyncedBlocks verifies that syncedBlockHashes reads
// blocks scoped to the syncer's own WalletID on a real SQLite Store.
func TestSyncerReadsOwnedSyncedBlocks(t *testing.T) {
	t.Parallel()

	// Arrange: Persist blocks for one non-zero SQLite Wallet and query
	// them through a syncer configured with that WalletID.
	ctx := t.Context()
	store, _, id := newSQLScriptVault(t)
	require.NotZero(t, id)

	block := db.Block{
		Height:    5,
		Hash:      chainhash.Hash{5},
		Timestamp: time.Unix(5, 0).UTC(),
	}
	require.NoError(t, store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID:     id,
		SyncedBlocks: []db.Block{block},
	}))

	s := newTestSyncer(
		Config{
			Name:        "sql-watch-only-scripts",
			ChainParams: &chainParams,
		}, nil, nil, nil, store, id,
	)

	// Act: Read the stored height through syncedBlockHashes.
	hashes, startHeight, err := s.syncedBlockHashes(ctx, 5, 5)

	// Assert: The syncer reads its own Wallet's block hash.
	require.NoError(t, err)
	require.Equal(t, int32(5), startHeight)
	require.Len(t, hashes, 1)
	require.Equal(t, block.Hash, *hashes[0])
}

// TestWalletRemainsSyncedAfterStaleDisconnect observes a queued old block
// after the ordered scan has already committed its replacement.
func TestWalletRemainsSyncedAfterStaleDisconnect(t *testing.T) {
	t.Parallel()

	// Arrange a real Wallet at the winning tip. Start its request loop
	// alone so the test controls exactly when the sync worker runs.
	ctx := t.Context()
	store, _, id := newSQLScriptVault(t)
	genesis := chainParams.GenesisBlock.Header
	hashes, headers := linkedDisconnectHeaders(genesis.BlockHash(), 2, 31)
	height := int32(2)
	tip := hashes[1]
	blocks := []db.Block{
		{
			Height:    0,
			Hash:      genesis.BlockHash(),
			Timestamp: genesis.Timestamp,
		},
		{
			Height:    1,
			Hash:      hashes[0],
			Timestamp: headers[0].Timestamp,
		},
		{
			Height:    2,
			Hash:      tip,
			Timestamp: headers[1].Timestamp,
		},
	}
	require.NoError(t, store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID: id, SyncedBlocks: blocks,
	}))

	source := &bwmock.Chain{}
	t.Cleanup(func() { source.AssertExpectations(t) })

	cfg := Config{
		Name:        "sql-watch-only-scripts",
		Chain:       source,
		ChainParams: &chainParams,
	}
	s := newTestSyncer(cfg, nil, nil, nil, store, id)
	attachTestSubscription(t, s, source)
	w := &Wallet{
		cfg:         cfg,
		store:       store,
		sync:        s,
		state:       newWalletState(s),
		requestChan: make(chan any),
		lockTimer:   time.NewTimer(time.Hour),
	}
	w.lifetimeCtx, w.cancel = context.WithCancel(ctx)
	startLoadedWalletForTest(t, w)

	// Read SyncInfo while the fork lookup is in progress. This also
	// catches an implementation that briefly revokes and restores readiness.
	var during *SyncInfo

	source.On("GetBestBlock").Return(&tip, height, nil).Times(3)
	source.On("GetBestBlockStamp", mock.Anything).Return(
		&waddrmgr.BlockStamp{Hash: tip, Height: height}, nil,
	).Times(3)

	source.On("IsCurrent").Return(true).Once()
	source.On("GetBlockHash", int64(0)).Run(func(mock.Arguments) {
		var err error
		during, err = w.SyncInfo(ctx)
		require.NoError(t, err)
	}).Return(&blocks[0].Hash, nil).Once()
	source.On("GetBlockHeader", &blocks[0].Hash).
		Return(&genesis, nil).Once()
	source.On("GetBlockHashes", int64(1), int64(2)).Return(hashes, nil).Once()
	source.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	// The detach re-registers the watch set on the open subscription.
	source.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Once()

	// Act from the worker's settled state. Deliver a stale lower detach
	// between public reads, without another scan that could mask a change.
	ready, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.True(t, ready)

	before, err := w.SyncInfo(ctx)
	require.NoError(t, err)
	require.NoError(t, s.disconnectBlock(ctx, reorgBlock(1)))
	after, err := w.SyncInfo(ctx)
	require.NoError(t, err)

	// Assert callers saw the same ready height and hash throughout.
	for _, info := range []*SyncInfo{before, during, after} {
		require.NotNil(t, info)
		require.True(t, info.Synced)
		require.Equal(t, height, info.SyncedTo.Height)
		require.Equal(t, tip, info.SyncedTo.Hash)
	}
}

// seedStartupRewardHistory seeds a height-2 checkpoint with an orphaned
// height-1 payment and a canonical reward confirmed at rewardHeight, wiring the
// mock chain expectations for startup rollback.
func seedStartupRewardHistory(t *testing.T, s *syncer, paymentScript []byte,
	rewardHeight uint32) (db.Block, db.Block, chainhash.Hash,
	chainhash.Hash) {

	t.Helper()

	ctx := t.Context()
	fork := db.Block{
		Hash:      *chainParams.GenesisHash,
		Timestamp: chainParams.GenesisBlock.Header.Timestamp,
	}
	old := db.Block{
		Height: 1, Hash: chainhash.Hash{21},
		Timestamp: time.Unix(1, 0),
	}
	tip := db.Block{
		Height: 2, Hash: chainhash.Hash{22},
		Timestamp: time.Unix(2, 0),
	}
	// The payment credits the wallet, so the rewind keeps it as unmined
	// history rather than deleting it as a foreign transaction.
	payment := spendTx(paymentScript, wire.OutPoint{Hash: chainhash.Hash{21}})
	err := s.store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID: s.walletID, SyncedBlocks: []db.Block{fork, old, tip},
		Transactions: []db.CreateTxParams{
			{
				WalletID: s.walletID, Tx: payment, Block: &old,
				Status:   db.TxStatusPublished,
				Received: old.Timestamp,
				Credits:  map[uint32]address.Address{0: nil},
			},
		},
	})
	require.NoError(t, err)

	hashes, headers := linkedDisconnectHeaders(fork.Hash, 3, 7)
	valid := db.Block{
		Height: rewardHeight, Hash: hashes[rewardHeight-1],
		Timestamp: headers[rewardHeight-1].Timestamp,
	}
	reward := reorgCoinbase(t, 23)
	err = s.store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID: s.walletID, Transactions: []db.CreateTxParams{
			{
				WalletID: s.walletID, Tx: &reward.MsgTx, Block: &valid,
				Status: db.TxStatusPublished, Received: reward.Received,
			},
		},
	})
	require.NoError(t, err)

	source := &bwmock.Chain{}
	t.Cleanup(func() { source.AssertExpectations(t) })

	s.cfg.Chain = source
	source.On("GetBestBlock").Return(&hashes[2], int32(3), nil).Twice()
	source.On("GetBlockHashes", int64(0), int64(2)).
		Return(append([]chainhash.Hash{fork.Hash}, hashes[:2]...), nil).Once()
	source.On("GetBlockHeader", &fork.Hash).
		Return(&chainParams.GenesisBlock.Header, nil).Once()
	source.On("GetBlockHashes", int64(1), int64(3)).Return(hashes, nil).Once()
	source.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	return fork, valid, payment.TxHash(), reward.Hash
}

// TestSyncerRestartPreservesReplacementReward verifies SQL startup fork
// recovery preserves a confirmed reward on the winning branch.
func TestSyncerRestartPreservesReplacementReward(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a SQLite syncer at an orphaned height-2 checkpoint with
	// a height-3 reward already recorded on the winning branch.
	ctx := t.Context()
	store, vault, id := newSQLScriptVault(t)
	vector := sqlScriptVectors(t)[0]
	importSQLScript(
		t, store, vault, id, vector.addrType, vector.scriptPubKey,
		vector.stored,
	)
	s := newTestSyncer(
		Config{Name: "sql-watch-only-scripts"},
		nil, nil, nil, store, id,
	)
	fork, valid, paymentHash, rewardHash := seedStartupRewardHistory(
		t, s, vector.scriptPubKey, 3,
	)

	// Act: Run the saved-checkpoint comparison used on restart.
	err := s.checkRollback(ctx)

	// Assert: Recovery rewinds the SQL checkpoint to genesis, detaches the
	// orphaned payment, and preserves the confirmed height-3 reward.
	require.NoError(t, err)
	progress, err := s.syncedTo(ctx)
	require.NoError(t, err)
	require.Equal(t, fork.Hash, progress.Hash)

	paymentTx, err := s.store.GetTx(ctx, db.GetTxQuery{
		WalletID: s.walletID, Txid: paymentHash,
	})
	require.NoError(t, err)
	require.Nil(t, paymentTx.Block)

	rewardTx, err := s.store.GetTx(ctx, db.GetTxQuery{
		WalletID: s.walletID, Txid: rewardHash,
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, rewardTx.Status)
	require.NotNil(t, rewardTx.Block)
	require.Equal(t, valid.Hash, rewardTx.Block.Hash)
}

// newDisconnectProofWallet commits a reward and its spend, then arranges the
// fork lookup and upper header batch shared by interrupted proof rejections.
func newDisconnectProofWallet(t *testing.T, source *bwmock.Chain,
	hashes []chainhash.Hash, headers []*wire.BlockHeader) (*syncer,
	wtxmgr.BlockMeta, chainhash.Hash, chainhash.Hash) {

	t.Helper()

	const height = recoveryBatchSize + 3

	ctx := t.Context()
	store, vault, id := newSQLScriptVault(t)
	vector := sqlScriptVectors(t)[0]
	importSQLScript(
		t, store, vault, id, vector.addrType, vector.scriptPubKey,
		vector.stored,
	)

	fork := db.Block{
		Height: 1, Hash: hashes[1], Timestamp: headers[1].Timestamp,
	}
	old := db.Block{
		Height: 2, Hash: hashes[2], Timestamp: headers[2].Timestamp,
	}
	reward := reorgCoinbase(t, 7)

	// The spend pays an imported script, so the store keeps it as an
	// unmined wallet transaction. The store deletes unanchored foreign
	// unmined rows, which a spend paying no wallet script would be.
	spend := spendTx(vector.scriptPubKey, wire.OutPoint{Hash: reward.Hash})
	err := store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID: id, SyncedBlocks: []db.Block{fork, old},
		Transactions: []db.CreateTxParams{
			{
				WalletID: id, Tx: &reward.MsgTx, Block: &old,
				Status: db.TxStatusPublished, Received: reward.Received,
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, store.CreateTx(ctx, db.CreateTxParams{
		WalletID: id, Tx: spend, Status: db.TxStatusPublished,
		Received: reward.Received,
		Credits:  map[uint32]address.Address{0: nil},
	}))

	t.Cleanup(func() { source.AssertExpectations(t) })
	source.On("IsCurrent").Return(true).Once()
	source.On("GetBestBlock").
		Return(&hashes[height], int32(height), nil).Once()
	source.On("GetBlockHash", int64(1)).Return(&fork.Hash, nil).Once()
	source.On("GetBlockHeader", &fork.Hash).Return(headers[1], nil).Once()
	source.On("GetBlockHashes", int64(4), int64(height)).
		Return(hashes[4:], nil).Once()
	source.On("GetBlockHeaders", hashes[4:]).Return(headers[4:], nil).Once()

	s := newTestSyncer(
		Config{
			Name: "sql-watch-only-scripts", Chain: source,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, id,
	)
	event := wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Height: 2, Hash: old.Hash},
	}

	return s, event, reward.Hash, spend.TxHash()
}

// checkRetainedProofHistory compares the checkpoint, reward, and pending spend
// after a disconnect proof rejection on the real-store fixture.
func checkRetainedProofHistory(t *testing.T, s *syncer, block, reward,
	spend chainhash.Hash) {

	t.Helper()
	ctx := t.Context()
	tip, err := s.syncedTo(ctx)
	require.NoError(t, err)
	require.Equal(t, block, tip.Hash)

	for _, hash := range []chainhash.Hash{reward, spend} {
		tx, err := s.store.GetTx(ctx, db.GetTxQuery{
			WalletID: s.walletID, Txid: hash,
		})
		require.NoError(t, err)
		require.Equal(t, db.TxStatusPublished, tx.Status)

		if hash == reward {
			require.NotNil(t, tx.Block)
			require.Equal(t, block, tx.Block.Hash)
		}
	}
}

// TestSyncerRejectsChangedDisconnectProof checks a changed final tip after
// both header windows agreed. The Wallet must leave stored history intact.
func TestSyncerRejectsChangedDisconnectProof(t *testing.T) {
	t.Parallel()

	// Arrange: Two linked header windows followed by a changed final tip.
	const height = recoveryBatchSize + 3

	hashes, headers := linkedDisconnectHeaders(chainhash.Hash{}, height+1, 1)
	source := &bwmock.Chain{}
	s, event, reward, spend := newDisconnectProofWallet(
		t, source, hashes, headers,
	)
	source.On("GetBlockHashes", int64(2), int64(3)).
		Return(hashes[2:4], nil).Once()
	source.On("GetBlockHeaders", hashes[2:4]).Return(headers[2:4], nil).Once()
	source.On("GetBestBlock").
		Return(&chainhash.Hash{33}, int32(height), nil).Once()

	// Act: Run the worker disconnect handler against the changed tip.
	err := s.disconnectBlock(t.Context(), event)

	// Assert: The tip change rejects the proof and leaves history intact.
	require.ErrorContains(t, err, "disconnect source tip changed")
	require.ErrorIs(t, err, ErrStateChanged)
	checkRetainedProofHistory(t, s, event.Hash, reward, spend)
}

// TestSyncerRejectsBrokenDisconnectAncestry checks a conflicting parent
// between windows even when the original best block remains available.
func TestSyncerRejectsBrokenDisconnectAncestry(t *testing.T) {
	t.Parallel()

	// Arrange: A lower header window sharing the fork that fails to link to
	// the upper window's parent.
	hashes, headers := linkedDisconnectHeaders(
		chainhash.Hash{}, recoveryBatchSize+4, 1,
	)
	other, low := linkedDisconnectHeaders(hashes[1], 2, 2)
	source := &bwmock.Chain{}
	s, event, reward, spend := newDisconnectProofWallet(
		t, source, hashes, headers,
	)
	source.On("GetBlockHashes", int64(2), int64(3)).Return(other, nil).Once()
	source.On("GetBlockHeaders", other).Return(low, nil).Once()

	// Act: Run the disconnect handler across the broken header seam.
	err := s.disconnectBlock(t.Context(), event)

	// Assert: The broken link rejects the proof before any write.
	require.ErrorContains(t, err, "disconnect ancestry changed")
	require.ErrorIs(t, err, ErrStateChanged)
	checkRetainedProofHistory(t, s, event.Hash, reward, spend)
}

// TestSyncerDisconnectBlockRevokesSyncedState verifies that disconnecting a
// Synced Wallet's losing tip block on a real SQLite Store rewinds to the fork
// and transitions readiness back to Syncing.
func TestSyncerDisconnectBlockRevokesSyncedState(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real SQLite Wallet synced to losing block 2 while the
	// chain source has already replaced height 2 with a competing block.
	ctx := t.Context()
	store, _, id := newSQLScriptVault(t)
	src := &bwmock.Chain{}
	t.Cleanup(func() { src.AssertExpectations(t) })

	genesis := db.Block{
		Height:    0,
		Hash:      *chainParams.GenesisHash,
		Timestamp: time.Unix(1, 0).UTC(),
	}
	fork := db.Block{
		Height:    1,
		Hash:      chainhash.Hash{1},
		Timestamp: time.Unix(2, 0).UTC(),
	}
	orphan := db.Block{
		Height:    2,
		Hash:      chainhash.Hash{2},
		Timestamp: time.Unix(3, 0).UTC(),
	}
	replacement := db.Block{
		Height:    2,
		Hash:      chainhash.Hash{3},
		Timestamp: time.Unix(4, 0).UTC(),
	}
	require.NoError(t, store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID:     id,
		SyncedBlocks: []db.Block{genesis, fork, orphan},
	}))

	s := newTestSyncer(
		Config{
			Name:        "sql-watch-only-scripts",
			Chain:       src,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, id,
	)
	s.state.Store(uint32(syncStateSynced))
	s.inLiveMode = true

	forkHeader := &wire.BlockHeader{
		PrevBlock: genesis.Hash,
		Timestamp: fork.Timestamp,
	}
	replacementHeader := &wire.BlockHeader{
		PrevBlock: fork.Hash,
		Timestamp: replacement.Timestamp,
	}

	src.On("IsCurrent").Return(true).Once()
	src.On("GetBestBlock").Return(&replacement.Hash, int32(2), nil).Times(2)
	src.On("GetBlockHash", int64(1)).Return(&fork.Hash, nil).Once()
	src.On("GetBlockHeader", &fork.Hash).Return(forkHeader, nil).Once()
	src.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{replacement.Hash}, nil).Once()
	src.On("GetBlockHeaders", []chainhash.Hash{replacement.Hash}).
		Return([]*wire.BlockHeader{replacementHeader}, nil).Once()

	// Act: Reconcile the live disconnect of the losing block on the Synced
	// Wallet.
	err := s.disconnectBlock(ctx, wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Height: 2, Hash: orphan.Hash},
		Time:  orphan.Timestamp,
	})
	tip, tipErr := s.syncedTo(ctx)

	// Assert: The real Store rewinds to fork height 1, clears live mode,
	// and revokes readiness back to Syncing.
	require.NoError(t, err)
	require.NoError(t, tipErr)
	require.Equal(t, int32(1), tip.Height)
	require.Equal(t, fork.Hash, tip.Hash)
	require.False(t, s.inLiveMode)
	require.Equal(t, syncStateSyncing, s.syncState())
}

// TestSyncerDisconnectBlockRefreshesLiveWatches verifies that a live
// disconnect that rewinds a confirmed spend re-registers the restored output
// and its script on the open subscription. The rewind moves the disconnected
// spend tx back to unmined, which makes the coin a watch candidate again; a
// Neutrino subscription only reports a later re-confirmation of such a spend
// if that output is registered again.
func TestSyncerDisconnectBlockRefreshesLiveWatches(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real SQLite Wallet with a coin credited in fork
	// block 1 and spent to an external script in losing block 2, then
	// attach a live subscription that asserts the restored output watch.
	ctx := t.Context()
	store, _, id := newSQLScriptVault(t)
	src := &bwmock.Chain{}
	t.Cleanup(func() { src.AssertExpectations(t) })

	watchAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x42}, 20), &chainParams,
	)
	require.NoError(t, err)

	watchScript, err := txscript.PayToAddrScript(watchAddr)
	require.NoError(t, err)

	_, err = store.NewImportedAddress(ctx, db.NewImportedAddressParams{
		WalletID:     id,
		AddressType:  db.WitnessPubKey,
		ScriptPubKey: watchScript,
	})
	require.NoError(t, err)

	genesis := db.Block{
		Height:    0,
		Hash:      *chainParams.GenesisHash,
		Timestamp: time.Unix(1, 0).UTC(),
	}
	fork := db.Block{
		Height:    1,
		Hash:      chainhash.Hash{1},
		Timestamp: time.Unix(2, 0).UTC(),
	}
	orphan := db.Block{
		Height:    2,
		Hash:      chainhash.Hash{2},
		Timestamp: time.Unix(3, 0).UTC(),
	}
	replacement := db.Block{
		Height:    2,
		Hash:      chainhash.Hash{3},
		Timestamp: time.Unix(4, 0).UTC(),
	}

	fundingTx := wire.NewMsgTx(wire.TxVersion)
	fundingTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Hash:  chainhash.Hash{0xaa},
		Index: 0,
	}, nil, nil))
	fundingTx.AddTxOut(wire.NewTxOut(10_000, watchScript))

	coin := wire.OutPoint{Hash: fundingTx.TxHash(), Index: 0}
	foreignIn := wire.OutPoint{Hash: chainhash.Hash{0xbb}, Index: 0}
	spendTx := wire.NewMsgTx(wire.TxVersion)
	spendTx.AddTxIn(wire.NewTxIn(&coin, nil, nil))
	spendTx.AddTxIn(wire.NewTxIn(&foreignIn, nil, nil))
	spendTx.AddTxOut(wire.NewTxOut(9_000, []byte{0x51}))

	require.NoError(t, store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID:     id,
		SyncedBlocks: []db.Block{genesis, fork, orphan},
		Transactions: []db.CreateTxParams{
			{
				WalletID: id,
				Tx:       fundingTx,
				Received: fork.Timestamp,
				Block:    &fork,
				Status:   db.TxStatusPublished,
				Credits: map[uint32]address.Address{
					0: watchAddr,
				},
			},
			{
				WalletID: id,
				Tx:       spendTx,
				Received: orphan.Timestamp,
				Block:    &orphan,
				Status:   db.TxStatusPublished,
			},
		},
	}))

	// Confirm the coin is not watched while its spend is mined in orphan.
	beforeWatches, err := store.LoadWatchSet(ctx, id)
	require.NoError(t, err)
	require.Empty(t, beforeWatches.Outputs)

	s := newTestSyncer(
		Config{
			Name:        "sql-watch-only-scripts",
			Chain:       src,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, id,
	)
	s.state.Store(uint32(syncStateSynced))
	s.inLiveMode = true

	ev := attachTestSubscription(t, s, nil)
	t.Cleanup(func() { ev.sub.AssertExpectations(t) })
	ev.sub.On(
		"WatchAddrs", mock.Anything, []address.Address{watchAddr},
	).Return(nil).Once()
	ev.sub.On(
		"WatchOutputs", mock.Anything, []chain.WatchedOutput{
			{
				OutPoint: coin,
				PkScript: watchScript,
			},
			{
				OutPoint: foreignIn,
			},
		},
	).Return(nil).Once()

	forkHeader := &wire.BlockHeader{
		PrevBlock: genesis.Hash,
		Timestamp: fork.Timestamp,
	}
	replacementHeader := &wire.BlockHeader{
		PrevBlock: fork.Hash,
		Timestamp: replacement.Timestamp,
	}

	src.On("IsCurrent").Return(true).Once()
	src.On("GetBestBlock").Return(&replacement.Hash, int32(2), nil).Times(2)
	src.On("GetBlockHash", int64(1)).Return(&fork.Hash, nil).Once()
	src.On("GetBlockHeader", &fork.Hash).Return(forkHeader, nil).Once()
	src.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{replacement.Hash}, nil).Once()
	src.On("GetBlockHeaders", []chainhash.Hash{replacement.Hash}).
		Return([]*wire.BlockHeader{replacementHeader}, nil).Once()

	// Act: Reconcile the live disconnect of the losing block holding the
	// confirmed spend.
	err = s.disconnectBlock(ctx, wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Height: 2, Hash: orphan.Hash},
		Time:  orphan.Timestamp,
	})

	// Assert: The rewind succeeded and re-registered the restored coin
	// (with its script) and the rewound spend's foreign input via
	// WatchOutputs (verified on cleanup).
	require.NoError(t, err)
}

// TestSyncerReconcileDisconnectRejectsNonCurrentChain verifies that
// disconnectBlock rejects disconnects while the chain source is not current
// without issuing any Store calls.
func TestSyncerReconcileDisconnectRejectsNonCurrentChain(t *testing.T) {
	t.Parallel()

	// Arrange: Configure a strict mock Store with zero expectations and a
	// chain source reporting IsCurrent == false.
	store := &walletmock.Store{}
	src := &bwmock.Chain{}
	t.Cleanup(func() {
		store.AssertExpectations(t)
		src.AssertExpectations(t)
	})
	src.On("IsCurrent").Return(false).Once()

	s := newTestSyncer(Config{Chain: src}, nil, nil, nil, store, 3)
	meta := wtxmgr.BlockMeta{Block: wtxmgr.Block{Height: 1}}

	// Act: Attempt to disconnect while the backend is not current.
	err := s.disconnectBlock(t.Context(), meta)

	// Assert: The disconnect fails with a non-current error and performs
	// zero Store reads.
	require.ErrorContains(t, err, "disconnect source is not current")
}

// TestSyncerApplyDisconnectSkipsCanonicalBlock verifies that applyDisconnect
// returns nil without calling Store.DisconnectBlock when the observed block
// hash is still canonical on the verified source branch.
func TestSyncerApplyDisconnectSkipsCanonicalBlock(t *testing.T) {
	t.Parallel()

	// Arrange: Verify a single-block branch where block 2's observed hash
	// still matches the canonical chain header anchored to fork 1.
	store := &walletmock.Store{}
	src := &bwmock.Chain{}
	t.Cleanup(func() {
		store.AssertExpectations(t)
		src.AssertExpectations(t)
	})

	s := newTestSyncer(Config{Chain: src}, nil, nil, nil, store, 6)

	fork := waddrmgr.BlockStamp{Height: 1, Hash: chainhash.Hash{1}}
	block := db.Block{Height: 2, Hash: chainhash.Hash{2}}
	source := waddrmgr.BlockStamp{Height: 2, Hash: block.Hash}
	header := &wire.BlockHeader{PrevBlock: fork.Hash}

	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID: 6, StartHeight: 2, EndHeight: math.MaxInt32,
	}).Return([]db.TxInfo(nil), nil).Once()

	src.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{block.Hash}, nil).Once()
	src.On("GetBlockHeaders", []chainhash.Hash{block.Hash}).
		Return([]*wire.BlockHeader{header}, nil).Once()
	src.On("GetBestBlock").Return(&source.Hash, source.Height, nil).Once()

	// Act: Apply disconnect for the still-canonical block.
	err := s.applyDisconnect(
		t.Context(), block, 2, fork, source,
	)

	// Assert: applyDisconnect succeeds without calling Store.DisconnectBlock.
	require.NoError(t, err)
}

// TestSyncerSubscriptionOpensAtTipAndClosesOnRewind verifies that syncer opens
// its EventSubscription only when catching up to the chain tip, transitions to
// Synced after a tip recheck, and closes the subscription on scanWithRewind.
func TestSyncerSubscriptionOpensAtTipAndClosesOnRewind(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a store-backed syncer at height 100 matching the
	// chain tip and expect subscription enrollment, watch refresh, block
	// notifications, and a subsequent rewind to height 50.
	const (
		walletID   uint32 = 41
		walletName        = "sub-lifecycle"
	)

	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{
			Name:        walletName,
			Chain:       mockChain,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, walletID,
	)

	tipHash := chainhash.Hash{0x10}
	rewindHash := chainhash.Hash{0x05}
	rewindTime := time.Unix(1710000050, 0).UTC()
	tipBlock := &db.Block{Height: 100, Hash: tipHash}

	enrolled := newMockEventSub(mockChain)
	enrolled.sub.On("Cancel").Unset()
	enrolled.sub.On("Cancel").Return().Once()

	mockChain.On("GetBestBlock").
		Return(&tipHash, int32(100), nil).Twice()
	store.On("GetWallet", mock.Anything, walletName).
		Return(&db.WalletInfo{SyncedTo: tipBlock}, nil).Times(3)
	mockChain.On("SubscribeChainEvents", mock.Anything).
		Return(enrolled.sub).Once()
	store.On("LoadWatchSet", mock.Anything, walletID).
		Return(db.WatchSet{}, nil).Once()
	mockChain.On(
		"WatchAddrsFromTip", mock.Anything, []address.Address(nil),
	).Return(nil).Once()
	mockChain.On("NotifyBlocks").Return(nil).Once()
	store.On(
		"RewindWallet", mock.Anything, db.RewindWalletParams{
			WalletID: walletID,
			Block: db.Block{
				Height:    50,
				Hash:      rewindHash,
				Timestamp: rewindTime,
			},
		},
	).Return(nil).Once()

	// Act: Call advanceChainSync twice to open the subscription and pass
	// the tip recheck, then trigger a full rewind to height 50.
	finished, err := s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.False(t, finished)
	require.NotNil(t, s.sub.Load())

	finished, err = s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.True(t, finished)
	require.Equal(t, syncStateSynced, s.syncState())

	// Mark live mode active once synced with an enrolled subscription so
	// rewind verifies live-mode exit alongside subscription teardown.
	s.inLiveMode = true

	rewindErr := s.scanWithRewind(t.Context(), &scanReq{
		typ: scanTypeRewind,
		startBlock: waddrmgr.BlockStamp{
			Height:    50,
			Hash:      rewindHash,
			Timestamp: rewindTime,
		},
	})

	// Assert: Rewind closed the live subscription, cleared live mode,
	// invoked Cancel once, and switched the syncer back to Syncing.
	require.NoError(t, rewindErr)
	require.Nil(t, s.sub.Load())
	require.False(t, s.inLiveMode)
	require.Equal(t, syncStateSyncing, s.syncState())
	enrolled.sub.AssertExpectations(t)

	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestSyncerWatchAddrsWithoutSubReturnsNil verifies that watchAddrs returns
// nil without invoking chain RPCs when no subscription is active.
func TestSyncerWatchAddrsWithoutSubReturnsNil(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a syncer with no active subscription and a strict
	// chain mock that forbids WatchAddrsFromTip calls.
	mockChain := &bwmock.Chain{}
	s := newTestSyncer(
		Config{Chain: mockChain, ChainParams: &chainParams},
		nil, nil, nil, &walletmock.Store{}, 42,
	)

	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	// Act: Register an address while no live subscription is open.
	err = s.watchAddrs(t.Context(), []address.Address{addr})

	// Assert: watchAddrs returns nil without calling the chain backend.
	require.NoError(t, err)
	mockChain.AssertExpectations(t)
}

// TestSyncerWatchAddrsPropagatesSubErrors verifies that watchAddrs propagates
// subscription closure and buffer-full errors instead of returning nil.
func TestSyncerWatchAddrsPropagatesSubErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		subErr error
	}{
		{
			name:   "buffer full",
			subErr: chain.ErrEventSubscriptionBufferFull,
		},
		{
			name:   "canceled",
			subErr: context.Canceled,
		},
	}

	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Attach a mock subscription whose WatchAddrs
			// fails with tc.subErr.
			s := newTestSyncer(
				Config{ChainParams: &chainParams},
				nil, nil, nil, &walletmock.Store{}, 0,
			)
			sub := &bwmock.EventSubscription{}
			sub.On(
				"WatchAddrs", mock.Anything,
				[]address.Address{addr},
			).Return(tc.subErr).Once()

			var iface chain.EventSubscription = sub
			s.sub.Store(&iface)

			// Act: Register an address against the failed
			// subscription.
			err := s.watchAddrs(
				t.Context(), []address.Address{addr},
			)

			// Assert: The subscription error is propagated to the
			// caller rather than suppressed.
			require.ErrorIs(t, err, tc.subErr)
			sub.AssertExpectations(t)
		})
	}
}

// TestSyncerProcessMempoolTxIgnoresStaleErrors verifies that late best-effort
// mempool notifications rejected by already-confirmed or conflicting state are
// ignored idempotently without failing the sync loop.
func TestSyncerProcessMempoolTxIgnoresStaleErrors(t *testing.T) {
	t.Parallel()

	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	tx := subscriptionTx(script, 77)
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Now())
	require.NoError(t, err)

	tests := []struct {
		name     string
		storeErr error
	}{
		{
			name:     "already exists",
			storeErr: db.ErrTxAlreadyExists,
		},
		{
			name:     "input conflict",
			storeErr: db.ErrTxInputConflict,
		},
		{
			name:     "invalid parent",
			storeErr: db.ErrTxInputInvalidParent,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Configure the store to reject the mempool
			// write with the stale-tx sentinel error.
			store := &walletmock.Store{}
			s := newTestSyncer(
				Config{ChainParams: &chainParams},
				nil, nil, nil, store, 43,
			)
			store.On("ApplyTxBatch", mock.Anything, mock.Anything).
				Return(tc.storeErr).Once()

			// Act: Process the late mempool tx record.
			err := s.processMempoolTx(t.Context(), rec)

			// Assert: Stale mempool conflicts are ignored cleanly.
			require.NoError(t, err)
			store.AssertExpectations(t)
		})
	}
}

// TestSyncerProcessMempoolTxPropagatesStoreError verifies that unexpected
// storage failures during mempool tx processing propagate to the sync loop.
func TestSyncerProcessMempoolTxPropagatesStoreError(t *testing.T) {
	t.Parallel()

	// Arrange: Build a valid mempool tx record and fail ApplyTxBatch with
	// a non-stale database error.
	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	rec, err := wtxmgr.NewTxRecordFromMsgTx(
		subscriptionTx(script, 78), time.Now(),
	)
	require.NoError(t, err)

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams},
		nil, nil, nil, store, 44,
	)
	store.On("ApplyTxBatch", mock.Anything, mock.Anything).
		Return(errDBMock).Once()

	// Act: Process the mempool tx record against the failing store.
	err = s.processMempoolTx(t.Context(), rec)

	// Assert: Non-stale database errors propagate to the caller.
	require.ErrorIs(t, err, errDBMock)
	store.AssertExpectations(t)
}

// TestSyncerProcessMempoolTxDropsCoinbase verifies that an unconfirmed
// coinbase, which bitcoind delivers on the mempool stream for a block's
// transactions, is dropped without a Store write. The Store rejects an unmined
// coinbase, and that rejection used to abort the sync loop.
func TestSyncerProcessMempoolTxDropsCoinbase(t *testing.T) {
	t.Parallel()

	// Arrange: a coinbase paying a wallet-shaped script, and a strict Store
	// mock that rejects any write.
	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	coinbase := wire.NewMsgTx(2)
	coinbase.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: wire.MaxPrevOutIndex},
	})
	coinbase.AddTxOut(&wire.TxOut{Value: 5_000, PkScript: script})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(coinbase, time.Now())
	require.NoError(t, err)

	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{ChainParams: &chainParams}, nil, nil, nil, store, 45,
	)

	// Act: process the coinbase from the mempool stream.
	err = s.processMempoolTx(t.Context(), rec)

	// Assert: the coinbase is dropped cleanly and never written.
	require.NoError(t, err)
	store.AssertExpectations(t)
}

// TestAdvanceChainSyncTipHashDivergenceReturnsStateChanged verifies that
// reaching bestHeight with a different tip hash returns ErrStateChanged so the
// syncer reconciles the fork instead of reporting Synced.
func TestAdvanceChainSyncTipHashDivergenceReturnsStateChanged(t *testing.T) {
	t.Parallel()

	// Arrange: Configure a syncer at height 100 whose stored hash differs
	// from the chain backend's best hash at height 100.
	const (
		walletID   uint32 = 46
		walletName        = "divergent-tip"
	)

	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{
			Name:        walletName,
			Chain:       mockChain,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, walletID,
	)

	storeHash := chainhash.Hash{0x01}
	chainHash := chainhash.Hash{0x02}

	mockChain.On("GetBestBlock").
		Return(&chainHash, int32(100), nil).Once()
	store.On("GetWallet", mock.Anything, walletName).Return(
		&db.WalletInfo{
			SyncedTo: &db.Block{Height: 100, Hash: storeHash},
		}, nil,
	).Once()

	// Act: Check sync advancement against the divergent tip hash.
	finished, err := s.advanceChainSync(t.Context())

	// Assert: Divergence reports ErrStateChanged and does not mark Synced.
	require.False(t, finished)
	require.ErrorIs(t, err, ErrStateChanged)
	require.NotEqual(t, syncStateSynced, s.syncState())
	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestSyncerOpenSubscriptionSubClosedReturnsFatalError verifies that
// unexpected subscription closure during watch activation returns
// ErrEventSubscriptionClosed so the controller can route a fatal Wallet stop
// through Manager rather than exiting cleanly.
func TestSyncerOpenSubscriptionSubClosedReturnsFatalError(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a syncer at genesis whose enrolled subscription
	// closes unexpectedly during LoadWatchSet while ctx remains active.
	const (
		walletID   uint32 = 47
		walletName        = "open-sub-closed"
	)

	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{
			Name:        walletName,
			Chain:       mockChain,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, walletID,
	)

	genesis := &db.Block{Height: 0, Hash: *chainParams.GenesisHash}
	enrolled := newMockEventSub(nil)
	enrolled.sub.On("Cancel").Unset()
	enrolled.sub.On("Cancel").Return().Once()
	enrolled.sub.On("Err").Unset()
	enrolled.sub.On("Err").Return(nil).Once()
	enrolled.sub.On(
		"WatchAddrs", mock.Anything, []address.Address(nil),
	).Return(context.Canceled).Once()

	mockChain.On("IsCurrent").Return(true).Once()
	mockChain.On("GetBestBlock").
		Return(chainParams.GenesisHash, int32(0), nil).Once()
	store.On("GetWallet", mock.Anything, walletName).
		Return(&db.WalletInfo{SyncedTo: genesis}, nil).Twice()
	mockChain.On("SubscribeChainEvents", mock.Anything).
		Return(enrolled.sub).Once()
	store.On("LoadWatchSet", mock.Anything, walletID).
		Run(func(mock.Arguments) {
			close(enrolled.blockEvents)
			close(enrolled.mempoolTxns)
			close(enrolled.done)
		}).Return(db.WatchSet{}, nil).Once()

	// Act: Run the sync worker until watch activation observes the closed
	// subscription.
	err := s.run(t.Context())

	// Assert: Worker returns ErrEventSubscriptionClosed rather than
	// treating subscription closure as a clean shutdown.
	require.ErrorIs(t, err, ErrEventSubscriptionClosed)
	require.NotErrorIs(t, err, context.Canceled)
	require.Nil(t, s.sub.Load())
	require.Equal(t, syncStateSyncing, s.syncState())
	enrolled.sub.AssertExpectations(t)
	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestSyncerOpenSubscriptionOverflowClosesSubscription verifies that
// BlockEvents overflow during watch activation closes the subscription and
// returns ErrEventSubscriptionClosed wrapping ErrEventSubscriptionBufferFull,
// which the controller answers by retrying the sync loop.
func TestSyncerOpenSubscriptionOverflowClosesSubscription(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a syncer whose enrolled subscription overflows with
	// ErrEventSubscriptionBufferFull during LoadWatchSet.
	const walletID uint32 = 48

	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{
			Chain:       mockChain,
			ChainParams: &chainParams,
		}, nil, nil, nil, store, walletID,
	)

	enrolled := newMockEventSub(nil)
	enrolled.sub.On("Cancel").Unset()
	enrolled.sub.On("Cancel").Return().Once()
	enrolled.sub.On("Err").Unset()
	enrolled.sub.On("Err").
		Return(chain.ErrEventSubscriptionBufferFull).Once()
	enrolled.sub.On(
		"WatchAddrs", mock.Anything, []address.Address(nil),
	).Return(chain.ErrEventSubscriptionBufferFull).Once()

	mockChain.On("SubscribeChainEvents", mock.Anything).
		Return(enrolled.sub).Once()
	store.On("LoadWatchSet", mock.Anything, walletID).
		Run(func(mock.Arguments) {
			close(enrolled.blockEvents)
			close(enrolled.mempoolTxns)
			close(enrolled.done)
		}).Return(db.WatchSet{}, nil).Once()

	// Act: Open the subscription while overflow happens during watch load.
	err := s.openSubscription(t.Context())

	// Assert: Overflow returns ErrEventSubscriptionClosed wrapping
	// ErrEventSubscriptionBufferFull, clears sub, and leaves Syncing.
	require.ErrorIs(t, err, ErrEventSubscriptionClosed)
	require.ErrorIs(t, err, chain.ErrEventSubscriptionBufferFull)
	require.Nil(t, s.sub.Load())
	require.Equal(t, syncStateSyncing, s.syncState())
	enrolled.sub.AssertExpectations(t)
	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestProcessBlockEventBeforeSyncSkipsAboveTipAndDetachedBranch verifies that
// scan-time block event replay never persists blocks above SyncedTo or on a
// detached branch.
func TestProcessBlockEventBeforeSyncSkipsAboveTipAndDetachedBranch(
	t *testing.T) {

	t.Parallel()

	tipHash := chainhash.Hash{0x0a}
	otherHash := chainhash.Hash{0xff}
	payment := reorgRecord(t, 91)

	tests := []struct {
		name  string
		block wtxmgr.BlockMeta
	}{
		{
			name: "above synced tip",
			block: wtxmgr.BlockMeta{
				Block: wtxmgr.Block{Height: 11, Hash: otherHash},
			},
		},
		{
			name: "detached branch at tip height",
			block: wtxmgr.BlockMeta{
				Block: wtxmgr.Block{Height: 10, Hash: otherHash},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Seed synced tip at height 10 with tipHash
			// and omit ApplyTxBatch so any write fails the mock.
			const (
				walletID   uint32 = 49
				walletName        = "presync-branch-guard"
			)

			store := &walletmock.Store{}
			s := newTestSyncer(
				Config{
					Name:        walletName,
					ChainParams: &chainParams,
				}, nil, nil, nil, store, walletID,
			)
			store.On("GetWallet", mock.Anything, walletName).Return(
				&db.WalletInfo{
					SyncedTo: &db.Block{
						Height: 10,
						Hash:   tipHash,
					},
				}, nil,
			).Once()

			// Act: Replay the queued connected block event.
			err := s.processBlockEventBeforeSync(
				t.Context(), chain.Event{
					Type:        chain.EventBlockConnected,
					Block:       &tc.block,
					RelevantTxs: []*wtxmgr.TxRecord{payment},
				},
			)

			// Assert: Both above-tip and detached events are
			// skipped cleanly without writing to the store.
			require.NoError(t, err)
			store.AssertExpectations(t)
		})
	}
}

// TestSyncerPreCommitOverflowReturnsFatalError verifies that a pre-commit
// BlockEvents overflow during short-gap catch-up discards the stale batch
// without committing and returns ErrEventSubscriptionClosed wrapping
// ErrEventSubscriptionBufferFull.
func TestSyncerPreCommitOverflowAbortsBatch(t *testing.T) {
	t.Parallel()

	// Arrange: Sync a store-backed syncer at height 0 with a live
	// subscription, then overflow sub during the height-1 fetch so
	// checkForRollbackBeforeCommit observes Done closed before
	// ApplyScanBatch. Omit ApplyScanBatch so any commit fails the mock.
	const (
		walletID   uint32 = 50
		walletName        = "precommit-overflow-fatal"
	)

	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{
			Name:        walletName,
			Chain:       mockChain,
			ChainParams: &chainParams,
			SyncMethod:  SyncMethodFullBlocks,
		}, nil, nil, &mockTxPublisher{}, store, walletID,
	)
	s.state.Store(uint32(syncStateSynced))

	ev := attachTestSubscription(t, s, mockChain)
	ev.sub.On("Cancel").Unset()
	ev.sub.On("Cancel").Return().Once()
	ev.sub.On("Err").Unset()
	ev.sub.On("Err").Return(chain.ErrEventSubscriptionBufferFull).Once()

	tipHash := chainhash.Hash{0x10}
	nextBlock := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: tipHash,
		Timestamp: time.Unix(1710000011, 0),
	})
	nextHash := nextBlock.BlockHash()

	mockChain.On("GetBestBlock").
		Return(&nextHash, int32(1), nil).Once()
	store.On("GetWallet", mock.Anything, walletName).Return(
		&db.WalletInfo{
			SyncedTo: &db.Block{Height: 0, Hash: tipHash},
		}, nil,
	).Once()
	store.On("ListAccounts", mock.Anything, mock.Anything).
		Return([]db.AccountInfo(nil), nil).Twice()
	store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter()).Once()
	store.On("ListOutputsToWatch", mock.Anything, walletID).
		Return([]db.UtxoInfo(nil), nil).Once()
	mockChain.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{nextHash}, nil).Once()
	mockChain.On("GetBlockHeaders", []chainhash.Hash{nextHash}).
		Run(func(mock.Arguments) {
			// Buffer an older EventBlockConnected before overflow
			// so BlockEvents remains non-empty when Done closes.
			ev.blockEvents <- chain.Event{
				Type: chain.EventBlockConnected,
				Block: &wtxmgr.BlockMeta{
					Block: wtxmgr.Block{Height: 1},
				},
			}
			close(ev.blockEvents)
			close(ev.mempoolTxns)
			close(ev.done)
		}).Return([]*wire.BlockHeader{&nextBlock.Header}, nil).Once()

	// Act: Run one sync step across the short-gap catch-up fetch.
	err := s.runSyncStep(t.Context())

	// Assert: runSyncStep returns ErrEventSubscriptionClosed wrapping
	// ErrEventSubscriptionBufferFull without calling ApplyScanBatch.
	require.ErrorIs(t, err, ErrEventSubscriptionClosed)
	require.ErrorIs(t, err, chain.ErrEventSubscriptionBufferFull)
	require.Nil(t, s.sub.Load())
	require.Equal(t, syncStateSyncing, s.syncState())
	ev.sub.AssertExpectations(t)
	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestSyncerRunLiveWatchRefreshClosureReturnsFatalError verifies that when the
// active subscription closes unexpectedly with nil Err during a post-commit
// watch refresh, syncer.run classifies it via handleSubClosed and returns
// ErrEventSubscriptionClosed instead of context.Canceled.
func TestSyncerRunLiveWatchRefreshClosureReturnsFatalError(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a syncer that enrolls a subscription at genesis
	// before the final readiness check, then scans a 1-block gap with a
	// matched tx so putSyncBatch runs refreshLiveWatches while the active
	// subscription closes cleanly.
	const (
		walletID   uint32 = 51
		walletName        = "live-watch-refresh-close-fatal"
	)

	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{
			Name:        walletName,
			Chain:       mockChain,
			ChainParams: &chainParams,
			SyncMethod:  SyncMethodFullBlocks,
		}, nil, nil, &mockTxPublisher{}, store, walletID,
	)

	genesis := &db.Block{Height: 0, Hash: *chainParams.GenesisHash}
	recvAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x42}, 20), &chainParams,
	)
	require.NoError(t, err)
	recvScript, err := txscript.PayToAddrScript(recvAddr)
	require.NoError(t, err)

	fundingTx := wire.NewMsgTx(2)
	fundingTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Hash: chainhash.Hash{0x07},
	}, nil, nil))
	fundingTx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: recvScript})

	block1 := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: time.Unix(1710000011, 0),
	})
	require.NoError(t, block1.AddTransaction(fundingTx))
	block1Hash := block1.BlockHash()

	enrolled := newMockEventSub(nil)
	enrolled.sub.On("Cancel").Unset()
	enrolled.sub.On("Cancel").Return().Once()
	enrolled.sub.On("Err").Unset()
	enrolled.sub.On("Err").Return(nil).Once()
	enrolled.sub.On(
		"WatchAddrs", mock.Anything, []address.Address(nil),
	).Return(nil).Once()
	enrolled.sub.On(
		"WatchAddrs", mock.Anything, []address.Address(nil),
	).Return(context.Canceled).Once()

	mockChain.On("IsCurrent").Return(true).Once()
	mockChain.On("GetBestBlock").
		Return(chainParams.GenesisHash, int32(0), nil).Once()
	mockChain.On("GetBestBlock").
		Return(&block1Hash, int32(1), nil).Once()
	store.On("GetWallet", mock.Anything, walletName).
		Return(&db.WalletInfo{SyncedTo: genesis}, nil).Times(3)
	mockChain.On("SubscribeChainEvents", mock.Anything).
		Return(enrolled.sub).Once()
	mockChain.On("NotifyBlocks").Return(nil).Once()
	store.On("LoadWatchSet", mock.Anything, walletID).
		Return(db.WatchSet{}, nil).Once()
	store.On("ListAccounts", mock.Anything, mock.Anything).
		Return([]db.AccountInfo(nil), nil).Twice()
	store.On("IterAddresses", mock.Anything, mock.Anything).Return(
		addressIter(db.AddressInfo{ScriptPubKey: recvScript}),
	).Once()
	store.On("ListOutputsToWatch", mock.Anything, walletID).
		Return([]db.UtxoInfo(nil), nil).Once()
	mockChain.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{block1Hash}, nil).Once()
	mockChain.On("GetBlocks", []chainhash.Hash{block1Hash}).
		Return([]*wire.MsgBlock{block1}, nil).Once()
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Return(nil).Once()
	store.On("LoadWatchSet", mock.Anything, walletID).
		Run(func(mock.Arguments) {
			close(enrolled.blockEvents)
			close(enrolled.mempoolTxns)
			close(enrolled.done)
		}).Return(db.WatchSet{}, nil).Once()

	// Act: Run the sync worker through subscription open and the 1-block
	// catch-up batch whose post-commit watch refresh observes sub closure.
	err = s.run(t.Context())

	// Assert: syncer.run classifies the closed subscription as fatal
	// ErrEventSubscriptionClosed rather than context.Canceled.
	require.ErrorIs(t, err, ErrEventSubscriptionClosed)
	require.NotErrorIs(t, err, context.Canceled)
	require.Nil(t, s.sub.Load())
	require.Equal(t, syncStateSyncing, s.syncState())
	enrolled.sub.AssertExpectations(t)
	mockChain.AssertExpectations(t)
	store.AssertExpectations(t)
}

// TestSyncerRewindMismatchedBlockPurgesAboveTip verifies that an empty or
// rewound SQL wallet_blocks row preserved above SyncedTo after RewindWallet
// is purged when forward catch-up hits db.ErrBlockMismatch on a replacement
// branch.
func TestSyncerRewindMismatchedBlockPurgesAboveTip(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real SQLite wallet synced to A2 (height 2), rewind it
	// to A1 (height 1) leaving wallet_blocks row A2 with zero confirmed
	// txns above SyncedTo, while the chain replaced A2 with B2.
	ctx := t.Context()
	store, _, id := newSQLScriptVault(t)
	src := &bwmock.Chain{}
	t.Cleanup(func() { src.AssertExpectations(t) })

	genesis := db.Block{
		Height:    0,
		Hash:      *chainParams.GenesisHash,
		Timestamp: time.Unix(1, 0).UTC(),
	}
	a1 := db.Block{
		Height:    1,
		Hash:      chainhash.Hash{0xa1},
		Timestamp: time.Unix(2, 0).UTC(),
	}
	a2 := db.Block{
		Height:    2,
		Hash:      chainhash.Hash{0xa2},
		Timestamp: time.Unix(3, 0).UTC(),
	}
	b2Block := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: a1.Hash,
		Timestamp: time.Unix(4, 0).UTC(),
	})
	b2Hash := b2Block.BlockHash()

	require.NoError(t, store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID:     id,
		SyncedBlocks: []db.Block{genesis, a1, a2},
	}))
	require.NoError(t, store.RewindWallet(ctx, db.RewindWalletParams{
		WalletID: id,
		Block:    a1,
	}))

	s := newTestSyncer(
		Config{
			Name:        "sql-watch-only-scripts",
			Chain:       src,
			ChainParams: &chainParams,
			SyncMethod:  SyncMethodFullBlocks,
		}, nil, nil, &mockTxPublisher{}, store, id,
	)

	src.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{b2Hash}, nil).Times(3)
	src.On("GetBlockHeaders", []chainhash.Hash{b2Hash}).
		Return([]*wire.BlockHeader{&b2Block.Header}, nil).Times(3)
	src.On("IsCurrent").Return(true).Once()
	src.On("GetBestBlock").Return(&b2Hash, int32(2), nil).Twice()
	src.On("GetBlockHash", int64(1)).Return(&a1.Hash, nil).Once()

	tipA1 := waddrmgr.BlockStamp{Height: 1, Hash: a1.Hash}

	// Act: First scanBatch hits db.ErrBlockMismatch against preserved row
	// A2, purges A2 via purgeMismatchedBatchBlocks, and returns nil; second
	// scanBatch commits replacement block B2 cleanly.
	require.NoError(t, s.scanBatch(ctx, tipA1, 2))
	require.NoError(t, s.scanBatch(ctx, tipA1, 2))

	// Assert: SyncedTo advances cleanly to replacement block B2.
	tip, err := s.syncedTo(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 2, tip.Height)
	require.Equal(t, b2Hash, tip.Hash)
}

// mockTxNotifier records syncer tx notification calls via testify mock.Mock.
type mockTxNotifier struct {
	mock.Mock
}

// notifyTx records one tx notification invocation for expectation checks.
func (m *mockTxNotifier) notifyTx(ctx context.Context, txHash chainhash.Hash) {
	m.Called(ctx, txHash)
}

// requireNoTxEvent verifies that a public Wallet tx subscription currently
// holds no buffered notification.
func requireNoTxEvent(t *testing.T, events <-chan *TxEvent) {
	t.Helper()

	select {
	case ev, open := <-events:
		require.Failf(
			t, "unexpected tx notification",
			"open=%v event=%v", open, ev,
		)
	default:
	}
}

// requireWalletSynced queries SyncInfo and asserts its public Synced state,
// returning the snapshot for follow-up tip assertions.
func requireWalletSynced(t *testing.T, ctx context.Context, w *Wallet,
	want bool) *SyncInfo {

	t.Helper()

	info, err := w.SyncInfo(ctx)
	require.NoError(t, err)
	require.Equal(t, want, info.Synced)

	return info
}

// newOwnedBlock constructs a block linking to prev with the given transactions
// and returns both the block and its canonical BlockHash.
func newOwnedBlock(t *testing.T, prev chainhash.Hash, ts time.Time,
	txns ...*wire.MsgTx) (*wire.MsgBlock, chainhash.Hash) {

	t.Helper()

	block := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: prev,
		Timestamp: ts,
	})
	for _, tx := range txns {
		require.NoError(t, block.AddTransaction(tx))
	}

	return block, block.BlockHash()
}

// newDeferralFixture prepares a real SQLite-backed Wallet subscribed via
// SubscribeTxns along with an owned output script and full-block syncer handle.
func newDeferralFixture(t *testing.T) (*Manager, *Wallet, *bwmock.Chain,
	*syncer, []byte, <-chan *TxEvent) {

	t.Helper()

	ctx := t.Context()
	manager, client, w := newLiveWatchManager(t)

	recv, err := w.NewAddress(ctx, NewAccountSelectorByName(
		waddrmgr.KeyScopeBIP0084, waddrmgr.DefaultAccountName,
	), false)
	require.NoError(t, err)

	script, err := txscript.PayToAddrScript(recv.Addr)
	require.NoError(t, err)

	events, _, err := w.SubscribeTxns(ctx)
	require.NoError(t, err)

	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	s.cfg.SyncMethod = SyncMethodFullBlocks

	return manager, w, client, s, script, events
}

// seedScannedBlock records block at height in the Wallet Store without its
// transactions so a subsequent targeted rescan discovers them on an already
// synced tip.
func seedScannedBlock(t *testing.T, ctx context.Context, s *syncer,
	block *wire.MsgBlock, hash chainhash.Hash, height uint32) {

	t.Helper()

	require.NoError(t, s.store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID: s.walletID,
		SyncedBlocks: []db.Block{
			{
				Hash:      hash,
				Height:    height,
				Timestamp: block.Header.Timestamp,
			},
		},
	}))
}

// newDefaultTargetedScanReq builds a targeted scan request for the default
// BIP84 account starting at height.
func newDefaultTargetedScanReq(height int32) *scanReq {
	return &scanReq{
		typ:        scanTypeTargeted,
		startBlock: waddrmgr.BlockStamp{Height: height},
		targets: []AccountSelector{
			NewAccountSelectorByNumber(
				waddrmgr.KeyScopeBIP0084,
				waddrmgr.DefaultAccountNum,
			),
		},
	}
}

// TestSyncerCatchUpDefersTxNotificationsUntilSynced verifies that catch-up
// batches committed without an active subscription keep Wallet.SubscribeTxns
// silent across subscription enrollment and deliver the confirmed TxEvent only
// once advanceChainSync verifies tip equality in Synced state.
func TestSyncerCatchUpDefersTxNotificationsUntilSynced(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a real SQLite Wallet subscribed via SubscribeTxns
	// with no live chain subscription yet and one owned tx in block 1.
	ctx := t.Context()
	_, w, client, s, script, events := newDeferralFixture(t)

	tx := subscriptionTx(script, 9)
	block1, block1Hash := newOwnedBlock(
		t, *chainParams.GenesisHash, time.Unix(1, 0).UTC(), tx,
	)
	point := wire.OutPoint{Hash: tx.TxHash()}
	enrolled := newMockEventSub(client)

	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").Return(&block1Hash, int32(1), nil)
	client.On("GetBestBlockStamp", mock.Anything).Unset()
	client.On("GetBestBlockStamp", mock.Anything).Return(
		&waddrmgr.BlockStamp{Hash: block1Hash, Height: 1}, nil,
	).Times(3)
	client.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{block1Hash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{block1Hash}).
		Return([]*wire.MsgBlock{block1}, nil).Once()
	client.On("SubscribeChainEvents", mock.Anything).Unset()
	client.On("SubscribeChainEvents", mock.Anything).
		Return(enrolled.sub).Once()
	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Once()
	client.On("NotifySpent", []*wire.OutPoint{&point}).
		Return(nil).Once()
	client.On("NotifyBlocks").Return(nil).Once()

	// Act: Advance catch-up to commit block 1 without a live subscription,
	// enroll the live subscription on the next step without entering
	// Synced, and confirm tip equality on the final step.
	caughtUp, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.False(t, caughtUp)
	requireNoTxEvent(t, events)
	requireWalletSynced(t, ctx, w, false)

	enrolledDone, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.False(t, enrolledDone)
	requireNoTxEvent(t, events)
	requireWalletSynced(t, ctx, w, false)

	synced, err := s.advanceChainSync(ctx)

	// Assert: Verify SubscribeTxns delivers the confirmed TxEvent only once
	// watches are installed and the Wallet reports Synced at block 1.
	require.NoError(t, err)
	require.True(t, synced)

	info := requireWalletSynced(t, ctx, w, true)
	require.Equal(t, block1Hash, info.SyncedTo.Hash)

	event := receiveTxSubscription(t, events)
	require.Equal(t, tx.TxHash(), event.Detail.Hash)
	require.NotNil(t, event.Detail.Block)
	require.Equal(t, block1Hash, event.Detail.Block.Hash)
	require.EqualValues(t, 1, event.Detail.Block.Height)
	requireNoTxEvent(t, events)
	enrolled.sub.AssertExpectations(t)
}

// TestSyncerSmallGapCatchUpDefersTxNotificationUntilSynced verifies that a
// small-gap catch-up commit with an active subscription and a queued
// supplemental block event keeps Wallet.SubscribeTxns silent past watch
// refresh and delivers both confirmed TxEvents in FIFO order once Synced.
func TestSyncerSmallGapCatchUpDefersTxNotificationUntilSynced(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real SQLite Wallet at canonical block 1 (whose
	// suppTx is not yet recorded), sync at height 1 with an active
	// subscription, then expose block 2 carrying batchTx while buffering a
	// supplemental EventBlockConnected for block 1's suppTx.
	ctx := t.Context()
	_, w, client, s, script, events := newDeferralFixture(t)
	ev := attachTestSubscription(t, s, client)

	block1Time := time.Unix(1, 0).UTC()
	suppTx := subscriptionTx(script, 12)
	suppRec, err := wtxmgr.NewTxRecordFromMsgTx(suppTx, block1Time)
	require.NoError(t, err)

	block1, block1Hash := newOwnedBlock(
		t, *chainParams.GenesisHash, block1Time, suppTx,
	)
	batchTx := subscriptionTx(script, 11)
	block2, block2Hash := newOwnedBlock(
		t, block1Hash, time.Unix(2, 0).UTC(), batchTx,
	)
	point := wire.OutPoint{Hash: batchTx.TxHash()}

	seedScannedBlock(t, ctx, s, block1, block1Hash, 1)

	var (
		watchesRefreshed bool
		eventsAtWatch    int
	)

	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").
		Return(&block1Hash, int32(1), nil).Once()
	client.On("GetBestBlock").
		Return(&block2Hash, int32(2), nil).Twice()
	client.On("GetBestBlockStamp", mock.Anything).Unset()
	client.On("GetBestBlockStamp", mock.Anything).
		Return(&waddrmgr.BlockStamp{
			Hash:   block2Hash,
			Height: 2,
		}, nil).Twice()
	client.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{block2Hash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{block2Hash}).
		Return([]*wire.MsgBlock{block2}, nil).Once()
	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Run(func(mock.Arguments) {
			watchesRefreshed = true
			eventsAtWatch = len(events)
		}).Return(nil).Once()
	client.On("NotifySpent", []*wire.OutPoint{&point}).
		Return(nil).Once()

	initialSynced, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.True(t, initialSynced)

	ev.blockEvents <- chain.Event{
		Type: chain.EventBlockConnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Hash:   block1Hash,
				Height: 1,
			},
			Time: block1Time,
		},
		PrevBlock:   *chainParams.GenesisHash,
		RelevantTxs: []*wtxmgr.TxRecord{suppRec},
	}

	// Act: Run the small-gap catch-up step that revokes readiness, commits
	// batchTx in block 2, refreshes watches, and applies the deferred
	// supplemental event for block 1, then confirm tip 2 on the next step.
	caughtUp, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.False(t, caughtUp)
	require.True(t, watchesRefreshed)
	require.Zero(t, eventsAtWatch)
	requireNoTxEvent(t, events)
	requireWalletSynced(t, ctx, w, false)

	synced, err := s.advanceChainSync(ctx)

	// Assert: Verify SubscribeTxns receives both confirmed events in commit
	// order only once the Wallet returns to Synced at block 2.
	require.NoError(t, err)
	require.True(t, synced)
	requireWalletSynced(t, ctx, w, true)

	first := receiveTxSubscription(t, events)
	require.Equal(t, batchTx.TxHash(), first.Detail.Hash)
	require.NotNil(t, first.Detail.Block)
	require.Equal(t, block2Hash, first.Detail.Block.Hash)
	require.EqualValues(t, 2, first.Detail.Block.Height)

	second := receiveTxSubscription(t, events)
	require.Equal(t, suppTx.TxHash(), second.Detail.Hash)
	require.NotNil(t, second.Detail.Block)
	require.Equal(t, block1Hash, second.Detail.Block.Hash)
	require.EqualValues(t, 1, second.Detail.Block.Height)
	requireNoTxEvent(t, events)
	ev.sub.AssertExpectations(t)
}

// TestSyncerTargetedBatchDefersTxNotificationsUntilSynced verifies that a
// mailbox-queued targeted rescan keeps Wallet.SubscribeTxns silent when the
// backend tip advances during watch registration, even after scanWithTargets
// restores Synced, and delivers the confirmed TxEvent only after
// advanceChainSync catches up and confirms the new tip.
func TestSyncerTargetedBatchDefersTxNotificationsUntilSynced(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real SQLite Wallet at already-scanned block 1 without
	// the owned tx, sync at height 1, and advance the backend tip to block
	// 2 inside NotifySpent during the targeted rescan's watch refresh.
	ctx := t.Context()
	_, w, client, s, script, events := newDeferralFixture(t)

	tx := subscriptionTx(script, 13)
	block1, block1Hash := newOwnedBlock(
		t, *chainParams.GenesisHash, time.Unix(1, 0).UTC(), tx,
	)
	block2, block2Hash := newOwnedBlock(
		t, block1Hash, time.Unix(2, 0).UTC(),
	)
	point := wire.OutPoint{Hash: tx.TxHash()}

	seedScannedBlock(t, ctx, s, block1, block1Hash, 1)

	ev := attachTestSubscription(t, s, client)
	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").
		Return(&block1Hash, int32(1), nil).Once()
	client.On("GetBestBlockStamp", mock.Anything).Unset()
	client.On("GetBestBlockStamp", mock.Anything).
		Return(&waddrmgr.BlockStamp{
			Hash:   block1Hash,
			Height: 1,
		}, nil).Once()
	client.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{block1Hash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{block1Hash}).
		Return([]*wire.MsgBlock{block1}, nil).Once()
	client.On("GetBlockHash", int64(1)).Return(&block1Hash, nil).Once()
	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Once()
	notifySpent := client.On("NotifySpent", []*wire.OutPoint{&point}).
		Return(nil).Once()
	client.On("GetBestBlock").
		Return(&block2Hash, int32(2), nil).
		Twice().NotBefore(notifySpent)
	client.On("GetBestBlockStamp", mock.Anything).
		Return(&waddrmgr.BlockStamp{
			Hash:   block2Hash,
			Height: 2,
		}, nil).Twice().NotBefore(notifySpent)
	client.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{block2Hash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{block2Hash}).
		Return([]*wire.MsgBlock{block2}, nil).Once()

	initialSynced, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.True(t, initialSynced)
	requireWalletSynced(t, ctx, w, true)

	require.NoError(t, s.requestScan(ctx, newDefaultTargetedScanReq(1)))

	// Act: Consume the queued account rescan through single-shot
	// waitForEvent turns so completion restores Synced while the tip moves
	// to block 2, then drive advanceChainSync to catch up block 2 and
	// confirm tip equality.
	err = waitForAccountRescan(ctx, s)
	require.NoError(t, err)
	require.Equal(t, syncStateSynced, s.syncState())
	requireNoTxEvent(t, events)
	requireWalletSynced(t, ctx, w, false)

	caughtUp, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.False(t, caughtUp)
	requireNoTxEvent(t, events)

	synced, err := s.advanceChainSync(ctx)

	// Assert: Verify SubscribeTxns stayed silent across the tip advance and
	// catch-up commit, delivering the confirmed TxEvent only once block 2
	// was verified in Synced state.
	require.NoError(t, err)
	require.True(t, synced)

	finalInfo := requireWalletSynced(t, ctx, w, true)
	require.Equal(t, block2Hash, finalInfo.SyncedTo.Hash)

	event := receiveTxSubscription(t, events)
	require.Equal(t, tx.TxHash(), event.Detail.Hash)
	require.NotNil(t, event.Detail.Block)
	require.Equal(t, block1Hash, event.Detail.Block.Hash)
	require.EqualValues(t, 1, event.Detail.Block.Height)
	require.EqualValues(t, 2, event.Detail.Confirmations)
	requireNoTxEvent(t, events)
	ev.sub.AssertExpectations(t)
}

// TestSyncerTargetedBatchWatchRefreshErrorDefersNotify verifies that when a
// mailbox-queued targeted rescan fails watch registration, the error escapes
// handleScanEvent so syncer.run retires the failed subscription without
// notifying, and retry installs persisted watches on a replacement subscription
// before delivering the confirmed TxEvent on Wallet.SubscribeTxns.
func TestSyncerTargetedBatchWatchRefreshErrorDefersNotify(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real SQLite Manager Wallet at block 1 without the
	// owned tx, configure two live subscriptions for the worker's initial
	// run and retry, and fail the targeted rescan's NotifySpent once.
	ctx := t.Context()
	manager, w, client, s, script, events := newDeferralFixture(t)

	tx := subscriptionTx(script, 14)
	block1, block1Hash := newOwnedBlock(
		t, *chainParams.GenesisHash, time.Unix(1, 0).UTC(), tx,
	)
	point := wire.OutPoint{Hash: tx.TxHash()}

	seedScannedBlock(t, ctx, s, block1, block1Hash, 1)

	evOne := newMockEventSub(client)
	evTwo := newMockEventSub(client)
	enrolledOne := make(chan struct{})
	enrolledTwo := make(chan struct{})
	retired := make(chan struct{})
	failing := make(chan struct{})
	reinstalled := make(chan struct{})

	release := make(chan struct{})
	defer close(release)

	evOne.sub.On("Cancel").Unset()
	evOne.sub.On("Cancel").Run(func(mock.Arguments) {
		close(retired)
	}).Return().Once()

	client.On("SubscribeChainEvents", mock.Anything).Unset()
	client.On("SubscribeChainEvents", mock.Anything).Run(
		func(mock.Arguments) {
			close(enrolledOne)
		},
	).Return(evOne.sub).Once()
	client.On("SubscribeChainEvents", mock.Anything).Run(
		func(mock.Arguments) {
			close(enrolledTwo)
		},
	).Return(evTwo.sub).Once()

	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").Return(&block1Hash, int32(1), nil)
	client.On("GetBestBlockStamp", mock.Anything).Unset()
	client.On("GetBestBlockStamp", mock.Anything).Return(
		&waddrmgr.BlockStamp{Hash: block1Hash, Height: 1}, nil,
	)
	client.On("GetBlockHashes", int64(0), int64(1)).Return(
		[]chainhash.Hash{*chainParams.GenesisHash, block1Hash}, nil,
	).Twice()
	client.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{block1Hash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{block1Hash}).
		Return([]*wire.MsgBlock{block1}, nil).Once()
	client.On("GetBlockHash", int64(1)).Return(&block1Hash, nil).Once()
	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Times(3)
	client.On("NotifyBlocks").Return(nil).Twice()
	client.On("NotifySpent", []*wire.OutPoint{&point}).Run(
		func(mock.Arguments) {
			close(failing)
			<-release
		},
	).Return(errChainMock).Once()
	client.On("NotifySpent", []*wire.OutPoint{&point}).Run(
		func(mock.Arguments) {
			close(reinstalled)
		},
	).Return(nil).Once()

	ready := make(chan struct{})

	client.On("IsCurrent").Unset()
	client.On("IsCurrent").Run(func(mock.Arguments) {
		<-ready
	}).Return(true).Twice()

	// Act: Start the real worker to reach Synced on evOne, queue the
	// targeted rescan via the mailbox, verify silence while watch refresh
	// fails, and release the failure so syncer.run retires evOne and
	// recovers on evTwo.
	close(ready)

	<-enrolledOne

	require.Eventually(t, func() bool {
		info, err := w.SyncInfo(ctx)

		return err == nil && info.Synced
	}, 5*time.Second, time.Millisecond)

	require.NoError(t, s.requestScan(ctx, newDefaultTargetedScanReq(1)))

	<-failing

	requireWalletSynced(t, ctx, w, false)
	requireNoTxEvent(t, events)

	release <- struct{}{}

	// Assert: Verify syncer.run retired the failed subscription, enrolled
	// the replacement subscription with persisted watches, and delivered
	// the confirmed TxEvent once back in Synced state.
	<-retired
	<-enrolledTwo
	<-reinstalled

	event := receiveTxSubscription(t, events)
	require.Equal(t, tx.TxHash(), event.Detail.Hash)
	require.NotNil(t, event.Detail.Block)
	require.Equal(t, block1Hash, event.Detail.Block.Hash)
	require.EqualValues(t, 1, event.Detail.Block.Height)
	requireWalletSynced(t, ctx, w, true)
	requireNoTxEvent(t, events)
	require.NoError(t, manager.Stop())
	evOne.sub.AssertExpectations(t)
	evTwo.sub.AssertExpectations(t)
}

// TestSyncerLiveBlockDefersTxNotificationUntilTipConfirmed verifies that a
// live EventBlockConnected commit keeps Wallet.SubscribeTxns silent across a
// multi-block burst until advanceChainSync catches up and verifies the newer
// tip.
func TestSyncerLiveBlockDefersTxNotificationUntilTipConfirmed(t *testing.T) {
	t.Parallel()

	// Arrange: Bring a real SQLite Wallet to Synced at genesis with an
	// active subscription, prepare live block 1 carrying an owned tx while
	// backend tip is already at block 2.
	ctx := t.Context()
	_, w, client, s, script, events := newDeferralFixture(t)
	ev := attachTestSubscription(t, s, client)

	initialSynced, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.True(t, initialSynced)

	block1Time := time.Unix(1, 0).UTC()
	tx := subscriptionTx(script, 15)
	rec1, err := wtxmgr.NewTxRecordFromMsgTx(tx, block1Time)
	require.NoError(t, err)

	block1, block1Hash := newOwnedBlock(
		t, *chainParams.GenesisHash, block1Time, tx,
	)
	block2, block2Hash := newOwnedBlock(
		t, block1Hash, time.Unix(2, 0).UTC(),
	)

	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").Return(&block2Hash, int32(2), nil)
	client.On("GetBestBlockStamp", mock.Anything).Unset()
	client.On("GetBestBlockStamp", mock.Anything).Return(
		&waddrmgr.BlockStamp{Hash: block2Hash, Height: 2}, nil,
	).Twice()
	client.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{block2Hash}, nil).Once()
	client.On("GetBlocks", []chainhash.Hash{block2Hash}).
		Return([]*wire.MsgBlock{block2}, nil).Once()

	// Act: Commit live block 1 while block 2 is already the backend tip,
	// drive advanceChainSync through the height-2 catch-up commit, and
	// confirm tip equality on the subsequent advanceChainSync.
	err = s.processBlockEvent(ctx, chain.Event{
		Type: chain.EventBlockConnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Hash:   block1Hash,
				Height: 1,
			},
			Time: block1.Header.Timestamp,
		},
		PrevBlock:   *chainParams.GenesisHash,
		RelevantTxs: []*wtxmgr.TxRecord{rec1},
	})
	require.NoError(t, err)
	requireNoTxEvent(t, events)
	requireWalletSynced(t, ctx, w, false)

	caughtUp, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.False(t, caughtUp)
	requireNoTxEvent(t, events)

	synced, err := s.advanceChainSync(ctx)

	// Assert: Verify SubscribeTxns stayed silent while behind block 2 and
	// delivered the confirmed block-1 TxEvent once block 2 was verified in
	// Synced state.
	require.NoError(t, err)
	require.True(t, synced)

	info := requireWalletSynced(t, ctx, w, true)
	require.Equal(t, block2Hash, info.SyncedTo.Hash)

	event := receiveTxSubscription(t, events)
	require.Equal(t, tx.TxHash(), event.Detail.Hash)
	require.NotNil(t, event.Detail.Block)
	require.Equal(t, block1Hash, event.Detail.Block.Hash)
	require.EqualValues(t, 1, event.Detail.Block.Height)
	require.EqualValues(t, 2, event.Detail.Confirmations)
	requireNoTxEvent(t, events)
	ev.sub.AssertExpectations(t)
}

// TestSyncerQueueTxNotificationsDropOldestLimit verifies that
// queueTxNotifications enforces the TxSubscriptionQueueLimit cap using
// drop-oldest FIFO eviction for both incremental overflow and oversized
// single batches.
func TestSyncerQueueTxNotificationsDropOldestLimit(t *testing.T) {
	t.Parallel()

	// Arrange: Build distinct CreateTxParams batches that exercise exact
	// fill, incremental overflow by two items, and a single batch exceeding
	// TxSubscriptionQueueLimit by three items.
	makeParams := func(start, count uint32) ([]db.CreateTxParams,
		[]chainhash.Hash) {

		params := make([]db.CreateTxParams, count)
		hashes := make([]chainhash.Hash, count)

		for i := range count {
			tx := subscriptionTx([]byte{txscript.OP_TRUE}, start+i)
			params[i] = db.CreateTxParams{Tx: tx}
			hashes[i] = tx.TxHash()
		}

		return params, hashes
	}

	s := &syncer{}
	initialParams, initialHashes := makeParams(0, TxSubscriptionQueueLimit)
	extraParams, extraHashes := makeParams(TxSubscriptionQueueLimit, 2)
	oversizedParams, oversizedHashes := makeParams(
		2*TxSubscriptionQueueLimit, TxSubscriptionQueueLimit+3,
	)

	// Act: Fill the queue to capacity, append two more items to trigger
	// incremental drop-oldest eviction, and then enqueue an oversized batch
	// larger than the full queue limit.
	s.queueTxNotifications(initialParams)
	s.queueTxNotifications(extraParams)
	afterIncremental := slices.Clone(s.pendingTxNotifications)

	s.queueTxNotifications(oversizedParams)

	// Assert: Verify both phases retain exactly TxSubscriptionQueueLimit
	// newest hashes in FIFO order.
	expectedIncremental := append(
		slices.Clone(initialHashes[2:]), extraHashes...,
	)
	require.Equal(t, expectedIncremental, afterIncremental)
	require.Equal(t, oversizedHashes[3:], s.pendingTxNotifications)
}

// TestSyncerFlushTxNotificationsStopsOnCancel verifies that
// flushTxNotifications clears the queue and stops notifying remaining hashes
// once the worker context is canceled mid-flush.
func TestSyncerFlushTxNotificationsStopsOnCancel(t *testing.T) {
	t.Parallel()

	// Arrange: Seed two queued hashes and cancel ctx inside the first
	// notifyTx callback so the second hash must never be delivered.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	notifier := &mockTxNotifier{}
	s := &syncer{
		txManager: struct {
			txRebroadcaster
			txNotifier
		}{
			txNotifier: notifier,
		},
	}
	firstHash := chainhash.Hash{0x51}
	secondHash := chainhash.Hash{0x52}
	s.pendingTxNotifications = []chainhash.Hash{firstHash, secondHash}

	notifier.On("notifyTx", ctx, firstHash).
		Run(func(mock.Arguments) {
			cancel()
		}).Return().Once()

	// Act: Flush the queued hashes with the cancellable worker context.
	s.flushTxNotifications(ctx)

	// Assert: Verify the queue is cleared and only the first hash reached
	// notifyTx before cancellation halted the loop.
	require.Empty(t, s.pendingTxNotifications)
	notifier.AssertExpectations(t)
}

// TestSyncerExitsLiveModeOnNonContiguousBlock verifies that a forward height
// gap, a competing-branch next block, and a same-height competing tip each exit
// live mode on the first runSyncStep without polling GetBestBlock and force
// advanceChainSync re-entry on the following runSyncStep.
func TestSyncerExitsLiveModeOnNonContiguousBlock(t *testing.T) {
	t.Parallel()

	tipOne := &db.Block{
		Hash:   chainhash.Hash{1},
		Height: 1,
	}
	errBestBlock := errors.New("forced catch-up sentinel")

	tests := []struct {
		name      string
		height    int32
		blockHash chainhash.Hash
		prevBlock chainhash.Hash
	}{
		{
			name:      "forward height gap",
			height:    testRescanTipThree,
			blockHash: chainhash.Hash{3},
			prevBlock: chainhash.Hash{2},
		},
		{
			name:      "competing branch next block",
			height:    testRescanTipTwo,
			blockHash: chainhash.Hash{2},
			prevBlock: chainhash.Hash{0x99},
		},
		{
			name:      "same height competing tip",
			height:    1,
			blockHash: chainhash.Hash{0x88},
			prevBlock: *chainParams.GenesisHash,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Establish synced live-mode preconditions
			// with an enrolled subscription and declare the single
			// GetBestBlock sentinel expectation up front so any
			// premature call during turn 1 fails immediately.
			s, store, backend, ev := newAccountRescanMockSyncer(
				t, SyncMethodAuto,
			)
			s.inLiveMode = true

			store.On("GetWallet", mock.Anything, "").Return(
				&db.WalletInfo{SyncedTo: tipOne}, nil,
			).Once()
			backend.On("GetBestBlock").Return(
				(*chainhash.Hash)(nil), int32(0), errBestBlock,
			).Once()

			t.Cleanup(func() {
				ev.sub.AssertExpectations(t)
				store.AssertExpectations(t)
				backend.AssertExpectations(t)
			})

			ev.blockEvents <- newBlockConnectEvent(
				test.blockHash, test.prevBlock, test.height,
				time.Unix(2, 0),
			)

			// Act: Process the non-contiguous block on turn 1 while
			// in live mode.
			firstErr := s.runSyncStep(t.Context())

			// Assert: Turn 1 succeeded without invoking
			// GetBestBlock and exited live mode before turn 2 runs,
			// so a missing clear fails here instead of blocking on
			// an empty subscription channel.
			require.NoError(t, firstErr)
			require.False(t, s.inLiveMode)

			// Act: Run turn 2 to verify outer-loop catch-up
			// re-entry.
			secondErr := s.runSyncStep(t.Context())

			// Assert: Turn 2 re-entered advanceChainSync and
			// returned the sentinel error.
			require.ErrorIs(t, secondErr, errBestBlock)
		})
	}
}

// TestWaitForEventFailsClosedOnSubOverflow verifies that an already-retired
// subscription carrying buffered items on both BlockEvents and MempoolTxns
// fails closed immediately in live mode without reading or writing to the
// store.
func TestWaitForEventFailsClosedOnSubOverflow(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a synced live-mode syncer with strict zero-call Store
	// mocks, buffer both a block connect and a mempool tx so every blocking
	// select case would dispatch an item without the Done pre-check, then
	// close both channels and Done with ErrEventSubscriptionBufferFull.
	mockChain := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{
			Chain:       mockChain,
			ChainParams: &chainParams,
		}, nil, nil, &mockTxPublisher{}, store, 0,
	)
	s.state.Store(uint32(syncStateSynced))

	ev := attachTestSubscription(t, s, mockChain)
	s.inLiveMode = true

	ev.sub.On("Cancel").Unset()
	ev.sub.On("Cancel").Return().Once()
	ev.sub.On("Err").Unset()
	ev.sub.On("Err").Return(chain.ErrEventSubscriptionBufferFull).Once()

	t.Cleanup(func() {
		ev.sub.AssertExpectations(t)
		store.AssertExpectations(t)
		mockChain.AssertExpectations(t)
	})

	watchedAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x77}, 20), &chainParams,
	)
	require.NoError(t, err)

	watchedScript, err := txscript.PayToAddrScript(watchedAddr)
	require.NoError(t, err)

	mempoolTx := newTestPaymentTx(0x77, testRescanAmountOne, watchedScript)
	mempoolRec, err := wtxmgr.NewTxRecordFromMsgTx(
		mempoolTx, time.Unix(2, 0),
	)
	require.NoError(t, err)

	ev.blockEvents <- newBlockConnectEvent(
		chainhash.Hash{2}, chainhash.Hash{1}, 2, time.Unix(2, 0),
	)

	ev.mempoolTxns <- mempoolRec

	close(ev.blockEvents)
	close(ev.mempoolTxns)
	close(ev.done)

	// Act: Run one live-mode sync step against the overflowed subscription.
	err = s.runSyncStep(t.Context())

	// Assert: waitForEvent failed closed immediately with the overflow
	// error, retired the subscription, cleared live mode, and performed
	// zero store operations.
	require.ErrorIs(t, err, ErrEventSubscriptionClosed)
	require.ErrorIs(t, err, chain.ErrEventSubscriptionBufferFull)
	require.False(t, s.inLiveMode)
	require.Nil(t, s.sub.Load())
	require.Equal(t, syncStateSyncing, s.syncState())
}

// TestSyncerLiveModeFlushesDeferredTxNotifications verifies that a live-mode
// confirmed block tx queues its notification and flushes it through
// ensureSyncedAtTip on the following runSyncStep once tip readiness is
// verified, while subsequent empty live blocks remain in persistent live mode
// without polling GetBestBlock.
func TestSyncerLiveModeFlushesDeferredTxNotifications(t *testing.T) {
	t.Parallel()

	// Arrange: Sync a real SQLite Wallet to genesis in live mode, mock a
	// single GetBestBlock verification for tip 1, and queue live block 1
	// carrying an owned tx followed by empty contiguous blocks 2 and 3.
	ctx := t.Context()
	_, _, client, s, script, events := newDeferralFixture(t)
	ev := attachTestSubscription(t, s, client)

	t.Cleanup(func() {
		ev.sub.AssertExpectations(t)
		client.AssertExpectations(t)
	})

	initialSynced, err := s.advanceChainSync(ctx)
	require.NoError(t, err)
	require.True(t, initialSynced)

	s.inLiveMode = true

	block1Time := time.Unix(1, 0).UTC()
	tx := subscriptionTx(script, 16)
	rec1, err := wtxmgr.NewTxRecordFromMsgTx(tx, block1Time)
	require.NoError(t, err)

	block1, block1Hash := newOwnedBlock(
		t, *chainParams.GenesisHash, block1Time, tx,
	)
	block2, block2Hash := newOwnedBlock(
		t, block1Hash, time.Unix(2, 0).UTC(),
	)
	block3, block3Hash := newOwnedBlock(
		t, block2Hash, time.Unix(3, 0).UTC(),
	)

	client.On("GetBestBlock").Unset()
	client.On("GetBestBlock").
		Return(&block1Hash, int32(1), nil).Once()

	ev.blockEvents <- chain.Event{
		Type: chain.EventBlockConnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Hash:   block1Hash,
				Height: 1,
			},
			Time: block1.Header.Timestamp,
		},
		PrevBlock:   *chainParams.GenesisHash,
		RelevantTxs: []*wtxmgr.TxRecord{rec1},
	}

	// Act: Process live block 1 in live mode.
	err = s.runSyncStep(ctx)

	// Assert: Block 1 committed and queued the confirmed tx notification
	// without emitting prematurely before tip confirmation.
	require.NoError(t, err)
	require.Len(t, s.pendingTxNotifications, 1)
	requireNoTxEvent(t, events)

	// Act: Queue empty contiguous blocks 2 and 3 and run two sync steps.
	// Turn 2 flushes the queued block-1 notification via ensureSyncedAtTip
	// before applying block 2; turn 3 stays in live mode for block 3.
	ev.blockEvents <- newBlockConnectEvent(
		block2Hash, block1Hash, testRescanTipTwo,
		block2.Header.Timestamp,
	)

	ev.blockEvents <- newBlockConnectEvent(
		block3Hash, block2Hash, testRescanTipThree,
		block3.Header.Timestamp,
	)

	require.NoError(t, s.runSyncStep(ctx))
	require.NoError(t, s.runSyncStep(ctx))

	// Assert: The confirmed block-1 TxEvent flushed once tip 1 was
	// verified, live mode stayed active for empty blocks 2 and 3 without
	// extra GetBestBlock calls, and SyncedTo reached block 3.
	event := receiveTxSubscription(t, events)
	require.Equal(t, tx.TxHash(), event.Detail.Hash)
	require.NotNil(t, event.Detail.Block)
	require.Equal(t, block1Hash, event.Detail.Block.Hash)
	requireNoTxEvent(t, events)
	require.Empty(t, s.pendingTxNotifications)
	require.True(t, s.inLiveMode)

	tip, err := s.syncedTo(ctx)
	require.NoError(t, err)
	require.Equal(t, testRescanTipThree, tip.Height)
	require.Equal(t, block3Hash, tip.Hash)
}

// setupCatchUpSyncerAtA1KVDB creates a real KVDB syncer seeded at height 1
// (A1) with no live subscription, a 1-address recovery window, and a strict
// chain mock verified via t.Cleanup, plus the unmined next block header A2.
func setupCatchUpSyncerAtA1KVDB(t *testing.T) (*syncer, *bwmock.Chain,
	*waddrmgr.Manager, walletdb.DB, db.Block, *wire.MsgBlock) {

	t.Helper()

	ctx := t.Context()
	s, mgr, dbConn := newStoreScanSyncer(t)
	src := &bwmock.Chain{}
	s.cfg.Chain = src
	s.cfg.SyncMethod = SyncMethodFullBlocks
	s.cfg.RecoveryWindow = 1
	s.state.Store(uint32(syncStateSyncing))

	t.Cleanup(func() { src.AssertExpectations(t) })

	genesis := db.Block{
		Height:    0,
		Hash:      *chaincfg.SimNetParams.GenesisHash,
		Timestamp: time.Unix(1, 0).UTC(),
	}
	hashesA, headersA := linkedDisconnectHeaders(genesis.Hash, 2, 1)
	a1 := db.Block{
		Height:    1,
		Hash:      hashesA[0],
		Timestamp: headersA[0].Timestamp.UTC(),
	}
	require.NoError(t, s.store.ApplyScanBatch(ctx, db.ScanBatchParams{
		WalletID:     s.walletID,
		SyncedBlocks: []db.Block{genesis, a1},
	}))

	return s, src, mgr, dbConn, a1, wire.NewMsgBlock(headersA[1])
}

// watchInFlightPaymentKVDB derives five BIP84 external addresses on account 0
// so the fifth lies beyond a 1-address lookahead, appends a payment tx to
// a2Block, and registers that address via watchAddrs during an in-flight batch.
func watchInFlightPaymentKVDB(t *testing.T, ctx context.Context, s *syncer,
	mgr *waddrmgr.Manager, dbConn walletdb.DB, a2Block *wire.MsgBlock,
	seed uint32) (address.Address, chainhash.Hash, error) {

	t.Helper()

	scoped, err := mgr.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
	require.NoError(t, err)

	var addrs []waddrmgr.ManagedAddress

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		var nextErr error

		addrs, nextErr = scoped.NextExternalAddresses(
			tx.ReadWriteBucket(waddrmgrNamespaceKey), 0, 5,
		)

		return nextErr
	})
	require.NoError(t, err)

	payTo := addrs[len(addrs)-1].Address()
	pkScript, err := txscript.PayToAddrScript(payTo)
	require.NoError(t, err)

	paymentTx := subscriptionTx(pkScript, seed)
	require.NoError(t, a2Block.AddTransaction(paymentTx))

	return payTo, paymentTx.TxHash(),
		s.watchAddrs(ctx, []address.Address{payTo})
}

// assertCommittedA2Payment verifies that SyncedTo advanced to height 2 at
// a2Hash and that paymentHash was recorded in that block.
func assertCommittedA2Payment(t *testing.T, ctx context.Context, s *syncer,
	a2Hash, paymentHash chainhash.Hash) {

	t.Helper()

	tip, err := s.syncedTo(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 2, tip.Height)
	require.Equal(t, a2Hash, tip.Hash)

	txInfo, err := s.store.GetTx(ctx, db.GetTxQuery{
		WalletID: s.walletID,
		Txid:     paymentHash,
	})
	require.NoError(t, err)
	require.NotNil(t, txInfo.Block)
	require.EqualValues(t, 2, txInfo.Block.Height)
	require.Equal(t, a2Hash, txInfo.Block.Hash)
}

// TestSyncerScanBatchCoversInFlightWatchedAddrKVDB verifies that an address
// derived beyond the recovery window and passed to watchAddrs while a catch-up
// scanBatch is in flight without a live subscription is scanned across the
// verified batch hash and committed atomically alongside SyncedTo.
func TestSyncerScanBatchCoversInFlightWatchedAddrKVDB(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real KVDB syncer at height 1 (A1) with no live
	// subscription. During GetBlocks of A2, derive an address beyond
	// lookahead, append a payment to A2, and call watchAddrs so scanBatch
	// reconciles it before committing.
	ctx := t.Context()
	s, src, mgr, dbConn, _, a2Block := setupCatchUpSyncerAtA1KVDB(t)
	a2Hash := a2Block.BlockHash()

	var (
		paymentHash chainhash.Hash
		watchErr    error
	)

	src.On("GetBestBlock").Return(&a2Hash, int32(2), nil).Once()
	src.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{a2Hash}, nil).Once()

	firstBlocks := src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Run(func(mock.Arguments) {
			_, paymentHash, watchErr = watchInFlightPaymentKVDB(
				t, ctx, s, mgr, dbConn, a2Block, 131,
			)
		}).Return([]*wire.MsgBlock{a2Block}, nil).Once()
	src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Return([]*wire.MsgBlock{a2Block}, nil).Once().
		NotBefore(firstBlocks)

	// Act: Run one advanceChainSync iteration to fetch A2, run the
	// in-flight delta pass for the newly watched address, and commit.
	finished, err := s.advanceChainSync(ctx)

	// Assert: The single catch-up batch committed both SyncedTo at A2 and
	// the payment to the newly derived address with only one
	// GetBlockHashes lookup.
	require.NoError(t, err)
	require.False(t, finished)
	require.NoError(t, watchErr)
	assertCommittedA2Payment(t, ctx, s, a2Hash, paymentHash)
}

// TestSyncerScanBatchCoversInFlightWatchedAddrWithSubKVDB verifies that a
// small-gap catch-up scanBatch running while an active subscription is
// attached still triggers the in-flight delta pass when watchAddrs is called.
func TestSyncerScanBatchCoversInFlightWatchedAddrWithSubKVDB(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real KVDB syncer at height 1 (A1) with an active
	// subscription attached so gap=1 stays in small-gap catch-up mode.
	// During GetBlocks of A2, derive a past-lookahead address, append a
	// payment to A2, and watch it through the active subscription.
	ctx := t.Context()
	s, src, mgr, dbConn, _, a2Block := setupCatchUpSyncerAtA1KVDB(t)
	a2Hash := a2Block.BlockHash()
	ev := attachTestSubscription(t, s, nil)
	s.state.Store(uint32(syncStateSynced))
	t.Cleanup(func() { ev.sub.AssertExpectations(t) })

	var (
		payTo        address.Address
		paymentHash  chainhash.Hash
		watchErr     error
		watchedAddrs []address.Address
	)

	firstWatch := ev.sub.On("WatchAddrs", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			addrs, ok := args.Get(1).([]address.Address)
			require.True(t, ok)

			watchedAddrs = append(watchedAddrs, addrs...)
		}).Return(nil).Once()
	ev.sub.On("WatchAddrs", mock.Anything, mock.Anything).
		Return(nil).Once().NotBefore(firstWatch)
	ev.sub.On("WatchOutputs", mock.Anything, mock.Anything).
		Return(nil).Once().NotBefore(firstWatch)

	src.On("GetBestBlock").Return(&a2Hash, int32(2), nil).Once()
	src.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{a2Hash}, nil).Once()

	firstBlocks := src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Run(func(mock.Arguments) {
			payTo, paymentHash, watchErr = watchInFlightPaymentKVDB(
				t, ctx, s, mgr, dbConn, a2Block, 133,
			)
		}).Return([]*wire.MsgBlock{a2Block}, nil).Once()
	src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Return([]*wire.MsgBlock{a2Block}, nil).Once().
		NotBefore(firstBlocks)

	// Act: Drive the small-gap catch-up batch while watching a newly
	// derived address through the active subscription.
	finished, err := s.advanceChainSync(ctx)

	// Assert: The live subscription received the watch and remained
	// attached while the delta scan committed A2's payment and SyncedTo.
	require.NoError(t, err)
	require.False(t, finished)
	require.NoError(t, watchErr)
	assertCommittedA2Payment(t, ctx, s, a2Hash, paymentHash)
	require.Equal(t, []address.Address{payTo}, watchedAddrs)
	require.NotNil(t, s.sub.Load())
}

// TestSyncerScanBatchInFlightWatchScanErrorAndRetryKVDB verifies that a
// transient chain error during the in-flight delta scan aborts scanBatch
// without advancing SyncedTo, and that the subsequent retry loads the
// persisted address directly through loadFullScanState in a single block pass.
func TestSyncerScanBatchInFlightWatchScanErrorAndRetryKVDB(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a real KVDB syncer at height 1 (A1) with no live sub;
	// fail the delta GetBlocks call once, then serve A2 once on retry.
	ctx := t.Context()
	s, src, mgr, dbConn, a1, a2Block := setupCatchUpSyncerAtA1KVDB(t)
	a2Hash := a2Block.BlockHash()

	var (
		paymentHash chainhash.Hash
		watchErr    error
	)

	src.On("GetBestBlock").Return(&a2Hash, int32(2), nil).Twice()
	src.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{a2Hash}, nil).Twice()

	firstBlocks := src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Run(func(mock.Arguments) {
			_, paymentHash, watchErr = watchInFlightPaymentKVDB(
				t, ctx, s, mgr, dbConn, a2Block, 132,
			)
		}).Return([]*wire.MsgBlock{a2Block}, nil).Once()
	failedDelta := src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Return([]*wire.MsgBlock(nil), errChainMock).Once().
		NotBefore(firstBlocks)
	src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Return([]*wire.MsgBlock{a2Block}, nil).Once().
		NotBefore(failedDelta)

	// Act: Run advanceChainSync once to trigger the delta scan failure,
	// verify SyncedTo stayed at A1, then retry advanceChainSync so
	// loadFullScanState covers the persisted address directly.
	finished, err := s.advanceChainSync(ctx)
	require.ErrorIs(t, err, errChainMock)
	require.False(t, finished)
	require.NoError(t, watchErr)

	tipBeforeRetry, err := s.syncedTo(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, tipBeforeRetry.Height)
	require.Equal(t, a1.Hash, tipBeforeRetry.Hash)

	finished, err = s.advanceChainSync(ctx)

	// Assert: The retry succeeded with a single GetBlocks pass, advancing
	// SyncedTo to A2 and recording the payment from persisted state.
	require.NoError(t, err)
	require.False(t, finished)
	assertCommittedA2Payment(t, ctx, s, a2Hash, paymentHash)
}

// TestSyncerScanBatchInFlightWatchMergesSharedTx verifies that when a single
// transaction pays both an address from the initial batch snapshot and an
// address watched mid-batch, ApplyScanBatch receives one CreateTxParams entry
// combining both credit candidates.
func TestSyncerScanBatchInFlightWatchMergesSharedTx(t *testing.T) {
	t.Parallel()

	// Arrange: Build a zero-window syncer where initialAddr is loaded at
	// batch start, newAddr is watched during GetBlocks, and one tx in A2
	// pays both addresses.
	ctx := t.Context()
	src := &bwmock.Chain{}
	store := &walletmock.Store{}
	s := newTestSyncer(
		Config{
			Chain:          src,
			ChainParams:    &chainParams,
			SyncMethod:     SyncMethodFullBlocks,
			RecoveryWindow: 0,
		}, nil, nil, nil, store, 71,
	)

	t.Cleanup(func() {
		src.AssertExpectations(t)
		store.AssertExpectations(t)
	})

	initialAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x11}, 20), &chainParams,
	)
	require.NoError(t, err)
	initialScript, err := txscript.PayToAddrScript(initialAddr)
	require.NoError(t, err)

	newAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x22}, 20), &chainParams,
	)
	require.NoError(t, err)
	newScript, err := txscript.PayToAddrScript(newAddr)
	require.NoError(t, err)

	a1Hash := chainhash.Hash{0xa1}
	a2Block := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: a1Hash,
		Timestamp: time.Unix(2, 0).UTC(),
	})
	sharedTx := subscriptionTx(initialScript, 134)
	sharedTx.AddTxOut(&wire.TxOut{Value: 2000, PkScript: newScript})
	require.NoError(t, a2Block.AddTransaction(sharedTx))
	a2Hash := a2Block.BlockHash()

	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:      71,
		SkipBalance:   true,
		ChainSyncOnly: true,
	}).Return([]db.AccountInfo(nil), nil).Times(3)

	firstAddrs := store.On("IterAddresses", mock.Anything, mock.Anything).
		Return(addressIter(db.AddressInfo{ScriptPubKey: initialScript})).
		Once()
	store.On("IterAddresses", mock.Anything, mock.Anything).Return(
		addressIter(
			db.AddressInfo{ScriptPubKey: initialScript},
			db.AddressInfo{ScriptPubKey: newScript},
		),
	).Once().NotBefore(firstAddrs)
	store.On("ListOutputsToWatch", mock.Anything, uint32(71)).
		Return([]db.UtxoInfo(nil), nil).Once()

	var (
		watchErr       error
		capturedParams db.ScanBatchParams
	)

	src.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{a2Hash}, nil).Once()
	firstBlocks := src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Run(func(mock.Arguments) {
			watchErr = s.watchAddrs(ctx, []address.Address{newAddr})
		}).Return([]*wire.MsgBlock{a2Block}, nil).Once()
	src.On("GetBlocks", []chainhash.Hash{a2Hash}).
		Return([]*wire.MsgBlock{a2Block}, nil).Once().
		NotBefore(firstBlocks)
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			params, ok := args.Get(1).(db.ScanBatchParams)
			require.True(t, ok)

			capturedParams = params
		}).Return(nil).Once()

	// Act: Run scanBatch across block 2 while newAddr is watched mid-batch.
	err = s.scanBatch(ctx, waddrmgr.BlockStamp{Height: 1, Hash: a1Hash}, 2)

	// Assert: ApplyScanBatch received one CreateTxParams entry for sharedTx
	// carrying both initialAddr (output 0) and newAddr (output 1).
	require.NoError(t, err)
	require.NoError(t, watchErr)
	require.Len(t, capturedParams.Transactions, 1)

	tx0 := capturedParams.Transactions[0]
	require.Equal(t, sharedTx.TxHash(), tx0.Tx.TxHash())
	require.Equal(
		t, map[uint32][]address.Address{
			0: {initialAddr},
			1: {newAddr},
		}, tx0.CreditCandidates,
	)
}

// TestFilterUnscannedWatchAddrs verifies that filterUnscannedWatchAddrs skips
// persisted non-lookahead entries unconditionally, retains unknown addresses
// unconditionally, and retains lookahead entries only when a block in the
// batch expanded address horizons mid-batch.
func TestFilterUnscannedWatchAddrs(t *testing.T) {
	t.Parallel()

	// Arrange: Build three distinct addresses covering persisted, initial
	// lookahead, and unseen persisted states in scanState.addrFilters.
	persistedAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x31}, 20), &chainParams,
	)
	require.NoError(t, err)

	lookaheadAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x32}, 20), &chainParams,
	)
	require.NoError(t, err)

	unknownAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x33}, 20), &chainParams,
	)
	require.NoError(t, err)

	// Seed the persisted address through Initialize and install the
	// lookahead entry as it would appear after derivation.
	scanState := NewRecoveryState(1, &chainParams, nil)
	require.NoError(t, scanState.Initialize(
		nil, []address.Address{persistedAddr}, nil,
	))

	lookaheadScript, err := txscript.PayToAddrScript(lookaheadAddr)
	require.NoError(t, err)

	scanState.addrFilters[string(lookaheadScript)] = AddrEntry{
		Address:     lookaheadAddr,
		IsLookahead: true,
	}
	addrs := []address.Address{persistedAddr, lookaheadAddr, unknownAddr}

	tests := []struct {
		name    string
		results []scanResult
		want    []address.Address
	}{
		{
			name: "unexpanded batch skips persisted and lookahead",
			results: []scanResult{
				{
					BlockProcessResult: &BlockProcessResult{
						Expanded: false,
					},
				},
			},
			want: []address.Address{unknownAddr},
		},
		{
			name: "expanded batch retains lookahead and skips persisted",
			results: []scanResult{
				{
					BlockProcessResult: &BlockProcessResult{
						Expanded: false,
					},
				},
				{
					BlockProcessResult: &BlockProcessResult{
						Expanded: true,
					},
				},
			},
			want: []address.Address{lookaheadAddr, unknownAddr},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Filter persisted scan addresses against
			// scanState and the batch expansion flags.
			got := filterUnscannedWatchAddrs(
				scanState, tc.results, addrs,
			)

			// Assert: Only addresses not guaranteed to have
			// covered the full batch are returned for delta scan.
			require.Equal(t, tc.want, got)
		})
	}
}

// assertSyncReadySignal verifies whether readyCh currently has a buffered
// notification, draining it when present.
func assertSyncReadySignal(t *testing.T, readyCh <-chan struct{},
	wantSignal bool, msg string) {

	t.Helper()

	select {
	case <-readyCh:
		require.True(t, wantSignal, msg)
	default:
		require.False(t, wantSignal, msg)
	}
}

// TestSyncerReadyNotify verifies that setState emits non-blocking coalesced
// readiness signals only for live-ready state transitions and re-arms once the
// buffered notification is drained.
func TestSyncerReadyNotify(t *testing.T) {
	t.Parallel()

	// Arrange: Construct a real syncer and obtain its 1-buffered readiness
	// notification channel.
	store := &walletmock.Store{}
	t.Cleanup(func() {
		store.AssertExpectations(t)
	})

	s := newTestSyncer(Config{}, nil, nil, nil, store, 1)
	readyCh := s.syncReadyChan()
	require.NotNil(t, readyCh)
	assertSyncReadySignal(
		t, readyCh, false, "unexpected initial readiness signal",
	)

	// Act: Store a non-live-ready syncing state.
	s.setState(syncStateSyncing)

	// Assert: Syncing transitions must not emit readiness signals.
	assertSyncReadySignal(
		t, readyCh, false, "unexpected signal on syncStateSyncing",
	)

	// Act: Transition to syncStateSynced twice without draining between
	// stores to confirm non-blocking coalescing.
	s.setState(syncStateSynced)
	s.setState(syncStateSynced)

	// Assert: Exactly one coalesced readiness notification is buffered.
	assertSyncReadySignal(
		t, readyCh, true, "expected readiness signal on syncStateSynced",
	)
	assertSyncReadySignal(
		t, readyCh, false, "expected coalesced single notification",
	)

	// Act: Store syncStateSynced again after draining the channel.
	s.setState(syncStateSynced)

	// Assert: Re-storing syncStateSynced emits a fresh readiness signal.
	assertSyncReadySignal(
		t, readyCh, true, "expected readiness signal after drain",
	)

	// Act: Transition to syncStateRescanning, which is also live-ready.
	s.setState(syncStateRescanning)

	// Assert: Rescanning notifies readiness and leaves the channel empty
	// once drained.
	assertSyncReadySignal(
		t, readyCh, true,
		"expected readiness signal on syncStateRescanning",
	)
	assertSyncReadySignal(
		t, readyCh, false, "expected empty channel after draining",
	)
}

// newUnscriptedScanBatch builds synthetic blocks whose filters commit only to
// an unrelated output script while their inputs spend prevOuts.
func newUnscriptedScanBatch(t *testing.T, prevOuts []wire.OutPoint) (
	[]*wire.MsgBlock, []chainhash.Hash, []*gcs.Filter,
	[]*wire.BlockHeader) {

	t.Helper()

	other := []byte{txscript.OP_TRUE}
	blocks := make([]*wire.MsgBlock, len(prevOuts))
	hashes := make([]chainhash.Hash, len(prevOuts))
	filters := make([]*gcs.Filter, len(prevOuts))
	headers := make([]*wire.BlockHeader, len(prevOuts))

	for i, prevOut := range prevOuts {
		tx := wire.NewMsgTx(wire.TxVersion)
		tx.AddTxIn(wire.NewTxIn(&prevOut, nil, nil))
		tx.AddTxOut(wire.NewTxOut(1_000, other))

		blocks[i] = wire.NewMsgBlock(&wire.BlockHeader{
			Timestamp: time.Unix(int64(i+1), 0),
		})
		require.NoError(t, blocks[i].AddTransaction(tx))

		hashes[i] = blocks[i].BlockHash()
		headers[i] = &blocks[i].Header

		filter, err := builder.BuildBasicFilter(
			blocks[i], [][]byte{other},
		)
		require.NoError(t, err)

		filters[i] = filter
	}

	return blocks, hashes, filters, headers
}

// TestCFilterScanReadsBlocksUntilAllUnscriptedSpent checks that compact-filter
// scanning falls back to per-block reads while any watched outpoint lacks a
// script, stays in fallback after only the first of two scriptless outpoints
// is spent, and returns to filter skipping once the final scriptless outpoint
// is spent.
func TestCFilterScanReadsBlocksUntilAllUnscriptedSpent(t *testing.T) {
	t.Parallel()

	// Arrange: Initialize a scan state watching two scriptless outpoints
	// and construct four unmatched blocks where block 0 spends the first
	// outpoint, block 1 is unrelated, block 2 spends the second outpoint,
	// and block 3 is unrelated.
	backend := &bwmock.Chain{}
	t.Cleanup(func() {
		backend.AssertExpectations(t)
	})

	s := newTestSyncer(
		Config{Chain: backend}, nil, nil, &mockTxPublisher{}, nil, 0,
	)

	unscriptedA := wire.OutPoint{Hash: chainhash.Hash{0xf1}}
	unscriptedB := wire.OutPoint{Hash: chainhash.Hash{0xf2}}
	scanState := NewRecoveryState(1, &chainParams, nil)
	require.NoError(t, scanState.Initialize(
		nil, nil, []wtxmgr.Credit{
			{
				OutPoint: unscriptedA,
			},
			{
				OutPoint: unscriptedB,
			},
		},
	))

	prevOuts := []wire.OutPoint{
		unscriptedA,
		{
			Hash: chainhash.Hash{0x02},
		},
		unscriptedB,
		{
			Hash: chainhash.Hash{0x04},
		},
	}
	blocks, hashes, filters, headers := newUnscriptedScanBatch(t, prevOuts)

	backend.On("GetCFilters", hashes, wire.GCSFilterRegular).
		Return(filters, nil).Once()
	backend.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	// Expect per-block fallback reads only for blocks 0, 1, and 2; block 3
	// must be skipped once unscriptedB is spent in block 2.
	for i := range 3 {
		backend.On("GetBlocks", []chainhash.Hash{hashes[i]}).
			Return([]*wire.MsgBlock{blocks[i]}, nil).Once()
	}

	// Act: Run the compact-filter scan over the four-block batch.
	results, err := s.scanBatchWithCFilters(
		t.Context(), scanState, 1, hashes,
	)

	// Assert: Blocks 0 and 2 recorded the respective spends, block 1 was
	// still scanned while unscriptedB remained watched, block 3 was
	// skipped, and watchesUnscripted is cleared.
	require.NoError(t, err)
	require.Len(t, results, 4)
	require.Len(t, results[0].RelevantTxs, 1)
	require.Empty(t, results[1].RelevantTxs)
	require.Len(t, results[2].RelevantTxs, 1)
	require.Empty(t, results[3].RelevantTxs)
	require.False(t, scanState.watchesUnscripted())
}

// TestCFilterScanUnscriptedContextCancelled checks that compact-filter fallback
// stops before fetching the next unmatched block when the caller cancels the
// context during a per-block read.
func TestCFilterScanUnscriptedContextCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Build two unmatched blocks while watching one scriptless
	// outpoint, and cancel the scan context during the first fallback
	// GetBlocks call so the second block is never requested.
	backend := &bwmock.Chain{}
	t.Cleanup(func() {
		backend.AssertExpectations(t)
	})

	s := newTestSyncer(
		Config{Chain: backend}, nil, nil, &mockTxPublisher{}, nil, 0,
	)

	unscripted := wire.OutPoint{Hash: chainhash.Hash{0xf3}}
	scanState := NewRecoveryState(1, &chainParams, nil)
	require.NoError(t, scanState.Initialize(
		nil, nil, []wtxmgr.Credit{
			{
				OutPoint: unscripted,
			},
		},
	))

	prevOuts := []wire.OutPoint{
		{
			Hash: chainhash.Hash{0x01},
		},
		{
			Hash: chainhash.Hash{0x02},
		},
	}
	blocks, hashes, filters, headers := newUnscriptedScanBatch(t, prevOuts)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	backend.On("GetCFilters", hashes, wire.GCSFilterRegular).
		Return(filters, nil).Once()
	backend.On("GetBlockHeaders", hashes).Return(headers, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{hashes[0]}).
		Run(func(mock.Arguments) {
			cancel()
		}).
		Return([]*wire.MsgBlock{blocks[0]}, nil).Once()

	// Act: Run the compact-filter scan with the cancellable context.
	results, err := s.scanBatchWithCFilters(ctx, scanState, 1, hashes)

	// Assert: The scan exits with context.Canceled without requesting the
	// second block.
	require.Nil(t, results)
	require.ErrorIs(t, err, context.Canceled)
}

// foreignTaprootCatchUpFixture holds a real SQLite wallet synced to height 1,
// an unmined payment spending a foreign P2TR coin, and three catch-up blocks.
type foreignTaprootCatchUpFixture struct {
	w           *Wallet
	syncer      *syncer
	backend     *bwmock.Chain
	hash1       chainhash.Hash
	hashes      []chainhash.Hash
	blocks      []*wire.MsgBlock
	payment     *wire.MsgTx
	replacement *wire.MsgTx
}

// newForeignTaprootCatchUpFixture creates a SQLite wallet synced to height 1
// with an unmined payment spending a foreign P2TR coin and three blocks (2-4,
// competitor in block 3). If key is non-nil it signs; else it uses witness.
func newForeignTaprootCatchUpFixture(t *testing.T, pkScript []byte,
	key *btcec.PrivateKey,
	witness wire.TxWitness) *foreignTaprootCatchUpFixture {

	t.Helper()

	w := createSQLiteWallet(t, createTestChain(t))
	backend := &bwmock.Chain{}
	t.Cleanup(func() { backend.AssertExpectations(t) })

	cfg := w.cfg
	cfg.Chain, cfg.RecoveryWindow = backend, 1
	cfg.SyncMethod = SyncMethodCFilters
	s := newTestSyncer(cfg, nil, nil, w, w.store, w.id)

	sel := NewAccountSelectorByName(
		waddrmgr.KeyScopeBIP0084, waddrmgr.DefaultAccountName,
	)
	walletAddr, err := w.NewAddress(t.Context(), sel, false)
	require.NoError(t, err)

	walletScript, err := txscript.PayToAddrScript(walletAddr.Addr)
	require.NoError(t, err)

	h1Time := time.Unix(1, 0)
	hash1 := chainhash.Hash{0x01}
	batch := db.ScanBatchParams{
		WalletID:     w.id,
		SyncedBlocks: []db.Block{{Height: 1, Hash: hash1, Timestamp: h1Time}},
	}
	require.NoError(t, s.store.ApplyScanBatch(t.Context(), batch))

	coin := wire.OutPoint{Hash: chainhash.Hash{0xf0}}
	other := []byte{txscript.OP_TRUE}
	payment := wire.NewMsgTx(wire.TxVersion)
	payment.AddTxIn(wire.NewTxIn(&coin, nil, nil))
	payment.AddTxOut(wire.NewTxOut(50_000, walletScript))

	replacement := wire.NewMsgTx(wire.TxVersion)
	replacement.AddTxIn(wire.NewTxIn(&coin, nil, nil))
	replacement.AddTxOut(wire.NewTxOut(49_000, other))

	// Sign/attach witnesses and validate both spends against the P2TR prevout.
	prevOut := txscript.NewCannedPrevOutputFetcher(pkScript, 51_000)
	for _, tx := range []*wire.MsgTx{payment, replacement} {
		sigHashes := txscript.NewTxSigHashes(tx, prevOut)
		tx.TxIn[0].Witness = witness

		if key != nil {
			tx.TxIn[0].Witness, err = txscript.TaprootWitnessSignature(
				tx, sigHashes, 0, 51_000, pkScript,
				txscript.SigHashDefault, key,
			)
			require.NoError(t, err)
		}

		vm, err := txscript.NewEngine(
			pkScript, tx, 0, txscript.StandardVerifyFlags, nil,
			sigHashes, 51_000, prevOut,
		)
		require.NoError(t, err)
		require.NoError(t, vm.Execute())
	}

	createParams := db.CreateTxParams{
		WalletID: w.id, Tx: payment, Received: h1Time,
		Status:  db.TxStatusPublished,
		Credits: map[uint32]address.Address{0: nil},
	}
	require.NoError(t, w.store.CreateTx(t.Context(), createParams))

	txs := []*wire.MsgTx{
		subscriptionTx(other, 0xa2), replacement, subscriptionTx(other, 0xa4),
	}
	// Replacement pays other so block 3's filter matches only on pkScript.
	filterScripts := [][][]byte{{other}, {pkScript}, {other}}
	blocks, hashes := make([]*wire.MsgBlock, 3), make([]chainhash.Hash, 3)
	filters, headers := make([]*gcs.Filter, 3), make([]*wire.BlockHeader, 3)

	prev := hash1
	for i, tx := range txs {
		ts := time.Unix(int64(i+2), 0)
		blocks[i], hashes[i] = newOwnedBlock(t, prev, ts, tx)
		headers[i] = &blocks[i].Header
		filters[i], err = builder.BuildBasicFilter(blocks[i], filterScripts[i])
		require.NoError(t, err)

		prev = hashes[i]
	}

	backend.On("GetBlockHashes", int64(2), int64(4)).Return(hashes, nil).Once()
	backend.On("GetCFilters", hashes, wire.GCSFilterRegular).
		Return(filters, nil).Once()
	backend.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	return &foreignTaprootCatchUpFixture{
		w: w, syncer: s, backend: backend, hash1: hash1, hashes: hashes,
		blocks: blocks, payment: payment, replacement: replacement,
	}
}

// TestCFilterCatchUpForeignTaprootKeyPath verifies that compact-filter catch-up
// falls back to per-block reads for a scriptless foreign taproot key-path
// input, replaces the payment at block 3, and skips block 4 once spent.
func TestCFilterCatchUpForeignTaprootKeyPath(t *testing.T) {
	t.Parallel()

	// Arrange: Derive a key-path P2TR coin and expect sequential GetBlocks
	// calls only for blocks 2 and 3 (block 4 is skipped after the spend).
	payerKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x31}, 32))
	keyNoScript := txscript.ComputeTaprootKeyNoScript(payerKey.PubKey())
	keyPathScript, err := txscript.PayToTaprootScript(keyNoScript)
	require.NoError(t, err)

	fx := newForeignTaprootCatchUpFixture(t, keyPathScript, payerKey, nil)
	fx.backend.On("GetBlocks", []chainhash.Hash{fx.hashes[0]}).
		Return([]*wire.MsgBlock{fx.blocks[0]}, nil).Once()
	fx.backend.On("GetBlocks", []chainhash.Hash{fx.hashes[1]}).
		Return([]*wire.MsgBlock{fx.blocks[1]}, nil).Once()

	// Act: Catch up across blocks 2, 3, and 4 using compact filters.
	stamp := waddrmgr.BlockStamp{Height: 1, Hash: fx.hash1}
	err = fx.syncer.scanBatch(t.Context(), stamp, 4)

	// Assert: Block 3 confirms replacement, payment is Replaced, and block 4
	// was never fetched.
	require.NoError(t, err)

	query := db.GetTxDetailQuery{WalletID: fx.w.id}
	query.Txid = fx.replacement.TxHash()
	gotReplace, err := fx.w.store.GetTxDetail(t.Context(), query)
	require.NoError(t, err)
	require.NotNil(t, gotReplace.Block)
	require.Equal(t, uint32(3), gotReplace.Block.Height)

	query.Txid = fx.payment.TxHash()
	gotPayment, err := fx.w.store.GetTxDetail(t.Context(), query)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, gotPayment.Status)
}

// TestCFilterCatchUpForeignTaprootScriptPath verifies that compact-filter
// catch-up derives the P2TR script for a foreign script-path spend, fetches
// only block 3 via filter matching, and marks the unmined payment replaced.
func TestCFilterCatchUpForeignTaprootScriptPath(t *testing.T) {
	t.Parallel()

	// Arrange: Derive a script-path P2TR coin and expect GetBlocks ONLY for
	// block 3 via BIP 158 filter matching.
	payerKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x31}, 32))
	leaf := []byte{txscript.OP_TRUE}
	tree := txscript.AssembleTaprootScriptTree(txscript.NewBaseTapLeaf(leaf))
	rootHash := tree.RootNode.TapHash()
	outKey := txscript.ComputeTaprootOutputKey(payerKey.PubKey(), rootHash[:])
	scriptPathScript, err := txscript.PayToTaprootScript(outKey)
	require.NoError(t, err)

	block := tree.LeafMerkleProofs[0].ToControlBlock(payerKey.PubKey())
	controlBlock, err := block.ToBytes()
	require.NoError(t, err)

	witness := wire.TxWitness{leaf, controlBlock}
	fx := newForeignTaprootCatchUpFixture(t, scriptPathScript, nil, witness)
	fx.backend.On("GetBlocks", []chainhash.Hash{fx.hashes[1]}).
		Return([]*wire.MsgBlock{fx.blocks[1]}, nil).Once()

	// Act: Catch up across blocks 2, 3, and 4 using compact filters.
	stamp := waddrmgr.BlockStamp{Height: 1, Hash: fx.hash1}
	err = fx.syncer.scanBatch(t.Context(), stamp, 4)

	// Assert: Block 3 confirms replacement, payment is Replaced, and blocks
	// 2 and 4 were skipped.
	require.NoError(t, err)

	query := db.GetTxDetailQuery{WalletID: fx.w.id}
	query.Txid = fx.replacement.TxHash()
	gotReplace, err := fx.w.store.GetTxDetail(t.Context(), query)
	require.NoError(t, err)
	require.NotNil(t, gotReplace.Block)
	require.Equal(t, uint32(3), gotReplace.Block.Height)

	query.Txid = fx.payment.TxHash()
	gotPayment, err := fx.w.store.GetTxDetail(t.Context(), query)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, gotPayment.Status)
}
