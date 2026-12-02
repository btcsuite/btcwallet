package wallet

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	walletmock "github.com/btcsuite/btcwallet/wallet/internal/bwtest/mock"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	testRescanWalletID    uint32 = 7
	testRescanAccountName        = "funding"
	testRescanAmountOne   int64  = 1000
	testRescanAmountTwo   int64  = 2000
	testRescanTipTwo      int32  = 2
	testRescanTipThree    int32  = 3
	testRescanTipTen      int32  = 10
)

// expectEmptyAccountRescanState configures mock store expectations for an
// empty imported-bucket account rescan state load repeated count times.
func expectEmptyAccountRescanState(store *walletmock.Store, count int) {
	expectAccountRescanStatePage(
		store, count, page.Result[db.AddressInfo, uint32]{},
	)
}

// expectSyncedBlockLookup registers a single-height ListSyncedBlocks mock
// expectation returning block repeated times.
func expectSyncedBlockLookup(store *walletmock.Store, block *db.Block,
	times int) {

	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    testRescanWalletID,
		StartHeight: block.Height,
		EndHeight:   block.Height,
	}).Return([]db.Block{*block}, nil).Times(times)
}

// expectAccountRescanStatePage configures mock store expectations for count
// imported-bucket account rescan state loads returning addressPage.
func expectAccountRescanStatePage(store *walletmock.Store, count int,
	addressPage page.Result[db.AddressInfo, uint32]) {

	store.On("ListAccounts", mock.Anything, mock.Anything).
		Return([]db.AccountInfo(nil), nil).Times(count * 2)

	for range count {
		expectImportedScanAddressPage(
			store, testRescanWalletID, addressPage,
		)
	}

	store.On("ListOutputsToWatch", mock.Anything, testRescanWalletID).
		Return([]db.UtxoInfo(nil), nil).Times(count)
}

// newAccountRescanImportedReq returns a valid targeted scan request starting
// at height 1 scoped to the BIP84 imported-address bucket so unit fixtures
// match Wallet.Rescan admission.
func newAccountRescanImportedReq() *scanReq {
	return &scanReq{
		typ:        scanTypeTargeted,
		startBlock: waddrmgr.BlockStamp{Height: 1},
		targets: []waddrmgr.AccountScope{{
			Scope:   waddrmgr.KeyScopeBIP0084,
			Account: waddrmgr.ImportedAddrAccount,
		}},
	}
}

// deriveFundingScript derives the external script at child index for the
// funding account in a real SQLite wallet fixture.
func deriveFundingScript(t *testing.T, s *syncer, walletID uint32,
	index uint32) ([]byte, waddrmgr.AccountScope) {

	t.Helper()

	state, err := s.loadFullScanState(t.Context())
	require.NoError(t, err)

	name := testRescanAccountName
	info, err := s.store.GetAccount(t.Context(), db.GetAccountQuery{
		WalletID:    walletID,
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

	addr, _, err := deriver.DeriveAddr(0, waddrmgr.ExternalBranch, index)
	require.NoError(t, err)

	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	require.NotNil(t, info.AccountNumber)
	target := waddrmgr.AccountScope{
		Scope:   waddrmgr.KeyScopeBIP0084,
		Account: *info.AccountNumber,
	}

	return script, target
}

// newTestPaymentTx constructs a deterministic payment tx to pkScript.
func newTestPaymentTx(prevByte byte, value int64,
	pkScript []byte) *wire.MsgTx {

	tx := wire.NewMsgTx(wire.TxVersion)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Hash: chainhash.Hash{prevByte},
	}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(value, pkScript))

	return tx
}

// newAccountRescanMockSyncer builds a mock-backed synced syncer with an
// attached subscription for account-rescan unit tests.
func newAccountRescanMockSyncer(t *testing.T, method SyncMethod) (*syncer,
	*walletmock.Store, *bwmock.Chain, mockEventSub) {

	t.Helper()

	store := &walletmock.Store{}
	backend := &bwmock.Chain{}
	s := newTestSyncer(Config{
		Chain:       backend,
		ChainParams: &chainParams,
		SyncMethod:  method,
	}, nil, nil, &mockTxPublisher{}, store, testRescanWalletID)
	s.state.Store(uint32(syncStateSynced))

	ev := attachTestSubscription(t, s, backend)

	return s, store, backend, ev
}

// newBlockConnectEvent builds a live EventBlockConnected at height with hash,
// parent hash, and timestamp.
func newBlockConnectEvent(hash, prevBlock chainhash.Hash, height int32,
	ts time.Time) chain.Event {

	return chain.Event{
		Type: chain.EventBlockConnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Hash: hash, Height: height},
			Time:  ts,
		},
		PrevBlock: prevBlock,
	}
}

// expectSyncerRunAtTip sets up mock store and chain expectations for a syncer
// startup on testRescanWalletID that finds no rollback at tip and opens ev
// with an empty watch set.
func expectSyncerRunAtTip(store *walletmock.Store, mockChain *bwmock.Chain,
	ev mockEventSub, tip *db.Block) {

	start := uint32(0)
	if tip.Height >= 10 {
		start = tip.Height - 9
	}

	localBlocks := make([]db.Block, 0, tip.Height-start+1)
	remoteHashes := make([]chainhash.Hash, 0, tip.Height-start+1)

	for h := start; h <= tip.Height; h++ {
		hash := chainhash.Hash{byte(h)}
		if h == tip.Height {
			hash = tip.Hash
		}

		localBlocks = append(localBlocks, db.Block{
			Hash: hash, Height: h,
		})
		remoteHashes = append(remoteHashes, hash)
	}

	mockChain.On("IsCurrent").Return(true).Once()
	store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: tip}, nil,
	).Times(4)
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    testRescanWalletID,
		StartHeight: start,
		EndHeight:   tip.Height,
	}).Return(localBlocks, nil).Once()
	mockChain.On("GetBestBlock").
		Return(&tip.Hash, int32(tip.Height), nil).Times(3)
	mockChain.On(
		"GetBlockHashes", int64(start), int64(tip.Height),
	).Return(remoteHashes, nil).Once()
	mockChain.On("SubscribeChainEvents", mock.Anything).
		Return(ev.sub).Once()
	store.On("LoadWatchSet", mock.Anything, testRescanWalletID).
		Return(db.WatchSet{}, nil).Once()
	mockChain.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Once()
	mockChain.On("NotifyBlocks").Return(nil).Once()
}

// sqliteAccountRescanFixture holds a real SQLite wallet fixture synced to
// block 1 with RecoveryWindow=1 and its derived funding-account scripts.
type sqliteAccountRescanFixture struct {
	// wallet is the real SQLite-backed wallet.
	wallet *Wallet

	// syncer is the test syncer wired to wallet's real SQLite store.
	syncer *syncer

	// backend is the mock chain client backing syncer.
	backend *bwmock.Chain

	// target is the funding account scope targeted by rescans.
	target waddrmgr.AccountScope

	// script1 is the external funding script at child index 1.
	script1 []byte

	// block1 is the initial synced block at height 1 containing tx0.
	block1 *wire.MsgBlock

	// hash1 is block1's block hash.
	hash1 chainhash.Hash

	// tx0 is the payment tx to script0 mined in block1.
	tx0 *wire.MsgTx
}

// newSQLiteAccountRescanFixture creates a real SQLite wallet synced to height
// 1 with RecoveryWindow=1 so index 1 sits outside the initial lookahead
// horizon.
func newSQLiteAccountRescanFixture(t *testing.T) *sqliteAccountRescanFixture {
	t.Helper()

	client := createTestChain(t)
	w := createSQLiteWallet(t, client)

	backend := &bwmock.Chain{}
	cfg := w.cfg
	cfg.Chain = backend
	cfg.RecoveryWindow = 1
	cfg.SyncMethod = SyncMethodFullBlocks

	s := newTestSyncer(cfg, nil, nil, w, w.store, w.id)

	script0, target := deriveFundingScript(t, s, w.id, 0)
	script1, _ := deriveFundingScript(t, s, w.id, 1)

	tx0 := newTestPaymentTx(0x11, testRescanAmountOne, script0)
	block1 := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: time.Unix(1, 0).UTC(),
	})
	require.NoError(t, block1.AddTransaction(tx0))

	hash1 := block1.BlockHash()
	require.NoError(t, s.store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: w.id,
		SyncedBlocks: []db.Block{{
			Height:    1,
			Hash:      hash1,
			Timestamp: block1.Header.Timestamp,
		}},
	}))

	return &sqliteAccountRescanFixture{
		wallet:  w,
		syncer:  s,
		backend: backend,
		target:  target,
		script1: script1,
		block1:  block1,
		hash1:   hash1,
		tx0:     tx0,
	}
}

// TestAccountRescanDoesNotBlockLiveEvents verifies through consecutive
// runSyncStep turns that live block connects, concurrent burst catch-up via
// advanceChainSync/scanBatch, and mempool txns proceed while a historical
// account-rescan RPC is held, that ensureSyncedAtTip preserves
// syncStateRescanning throughout, and that the rescan finishes cleanly once
// released.
func TestAccountRescanDoesNotBlockLiveEvents(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a synced syncer at height 1 with one persisted
	// imported address shared across live watches and recovery scans so
	// both paths scan watched blocks while height 1's historical GetBlocks
	// RPC blocks until released.
	s, store, backend, ev := newAccountRescanMockSyncer(
		t, SyncMethodFullBlocks,
	)

	watchedAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x42}, 20), &chainParams,
	)
	require.NoError(t, err)

	watchedScript, err := txscript.PayToAddrScript(watchedAddr)
	require.NoError(t, err)

	watchedPage := page.Result[db.AddressInfo, uint32]{
		Items: []db.AddressInfo{{
			ID:           1,
			KeyScope:     db.KeyScope(waddrmgr.KeyScopeBIP0084),
			IsImported:   true,
			ScriptPubKey: watchedScript,
		}},
	}
	expectAccountRescanStatePage(store, 3, watchedPage)

	store.On("LoadWatchSet", mock.Anything, testRescanWalletID).
		Return(db.WatchSet{
			AddressScripts: [][]byte{watchedScript},
		}, nil).Once()
	backend.On(
		"WatchAddrsFromTip", mock.Anything,
		[]address.Address{watchedAddr},
	).Return(nil).Once()
	require.NoError(t, s.refreshLiveWatches(t.Context(), ev.sub))

	blockOne := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: time.Unix(1, 0),
	})
	hashOneVal := blockOne.BlockHash()
	blockTwo := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: hashOneVal, Timestamp: time.Unix(2, 0),
	})
	hashTwoVal := blockTwo.BlockHash()
	blockThree := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: hashTwoVal, Timestamp: time.Unix(3, 0),
	})
	hashThreeVal := blockThree.BlockHash()

	tipOne := &db.Block{Hash: hashOneVal, Height: 1}
	tipTwo := &db.Block{Hash: hashTwoVal, Height: 2}
	tipThree := &db.Block{Hash: hashThreeVal, Height: 3}

	var (
		fetchHeld  = make(chan struct{})
		releaseCh  = make(chan struct{})
		releaseRun sync.Once
	)

	release := func() {
		releaseRun.Do(func() { close(releaseCh) })
	}

	hashOne := []chainhash.Hash{tipOne.Hash}
	hashThree := []chainhash.Hash{tipThree.Hash}
	tailHashes := []chainhash.Hash{tipTwo.Hash, tipThree.Hash}

	// Hold the initial historical rescan fetch at height 1.
	backend.On("GetBlockHashes", int64(1), int64(1)).
		Return(hashOne, nil).Once()
	backend.On("GetBlocks", hashOne).Run(func(mock.Arguments) {
		close(fetchHeld)
		<-releaseCh
	}).Return([]*wire.MsgBlock{blockOne}, nil).Once()
	backend.On("GetBlockHash", int64(1)).
		Return(&tipOne.Hash, nil).Once()

	// Serve concurrent burst catch-up (height 3) via scanBatch while height
	// 1 is still held.
	backend.On("GetBlockHashes", int64(3), int64(3)).
		Return(hashThree, nil).Once()
	backend.On("GetBlocks", hashThree).
		Return([]*wire.MsgBlock{blockThree}, nil).Once()

	// Serve the post-completion tail scan covering heights 2..3.
	backend.On("GetBlockHashes", int64(2), int64(3)).
		Return(tailHashes, nil).Once()
	backend.On("GetBlocks", tailHashes).
		Return([]*wire.MsgBlock{blockTwo, blockThree}, nil).Once()
	backend.On("GetBlockHash", int64(3)).
		Return(&tipThree.Hash, nil).Once()

	mempoolTx := newTestPaymentTx(0x55, testRescanAmountOne, watchedScript)
	txRec, err := wtxmgr.NewTxRecordFromMsgTx(mempoolTx, time.Unix(4, 0))
	require.NoError(t, err)

	// Step 1 (start rescan) polls tip 1 once upon entering live mode;
	// contiguous live block 2, mempool txns, and rescan completion stay in
	// live mode without polling GetBestBlock or ListTxns. The two explicit
	// advanceChainSync calls (height 3 catch-up and ensureSyncedAtTip) see
	// tip 3.
	backend.On("GetBestBlock").
		Return(&tipOne.Hash, int32(tipOne.Height), nil).Once()
	backend.On("GetBestBlock").
		Return(&tipThree.Hash, int32(tipThree.Height), nil).Twice()

	// Track SyncedTo dynamically so GetWallet advances only when the live
	// block-2 write and catch-up block-3 write persist their checkpoints.
	currentWallet := &db.WalletInfo{SyncedTo: tipOne}
	store.On("GetWallet", mock.Anything, "").
		Return(currentWallet, nil).Times(9)
	expectSyncedBlockLookup(store, tipOne, 2)
	store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
		WalletID: testRescanWalletID, UnminedOnly: true,
	}).Return(nil, nil).Once()

	matchLiveBlockTwo := mock.MatchedBy(func(params db.TxBatchParams) bool {
		return params.SyncedTo != nil &&
			params.SyncedTo.Height == uint32(testRescanTipTwo) &&
			params.SyncedTo.Hash == tipTwo.Hash
	})
	store.On("ApplyTxBatch", mock.Anything, matchLiveBlockTwo).
		Run(func(mock.Arguments) {
			currentWallet.SyncedTo = tipTwo
		}).Return(nil).Once()

	matchCatchUpThree := mock.MatchedBy(
		func(params db.ScanBatchParams) bool {
			return len(params.SyncedBlocks) == 1 &&
				params.SyncedBlocks[0].Height ==
					uint32(testRescanTipThree) &&
				params.SyncedBlocks[0].Hash == tipThree.Hash
		},
	)
	store.On("ApplyScanBatch", mock.Anything, matchCatchUpThree).
		Run(func(mock.Arguments) {
			currentWallet.SyncedTo = tipThree
		}).Return(nil).Once()

	matchMempoolTx := mock.MatchedBy(func(params db.TxBatchParams) bool {
		if params.SyncedTo != nil || len(params.Transactions) != 1 {
			return false
		}

		tx := params.Transactions[0]
		candidates := tx.CreditCandidates[0]

		return tx.Tx.TxHash() == mempoolTx.TxHash() &&
			len(candidates) == 1 &&
			candidates[0].EncodeAddress() ==
				watchedAddr.EncodeAddress()
	})
	store.On("ApplyTxBatch", mock.Anything, matchMempoolTx).
		Return(nil).Once()

	matchRescanBatch := mock.MatchedBy(
		func(params db.ScanBatchParams) bool {
			return len(params.SyncedBlocks) == 0
		},
	)
	store.On("ApplyScanBatch", mock.Anything, matchRescanBatch).
		Return(nil).Twice()

	t.Cleanup(func() {
		release()
		s.stopAccountRescan()
		ev.sub.AssertExpectations(t)
		store.AssertExpectations(t)
		backend.AssertExpectations(t)
	})

	// Act: Queue the account rescan and run one sync step to launch the
	// worker, then wait until its historical GetBlocks RPC is held.
	require.NoError(
		t, s.requestScan(t.Context(), newAccountRescanImportedReq()),
	)
	require.NoError(t, s.runSyncStep(t.Context()))
	<-fetchHeld

	// Deliver contiguous live block 2 while in live mode.
	ev.blockEvents <- newBlockConnectEvent(
		tipTwo.Hash, tipOne.Hash, testRescanTipTwo, time.Unix(2, 0),
	)

	require.NoError(t, s.runSyncStep(t.Context()))
	require.True(t, s.inLiveMode)

	// Catch up height 3 via advanceChainSync -> scanBatch while height 1's
	// historical RPC is still held, then verify ensureSyncedAtTip at tip 3.
	caughtUp, err := s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.False(t, caughtUp)

	caughtUp, err = s.advanceChainSync(t.Context())

	// Assert: Catch-up advanced SyncedTo to height 3 while the historical
	// rescan worker stayed active, and ensureSyncedAtTip preserved
	// syncStateRescanning.
	require.NoError(t, err)
	require.True(t, caughtUp)
	require.Equal(
		t, uint32(testRescanTipThree), currentWallet.SyncedTo.Height,
	)
	require.Equal(t, syncStateRescanning, s.syncState())
	require.NotNil(t, s.activeAccountRescan)

	// Act: Deliver a mempool tx while the historical RPC is still held,
	// then release the historical RPC and drive the remaining runSyncStep
	// turns through tail-scan completion without leaving live mode.
	ev.mempoolTxns <- txRec

	require.NoError(t, s.runSyncStep(t.Context()))
	require.True(t, s.inLiveMode)

	release()

	for s.activeAccountRescan != nil {
		require.NoError(t, s.runSyncStep(t.Context()))
	}

	// Assert: The rescan and its 2..3 tail scan completed cleanly in live
	// mode and restored syncStateSynced.
	require.True(t, s.inLiveMode)
	require.Equal(t, syncStateSynced, s.syncState())
}

// TestAccountRescanExtendsToLiveBlocks verifies against a real SQLite store
// that pre-completion drainBlockEvents applies a buffered live block queued
// after worker exit, launches a tail scan over that block, and recovers a
// payment to a newly derived lookahead address.
func TestAccountRescanExtendsToLiveBlocks(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a real SQLite wallet fixture synced to block 1 where
	// index 1 is outside the initial watch horizon until block 1 pays
	// index 0.
	fx := newSQLiteAccountRescanFixture(t)
	s, backend := fx.syncer, fx.backend
	s.state.Store(uint32(syncStateSynced))

	tx1 := newTestPaymentTx(0x22, testRescanAmountTwo, fx.script1)
	block2 := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: fx.hash1,
		Timestamp: time.Unix(2, 0).UTC(),
	})
	require.NoError(t, block2.AddTransaction(tx1))
	hash2 := block2.BlockHash()

	ev := attachTestSubscription(t, s, backend)

	backend.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{fx.hash1}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{fx.hash1}).
		Return([]*wire.MsgBlock{fx.block1}, nil).Once()
	backend.On("GetBlockHash", int64(1)).
		Return(&fx.hash1, nil).Once()

	backend.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{hash2}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{hash2}).
		Return([]*wire.MsgBlock{block2}, nil).Once()
	backend.On("GetBlockHash", int64(2)).
		Return(&hash2, nil).Once()
	backend.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Twice()
	backend.On("NotifySpent", mock.Anything).Return(nil).Twice()

	t.Cleanup(func() {
		s.stopAccountRescan()
		ev.sub.AssertExpectations(t)
		backend.AssertExpectations(t)
	})

	require.NoError(t, s.requestScan(t.Context(), &scanReq{
		typ:        scanTypeTargeted,
		startBlock: waddrmgr.BlockStamp{Height: 1},
		targets:    []waddrmgr.AccountScope{fx.target},
	}))

	// Act: Launch the initial 1..1 worker, commit its block-1 batch, and
	// wait until the worker exits cleanly so its results channel is closed.
	require.NoError(t, s.waitForEvent(t.Context()))
	require.NotNil(t, s.activeAccountRescan)

	res, ok := <-s.activeAccountRescan.results
	require.True(t, ok)
	require.NoError(t, s.handleAccountRescanResult(t.Context(), res))
	<-s.activeAccountRescan.done

	// Queue block 2 only after worker exit (filtered under old watches so
	// RelevantTxs omits tx1) and call completeAccountRescan directly so
	// removing drainBlockEvents deterministically fails the tail scan.
	ev.blockEvents <- newBlockConnectEvent(
		hash2, fx.hash1, testRescanTipTwo, block2.Header.Timestamp,
	)

	require.NoError(t, s.completeAccountRescan(t.Context()))
	require.NotNil(t, s.activeAccountRescan)

	for s.activeAccountRescan != nil {
		require.NoError(t, s.waitForEvent(t.Context()))
	}

	// Assert: drainBlockEvents advanced SyncedTo to height 2, launched the
	// 2..2 tail scan, restored syncStateSynced, and recovered both tx0 and
	// tx1 in SQLite.
	require.Equal(t, syncStateSynced, s.syncState())

	gotTx0, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: fx.wallet.id, Txid: fx.tx0.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, gotTx0.Block)
	require.EqualValues(t, 1, gotTx0.Block.Height)

	gotTx1, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: fx.wallet.id, Txid: tx1.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, gotTx1.Block)
	require.EqualValues(t, testRescanTipTwo, gotTx1.Block.Height)
}

// TestAccountRescanPreservesQueuedRequest verifies that a second scan queued
// in scanReqChan remains queued while the first account rescan runs and
// executes once the first finishes.
func TestAccountRescanPreservesQueuedRequest(t *testing.T) {
	t.Parallel()

	// Arrange: Set up two account rescan requests where the first blocks
	// on fetch so the second can be queued while the first is active.
	s, store, backend, ev := newAccountRescanMockSyncer(t, SyncMethodAuto)

	expectEmptyAccountRescanState(store, 2)

	tipOne := &db.Block{Hash: chainhash.Hash{1}, Height: 1}
	hashOne := []chainhash.Hash{tipOne.Hash}
	headerOne := &wire.BlockHeader{Timestamp: time.Unix(1, 0)}

	backend.On("GetBlockHashes", int64(1), int64(1)).
		Return(hashOne, nil).Twice()

	fetchStarted, releaseFetch := make(chan struct{}), make(chan struct{})
	backend.On("GetBlockHeaders", hashOne).Run(func(mock.Arguments) {
		close(fetchStarted)
		<-releaseFetch
	}).Return([]*wire.BlockHeader{headerOne}, nil).Once()
	backend.On("GetBlockHeaders", hashOne).
		Return([]*wire.BlockHeader{headerOne}, nil).Once()
	backend.On("GetBlockHash", int64(1)).
		Return(&tipOne.Hash, nil).Twice()

	store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: tipOne}, nil,
	).Times(6)
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Return(nil).Twice()

	t.Cleanup(func() {
		s.stopAccountRescan()
		ev.sub.AssertExpectations(t)
		store.AssertExpectations(t)
		backend.AssertExpectations(t)
	})

	require.NoError(
		t, s.requestScan(t.Context(), newAccountRescanImportedReq()),
	)

	// Act: Start scan 1 via single-shot waitForEvent, enqueue scan 2 while
	// scan 1 is blocked in GetBlockHeaders, then release and finish scan 1.
	require.NoError(t, s.waitForEvent(t.Context()))
	<-fetchStarted

	s.scanReqChan <- newAccountRescanImportedReq()

	queuedMidScan := len(s.scanReqChan)

	close(releaseFetch)

	for s.activeAccountRescan != nil {
		require.NoError(t, s.waitForEvent(t.Context()))
	}

	// Assert: scan 2 stayed queued while scan 1 ran and remains buffered
	// after scan 1 completes cleanly.
	require.Equal(t, 1, queuedMidScan)
	require.Equal(t, syncStateSynced, s.syncState())
	require.Len(t, s.scanReqChan, 1)

	// Act: Drive single-shot waitForEvent to execute the preserved scan 2.
	require.NoError(t, waitForAccountRescan(t.Context(), s))

	// Assert: The preserved second scan executes to completion and drains
	// scanReqChan.
	require.Equal(t, syncStateSynced, s.syncState())
	require.Empty(t, s.scanReqChan)
}

// TestAccountRescanShutdownJoinsWorker verifies that canceling syncer.run
// while a historical RPC is held blocks syncer.run until the worker exits
// without committing the canceled batch.
func TestAccountRescanShutdownJoinsWorker(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Set up syncer.run at height 1 with GetBlockHeaders
		// held in flight and no ApplyScanBatch expectation on store.
		store := &walletmock.Store{}
		backend := &bwmock.Chain{}
		s := newTestSyncer(Config{
			Chain: backend, ChainParams: &chainParams,
		}, nil, nil, &mockTxPublisher{}, store, testRescanWalletID)

		ev := newMockEventSub(backend)
		tip := &db.Block{Hash: chainhash.Hash{1}, Height: 1}
		expectSyncerRunAtTip(store, backend, ev, tip)
		store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
			WalletID: testRescanWalletID, UnminedOnly: true,
		}).Return(nil, nil).Once()

		expectEmptyAccountRescanState(store, 1)

		hashes := []chainhash.Hash{tip.Hash}
		header := &wire.BlockHeader{Timestamp: time.Unix(1, 0)}

		headersStarted := make(chan struct{})
		releaseHeaders := make(chan struct{})

		var releaseOnce sync.Once

		release := func() {
			releaseOnce.Do(func() { close(releaseHeaders) })
		}

		backend.On("GetBlockHashes", int64(1), int64(1)).
			Return(hashes, nil).Once()
		backend.On("GetBlockHeaders", hashes).Run(
			func(mock.Arguments) {
				close(headersStarted)
				<-releaseHeaders
			},
		).Return([]*wire.BlockHeader{header}, nil).Once()

		require.NoError(
			t, s.requestScan(
				t.Context(), newAccountRescanImportedReq(),
			),
		)

		// Act: Start syncer.run, wait for GetBlockHeaders to begin,
		// cancel the run context, and wait until all bubble goroutines
		// reach durable blocking.
		runCtx, cancelRun := context.WithCancel(t.Context())
		runDone := make(chan struct{})

		var runErr error

		go func() {
			defer close(runDone)

			runErr = s.run(runCtx)
		}()

		t.Cleanup(func() {
			cancelRun()
			release()
			<-runDone
			s.stopAccountRescan()
			ev.sub.AssertExpectations(t)
			store.AssertExpectations(t)
			backend.AssertExpectations(t)
		})

		<-headersStarted
		cancelRun()
		synctest.Wait()

		// Assert: syncer.run is durably blocked joining the worker
		// until the in-flight RPC returns.
		select {
		case <-runDone:
			require.Failf(
				t, "syncer.run returned before worker exited",
				"err=%v", runErr,
			)

		default:
		}

		// Act: Release the held GetBlockHeaders call so the worker can
		// exit.
		release()
		<-runDone

		// Assert: syncer.run finishes cleanly without committing the
		// canceled batch.
		require.NoError(t, runErr)
	})
}

// TestAccountRescanReconcilesTailReorg verifies against a real SQLite store
// that an equal-height tail reorg applied before completion lowers safeHeight
// to the applied disconnect fork, preserves canonical block 1 without
// re-fetching it, re-scans only replacement block 2B with reloaded recovery
// state, and persists the newly unlocked lookahead payment in SQLite.
func TestAccountRescanReconcilesTailReorg(t *testing.T) {
	t.Parallel()

	// Arrange: Build a real SQLite wallet synced through height 2 on
	// branch A (block 1 pays index 0, empty block 2A) alongside competing
	// block 2B paying lookahead index 1, which sits outside the initial
	// watch horizon until block 1 commits.
	fx := newSQLiteAccountRescanFixture(t)
	s, backend := fx.syncer, fx.backend
	s.state.Store(uint32(syncStateSynced))

	block2A := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: fx.hash1,
		Timestamp: time.Unix(2, 0).UTC(),
	})
	hash2A := block2A.BlockHash()
	require.NoError(t, s.store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: fx.wallet.id,
		SyncedBlocks: []db.Block{{
			Height:    uint32(testRescanTipTwo),
			Hash:      hash2A,
			Timestamp: block2A.Header.Timestamp,
		}},
	}))

	tx1 := newTestPaymentTx(0x22, testRescanAmountTwo, fx.script1)
	block2B := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: fx.hash1,
		Timestamp: time.Unix(3, 0).UTC(),
	})
	require.NoError(t, block2B.AddTransaction(tx1))
	hash2B := block2B.BlockHash()

	ev := attachTestSubscription(t, s, backend)

	// Pass 1 fetches heights 1..2 on branch A exactly once so block 1 is
	// never re-fetched after the height-2 tail reorg.
	backend.On("GetBlockHashes", int64(1), int64(2)).
		Return([]chainhash.Hash{fx.hash1, hash2A}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{fx.hash1, hash2A}).
		Return([]*wire.MsgBlock{fx.block1, block2A}, nil).Once()
	backend.On("GetBlockHash", int64(testRescanTipTwo)).
		Return(&hash2A, nil).Once()

	// Disconnect proof resolves fork height 1 against canonical tip 2B
	// (consuming the first height-2 hash lookup), while the follow-up
	// rescan consumes the second height-2 hash lookup and fetches only
	// replacement block 2B once.
	backend.On("IsCurrent").Return(true).Once()
	backend.On("GetBestBlock").
		Return(&hash2B, testRescanTipTwo, nil).Twice()
	backend.On("GetBlockHash", int64(1)).Return(&fx.hash1, nil).Once()
	backend.On("GetBlockHeader", &fx.hash1).
		Return(&fx.block1.Header, nil).Once()
	backend.On("GetBlockHashes", int64(2), int64(2)).
		Return([]chainhash.Hash{hash2B}, nil).Twice()
	backend.On("GetBlockHeaders", []chainhash.Hash{hash2B}).
		Return([]*wire.BlockHeader{&block2B.Header}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{hash2B}).
		Return([]*wire.MsgBlock{block2B}, nil).Once()
	backend.On("GetBlockHash", int64(testRescanTipTwo)).
		Return(&hash2B, nil).Once()
	backend.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Twice()
	backend.On("NotifySpent", mock.Anything).Return(nil).Twice()

	t.Cleanup(func() {
		s.stopAccountRescan()
		ev.sub.AssertExpectations(t)
		backend.AssertExpectations(t)
	})

	require.NoError(t, s.requestScan(t.Context(), &scanReq{
		typ:        scanTypeTargeted,
		startBlock: waddrmgr.BlockStamp{Height: 1},
		targets:    []waddrmgr.AccountScope{fx.target},
	}))

	// Act: Start the initial 1..2 pass, commit its batch (expanding the
	// funding horizon to index 0), and wait for the worker to exit cleanly.
	require.NoError(t, s.waitForEvent(t.Context()))
	require.NotNil(t, s.activeAccountRescan)

	res, ok := <-s.activeAccountRescan.results
	require.True(t, ok)
	require.NoError(t, s.handleAccountRescanResult(t.Context(), res))
	<-s.activeAccountRescan.done

	// Apply the height-2 disconnect so applyDisconnect rewinds to fork 1
	// and lowers safeHeight, then advance SQLite onto replacement block 2B
	// and restore Rescanning readiness (matching advanceChainSync ->
	// ensureSyncedAtTip after a disconnect) before running completion.
	require.NoError(t, s.processBlockEvent(t.Context(), chain.Event{
		Type: chain.EventBlockDisconnected,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Hash:   hash2A,
				Height: testRescanTipTwo,
			},
			Time: block2A.Header.Timestamp,
		},
	}))
	require.NoError(t, s.store.ApplyScanBatch(
		t.Context(), db.ScanBatchParams{
			WalletID: fx.wallet.id,
			SyncedBlocks: []db.Block{{
				Height:    uint32(testRescanTipTwo),
				Hash:      hash2B,
				Timestamp: block2B.Header.Timestamp,
			}},
		},
	))
	s.state.Store(uint32(syncStateRescanning))

	require.NoError(t, s.completeAccountRescan(t.Context()))
	require.NotNil(t, s.activeAccountRescan)

	// Single-shot waitForEvent processes one event or worker result per
	// call, so drive the replacement pass through both its height-2 batch
	// commit and the final worker channel closure before querying SQLite.
	for s.activeAccountRescan != nil {
		require.NoError(t, s.waitForEvent(t.Context()))
	}

	// Assert: Reconciliation re-scanned height 2 on branch B without
	// re-fetching height 1, restored syncStateSynced, and persisted both
	// tx0 in block 1 and tx1 in replacement block 2B.
	require.Equal(t, syncStateSynced, s.syncState())

	gotTx0, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: fx.wallet.id,
		Txid:     fx.tx0.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, gotTx0.Block)
	require.EqualValues(t, 1, gotTx0.Block.Height)
	require.Equal(t, fx.hash1, gotTx0.Block.Hash)

	gotTx1, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: fx.wallet.id,
		Txid:     tx1.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, gotTx1.Block)
	require.EqualValues(t, testRescanTipTwo, gotTx1.Block.Height)
	require.Equal(t, hash2B, gotTx1.Block.Hash)
}

// TestAccountRescanNextTailStart verifies the boundary contracts of
// recordAccountRescanReorg and nextTailStart across reorg depths and tip
// heights not exercised by end-to-end rescan tests.
func TestAccountRescanNextTailStart(t *testing.T) {
	t.Parallel()

	type nextTailCase struct {
		name         string
		reqStart     int32
		startHeight  int32
		endHeight    int32
		reorgForks   []int32
		syncedHeight int32
		wantStart    int32
		wantTail     bool
	}

	testCases := []nextTailCase{
		{
			name:         "deep reorg below tail start",
			reqStart:     1,
			startHeight:  101,
			endHeight:    102,
			reorgForks:   []int32{98},
			syncedHeight: 102,
			wantStart:    99,
			wantTail:     true,
		},
		{
			name:         "multiple disconnects keep lowest fork",
			reqStart:     1,
			startHeight:  1,
			endHeight:    100,
			reorgForks:   []int32{98, 95, 97},
			syncedHeight: 100,
			wantStart:    96,
			wantTail:     true,
		},
		{
			name:         "pre-birthday reset clamps to request start",
			reqStart:     10,
			startHeight:  10,
			endHeight:    15,
			reorgForks:   []int32{-1},
			syncedHeight: 12,
			wantStart:    10,
			wantTail:     true,
		},
		{
			name:         "replacement tip below request start",
			reqStart:     10,
			startHeight:  10,
			endHeight:    15,
			reorgForks:   []int32{8},
			syncedHeight: 9,
			wantStart:    0,
			wantTail:     false,
		},
		{
			name:         "shortened chain covered by committed prefix",
			reqStart:     1,
			startHeight:  1,
			endHeight:    100,
			reorgForks:   []int32{98},
			syncedHeight: 98,
			wantStart:    0,
			wantTail:     false,
		},
		{
			name:         "shorter replacement tip rescans above fork",
			reqStart:     1,
			startHeight:  1,
			endHeight:    100,
			reorgForks:   []int32{98},
			syncedHeight: 99,
			wantStart:    99,
			wantTail:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Seed a syncer with an active accountRescan
			// whose safeHeight starts at endHeight, matching
			// startAccountRescan initialization.
			scan := &accountRescan{
				req: &scanReq{
					startBlock: waddrmgr.BlockStamp{
						Height: tc.reqStart,
					},
				},
				startHeight: tc.startHeight,
				endHeight:   tc.endHeight,
				safeHeight:  tc.endHeight,
			}
			s := &syncer{
				activeAccountRescan: scan,
			}

			// Act: Apply each recorded disconnect fork in arrival
			// order and evaluate nextTailStart at syncedHeight.
			for _, forkHeight := range tc.reorgForks {
				s.recordAccountRescanReorg(forkHeight)
			}

			gotStart, gotTail := scan.nextTailStart(
				tc.syncedHeight,
			)

			// Assert: Verify the computed follow-up start height
			// and whether a tail pass is scheduled match the
			// boundary contract exactly.
			require.Equal(t, tc.wantStart, gotStart)
			require.Equal(t, tc.wantTail, gotTail)
		})
	}
}

// newTestBlockEvent builds a live block connect or disconnect chain event.
func newTestBlockEvent(typ chain.EventType, height int32,
	hash, prev chainhash.Hash, ts time.Time) chain.Event {

	return chain.Event{
		Type: typ,
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Hash: hash, Height: height},
			Time:  ts,
		},
		PrevBlock: prev,
	}
}

// cleanupAccountRescan registers worker teardown and mock expectation checks.
func cleanupAccountRescan(t *testing.T, s *syncer,
	mocks ...interface{ AssertExpectations(t mock.TestingT) bool }) {

	t.Helper()

	t.Cleanup(func() {
		s.stopAccountRescan()

		for _, m := range mocks {
			m.AssertExpectations(t)
		}
	})
}

// newTargetScanReq builds a targeted scanReq starting at start for target.
func newTargetScanReq(start int32, target waddrmgr.AccountScope) *scanReq {
	return &scanReq{
		typ:        scanTypeTargeted,
		startBlock: waddrmgr.BlockStamp{Height: start},
		targets:    []waddrmgr.AccountScope{target},
	}
}

// orphanBlock2Fixture bundles a real SQLite account-rescan fixture seeded to
// an orphan height-2 block with an attached live subscription.
type orphanBlock2Fixture struct {
	fx          *sqliteAccountRescanFixture
	ev          mockEventSub
	orphanBlock *wire.MsgBlock
	orphanHash  chainhash.Hash
	orphanTx    *wire.MsgTx
}

// newOrphanBlock2SQLiteFixture creates a real SQLite fixture synced to an
// orphan height-2 block extending block 1, with live event subscription wired.
func newOrphanBlock2SQLiteFixture(t *testing.T,
	withTx bool) *orphanBlock2Fixture {

	t.Helper()

	fx := newSQLiteAccountRescanFixture(t)
	fx.syncer.state.Store(uint32(syncStateSynced))

	orphanBlock := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: fx.hash1,
		Timestamp: time.Unix(int64(testRescanTipTwo), 0).UTC(),
	})

	var orphanTx *wire.MsgTx
	if withTx {
		// Pay the index-0 watched funding script so a fresh targeted
		// scan includes orphanTx in its batch payload.
		orphanTx = newTestPaymentTx(
			0x31, testRescanAmountTwo, fx.tx0.TxOut[0].PkScript,
		)
		require.NoError(t, orphanBlock.AddTransaction(orphanTx))
	}

	orphanHash := orphanBlock.BlockHash()

	require.NoError(t, fx.syncer.store.ApplyScanBatch(
		t.Context(), db.ScanBatchParams{
			WalletID: fx.wallet.id,
			SyncedBlocks: []db.Block{{
				Height:    uint32(testRescanTipTwo),
				Hash:      orphanHash,
				Timestamp: orphanBlock.Header.Timestamp,
			}},
		},
	))

	ev := attachTestSubscription(t, fx.syncer, fx.backend)

	return &orphanBlock2Fixture{
		fx:          fx,
		ev:          ev,
		orphanBlock: orphanBlock,
		orphanHash:  orphanHash,
		orphanTx:    orphanTx,
	}
}

// expectBlock2DisconnectToFork1 registers backend expectations for
// reconcileDisconnect rewinding a height-2 orphan back to fork height 1,
// deriving the replacement block hash from the replacement header.
func expectBlock2DisconnectToFork1(backend *bwmock.Chain,
	forkHash chainhash.Hash, forkTime, replTime time.Time) (
	chainhash.Hash, *wire.BlockHeader) {

	forkHeader := &wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: forkTime,
	}
	replHeader := &wire.BlockHeader{
		PrevBlock: forkHash,
		Nonce:     1,
		Timestamp: replTime,
	}
	replHash := replHeader.BlockHash()

	backend.On("IsCurrent").Return(true).Once()
	backend.On("GetBestBlock").
		Return(&replHash, testRescanTipTwo, nil).Twice()
	backend.On("GetBlockHash", int64(1)).Return(&forkHash, nil).Once()
	backend.On("GetBlockHeader", &forkHash).Return(forkHeader, nil).Once()
	backend.On(
		"GetBlockHashes", int64(testRescanTipTwo),
		int64(testRescanTipTwo),
	).Return([]chainhash.Hash{replHash}, nil).Once()
	backend.On("GetBlockHeaders", []chainhash.Hash{replHash}).
		Return([]*wire.BlockHeader{replHeader}, nil).Once()

	return replHash, replHeader
}

// TestAccountRescanRejectsBrokenPrevBlock verifies that an intra-batch
// PrevBlock break stops the account rescan cleanly without committing.
func TestAccountRescanRejectsBrokenPrevBlock(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a 2-block header scan whose block 2 PrevBlock does
	// not match block 1's hash and leave ApplyScanBatch unmocked.
	s, store, backend, ev := newAccountRescanMockSyncer(t, SyncMethodAuto)
	expectEmptyAccountRescanState(store, 1)

	h1 := &wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: time.Unix(1, 0),
	}
	h2 := &wire.BlockHeader{
		PrevBlock: chainhash.Hash{0xee},
		Timestamp: time.Unix(int64(testRescanTipTwo), 0),
	}
	hash1, hash2 := h1.BlockHash(), h2.BlockHash()
	hashes := []chainhash.Hash{hash1, hash2}
	tipTwo := &db.Block{Hash: hash2, Height: uint32(testRescanTipTwo)}

	store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: tipTwo}, nil,
	).Once()
	backend.On("GetBlockHashes", int64(1), int64(testRescanTipTwo)).
		Return(hashes, nil).Once()
	backend.On("GetBlockHeaders", hashes).
		Return([]*wire.BlockHeader{h1, h2}, nil).Once()

	cleanupAccountRescan(t, s, ev.sub, store, backend)

	require.NoError(
		t, s.requestScan(t.Context(), newAccountRescanImportedReq()),
	)

	// Act: Drive the account rescan to completion through waitForEvent.
	err := waitForAccountRescan(t.Context(), s)

	// Assert: The discontinuity stops cleanly into Synced with zero writes.
	require.NoError(t, err)
	require.Equal(t, syncStateSynced, s.syncState())
	require.Nil(t, s.activeAccountRescan)
}

// TestAccountRescanRejectsCrossBatchPrevBlockMismatch verifies that batch 2
// fails continuity when its first block does not extend batch 1's endpoint.
func TestAccountRescanRejectsCrossBatchPrevBlockMismatch(t *testing.T) {
	t.Parallel()

	// Arrange: Serve a valid full first batch (1..recoveryBatchSize) and a
	// second batch whose first header breaks PrevBlock against batch 1.
	s, store, backend, ev := newAccountRescanMockSyncer(t, SyncMethodAuto)
	expectEmptyAccountRescanState(store, 1)

	batch1Hashes, batch1Headers := linkedDisconnectHeaders(
		*chainParams.GenesisHash, recoveryBatchSize, 0,
	)
	batch1End := int32(recoveryBatchSize)
	batch2Height := batch1End + 1
	batch1EndHash := batch1Hashes[len(batch1Hashes)-1]
	tipHeader := &wire.BlockHeader{
		PrevBlock: batch1EndHash,
		Timestamp: time.Unix(int64(batch2Height), 0),
	}
	tip := &db.Block{
		Hash:   tipHeader.BlockHash(),
		Height: uint32(batch2Height),
	}

	batch2Header := &wire.BlockHeader{
		PrevBlock: chainhash.Hash{0xaa},
		Timestamp: time.Unix(int64(batch2Height), 0),
	}
	batch2Hash := batch2Header.BlockHash()

	store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: tip}, nil,
	).Twice()
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    testRescanWalletID,
		StartHeight: uint32(batch1End),
		EndHeight:   uint32(batch1End),
	}).Return([]db.Block{{
		Hash:   batch1Hashes[len(batch1Hashes)-1],
		Height: uint32(batch1End),
	}}, nil).Once()
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Return(nil).Once()

	backend.On("GetBlockHashes", int64(1), int64(batch1End)).
		Return(batch1Hashes, nil).Once()
	backend.On("GetBlockHeaders", batch1Hashes).
		Return(batch1Headers, nil).Once()
	backend.On("GetBlockHash", int64(batch1End)).
		Return(&batch1Hashes[len(batch1Hashes)-1], nil).Once()
	backend.On("GetBlockHashes", int64(batch2Height), int64(batch2Height)).
		Return([]chainhash.Hash{batch2Hash}, nil).Once()
	backend.On("GetBlockHeaders", []chainhash.Hash{batch2Hash}).
		Return([]*wire.BlockHeader{batch2Header}, nil).Once()

	cleanupAccountRescan(t, s, ev.sub, store, backend)

	require.NoError(
		t, s.requestScan(t.Context(), newAccountRescanImportedReq()),
	)

	// Act: Drive both batches through single-shot waitForEvent turns.
	err := waitForAccountRescan(t.Context(), s)

	// Assert: Only batch 1 committed; batch 2 stopped cleanly into Synced.
	require.NoError(t, err)
	require.Equal(t, syncStateSynced, s.syncState())
	require.Nil(t, s.activeAccountRescan)
}

// TestAccountRescanRejectsTailPassPrevBlockMismatch verifies that a tail pass
// rejects a block whose PrevBlock does not match lastCommitted.
func TestAccountRescanRejectsTailPassPrevBlockMismatch(t *testing.T) {
	t.Parallel()

	// Arrange: Commit pass 1 at height 1, queue a live block-2 connect so
	// completion launches a height-2 tail pass anchored to block 1, and
	// return a height-2 header with a mismatched PrevBlock.
	s, store, backend, ev := newAccountRescanMockSyncer(t, SyncMethodAuto)
	expectEmptyAccountRescanState(store, 2)

	h1 := &wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: time.Unix(1, 0),
	}
	hash1 := h1.BlockHash()
	tipOne := &db.Block{Hash: hash1, Height: 1}

	liveH2 := &wire.BlockHeader{
		PrevBlock: hash1,
		Timestamp: time.Unix(int64(testRescanTipTwo), 0),
	}
	liveHash2 := liveH2.BlockHash()
	tipTwo := &db.Block{Hash: liveHash2, Height: uint32(testRescanTipTwo)}

	forkH2 := &wire.BlockHeader{
		PrevBlock: chainhash.Hash{0xbb},
		Timestamp: time.Unix(int64(testRescanTipTwo), 0),
	}
	forkHash2 := forkH2.BlockHash()

	currentWallet := &db.WalletInfo{SyncedTo: tipOne}
	store.On("GetWallet", mock.Anything, "").
		Return(currentWallet, nil).Times(4)
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Return(nil).Once()
	store.On("ApplyTxBatch", mock.Anything, mock.Anything).
		Run(func(mock.Arguments) {
			currentWallet.SyncedTo = tipTwo
		}).Return(nil).Once()
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    testRescanWalletID,
		StartHeight: 1,
		EndHeight:   1,
	}).Return([]db.Block{*tipOne}, nil).Once()

	backend.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{hash1}, nil).Once()
	backend.On("GetBlockHeaders", []chainhash.Hash{hash1}).
		Return([]*wire.BlockHeader{h1}, nil).Once()
	backend.On("GetBlockHash", int64(1)).Return(&hash1, nil).Once()
	backend.On("GetBlockHashes", int64(testRescanTipTwo),
		int64(testRescanTipTwo)).
		Return([]chainhash.Hash{forkHash2}, nil).Once()
	backend.On("GetBlockHeaders", []chainhash.Hash{forkHash2}).
		Return([]*wire.BlockHeader{forkH2}, nil).Once()

	cleanupAccountRescan(t, s, ev.sub, store, backend)

	require.NoError(
		t, s.requestScan(t.Context(), newAccountRescanImportedReq()),
	)

	// Act: Commit pass 1, queue connected live block 2 so completion
	// launches the anchored tail pass, and drive the tail pass to exit.
	require.NoError(t, s.waitForEvent(t.Context()))
	res, ok := <-s.activeAccountRescan.results
	require.True(t, ok)
	require.NoError(t, s.handleAccountRescanResult(t.Context(), res))
	<-s.activeAccountRescan.done

	ev.blockEvents <- newTestBlockEvent(
		chain.EventBlockConnected, testRescanTipTwo, liveHash2, hash1,
		liveH2.Timestamp,
	)

	require.NoError(t, s.completeAccountRescan(t.Context()))
	require.NotNil(t, s.activeAccountRescan)

	err := waitForAccountRescan(t.Context(), s)

	// Assert: Tail pass stopped cleanly without a second ApplyScanBatch.
	require.NoError(t, err)
	require.Equal(t, syncStateSynced, s.syncState())
	require.Nil(t, s.activeAccountRescan)
}

// TestAccountRescanRejectsSourceHashMismatch verifies that an off-loop
// GetBlockHash mismatch stops the rescan before committing any batch.
func TestAccountRescanRejectsSourceHashMismatch(t *testing.T) {
	t.Parallel()

	// Arrange: Return a connected 1..2 batch whose GetBlockHash(2) already
	// points to a replacement block before any disconnect arrives.
	s, store, backend, ev := newAccountRescanMockSyncer(t, SyncMethodAuto)
	expectEmptyAccountRescanState(store, 1)

	hashes, headers := linkedDisconnectHeaders(
		*chainParams.GenesisHash, int(testRescanTipTwo), 0,
	)
	replHash := chainhash.Hash{0xcc}
	tipTwo := &db.Block{
		Hash:   hashes[1],
		Height: uint32(testRescanTipTwo),
	}

	store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: tipTwo}, nil,
	).Once()
	backend.On("GetBlockHashes", int64(1), int64(testRescanTipTwo)).
		Return(hashes, nil).Once()
	backend.On("GetBlockHeaders", hashes).Return(headers, nil).Once()
	backend.On("GetBlockHash", int64(testRescanTipTwo)).
		Return(&replHash, nil).Once()

	cleanupAccountRescan(t, s, ev.sub, store, backend)

	require.NoError(
		t, s.requestScan(t.Context(), newAccountRescanImportedReq()),
	)

	// Act: Drive the account rescan to termination.
	err := waitForAccountRescan(t.Context(), s)

	// Assert: Source replacement stops cleanly into Synced with zero writes.
	require.NoError(t, err)
	require.Equal(t, syncStateSynced, s.syncState())
	require.Nil(t, s.activeAccountRescan)
}

// TestAccountRescanRejectsStaleBatchAfterDisconnect verifies against real
// SQLite that handleAccountRescanResult drains a queued disconnect before
// validation, routes any buffered replacement connect through pre-sync
// handling so SyncedTo stays at the rewound fork, rejects the stale batch
// without writing, preserves syncStateSyncing, and lets advanceChainSync scan
// the replacement block for unwatched payments.
func TestAccountRescanRejectsStaleBatchAfterDisconnect(t *testing.T) {
	t.Parallel()

	// Arrange: Seed real SQLite to orphan block 2 carrying a watched
	// payment, queue disconnect(2) followed immediately by replacement
	// connect(2') paying the unwatched imported script, and mock catch-up
	// scan of replacement block 2'.
	ob := newOrphanBlock2SQLiteFixture(t, true)
	s, backend := ob.fx.syncer, ob.fx.backend

	backend.On("GetBlockHashes", int64(testRescanTipTwo),
		int64(testRescanTipTwo)).
		Return([]chainhash.Hash{ob.orphanHash}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{ob.orphanHash}).
		Return([]*wire.MsgBlock{ob.orphanBlock}, nil).Once()
	backend.On("GetBlockHash", int64(testRescanTipTwo)).
		Return(&ob.orphanHash, nil).Once()
	replHash, replHeader := expectBlock2DisconnectToFork1(
		backend, ob.fx.hash1, ob.fx.block1.Header.Timestamp,
		time.Unix(int64(testRescanTipThree), 0).UTC(),
	)

	replTx := newTestPaymentTx(
		0x32, testRescanAmountTwo, ob.fx.tx0.TxOut[0].PkScript,
	)
	replBlock := wire.NewMsgBlock(replHeader)
	require.NoError(t, replBlock.AddTransaction(replTx))

	backend.On("GetBestBlock").
		Return(&replHash, testRescanTipTwo, nil).Once()
	backend.On("GetBlockHashes", int64(testRescanTipTwo),
		int64(testRescanTipTwo)).
		Return([]chainhash.Hash{replHash}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{replHash}).
		Return([]*wire.MsgBlock{replBlock}, nil).Once()
	backend.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Once()
	backend.On("NotifySpent", mock.Anything).Return(nil).Once()

	cleanupAccountRescan(t, s, ob.ev.sub, backend)

	require.NoError(t, s.requestScan(
		t.Context(), newTargetScanReq(testRescanTipTwo, ob.fx.target),
	))

	// Act: Fetch the height-2 batch, verify orphanTx is in its payload,
	// queue disconnect(2) and replacement connect(2'), handle the batch
	// result, finish worker teardown, and run catch-up via advanceChainSync.
	require.NoError(t, s.waitForEvent(t.Context()))
	res, ok := <-s.activeAccountRescan.results
	require.True(t, ok)
	require.Len(t, res.params.Transactions, 1)
	require.Equal(
		t, ob.orphanTx.TxHash(), res.params.Transactions[0].Tx.TxHash(),
	)

	ob.ev.blockEvents <- newTestBlockEvent(
		chain.EventBlockDisconnected, testRescanTipTwo, ob.orphanHash,
		chainhash.Hash{}, ob.orphanBlock.Header.Timestamp,
	)

	ob.ev.blockEvents <- newTestBlockEvent(
		chain.EventBlockConnected, testRescanTipTwo, replHash,
		ob.fx.hash1, replHeader.Timestamp,
	)

	require.NoError(t, s.handleAccountRescanResult(t.Context(), res))
	require.NoError(t, waitForAccountRescan(t.Context(), s))

	// Assert: Rewind to height 1 rejects orphanTx, leaves SyncedTo at fork
	// 1 instead of advancing across replacement connect(2'), preserves
	// syncStateSyncing, and lets advanceChainSync scan replTx.
	require.Nil(t, s.activeAccountRescan)
	require.Equal(t, syncStateSyncing, s.syncState())

	tip, err := s.syncedTo(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 1, tip.Height)
	require.Equal(t, ob.fx.hash1, tip.Hash)

	_, err = s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: ob.fx.wallet.id, Txid: ob.orphanTx.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)

	caughtUp, err := s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.False(t, caughtUp)

	gotRepl, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: ob.fx.wallet.id, Txid: replTx.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, gotRepl.Block)
	require.EqualValues(t, testRescanTipTwo, gotRepl.Block.Height)
}

// TestAccountRescanRejectsCanonicalHashMismatch verifies against real SQLite
// that handleAccountRescanResult rejects a batch whose endpoint hash disagrees
// with SyncedTo (at tip) or ListSyncedBlocks (below tip) without writing.
func TestAccountRescanRejectsCanonicalHashMismatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		extraHeights []uint32
	}{
		{
			name: "at tip hash mismatch",
		},
		{
			name:         "below tip hash mismatch",
			extraHeights: []uint32{uint32(testRescanTipTwo)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Seed real SQLite to height 1 plus any
			// configured extra heights, and return a competing
			// height-1 block from the worker carrying a payment.
			fx := newSQLiteAccountRescanFixture(t)
			s, backend := fx.syncer, fx.backend
			s.state.Store(uint32(syncStateRescanning))

			ev := attachTestSubscription(t, s, backend)

			extraBlocks := make([]db.Block, 0, len(tc.extraHeights))
			parent := fx.hash1

			for _, h := range tc.extraHeights {
				b := wire.NewMsgBlock(&wire.BlockHeader{
					PrevBlock: parent,
					Timestamp: time.Unix(int64(h), 0).UTC(),
				})
				parent = b.BlockHash()
				extraBlocks = append(extraBlocks, db.Block{
					Height:    h,
					Hash:      parent,
					Timestamp: b.Header.Timestamp,
				})
			}

			require.NoError(t, s.store.ApplyScanBatch(
				t.Context(), db.ScanBatchParams{
					WalletID:     fx.wallet.id,
					SyncedBlocks: extraBlocks,
				},
			))

			// Pay the watched index-0 funding script so the
			// competing batch actually carries competingTx.
			competingTx := newTestPaymentTx(
				0x32, testRescanAmountTwo,
				fx.tx0.TxOut[0].PkScript,
			)
			competingBlock := wire.NewMsgBlock(&wire.BlockHeader{
				PrevBlock: *chainParams.GenesisHash,
				Nonce:     1,
				Timestamp: fx.block1.Header.Timestamp,
			})
			require.NoError(
				t, competingBlock.AddTransaction(competingTx),
			)
			competingHash := competingBlock.BlockHash()

			backend.On("GetBlockHashes", int64(1), int64(1)).
				Return([]chainhash.Hash{competingHash}, nil).
				Once()
			backend.On("GetBlocks", []chainhash.Hash{competingHash}).
				Return([]*wire.MsgBlock{competingBlock}, nil).
				Once()
			backend.On("GetBlockHash", int64(1)).
				Return(&competingHash, nil).Once()

			cleanupAccountRescan(t, s, ev.sub, backend)

			// Act: Run a 1..1 worker, confirm competingTx is in the
			// prepared batch, reject it in handleAccountRescanResult,
			// and finish asynchronous teardown.
			s.startAccountRescan(
				t.Context(), newTargetScanReq(1, fx.target),
				1, 1, nil,
			)

			res, ok := <-s.activeAccountRescan.results
			require.True(t, ok)
			require.Len(t, res.params.Transactions, 1)
			require.Equal(
				t, competingTx.TxHash(),
				res.params.Transactions[0].Tx.TxHash(),
			)

			require.NoError(
				t, s.handleAccountRescanResult(t.Context(), res),
			)
			require.NoError(t, waitForAccountRescan(t.Context(), s))

			// Assert: Mismatched block stops cleanly into Synced
			// without writing competingTx.
			require.Nil(t, s.activeAccountRescan)
			require.Equal(t, syncStateSynced, s.syncState())

			_, err := s.store.GetTx(t.Context(), db.GetTxQuery{
				WalletID: fx.wallet.id,
				Txid:     competingTx.TxHash(),
			})
			require.ErrorIs(t, err, db.ErrTxNotFound)
		})
	}
}

// TestAccountRescanPreBirthdayBatchSuccess verifies that a below-tip height
// absent from ListSyncedBlocks (db.ErrBlockNotFound) is accepted and commits.
func TestAccountRescanPreBirthdayBatchSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: SyncedTo is at height 10 while height 1 is absent from
	// ListSyncedBlocks (pre-birthday).
	s, store, backend, ev := newAccountRescanMockSyncer(t, SyncMethodAuto)
	expectEmptyAccountRescanState(store, 1)

	h1 := &wire.BlockHeader{
		PrevBlock: *chainParams.GenesisHash,
		Timestamp: time.Unix(1, 0),
	}
	hash1 := h1.BlockHash()
	tipTen := &db.Block{
		Hash:   chainhash.Hash{0x10},
		Height: uint32(testRescanTipTen),
	}

	store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: tipTen}, nil,
	).Once()
	store.On("ListSyncedBlocks", mock.Anything, db.ListSyncedBlocksQuery{
		WalletID:    testRescanWalletID,
		StartHeight: 1,
		EndHeight:   1,
	}).Return(([]db.Block)(nil), db.ErrBlockNotFound).Once()
	store.On("ApplyScanBatch", mock.Anything, mock.Anything).
		Return(nil).Once()

	backend.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{hash1}, nil).Once()
	backend.On("GetBlockHeaders", []chainhash.Hash{hash1}).
		Return([]*wire.BlockHeader{h1}, nil).Once()
	backend.On("GetBlockHash", int64(1)).Return(&hash1, nil).Once()

	cleanupAccountRescan(t, s, ev.sub, store, backend)

	// Act: Run a 1..1 worker and commit its pre-birthday batch.
	s.state.Store(uint32(syncStateRescanning))
	s.startAccountRescan(
		t.Context(), newAccountRescanImportedReq(), 1, 1, nil,
	)

	res, ok := <-s.activeAccountRescan.results
	require.True(t, ok)

	err := s.handleAccountRescanResult(t.Context(), res)

	// Assert: Pre-birthday batch commits cleanly and records lastCommitted.
	require.NoError(t, err)
	require.Equal(t, hash1, s.activeAccountRescan.lastCommitted.Hash)
}

// TestAccountRescanDetectsCompletionTailMismatch verifies against real SQLite
// that completeAccountRescan validates lastCommitted canonically when no
// recorded disconnect lowered safeHeight, stopping without launching an
// anchored tail scan if SyncedTo advanced on a divergent branch above
// endHeight.
func TestAccountRescanDetectsCompletionTailMismatch(t *testing.T) {
	t.Parallel()

	// Arrange: Seed real SQLite to orphan block 2, commit a 2..2 pass, and
	// replace height 2 with a competing branch through height 3 directly in
	// SQLite while safeHeight remains at endHeight (unrecorded divergence).
	ob := newOrphanBlock2SQLiteFixture(t, false)
	s, backend := ob.fx.syncer, ob.fx.backend

	backend.On("GetBlockHashes", int64(testRescanTipTwo),
		int64(testRescanTipTwo)).
		Return([]chainhash.Hash{ob.orphanHash}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{ob.orphanHash}).
		Return([]*wire.MsgBlock{ob.orphanBlock}, nil).Once()
	backend.On("GetBlockHash", int64(testRescanTipTwo)).
		Return(&ob.orphanHash, nil).Once()

	cleanupAccountRescan(t, s, ob.ev.sub, backend)

	require.NoError(t, s.requestScan(
		t.Context(), newTargetScanReq(testRescanTipTwo, ob.fx.target),
	))

	// Act: Commit the 2..2 batch, wait for clean worker exit, replace the
	// stored branch from height 1 through replacement blocks 2' and 3
	// without lowering safeHeight, then run completeAccountRescan.
	require.NoError(t, s.waitForEvent(t.Context()))
	res, ok := <-s.activeAccountRescan.results
	require.True(t, ok)
	require.NoError(t, s.handleAccountRescanResult(t.Context(), res))
	<-s.activeAccountRescan.done

	replHeader := &wire.BlockHeader{
		PrevBlock: ob.fx.hash1,
		Nonce:     1,
		Timestamp: time.Unix(int64(testRescanTipThree), 0).UTC(),
	}
	replHash := replHeader.BlockHash()
	block3Header := &wire.BlockHeader{
		PrevBlock: replHash,
		Timestamp: replHeader.Timestamp.Add(time.Second),
	}
	block3Hash := block3Header.BlockHash()

	require.NoError(t, s.store.DisconnectBlock(
		t.Context(), ob.fx.wallet.id,
		db.Block{
			Height:    uint32(testRescanTipTwo),
			Hash:      ob.orphanHash,
			Timestamp: ob.orphanBlock.Header.Timestamp,
		},
		db.OptionalBlockFromBlockStamp(waddrmgr.BlockStamp{
			Height:    1,
			Hash:      ob.fx.hash1,
			Timestamp: ob.fx.block1.Header.Timestamp,
		}),
		map[uint32]*chainhash.Hash{
			uint32(testRescanTipTwo): &replHash,
		},
	))
	require.NoError(t, s.store.ApplyScanBatch(
		t.Context(), db.ScanBatchParams{
			WalletID: ob.fx.wallet.id,
			SyncedBlocks: []db.Block{
				{
					Height:    uint32(testRescanTipTwo),
					Hash:      replHash,
					Timestamp: replHeader.Timestamp,
				},
				{
					Height:    uint32(testRescanTipThree),
					Hash:      block3Hash,
					Timestamp: block3Header.Timestamp,
				},
			},
		},
	))

	err := s.completeAccountRescan(t.Context())

	// Assert: Completion rejects the unrecorded height-2 replacement
	// beneath height-3 SyncedTo without launching a tail scan.
	require.NoError(t, err)
	require.Nil(t, s.activeAccountRescan)
	require.Equal(t, syncStateSynced, s.syncState())

	tip, err := s.syncedTo(t.Context())
	require.NoError(t, err)
	require.Equal(t, testRescanTipThree, tip.Height)
	require.Equal(t, block3Hash, tip.Hash)
}

// TestAccountRescanPreservesSyncingOnCanonicalCommitAfterDisconnect verifies
// against real SQLite that committing a still-canonical batch after draining a
// height-2 disconnect preserves syncStateSyncing instead of restoring
// syncStateRescanning.
func TestAccountRescanPreservesSyncingOnCanonicalCommitAfterDisconnect(
	t *testing.T) {

	t.Parallel()

	// Arrange: Seed real SQLite to orphan block 2, run a 1..1 worker over
	// canonical block 1, and queue disconnect(2) before batch commit.
	ob := newOrphanBlock2SQLiteFixture(t, false)
	s, backend := ob.fx.syncer, ob.fx.backend
	s.state.Store(uint32(syncStateRescanning))

	backend.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{ob.fx.hash1}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{ob.fx.hash1}).
		Return([]*wire.MsgBlock{ob.fx.block1}, nil).Once()
	backend.On("GetBlockHash", int64(1)).
		Return(&ob.fx.hash1, nil).Once()
	backend.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Once()
	backend.On("NotifySpent", mock.Anything).Return(nil).Once()
	expectBlock2DisconnectToFork1(
		backend, ob.fx.hash1, ob.fx.block1.Header.Timestamp,
		time.Unix(int64(testRescanTipThree), 0).UTC(),
	)

	cleanupAccountRescan(t, s, ob.ev.sub, backend)

	// Act: Fetch block 1, queue disconnect(2) to fork 1, and commit via
	// handleAccountRescanResult.
	s.startAccountRescan(
		t.Context(), newTargetScanReq(1, ob.fx.target), 1, 1, nil,
	)

	res, ok := <-s.activeAccountRescan.results
	require.True(t, ok)

	ob.ev.blockEvents <- newTestBlockEvent(
		chain.EventBlockDisconnected, testRescanTipTwo, ob.orphanHash,
		chainhash.Hash{}, ob.orphanBlock.Header.Timestamp,
	)

	err := s.handleAccountRescanResult(t.Context(), res)

	// Assert: Canonical block 1 commits tx0 while preserving Syncing.
	require.NoError(t, err)
	require.Equal(t, syncStateSyncing, s.syncState())

	gotTx0, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: ob.fx.wallet.id, Txid: ob.fx.tx0.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, gotTx0.Block)
	require.EqualValues(t, 1, gotTx0.Block.Height)
}

// TestAccountRescanStartAboveSyncedToDefersToCatchUp verifies against real
// SQLite that admitting an account rescan starting above SyncedTo keeps the
// live subscription open, transitions to syncStateSyncing without launching a
// worker, catches up via advanceChainSync, and delivers buffered mempool txns.
func TestAccountRescanStartAboveSyncedToDefersToCatchUp(t *testing.T) {
	t.Parallel()

	// Arrange: Seed real SQLite with tx0 confirmed in block 1 so tx0's
	// outpoint is watched on the live subscription and script1 sits in the
	// unpersisted lookahead window; build block 2 paying script1 and an
	// unconfirmed mempool tx spending tx0.
	fx := newSQLiteAccountRescanFixture(t)
	s, backend := fx.syncer, fx.backend
	s.state.Store(uint32(syncStateSynced))

	ev := attachTestSubscription(t, s, backend)

	backend.On("GetBlockHashes", int64(1), int64(1)).
		Return([]chainhash.Hash{fx.hash1}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{fx.hash1}).
		Return([]*wire.MsgBlock{fx.block1}, nil).Once()
	backend.On("GetBlockHash", int64(1)).
		Return(&fx.hash1, nil).Once()
	backend.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Twice()
	backend.On("NotifySpent", mock.Anything).Return(nil).Twice()

	require.NoError(t, s.requestScan(
		t.Context(), newTargetScanReq(1, fx.target),
	))
	require.NoError(t, waitForAccountRescan(t.Context(), s))

	payTx1 := newTestPaymentTx(0x41, testRescanAmountTwo, fx.script1)
	block2 := wire.NewMsgBlock(&wire.BlockHeader{
		PrevBlock: fx.hash1,
		Timestamp: time.Unix(int64(testRescanTipTwo), 0).UTC(),
	})
	require.NoError(t, block2.AddTransaction(payTx1))
	hash2 := block2.BlockHash()

	extAddr, err := address.NewAddressWitnessPubKeyHash(
		bytes.Repeat([]byte{0x99}, 20), &chainParams,
	)
	require.NoError(t, err)
	extScript, err := txscript.PayToAddrScript(extAddr)
	require.NoError(t, err)

	spendTx := wire.NewMsgTx(wire.TxVersion)
	spendTx.AddTxIn(wire.NewTxIn(
		&wire.OutPoint{Hash: fx.tx0.TxHash()}, nil, nil,
	))
	spendTx.AddTxOut(wire.NewTxOut(testRescanAmountOne/2, extScript))
	spendRec, err := wtxmgr.NewTxRecordFromMsgTx(
		spendTx, time.Unix(int64(testRescanTipThree), 0).UTC(),
	)
	require.NoError(t, err)

	backend.On("GetBestBlock").
		Return(&hash2, testRescanTipTwo, nil).Twice()
	backend.On(
		"GetBlockHashes", int64(testRescanTipTwo),
		int64(testRescanTipTwo),
	).Return([]chainhash.Hash{hash2}, nil).Once()
	backend.On("GetBlocks", []chainhash.Hash{hash2}).
		Return([]*wire.MsgBlock{block2}, nil).Once()

	cleanupAccountRescan(t, s, ev.sub, backend)

	// Act: Enter persistent live mode and admit a height-2 targeted rescan
	// while SyncedTo is still 1.
	s.inLiveMode = true
	require.NoError(t, s.requestScan(
		t.Context(), newTargetScanReq(testRescanTipTwo, fx.target),
	))
	require.NoError(t, s.waitForEvent(t.Context()))

	// Assert: Admission exits live mode and hands off via syncStateSyncing
	// with the live subscription still open and no worker launched.
	require.False(t, s.inLiveMode)
	require.NotNil(t, s.sub.Load())
	require.Equal(t, syncStateSyncing, s.syncState())
	require.Nil(t, s.activeAccountRescan)

	// Act: Buffer a filtered live connect for block 2 and publish the
	// watched unconfirmed spend during catch-up, then run advanceChainSync
	// and deliver the buffered mempool spend via waitForEvent.
	ev.blockEvents <- newTestBlockEvent(
		chain.EventBlockConnected, testRescanTipTwo, hash2, fx.hash1,
		block2.Header.Timestamp,
	)

	ev.mempoolTxns <- spendRec

	caughtUp, err := s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.False(t, caughtUp)

	caughtUp, err = s.advanceChainSync(t.Context())
	require.NoError(t, err)
	require.True(t, caughtUp)
	require.Equal(t, syncStateSynced, s.syncState())

	require.NoError(t, s.waitForEvent(t.Context()))

	// Assert: Catch-up recorded block 2's lookahead payment and the live
	// subscription delivered the unconfirmed spend without loss.
	gotPay, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: fx.wallet.id, Txid: payTx1.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, gotPay.Block)
	require.EqualValues(t, testRescanTipTwo, gotPay.Block.Height)

	gotSpend, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: fx.wallet.id, Txid: spendTx.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, gotSpend.Block)
}

// TestAccountRescanRejectsNonFinalBatchWithoutBlockingLiveEvents verifies that
// rejecting batch 1 or failing its canonical store read (including after a
// disconnect revoked readiness to Syncing) cancels the worker asynchronously
// so live events keep draining during a held batch-2 RPC.
func TestAccountRescanRejectsNonFinalBatchWithoutBlockingLiveEvents(
	t *testing.T) {

	t.Parallel()

	batch1End := int32(recoveryBatchSize)
	batch2Height := batch1End + 1
	canonHashes, _ := linkedDisconnectHeaders(
		*chainParams.GenesisHash, int(batch2Height), 0,
	)
	forkHashes, forkHeaders := linkedDisconnectHeaders(
		*chainParams.GenesisHash, int(batch2Height), 1,
	)
	tipCanon := &db.Block{
		Hash:   canonHashes[len(canonHashes)-1],
		Height: uint32(batch2Height),
	}

	tests := []struct {
		name           string
		preResultState syncState
		wantFinalState syncState
		listBlocks     []db.Block
		listErr        error
	}{
		{
			name:           "invalid tail mismatch",
			preResultState: syncStateRescanning,
			wantFinalState: syncStateSynced,
			listBlocks: []db.Block{{
				Hash:   canonHashes[batch1End-1],
				Height: uint32(batch1End),
			}},
		},
		{
			name:           "canonical read error",
			preResultState: syncStateRescanning,
			wantFinalState: syncStateSynced,
			listErr:        errDBMock,
		},
		{
			name:           "canonical read error while syncing",
			preResultState: syncStateSyncing,
			wantFinalState: syncStateSyncing,
			listErr:        errDBMock,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				t.Helper()

				// Arrange: Serve competing batch 1 while batch
				// 2 blocks in GetBlockHashes; store triggers
				// the configured validation failure.
				liveHeader := &wire.BlockHeader{
					PrevBlock: tipCanon.Hash,
					Timestamp: time.Unix(
						int64(batch2Height+1), 0,
					),
				}
				liveHash := liveHeader.BlockHash()

				s, store, backend, ev :=
					newAccountRescanMockSyncer(
						t, SyncMethodAuto,
					)
				expectEmptyAccountRescanState(store, 1)

				store.On("GetWallet", mock.Anything, "").Return(
					&db.WalletInfo{SyncedTo: tipCanon}, nil,
				).Times(3)
				store.On("ListSyncedBlocks",
					mock.Anything,
					db.ListSyncedBlocksQuery{
						WalletID: testRescanWalletID,
						StartHeight: uint32(
							batch1End,
						),
						EndHeight: uint32(batch1End),
					},
				).Return(tc.listBlocks, tc.listErr).Once()
				store.On("ApplyTxBatch",
					mock.Anything, mock.Anything,
				).Return(nil).Once()

				batch2Held := make(chan struct{})
				releaseBatch2 := make(chan struct{})
				release := sync.OnceFunc(func() {
					close(releaseBatch2)
				})

				backend.On("GetBlockHashes",
					int64(1), int64(batch1End),
				).Return(forkHashes[:batch1End], nil).Once()
				backend.On("GetBlockHeaders",
					forkHashes[:batch1End],
				).Return(forkHeaders[:batch1End], nil).Once()
				backend.On("GetBlockHash",
					int64(batch1End),
				).Return(&forkHashes[batch1End-1], nil).Once()
				backend.On("GetBlockHashes",
					int64(batch2Height),
					int64(batch2Height),
				).Run(func(mock.Arguments) {
					close(batch2Held)
					<-releaseBatch2
				}).Return(forkHashes[batch1End:], nil).Once()
				backend.On("GetBlockHeaders",
					forkHashes[batch1End:],
				).Return(forkHeaders[batch1End:], nil).Once()

				cleanupAccountRescan(
					t, s, ev.sub, store, backend,
				)
				t.Cleanup(release)

				require.NoError(t, s.requestScan(
					t.Context(),
					newAccountRescanImportedReq(),
				))

				// Act: Pull batch 1 so batch 2 blocks in
				// GetBlockHashes, set pre-result readiness,
				// handle batch 1's failure, and deliver a live
				// connect while batch 2 is still held.
				require.NoError(t, s.waitForEvent(t.Context()))
				res, ok := <-s.activeAccountRescan.results
				require.True(t, ok)
				<-batch2Held

				s.state.Store(uint32(tc.preResultState))
				require.NoError(
					t, s.handleAccountRescanResult(
						t.Context(), res,
					),
				)

				ev.blockEvents <- newTestBlockEvent(
					chain.EventBlockConnected,
					batch2Height+1, liveHash,
					tipCanon.Hash, liveHeader.Timestamp,
				)

				require.NoError(t, s.waitForEvent(t.Context()))

				// Assert: Live connect drained while batch 2
				// remained blocked; releasing batch 2 finishes
				// asynchronous teardown into wantFinalState.
				require.Empty(t, ev.blockEvents)
				require.NotNil(t, s.activeAccountRescan)

				release()
				require.NoError(
					t, waitForAccountRescan(t.Context(), s),
				)
				require.Nil(t, s.activeAccountRescan)
				require.Equal(
					t, tc.wantFinalState, s.syncState(),
				)
			})
		})
	}
}

// TestAccountRescanApplyBatchErrAfterDisconnect verifies that after a drained
// disconnect revokes readiness to Syncing, a definite ApplyScanBatch error
// stops the account rescan locally while an indeterminate commit error
// escalates explicitly by cause, both preserving syncStateSyncing.
func TestAccountRescanApplyBatchErrAfterDisconnect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		applyErr error
		wantErr  error
	}{
		{
			name:     "definite write error stops locally",
			applyErr: errDBMock,
			wantErr:  nil,
		},
		{
			name: "ambiguous commit escalates",
			applyErr: &dbruntime.AmbiguousTxCommitError{
				Err: errDBMock,
			},
			wantErr: dbruntime.ErrAmbiguousTxCommit,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Run a 1..1 worker while synced to height 2,
			// queue disconnect(2) so drainBlockEvents rewinds to
			// height 1 and revokes readiness to Syncing, and fail
			// ApplyScanBatch with tc.applyErr.
			s, store, backend, ev := newAccountRescanMockSyncer(
				t, SyncMethodAuto,
			)
			expectEmptyAccountRescanState(store, 1)
			s.state.Store(uint32(syncStateRescanning))

			hashes, headers := linkedDisconnectHeaders(
				*chainParams.GenesisHash,
				int(testRescanTipTwo), 0,
			)
			tipOne := &db.Block{
				Hash:      hashes[0],
				Height:    1,
				Timestamp: headers[0].Timestamp,
			}
			tipTwo := &db.Block{
				Hash:      hashes[1],
				Height:    uint32(testRescanTipTwo),
				Timestamp: headers[1].Timestamp,
			}

			currentWallet := &db.WalletInfo{SyncedTo: tipTwo}
			store.On("GetWallet", mock.Anything, "").
				Return(currentWallet, nil).Twice()
			store.On("ListSyncedBlocks",
				mock.Anything, db.ListSyncedBlocksQuery{
					WalletID:    testRescanWalletID,
					StartHeight: 0,
					EndHeight:   1,
				},
			).Return([]db.Block{
				{Hash: *chainParams.GenesisHash, Height: 0},
				*tipOne,
			}, nil).Once()
			store.On("ListTxns", mock.Anything, mock.Anything).
				Return([]db.TxInfo(nil), nil).Once()
			store.On("DisconnectBlock",
				mock.Anything, testRescanWalletID,
				mock.Anything, mock.Anything, mock.Anything,
			).Run(func(mock.Arguments) {
				currentWallet.SyncedTo = tipOne
			}).Return(nil).Once()
			store.On("ApplyScanBatch",
				mock.Anything, mock.Anything,
			).Return(tc.applyErr).Once()

			backend.On("GetBlockHashes", int64(1), int64(1)).
				Return(hashes[:1], nil).Once()
			backend.On("GetBlockHeaders", hashes[:1]).
				Return(headers[:1], nil).Once()
			backend.On("GetBlockHash", int64(1)).
				Return(&hashes[0], nil).Once()
			expectBlock2DisconnectToFork1(
				backend, hashes[0], headers[0].Timestamp,
				time.Unix(int64(testRescanTipThree), 0).UTC(),
			)

			cleanupAccountRescan(t, s, ev.sub, store, backend)

			// Act: Start the height-1 worker, pull its batch,
			// queue disconnect(2), and handle the batch result.
			s.startAccountRescan(
				t.Context(), newAccountRescanImportedReq(),
				1, 1, nil,
			)

			res, ok := <-s.activeAccountRescan.results
			require.True(t, ok)

			ev.blockEvents <- newTestBlockEvent(
				chain.EventBlockDisconnected,
				testRescanTipTwo, hashes[1],
				chainhash.Hash{}, headers[1].Timestamp,
			)

			err := s.handleAccountRescanResult(t.Context(), res)

			// Assert: Escalation matches tc.wantErr, worker clears,
			// subscription stays open, and Syncing is preserved.
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, s.activeAccountRescan)
			require.NotNil(t, s.sub.Load())
			require.Equal(t, syncStateSyncing, s.syncState())
		})
	}
}
