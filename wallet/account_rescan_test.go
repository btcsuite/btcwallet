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
