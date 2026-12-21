package kvdb

import (
	"bytes"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// succeedThenFailSyncedAddrStore writes the synced-to block through the real
// manager, then reports an induced failure so the walletdb transaction rolls
// back after the manager's in-memory tip has already advanced.
type succeedThenFailSyncedAddrStore struct {
	*waddrmgr.Manager

	beforeRestore func()
}

// SetSyncedTo writes the synced-to block before injecting the configured
// post-write failure.
func (s *succeedThenFailSyncedAddrStore) SetSyncedTo(
	ns walletdb.ReadWriteBucket, bs *waddrmgr.BlockStamp) error {

	err := s.Manager.SetSyncedTo(ns, bs)
	if err != nil {
		return err
	}

	return errInducedFailure
}

// RestoreSyncedToIfCurrent runs an optional hook before delegating the
// conditional restore to the wrapped manager.
func (s *succeedThenFailSyncedAddrStore) RestoreSyncedToIfCurrent(
	previous, current waddrmgr.BlockStamp) bool {

	if s.beforeRestore != nil {
		beforeRestore := s.beforeRestore
		s.beforeRestore = nil

		beforeRestore()
	}

	return s.Manager.RestoreSyncedToIfCurrent(previous, current)
}

// TestCreateTxUnminedWithCreditSuccess verifies that kvdb.Store records an
// unmined transaction, label, credit, and address-used state through wtxmgr.
func TestCreateTxUnminedWithCreditSuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	addr, script := newTestAddressScript(t)
	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Internal").Return(true).Maybe()
	managedAddr.On("Address").Return(addr).Maybe()
	managedAddr.On("AddrType").Return(waddrmgr.WitnessPubKey).Maybe()
	managedAddr.On("Imported").Return(false).Maybe()
	managedAddr.On("InternalAccount").Return(uint32(0)).Maybe()
	managedAddr.On("Compressed").Return(true).Maybe()
	managedAddr.On("AddrHash").Return([]byte(nil)).Maybe()
	managedAddr.On("Used", mock.Anything).Return(false).Maybe()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	addrStore.On("Address", mock.Anything, mock.Anything).
		Return(managedAddr, nil)
	addrStore.On("MarkUsed", mock.Anything, mock.Anything).Return(nil)
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{60},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 7_000, PkScript: script})

	label := "published"
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: 0,
		Tx:       txMsg,
		Received: time.Unix(1710003000, 0),
		Status:   db.TxStatusPublished,
		Label:    label,
		Credits:  map[uint32]address.Address{0: addr},
	})
	require.NoError(t, err)

	txid := txMsg.TxHash()
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &txid)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Equal(t, label, details.Label)
		require.Len(t, details.Credits, 1)
		require.Equal(t, uint32(0), details.Credits[0].Index)
		require.True(t, details.Credits[0].Change)

		return nil
	})
	require.NoError(t, err)
	addrStore.AssertCalled(t, "MarkUsed", mock.Anything, mock.Anything)
}

// TestCreateTxDuplicateReturnsStoreError verifies that duplicate unmined tx
// inserts are translated to db.ErrTxAlreadyExists.
func TestCreateTxDuplicateReturnsStoreError(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 61)
	txMsg.AddTxOut(&wire.TxOut{Value: 8_000, PkScript: []byte{0x51}})

	params := db.CreateTxParams{
		WalletID: 0,
		Tx:       txMsg,
		Received: time.Unix(1710003100, 0),
		Status:   db.TxStatusPublished,
	}
	err := store.CreateTx(t.Context(), params)
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), params)
	require.ErrorIs(t, err, db.ErrTxAlreadyExists)
}

// TestCreateTxPersistsPendingStatus verifies kvdb round-trips pending
// transactions through its status side bucket.
func TestCreateTxPersistsPendingStatus(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 77)
	txMsg.AddTxOut(&wire.TxOut{Value: 8_000, PkScript: []byte{0x51}})

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: 0,
		Tx:       txMsg,
		Received: time.Unix(1710004300, 0),
		Status:   db.TxStatusPending,
	})
	require.NoError(t, err)

	txid := txMsg.TxHash()
	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     txid,
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPending, info.Status)

	detail, err := store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: 0,
		Txid:     txid,
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPending, detail.Status)

	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    0,
		UnminedOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, infos, 1)
	require.Equal(t, db.TxStatusPending, infos[0].Status)

	details, err := store.ListTxDetails(
		t.Context(), db.ListTxDetailsQuery{
			WalletID:    0,
			StartHeight: -1,
			EndHeight:   -1,
		},
	)
	require.NoError(t, err)
	require.Len(t, details, 1)
	require.Equal(t, db.TxStatusPending, details[0].Status)
}

// TestCreateTxCreditAddrMismatch verifies that crediting an output with an
// address that the output script does not pay to is rejected, so a caller
// cannot corrupt UTXO ownership by mislabeling a credit.
func TestCreateTxCreditAddrMismatch(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	// The output pays to one address, but the credit claims otherAddr,
	// which the output script does not contain.
	_, script := newTestAddressScript(t)
	otherAddr, _ := newTestAddressScript(t)

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{63},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 7_000, PkScript: script})

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: 0,
		Tx:       txMsg,
		Received: time.Unix(1710003200, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: otherAddr},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)
}

// TestCreateTxCreditBareMultisigMember verifies that crediting a bare-multisig
// output with one of its member pubkeys is accepted. Membership, not equality,
// is required so a wallet that owns one key in a multisig script still records
// the credit.
func TestCreateTxCreditBareMultisigMember(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	// Build a 1-of-2 bare-multisig script and credit it with the first
	// member's pubkey address.
	memberAddr, multiSigScript := newMultisigScript(t)

	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Internal").Return(false).Maybe()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	addrStore.On("Address", mock.Anything, mock.Anything).
		Return(managedAddr, nil)
	addrStore.On("MarkUsed", mock.Anything, mock.Anything).Return(nil)
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{65},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 5_000, PkScript: multiSigScript})

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: 0,
		Tx:       txMsg,
		Received: time.Unix(1710003400, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: memberAddr},
	})
	require.NoError(t, err)

	addrStore.AssertCalled(t, "MarkUsed", mock.Anything, mock.Anything)
}

// TestCreateTxCreditlessSucceeds verifies that a credit-less (sweep) tx is
// recorded even without the address-manager namespace, since the namespace is
// only consulted when recording credits.
func TestCreateTxCreditlessSucceeds(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	// Deliberately omit newAddrmgrNamespace: a credit-less tx must not
	// require the address-manager bucket.
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 64)
	txMsg.AddTxOut(&wire.TxOut{Value: 6_000, PkScript: []byte{0x51}})

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: 0,
		Tx:       txMsg,
		Received: time.Unix(1710003300, 0),
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	txid := txMsg.TxHash()
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &txid)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Empty(t, details.Credits)

		return nil
	})
	require.NoError(t, err)
}

// TestCreateTxCreditMissingAddrStore verifies credited transactions fail with a
// domain error instead of panicking when the address manager is unavailable.
func TestCreateTxCreditMissingAddrStore(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	addr, script := newTestAddressScript(t)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{74},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 6_000, PkScript: script})

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: 0,
		Tx:       txMsg,
		Received: time.Unix(1710003900, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: addr},
	})
	require.ErrorIs(t, err, errMissingAddrStore)
}

// TestCreateTxCreditNilFallback verifies that a nil credit address records the
// credit via the output's own script, matching the documented
// CreateTxParams.Credits fallback and the SQL backends. The nil path must not
// consult the address manager (no Address/MarkUsed lookup) and must not panic.
func TestCreateTxCreditNilFallback(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	// The addrmgr namespace is still required because the credit set is
	// non-empty, even though the nil credit itself never reads an address.
	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	_, script := newTestAddressScript(t)

	// A non-nil addrStore is required by CreateTx whenever there are
	// credits, but the nil-credit path must only read ChainParams and never
	// resolve or mark an address. Register no Address/MarkUsed expectations
	// so a regression that consults the address manager surfaces here.
	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{66},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 4_000, PkScript: script})

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: 0,
		Tx:       txMsg,
		Received: time.Unix(1710003500, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	// The credit is recorded from the output index alone, with change
	// cleared because there is no resolved derivation branch.
	txid := txMsg.TxHash()
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &txid)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Len(t, details.Credits, 1)
		require.Equal(t, uint32(0), details.Credits[0].Index)
		require.False(t, details.Credits[0].Change)

		return nil
	})
	require.NoError(t, err)

	// The address manager must not have been consulted for a nil credit.
	addrStore.AssertNotCalled(t, "Address", mock.Anything, mock.Anything)
	addrStore.AssertNotCalled(t, "MarkUsed", mock.Anything, mock.Anything)
}

// TestInvalidateUnminedTxSuccess verifies that kvdb.Store removes one unmined
// transaction through the legacy transaction store.
func TestInvalidateUnminedTxSuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{62},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 9_000, PkScript: []byte{0x51}})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		return txStore.InsertTx(ns, rec, nil)
	})
	require.NoError(t, err)

	err = store.InvalidateUnminedTx(
		t.Context(), db.InvalidateUnminedTxParams{
			WalletID: 0,
			Txid:     rec.Hash,
		},
	)
	require.NoError(t, err)

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &rec.Hash)
		require.NoError(t, err)
		require.Nil(t, details)

		return nil
	})
	require.NoError(t, err)
}

// TestInvalidateUnminedTxRejectsConfirmed verifies that confirmed transactions
// cannot be invalidated through the unmined-only kvdb path.
func TestInvalidateUnminedTxRejectsConfirmed(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	rec := insertConfirmedTx(t, dbConn, txStore, 144)

	err := store.InvalidateUnminedTx(
		t.Context(), db.InvalidateUnminedTxParams{
			WalletID: 0,
			Txid:     rec.Hash,
		},
	)
	require.ErrorIs(t, err, db.ErrInvalidateTx)
}

// TestRewindWalletKeepsCoinbaseSpends verifies that a manual rewind detaches
// confirmed transactions above the rewind point like the SQL backends: ordinary
// transactions become unmined, while coinbases stay confirmed in their blocks
// and their spends, unmined or confirmed, stay published and keep the coinbase
// outputs spent. The legacy wtxmgr rollback alone would delete the coinbases
// and every spend of them.
func TestRewindWalletKeepsCoinbaseSpends(t *testing.T) {
	t.Parallel()

	// Arrange: above rewind point 100, confirm a coinbase below the first
	// ordinary transaction, an ordinary payment, a coinbase with an unmined
	// spend, and a coinbase with a confirmed spend, all paying the wallet.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	mgr := newAddrStore(t, dbConn)
	t.Cleanup(mgr.Close)
	store := NewStore(dbConn, txStore, mgr)

	scopedMgr, err := mgr.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
	require.NoError(t, err)

	// Each transaction pays its own wallet address, so every coinbase has
	// its own txid.
	nextScript := func() []byte {
		t.Helper()

		var pkScript []byte

		update := func(tx walletdb.ReadWriteTx) error {
			ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

			addrs, err := scopedMgr.NextExternalAddresses(
				ns, waddrmgr.DefaultAccountNum, 1,
			)
			if err != nil {
				return err
			}

			addr := addrs[0].Address()
			pkScript, err = txscript.PayToAddrScript(addr)

			return err
		}
		require.NoError(t, walletdb.Update(dbConn, update))

		return pkScript
	}
	newTx := func(input wire.OutPoint, value int64) *wire.MsgTx {
		msg := wire.NewMsgTx(2)
		msg.AddTxIn(&wire.TxIn{PreviousOutPoint: input})
		msg.AddTxOut(&wire.TxOut{Value: value, PkScript: nextScript()})

		return msg
	}
	coinbaseInput := wire.OutPoint{Index: wire.MaxPrevOutIndex}
	spendOf := func(parent *wire.MsgTx) wire.OutPoint {
		return wire.OutPoint{Hash: parent.TxHash()}
	}
	// A confirmed transaction is recorded the way the syncer records it,
	// by scanning its block; an unmined one by CreateTx.
	record := func(msg *wire.MsgTx, height uint32) {
		t.Helper()

		params := db.CreateTxParams{
			Tx:       msg,
			Received: time.Unix(1, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}
		if height == 0 {
			require.NoError(t, store.CreateTx(t.Context(), params))

			return
		}

		block := db.Block{
			Hash:      chainhash.Hash{byte(height)},
			Height:    height,
			Timestamp: time.Unix(int64(height), 0),
		}
		params.Block = &block

		err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
			Transactions: []db.CreateTxParams{params},
			SyncedBlocks: []db.Block{block},
		})
		require.NoError(t, err)
	}

	lowCoinbase := newTx(coinbaseInput, 5_000)
	payment := newTx(wire.OutPoint{Hash: chainhash.Hash{9}}, 3_000)
	unminedParent := newTx(coinbaseInput, 5_000)
	unminedSpend := newTx(spendOf(unminedParent), 4_000)
	minedParent := newTx(coinbaseInput, 5_000)
	minedSpend := newTx(spendOf(minedParent), 4_500)

	record(lowCoinbase, 101)
	record(payment, 102)
	record(unminedParent, 103)
	record(minedParent, 104)
	record(minedSpend, 105)
	record(unminedSpend, 0)

	// Act: rewind the wallet to height 100 for a manual rescan.
	err = store.RewindWallet(t.Context(), db.RewindWalletParams{
		Block: db.Block{
			Hash:      chainhash.Hash{100},
			Height:    100,
			Timestamp: time.Unix(100, 0),
		},
	})
	require.NoError(t, err)

	// Assert: every transaction stays published, coinbases keep their
	// blocks, ordinary transactions are unmined, and only the outputs
	// nothing spends remain unspent. The sync tip moved to 100.
	for _, want := range []struct {
		msg     *wire.MsgTx
		height  uint32
		unspent bool
	}{
		{lowCoinbase, 101, true},
		{payment, 0, true},
		{unminedParent, 103, false},
		{unminedSpend, 0, true},
		{minedParent, 104, false},
		{minedSpend, 0, true},
	} {
		info, err := store.GetTx(t.Context(), db.GetTxQuery{
			Txid: want.msg.TxHash(),
		})
		require.NoError(t, err)
		require.Equal(t, db.TxStatusPublished, info.Status)

		if want.height == 0 {
			require.Nil(t, info.Block)
		} else {
			require.NotNil(t, info.Block)
			require.Equal(t, want.height, info.Block.Height)
		}

		_, err = store.GetUtxo(t.Context(), db.GetUtxoQuery{
			OutPoint: spendOf(want.msg),
		})
		if want.unspent {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, db.ErrUtxoNotFound)
		}
	}

	require.Equal(t, int32(100), mgr.SyncedTo().Height)
}

// TestRewindWalletStaleCoinbaseDisconnects verifies that a coinbase a rewind
// keeps in a stale block does not survive the rescan. A Resync can rewind past
// a reorg the Wallet has not processed yet. The rewind keeps the coinbase in
// its stale block, which makes the rescan of the replacement fail with
// ErrBlockMismatch (TestApplyScanBatchRejectsStaleBlock). The syncer then
// looks the stale block up and disconnects it, so the stale hash must still
// be listed and the disconnect must drop the coinbase before it can mature.
func TestRewindWalletStaleCoinbaseDisconnects(t *testing.T) {
	t.Parallel()

	// Arrange: sync the stale branch through block 103, whose coinbase
	// pays the wallet, then rewind to 100 for a manual rescan.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	mgr := newAddrStore(t, dbConn)
	t.Cleanup(mgr.Close)
	store := NewStore(dbConn, txStore, mgr)

	staleHash := func(height int32) chainhash.Hash {
		return chainhash.Hash{0xA0, byte(height)}
	}
	newHash := func(height int32) chainhash.Hash {
		return chainhash.Hash{0xB0, byte(height)}
	}

	msg := wire.NewMsgTx(2)
	msg.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: wire.MaxPrevOutIndex},
	})
	msg.AddTxOut(&wire.TxOut{Value: 50 * 1e8, PkScript: []byte{0x51}})
	coinbase, err := wtxmgr.NewTxRecordFromMsgTx(msg, time.Unix(103, 0))
	require.NoError(t, err)

	stale := wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Height: 103, Hash: staleHash(103)},
		Time:  time.Unix(103, 0),
	}

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		addrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		for height := int32(101); height <= 103; height++ {
			err := mgr.SetSyncedTo(addrNs, &waddrmgr.BlockStamp{
				Height:    height,
				Hash:      staleHash(height),
				Timestamp: time.Unix(int64(height), 0),
			})
			if err != nil {
				return err
			}
		}

		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)

		err := txStore.InsertTx(ns, coinbase, &stale)
		if err != nil {
			return err
		}

		return txStore.AddCredit(ns, coinbase, &stale, 0, false)
	})
	require.NoError(t, err)

	rewindTo := db.Block{
		Hash:      chainhash.Hash{100},
		Height:    100,
		Timestamp: time.Unix(100, 0),
	}
	err = store.RewindWallet(t.Context(), db.RewindWalletParams{
		Block: rewindTo,
	})
	require.NoError(t, err)

	// The rewind keeps the coinbase in its stale block, the record the
	// rescan of the replacement trips over.
	requireMinedIn(t, dbConn, txStore, coinbase.Hash, stale.Block)

	replacement := make([]db.Block, 0, 3)

	canonical := make(map[uint32]*chainhash.Hash, 3)
	for height := int32(101); height <= 103; height++ {
		hash := newHash(height)
		replacement = append(replacement, db.Block{
			Hash:      hash,
			Height:    uint32(height),
			Timestamp: time.Unix(int64(height), 0),
		})
		canonical[uint32(height)] = &hash
	}

	// Act: look up and disconnect the stale block, as the syncer does when
	// the rescan reports the mismatch.
	listed, err := store.ListSyncedBlocks(t.Context(), db.ListSyncedBlocksQuery{
		StartHeight: 103,
		EndHeight:   103,
	})
	require.NoError(t, err)
	require.Equal(t, staleHash(103), listed[0].Hash)

	err = store.DisconnectBlock(t.Context(), 0, db.Block{
		Hash:      staleHash(103),
		Height:    103,
		Timestamp: time.Unix(103, 0),
	}, &rewindTo, canonical)
	require.NoError(t, err)

	// Assert: the coinbase is gone and the replacement branch applies.
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		details, err := txStore.TxDetails(
			tx.ReadBucket(wtxmgrNamespaceKey), &coinbase.Hash,
		)
		require.NoError(t, err)
		require.Nil(t, details)

		return nil
	})
	require.NoError(t, err)

	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		SyncedBlocks: replacement,
	})
	require.NoError(t, err)
	require.Equal(t, newHash(103), mgr.SyncedTo().Hash)
}

// TestRewindWalletRejectsStaleTarget verifies that a manual rewind fails with
// ErrBlockMismatch, like the SQL backends, when its target replaces a block
// the tx store still records. The rescan starts above the target and would
// never meet the stale block, so its transactions would stay confirmed. The
// rejected rewind writes nothing, and a rewind to the recorded block applies.
func TestRewindWalletRejectsStaleTarget(t *testing.T) {
	t.Parallel()

	// Arrange: record a wallet transaction mined in block 103.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	mgr := newAddrStore(t, dbConn)
	t.Cleanup(mgr.Close)
	store := NewStore(dbConn, txStore, mgr)

	stale := wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Height: 103, Hash: chainhash.Hash{0xA3}},
		Time:  time.Unix(103, 0),
	}
	txHash := recordMinedTx(t, dbConn, txStore, stale)
	tip := mgr.SyncedTo()

	// Act: rewind to a replacement block at the same height.
	err := store.RewindWallet(t.Context(), db.RewindWalletParams{
		Block: db.Block{
			Hash:      chainhash.Hash{0xB3},
			Height:    103,
			Timestamp: time.Unix(103, 0),
		},
	})

	// Assert: the tip and the recorded block are unchanged, and the
	// recorded block itself is still a valid target.
	require.ErrorIs(t, err, db.ErrBlockMismatch)
	require.Equal(t, tip, mgr.SyncedTo())
	requireMinedIn(t, dbConn, txStore, txHash, stale.Block)

	err = store.RewindWallet(t.Context(), db.RewindWalletParams{
		Block: db.Block{
			Hash:      stale.Hash,
			Height:    103,
			Timestamp: stale.Time,
		},
	})
	require.NoError(t, err)
	require.Equal(t, stale.Hash, mgr.SyncedTo().Hash)
}

// TestRewindWalletPreservesSparseBirthday verifies that a manual rewind can
// reach a birthday checkpoint without a predecessor or changing verification.
func TestRewindWalletPreservesSparseBirthday(t *testing.T) {
	t.Parallel()

	// Arrange: Persist a later tip before the birthday marker so its preceding
	// block was never recorded, as happens with sparse birthday checkpoints.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	addrStore := newAddrStore(t, dbConn)
	t.Cleanup(addrStore.Close)
	store := NewStore(dbConn, newTxStore(t, dbConn), addrStore)
	currentTip := waddrmgr.BlockStamp{
		Hash:      chainhash.Hash{20},
		Height:    20,
		Timestamp: time.Unix(1710004200, 0).UTC(),
	}
	birthday := waddrmgr.BlockStamp{
		Hash:      chainhash.Hash{10},
		Height:    10,
		Timestamp: time.Unix(1710004100, 0).UTC(),
	}

	writeSyncedTo(t, dbConn, addrStore, currentTip)
	writeBirthdayBlock(t, dbConn, addrStore, birthday, false)

	// Act: Request the ordinary wallet-scoped manual rewind, which must not
	// require a birthday predecessor or promote its unverified marker.
	err := store.RewindWallet(t.Context(), db.RewindWalletParams{
		Block: db.Block{
			Hash:      birthday.Hash,
			Height:    uint32(birthday.Height),
			Timestamp: birthday.Timestamp,
		},
	})

	// Assert: The new tip is committed while the durable birthday identity and
	// verification flag survive the temporary deletion within the update.
	require.NoError(t, err)
	require.Equal(t, birthday, addrStore.SyncedTo())
	retained, verified := readBirthdayBlock(t, dbConn, addrStore)
	require.Equal(t, birthday.Height, retained.Height)
	require.Equal(t, birthday.Hash, retained.Hash)
	require.True(t, birthday.Timestamp.Equal(retained.Timestamp))
	require.False(t, verified)
}

// TestRewindWalletRestoresStateOnCommitFailure verifies that a rejected manual
// rewind leaves both persisted birthday metadata and the live tip unchanged.
func TestRewindWalletRestoresStateOnCommitFailure(t *testing.T) {
	t.Parallel()

	// Arrange: Use the same sparse birthday boundary, but reject the completed
	// write transaction after SetSyncedTo has already changed the live cache.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	addrStore := newAddrStore(t, dbConn)
	t.Cleanup(addrStore.Close)

	currentTip := waddrmgr.BlockStamp{
		Hash:      chainhash.Hash{20},
		Height:    20,
		Timestamp: time.Unix(1710004200, 0).UTC(),
	}
	birthday := waddrmgr.BlockStamp{
		Hash:      chainhash.Hash{10},
		Height:    10,
		Timestamp: time.Unix(1710004100, 0).UTC(),
	}

	writeSyncedTo(t, dbConn, addrStore, currentTip)
	writeBirthdayBlock(t, dbConn, addrStore, birthday, true)
	failingDB := &commitFailDB{
		DB:       dbConn,
		failNext: true,
	}
	store := NewStore(failingDB, newTxStore(t, dbConn), addrStore)

	// Act: Finish the rewind's mutations, then inject the existing fixture's
	// commit failure to exercise transaction rollback and cache restoration.
	err := store.RewindWallet(t.Context(), db.RewindWalletParams{
		Block: db.Block{
			Hash:      birthday.Hash,
			Height:    uint32(birthday.Height),
			Timestamp: birthday.Timestamp,
		},
	})

	// Assert: The original cache and durable birthday state remain visible;
	// reopening within a read transaction independently checks the saved tip.
	require.ErrorIs(t, err, errInjectedCommit)
	require.Equal(t, currentTip, addrStore.SyncedTo())
	retained, verified := readBirthdayBlock(t, dbConn, addrStore)
	require.Equal(t, birthday.Height, retained.Height)
	require.Equal(t, birthday.Hash, retained.Hash)
	require.True(t, birthday.Timestamp.Equal(retained.Timestamp))
	require.True(t, verified)

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		persisted, err := waddrmgr.Open(
			tx.ReadBucket(waddrmgr.NamespaceKey), []byte("pub"),
			&chaincfg.SimNetParams,
		)
		if err != nil {
			return err
		}
		defer persisted.Close()

		tip := persisted.SyncedTo()
		require.Equal(t, currentTip.Height, tip.Height)
		require.Equal(t, currentTip.Hash, tip.Hash)
		require.True(t, currentTip.Timestamp.Equal(tip.Timestamp))

		return nil
	})
	require.NoError(t, err)
}

// TestUpdateTxLabelOnlySuccess verifies that kvdb.Store can apply a label-only
// UpdateTx patch through the legacy label path.
func TestUpdateTxLabelOnlySuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{10},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		return txStore.InsertTx(ns, rec, nil)
	})
	require.NoError(t, err)

	label := "new label"
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: 0,
		Txid:     rec.Hash,
		Label:    &label,
	})
	require.NoError(t, err)

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &rec.Hash)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Equal(t, label, details.Label)

		return nil
	})
	require.NoError(t, err)
}

// TestUpdateTxLabelOnlyNotFound verifies not-found propagation for label-only
// UpdateTx patches.
func TestUpdateTxLabelOnlyNotFound(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	label := "missing"
	err := store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: 0,
		Txid:     chainhash.Hash{99},
		Label:    &label,
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
}

// TestUpdateTxRejectsUnsupportedPatches verifies that unsupported kvdb update
// paths fail explicitly.
func TestUpdateTxRejectsUnsupportedPatches(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	state := &db.UpdateTxState{Status: db.TxStatusPublished}
	err := store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: 0,
		Txid:     chainhash.Hash{1},
		State:    state,
	})
	require.ErrorIs(t, err, errNotImplemented)
}

// TestUpdateTxEmptyLabelClears verifies that an empty label removes the label
// a transaction already had, which is what the Store contract means by an
// empty label and what the SQL backends do with one.
func TestUpdateTxEmptyLabelClears(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{11},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, time.Now())
	require.NoError(t, err)

	label := "old label"
	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		err := txStore.InsertTx(ns, rec, nil)
		if err != nil {
			return err
		}

		return txStore.PutTxLabel(ns, rec.Hash, label)
	})
	require.NoError(t, err)

	empty := ""
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: 0,
		Txid:     rec.Hash,
		Label:    &empty,
	})
	require.NoError(t, err)

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		// The label reads back as absent rather than as a stored empty
		// value, which is the only form this store can report without
		// erroring.
		details, err := txStore.TxDetails(ns, &rec.Hash)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Empty(t, details.Label)

		return nil
	})
	require.NoError(t, err)
}

// TestUpdateTxEmptyLabelWithoutLabel verifies that clearing a label a
// transaction never had succeeds. The caller asked for a transaction with no
// label and already has one, so there is nothing to refuse.
func TestUpdateTxEmptyLabelWithoutLabel(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{13},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		return txStore.InsertTx(ns, rec, nil)
	})
	require.NoError(t, err)

	empty := ""
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: 0,
		Txid:     rec.Hash,
		Label:    &empty,
	})
	require.NoError(t, err)

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &rec.Hash)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Empty(t, details.Label)

		return nil
	})
	require.NoError(t, err)
}

// TestUpdateTxLongLabelPreservesLegacyError verifies that label length
// validation remains owned by the legacy kvdb path.
func TestUpdateTxLongLabelPreservesLegacyError(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{12},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		return txStore.InsertTx(ns, rec, nil)
	})
	require.NoError(t, err)

	longLabel := make([]byte, wtxmgr.TxLabelLimit+1)
	label := string(longLabel)
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: 0,
		Txid:     rec.Hash,
		Label:    &label,
	})
	require.ErrorIs(t, err, wtxmgr.ErrLabelTooLong)
}

// TestGetTxSummarySuccess verifies that kvdb.Store adapts legacy tx details to
// the db-native summary model.
func TestGetTxSummarySuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{20},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 2_000, PkScript: []byte{0x51}})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		return txStore.InsertTx(ns, rec, nil)
	})
	require.NoError(t, err)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     rec.Hash,
	})
	require.NoError(t, err)
	require.Equal(t, rec.Hash, info.Hash)
	require.Equal(t, rec.SerializedTx, info.SerializedTx)
	require.Equal(t, rec.Received.UTC().Unix(), info.Received.Unix())
	require.Nil(t, info.Block)
	require.Equal(t, db.TxStatusPublished, info.Status)
}

// TestGetTxDetailSuccess verifies that kvdb.Store adapts legacy tx details to
// the db-native detail model.
func TestGetTxDetailSuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	funding, spend := insertSpendChain(t, dbConn, txStore)

	detail, err := store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: 0,
		Txid:     spend.Hash,
	})
	require.NoError(t, err)
	require.Equal(t, spend.Hash, detail.Hash)
	require.Nil(t, detail.Block)
	require.Equal(t, db.TxStatusPublished, detail.Status)
	require.Len(t, detail.OwnedInputs, 1)
	require.Len(t, detail.OwnedOutputs, 2)
	require.Equal(t, funding.Hash, spend.MsgTx.TxIn[0].PreviousOutPoint.Hash)
	require.Equal(t, uint32(0), detail.OwnedInputs[0].Index)
	require.Equal(t, btcutil.Amount(2_000), detail.OwnedInputs[0].Amount)
	require.Equal(t, uint32(0), detail.OwnedOutputs[0].Index)
	require.Equal(t, btcutil.Amount(900), detail.OwnedOutputs[0].Amount)
	require.Equal(t, uint32(1), detail.OwnedOutputs[1].Index)
	require.Equal(t, btcutil.Amount(800), detail.OwnedOutputs[1].Amount)
}

// TestGetTxSummaryNotFound verifies that kvdb.Store reports missing
// transactions through db.ErrTxNotFound.
func TestGetTxSummaryNotFound(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	_, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     chainhash.Hash{42},
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
}

// TestListTxnsSummaryUnminedOnlySuccess verifies that kvdb.Store can list the
// legacy unmined set through the db-native summary API.
func TestListTxnsSummaryUnminedOnlySuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{21},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 2_500, PkScript: []byte{0x51}})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		return txStore.InsertTx(ns, rec, nil)
	})
	require.NoError(t, err)

	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    0,
		UnminedOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, infos, 1)
	require.Equal(t, rec.Hash, infos[0].Hash)
	require.Nil(t, infos[0].Block)
	require.Equal(t, db.TxStatusPublished, infos[0].Status)
}

// TestListTxnsSummaryConfirmedRangeSuccess verifies that kvdb.Store can adapt
// the legacy confirmed range iterator to the db-native summary API.
func TestListTxnsSummaryConfirmedRangeSuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	rec := insertConfirmedTx(t, dbConn, txStore, 144)

	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    0,
		StartHeight: 144,
		EndHeight:   144,
	})
	require.NoError(t, err)
	require.Len(t, infos, 1)
	require.Equal(t, rec.Hash, infos[0].Hash)
	require.NotNil(t, infos[0].Block)
	require.Equal(t, uint32(144), infos[0].Block.Height)
	require.Equal(t, db.TxStatusPublished, infos[0].Status)
}

// TestListTxnsSummaryBoundedRange verifies that kvdb summary reads preserve the
// confirmed height bounds.
func TestListTxnsSummaryBoundedRange(t *testing.T) {
	t.Parallel()

	// Arrange: Insert confirmed txns inside and after the requested height
	// range.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	insideLow := insertConfirmedTxWithSeed(t, dbConn, txStore, 144, 1)
	insideHigh := insertConfirmedTxWithSeed(t, dbConn, txStore, 145, 2)
	outsideHigh := insertConfirmedTxWithSeed(t, dbConn, txStore, 146, 3)

	// Act: List the bounded confirmed range.
	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    0,
		StartHeight: 144,
		EndHeight:   145,
	})

	// Assert: The out-of-range confirmed tx is excluded.
	require.NoError(t, err)
	require.NotContains(t, txHashes(infos), outsideHigh.Hash)
	require.Equal(t, []chainhash.Hash{
		insideLow.Hash, insideHigh.Hash,
	}, txHashes(infos))
}

// TestListTxDetailsLabelFilter verifies that the kvdb ListTxDetails label
// filter keeps only exact matches from both the confirmed and unmined legs, in
// range order, and returns an empty, non-nil slice when nothing matches.
func TestListTxDetailsLabelFilter(t *testing.T) {
	t.Parallel()

	// Arrange: Label two of three confirmed transactions, one per block,
	// and one unmined transaction "batch". The third label differs only in
	// case.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	first := insertConfirmedTxWithSeed(t, dbConn, txStore, 144, 1)
	other := insertConfirmedTxWithSeed(t, dbConn, txStore, 145, 2)
	second := insertConfirmedTxWithSeed(t, dbConn, txStore, 146, 3)

	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		labels := map[chainhash.Hash]string{
			first.Hash:  "batch",
			other.Hash:  "BATCH",
			second.Hash: "batch",
		}
		for hash, label := range labels {
			err := txStore.PutTxLabel(ns, hash, label)
			if err != nil {
				return err
			}
		}

		return nil
	})
	require.NoError(t, err)

	// The unmined transaction spends a wallet credit so the store keeps it.
	unminedTx := newOwnedSpendTx(t, dbConn, txStore, 4)
	unminedTx.AddTxOut(&wire.TxOut{Value: 8_000, PkScript: []byte{0x51}})
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: 0,
		Tx:       unminedTx,
		Received: time.Unix(1710004400, 0),
		Status:   db.TxStatusPublished,
		Label:    "batch",
	}))

	tests := []struct {
		name  string
		label string
		want  []chainhash.Hash
	}{
		{
			name:  "match in both legs",
			label: "batch",
			want: []chainhash.Hash{
				first.Hash, second.Hash, unminedTx.TxHash(),
			},
		},
		{
			name:  "no match",
			label: "missing",
			want:  []chainhash.Hash{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: List the confirmed blocks and then the unmined rows.
			details, err := store.ListTxDetails(
				t.Context(), db.ListTxDetailsQuery{
					WalletID:    0,
					StartHeight: 144,
					EndHeight:   -1,
					Label:       test.label,
				},
			)

			// Assert: Only matching rows remain, in range order.
			require.NoError(t, err)
			require.NotNil(t, details)

			got := make([]chainhash.Hash, 0, len(details))
			for _, detail := range details {
				got = append(got, detail.Hash)
			}

			require.Equal(t, test.want, got)
		})
	}
}

// TestListTxDetailsCopiesMsgTx verifies that each returned detail keeps its own
// stable MsgTx pointer even when RangeTransactions reuses the callback slice.
func TestListTxDetailsCopiesMsgTx(t *testing.T) {
	t.Parallel()

	// Arrange: Insert two confirmed transactions in different blocks so the
	// range callback has to cross block boundaries and can reuse its buffer.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	firstTx := &wire.MsgTx{Version: 1}
	firstTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{40},
	}})
	firstTx.AddTxOut(&wire.TxOut{Value: 3_000, PkScript: []byte{0x51}})
	firstRec, err := wtxmgr.NewTxRecordFromMsgTx(
		firstTx, time.Unix(1710002100, 0),
	)
	require.NoError(t, err)

	secondTx := &wire.MsgTx{Version: 1}
	secondTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{41},
	}})
	secondTx.AddTxOut(&wire.TxOut{Value: 4_000, PkScript: []byte{0x52}})
	secondRec, err := wtxmgr.NewTxRecordFromMsgTx(
		secondTx, time.Unix(1710002200, 0),
	)
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		err := txStore.InsertTx(ns, firstRec, &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Height: 144,
				Hash:   chainhash.Hash{50},
			},
			Time: time.Unix(1710002300, 0),
		})
		require.NoError(t, err)

		return txStore.InsertTx(ns, secondRec, &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Height: 145,
				Hash:   chainhash.Hash{51},
			},
			Time: time.Unix(1710002400, 0),
		})
	})
	require.NoError(t, err)

	// Act: Load the detailed range through the kvdb adapter.
	details, err := store.ListTxDetails(t.Context(), db.ListTxDetailsQuery{
		WalletID:    0,
		StartHeight: 144,
		EndHeight:   145,
	})

	// Assert: Each returned detail keeps the MsgTx that matches its own hash.
	require.NoError(t, err)
	require.Len(t, details, 2)

	msgHashByDetailHash := make(map[chainhash.Hash]chainhash.Hash, len(details))
	for _, detail := range details {
		require.NotNil(t, detail.MsgTx)
		require.Equal(t, db.TxStatusPublished, detail.Status)
		msgHashByDetailHash[detail.Hash] = detail.MsgTx.TxHash()
	}

	require.Equal(t, firstRec.Hash, msgHashByDetailHash[firstRec.Hash])
	require.Equal(t, secondRec.Hash, msgHashByDetailHash[secondRec.Hash])
}

var (
	errInjectedCommit    = errors.New("injected commit failure")
	errAccountProperties = errors.New("account properties")
)

// commitFailDB wraps a walletdb.DB and makes its next Update fail after the
// write closure succeeds, simulating a commit failure without persisting the
// transaction.
type commitFailDB struct {
	walletdb.DB

	failNext bool

	// beforeRollback is invoked inside an injected commit failure after
	// the write closure succeeds and before tx.Rollback runs.
	beforeRollback func()
}

// Update executes a write transaction and injects one commit failure when
// failNext is set.
func (db *commitFailDB) Update(f func(walletdb.ReadWriteTx) error,
	reset func()) error {

	if reset != nil {
		reset()
	}

	tx, err := db.DB.BeginReadWriteTx()
	if err != nil {
		return err
	}

	err = f(tx)
	if err != nil {
		_ = tx.Rollback()

		return err
	}

	if db.failNext {
		db.failNext = false
		if db.beforeRollback != nil {
			db.beforeRollback()
		}

		_ = tx.Rollback()

		return errInjectedCommit
	}

	return tx.Commit()
}

// beforeUpdateDB wraps a walletdb.DB and runs one hook immediately before the
// next Update starts its underlying write transaction.
type beforeUpdateDB struct {
	walletdb.DB

	before func()
}

// Update runs the configured pre-update hook before delegating to the embedded
// DB implementation.
func (db *beforeUpdateDB) Update(f func(walletdb.ReadWriteTx) error,
	reset func()) error {

	if db.before != nil {
		before := db.before
		db.before = nil

		before()
	}

	return db.DB.Update(f, reset)
}

// writeSyncedTo persists a sync tip through the real address manager.
func writeSyncedTo(t *testing.T, dbConn walletdb.DB,
	mgr *waddrmgr.Manager, tip waddrmgr.BlockStamp) {

	t.Helper()

	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		addrmgrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		require.NotNil(t, addrmgrNs)

		return mgr.SetSyncedTo(addrmgrNs, &tip)
	})
	require.NoError(t, err)
}

// writeBirthdayBlock persists a verified or unverified birthday block through
// the real address manager.
func writeBirthdayBlock(t *testing.T, dbConn walletdb.DB,
	mgr *waddrmgr.Manager, block waddrmgr.BlockStamp, verified bool) {

	t.Helper()

	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		addrmgrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		require.NotNil(t, addrmgrNs)

		return mgr.SetBirthdayBlock(addrmgrNs, block, verified)
	})
	require.NoError(t, err)
}

// readBirthdayBlock reads the persisted birthday block and verified flag from
// the real address manager.
func readBirthdayBlock(t *testing.T, dbConn walletdb.DB,
	mgr *waddrmgr.Manager) (waddrmgr.BlockStamp, bool) {

	t.Helper()

	var (
		block    waddrmgr.BlockStamp
		verified bool
	)

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		addrmgrNs := tx.ReadBucket(waddrmgr.NamespaceKey)
		require.NotNil(t, addrmgrNs)

		var err error

		block, verified, err = mgr.BirthdayBlock(addrmgrNs)

		return err
	})
	require.NoError(t, err)

	return block, verified
}

// insertConfirmedTx inserts one mined transaction into the legacy tx store so
// kvdb summary reads can exercise confirmed block metadata.
func insertConfirmedTx(t *testing.T, dbConn walletdb.DB,
	txStore *wtxmgr.Store, height int32) *wtxmgr.TxRecord {

	t.Helper()

	return insertConfirmedTxWithSeed(t, dbConn, txStore, height, byte(height))
}

// insertConfirmedTxWithSeed inserts one mined transaction with fixture-specific
// bytes into the legacy tx store.
func insertConfirmedTxWithSeed(t *testing.T, dbConn walletdb.DB,
	txStore *wtxmgr.Store, height int32, seed byte) *wtxmgr.TxRecord {

	t.Helper()

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{seed},
	}})
	txMsg.AddTxOut(&wire.TxOut{
		Value:    3_000 + int64(seed),
		PkScript: []byte{0x51, seed},
	})
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, time.Now())
	require.NoError(t, err)

	block := &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{
			Height: height,
			Hash:   chainhash.Hash{31, seed},
		},
		Time: time.Unix(1710002000, 0),
	}

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		return txStore.InsertTx(ns, rec, block)
	})
	require.NoError(t, err)

	return rec
}

// insertOwnedConfirmedTxWithSeed inserts one mined transaction like
// insertConfirmedTxWithSeed and credits its output to the wallet. A disconnect
// keeps such a record as unmined history, while it removes a rewound record
// that has no credits or debits and that no unmined wallet record spends from.
func insertOwnedConfirmedTxWithSeed(t *testing.T, dbConn walletdb.DB,
	txStore *wtxmgr.Store, height int32, seed byte) *wtxmgr.TxRecord {

	t.Helper()

	rec := insertConfirmedTxWithSeed(t, dbConn, txStore, height, seed)
	block := &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{
			Height: height,
			Hash:   chainhash.Hash{31, seed},
		},
		Time: time.Unix(1710002000, 0),
	}

	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		return txStore.AddCredit(ns, rec, block, 0, false)
	})
	require.NoError(t, err)

	return rec
}

// newOwnedSpendTx seeds one mined transaction at height 100 whose output 0 is a
// wallet credit and returns an unsigned transaction that spends that credit and
// has no outputs yet. The store deletes an unmined record with no credits, no
// debits, and no owned anchor, so a fixture that records an unmined
// transaction without credits spends a wallet credit to keep it
// wallet-relevant.
func newOwnedSpendTx(t *testing.T, dbConn walletdb.DB,
	txStore *wtxmgr.Store, seed byte) *wire.MsgTx {

	t.Helper()

	funding := insertOwnedConfirmedTxWithSeed(t, dbConn, txStore, 100, seed)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash:  funding.Hash,
		Index: 0,
	}})

	return txMsg
}

// txHashes returns transaction hashes in result order.
func txHashes(infos []db.TxInfo) []chainhash.Hash {
	hashes := make([]chainhash.Hash, 0, len(infos))
	for _, info := range infos {
		hashes = append(hashes, info.Hash)
	}

	return hashes
}

// insertSpendChain inserts one funding tx and one spending tx into the legacy
// tx store so kvdb detail reads can exercise both owned inputs and outputs.
func insertSpendChain(t *testing.T, dbConn walletdb.DB,
	txStore *wtxmgr.Store) (*wtxmgr.TxRecord, *wtxmgr.TxRecord) {

	t.Helper()

	fundingTx := &wire.MsgTx{Version: 1}
	fundingTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{20},
	}})
	fundingTx.AddTxOut(&wire.TxOut{Value: 2_000, PkScript: []byte{0x51}})
	fundingRec, err := wtxmgr.NewTxRecordFromMsgTx(fundingTx, time.Now())
	require.NoError(t, err)

	spendTx := &wire.MsgTx{Version: 1}
	spendTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash:  fundingRec.Hash,
		Index: 0,
	}})
	spendTx.AddTxOut(&wire.TxOut{Value: 900, PkScript: []byte{0x51}})
	spendTx.AddTxOut(&wire.TxOut{Value: 800, PkScript: []byte{0x51}})
	spendRec, err := wtxmgr.NewTxRecordFromMsgTx(spendTx, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		err = txStore.InsertTx(ns, fundingRec, nil)
		require.NoError(t, err)

		err = txStore.AddCredit(ns, fundingRec, nil, 0, false)
		require.NoError(t, err)

		err = txStore.InsertTx(ns, spendRec, nil)
		require.NoError(t, err)

		err = txStore.AddCredit(ns, spendRec, nil, 0, false)
		require.NoError(t, err)

		err = txStore.AddCredit(ns, spendRec, nil, 1, false)
		require.NoError(t, err)

		return nil
	})
	require.NoError(t, err)

	return fundingRec, spendRec
}

// newMultisigScript builds a 1-of-2 bare-multisig output script and returns the
// first member's pubkey address along with the script.
func newMultisigScript(t *testing.T) (address.Address, []byte) {
	t.Helper()

	members, script := newMultisigScriptMembers(t)

	return members[0], script
}

// newMultisigScriptMembers builds a 1-of-2 bare-multisig output script and
// returns both member pubkey addresses along with the script.
func newMultisigScriptMembers(t *testing.T) ([]address.Address, []byte) {
	t.Helper()

	firstKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	secondKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	firstAddr, err := address.NewAddressPubKey(
		firstKey.PubKey().SerializeCompressed(),
		&chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)
	secondAddr, err := address.NewAddressPubKey(
		secondKey.PubKey().SerializeCompressed(),
		&chaincfg.RegressionNetParams,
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

// matchAddress returns a matcher for an address with the same encoded form.
func matchAddress(addr address.Address) interface{} {
	return mock.MatchedBy(func(got address.Address) bool {
		return got.EncodeAddress() == addr.EncodeAddress()
	})
}

// TestApplyTxBatchDuplicateUnminedKeepsConfirmed verifies that a duplicate
// unmined notification for an already-confirmed transaction is a no-op and does
// not downgrade the recorded confirmed status to pending.
func TestApplyTxBatchDuplicateUnminedKeepsConfirmed(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	addr, script := newTestAddressScript(t)
	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Internal").Return(true).Maybe()
	managedAddr.On("Address").Return(addr).Maybe()
	managedAddr.On("AddrType").Return(waddrmgr.WitnessPubKey).Maybe()
	managedAddr.On("Imported").Return(false).Maybe()
	managedAddr.On("InternalAccount").Return(uint32(0)).Maybe()
	managedAddr.On("Compressed").Return(true).Maybe()
	managedAddr.On("AddrHash").Return([]byte(nil)).Maybe()
	managedAddr.On("Used", mock.Anything).Return(false).Maybe()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	addrStore.On("Address", mock.Anything, mock.Anything).
		Return(managedAddr, nil)
	addrStore.On("MarkUsed", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SetSyncedTo", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{}).Maybe()
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{63},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: script})

	block := &db.Block{
		Hash:      chainhash.Hash{64},
		Height:    144,
		Timestamp: time.Unix(1710003200, 0),
	}

	// Record the transaction as confirmed.
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003100, 0),
			Block:    block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: addr},
		}},
		SyncedTo: block,
	})
	require.NoError(t, err)

	// A later duplicate unmined notification for the same transaction must
	// not downgrade its confirmed status to pending.
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003300, 0),
			Status:   db.TxStatusPending,
			Credits:  map[uint32]address.Address{0: addr},
		}},
	})
	require.NoError(t, err)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
}

// TestApplyTxBatchConfirmedDuplicatePreservesUnminedLabel verifies that a
// confirmed notification for an already-stored unmined transaction preserves
// the existing user label instead of replacing it with the batch label.
func TestApplyTxBatchConfirmedDuplicatePreservesUnminedLabel(t *testing.T) {
	t.Parallel()

	// Arrange: Seed labeled pending history without address credits. The
	// confirming notification supplies another label to test retention.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 69)
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: []byte{0x51}})

	const originalLabel = "original"

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003800, 0),
			Status:   db.TxStatusPending,
			Label:    originalLabel,
		}},
	})
	require.NoError(t, err)

	block := &db.Block{
		Hash:      chainhash.Hash{70},
		Height:    147,
		Timestamp: time.Unix(1710003900, 0),
	}

	// Act: Confirm the existing pending row through the transaction batch;
	// the supplied label must not replace its original user metadata.
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710004000, 0),
			Block:    block,
			Status:   db.TxStatusPublished,
			Label:    "ignored",
		}},
	})
	require.NoError(t, err)

	// Assert: Public reads retain the original label alongside the expected
	// confirmed status and block, independently of later replay behavior.
	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, block.Height, txInfo.Block.Height)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.Equal(t, originalLabel, txInfo.Label)
}

// TestApplyTxBatchPromotesPendingDuplicate verifies that a mempool echo can
// promote a locally-created pending transaction to published without replacing
// the existing label.
func TestApplyTxBatchPromotesPendingDuplicate(t *testing.T) {
	t.Parallel()

	// Arrange: Seed labeled pending history in the native DB fixture; its
	// publication echo supplies another label to exercise promotion metadata.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 71)
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: []byte{0x51}})

	const originalLabel = "original"

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710004100, 0),
			Status:   db.TxStatusPending,
			Label:    originalLabel,
		}},
	})
	require.NoError(t, err)

	// Act: Promote the pending row through the published mempool batch,
	// without adding a separate unlabeled replay operation to this test.
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710004200, 0),
			Status:   db.TxStatusPublished,
			Label:    "ignored",
		}},
	})
	require.NoError(t, err)

	// Assert: Promotion keeps the transaction unconfirmed and published,
	// while preserving its original label through the public Store read.
	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, txInfo.Block)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.Equal(t, originalLabel, txInfo.Label)
}

// TestApplyScanBatchPreservesOmittedLabel checks that an unlabeled confirmed
// scan replay preserves metadata on an already-confirmed transaction.
func TestApplyScanBatchPreservesOmittedLabel(t *testing.T) {
	t.Parallel()

	// Arrange: Seed confirmed, labeled history using the existing native DB
	// fixture. The scan needs one sync-tip snapshot; cleanup verifies that
	// sole mock expectation without mixing promotion into the subject action.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	addrStore := &bwmock.AddrStore{}
	addrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{}).Once()
	t.Cleanup(func() {
		addrStore.AssertExpectations(t)
	})

	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{69},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: []byte{0x51}})
	params := db.CreateTxParams{
		Tx:       txMsg,
		Received: time.Unix(1710003800, 0),
		Block: &db.Block{
			Hash:      chainhash.Hash{70},
			Height:    147,
			Timestamp: time.Unix(1710003900, 0),
		},
		Status: db.TxStatusPublished,
		Label:  "original",
	}
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		Transactions: []db.CreateTxParams{params},
	})
	require.NoError(t, err)

	// Act: Replay the same confirmed chain facts without requesting a label
	// change, as catch-up scanning does for an already-recorded transaction.
	params.Label = ""
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		Transactions: []db.CreateTxParams{params},
	})

	// Assert: Successful replay preserves the stored user label. Promotion
	// and block-state assertions remain in their existing dedicated tests.
	require.NoError(t, err)
	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		Txid: txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, "original", info.Label)
}

// TestApplyTxBatchPreservesOmittedLabel checks that an unlabeled mempool echo
// preserves metadata on an already-published transaction.
func TestApplyTxBatchPreservesOmittedLabel(t *testing.T) {
	t.Parallel()

	// Arrange: Seed a published row directly with the existing native DB
	// fixture. Its empty credit set needs no address manager or promotion.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 71)
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: []byte{0x51}})
	params := db.CreateTxParams{
		Tx:       txMsg,
		Received: time.Unix(1710004100, 0),
		Status:   db.TxStatusPublished,
		Label:    "original",
	}
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		Transactions: []db.CreateTxParams{params},
	})
	require.NoError(t, err)

	// Act: Admit the delayed mempool observation with an omitted label;
	// this is replay of published history, not pending-to-published promotion.
	params.Label = ""
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		Transactions: []db.CreateTxParams{params},
	})

	// Assert: The observation succeeds and keeps the publisher's label;
	// the original promotion test continues to own transition assertions.
	require.NoError(t, err)
	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		Txid: txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, "original", info.Label)
}

// TestApplyTxBatchConfirmedReplayAddsCredits preserves known credits while
// recording outputs discovered after a transaction was already confirmed.
func TestApplyTxBatchConfirmedReplayAddsCredits(t *testing.T) {
	t.Parallel()

	// Arrange: Use real transaction persistence and explicit nil-credit
	// ownership. Only the native conversion's chain-parameter reads need a
	// mock, once for the initial write and once for each of the two replays.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	_, script := newTestAddressScript(t)
	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").
		Return(&chaincfg.RegressionNetParams).Times(3)
	t.Cleanup(func() {
		addrStore.AssertExpectations(t)
	})

	store := NewStore(dbConn, txStore, addrStore)

	// A recovery observation may name only its newly found output. Seed the
	// other output first so replay must preserve credit 0 as well as add 1.
	txMsg := wire.NewMsgTx(1)
	txMsg.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{
			Hash: chainhash.Hash{80},
		},
	})
	txMsg.AddTxOut(&wire.TxOut{
		Value:    1000,
		PkScript: script,
	})
	txMsg.AddTxOut(&wire.TxOut{
		Value:    900,
		PkScript: script,
	})

	params := db.CreateTxParams{
		Tx:       txMsg,
		Received: time.Unix(1710003800, 0),
		Block:    someBlock(t, 145),
		Status:   db.TxStatusPublished,
		Credits: map[uint32]address.Address{
			0: nil,
		},
	}
	require.NoError(t, store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		Transactions: []db.CreateTxParams{params},
	}))

	// Act: Add the newly discovered credit to the same mined transaction.
	// Repeating that observation must be harmless when live and historical
	// processing supply the same credit more than once.
	params.Credits = map[uint32]address.Address{
		1: nil,
	}
	for range 2 {
		require.NoError(t, store.ApplyTxBatch(
			t.Context(), db.TxBatchParams{
				Transactions: []db.CreateTxParams{params},
			},
		))
	}

	// Assert: The public detailed view retains both distinct credits with
	// their original amounts, without dropping the omitted known credit or
	// duplicating the replayed one.
	detail, err := store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		Txid: txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.Len(t, detail.OwnedOutputs, 2)
	require.EqualValues(t, 0, detail.OwnedOutputs[0].Index)
	require.EqualValues(t, 1000, detail.OwnedOutputs[0].Amount)
	require.EqualValues(t, 1, detail.OwnedOutputs[1].Index)
	require.EqualValues(t, 900, detail.OwnedOutputs[1].Amount)
}

// TestApplyTxBatchDuplicateConfirmedRejectsBlockMismatch verifies that a
// confirmed duplicate for the same transaction hash cannot be recorded in a
// second block.
func TestApplyTxBatchDuplicateConfirmedRejectsBlockMismatch(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams).Maybe()
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{65},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: []byte{0x51}})

	firstBlock := &db.Block{
		Hash:      chainhash.Hash{66},
		Height:    145,
		Timestamp: time.Unix(1710003400, 0),
	}
	secondBlock := &db.Block{
		Hash:      chainhash.Hash{67},
		Height:    146,
		Timestamp: time.Unix(1710003500, 0),
	}

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003300, 0),
			Block:    firstBlock,
			Status:   db.TxStatusPublished,
		}},
	})
	require.NoError(t, err)

	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003600, 0),
			Block:    secondBlock,
			Status:   db.TxStatusPublished,
		}},
	})
	require.ErrorIs(t, err, db.ErrTxAlreadyExists)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, firstBlock.Height, txInfo.Block.Height)
	require.Equal(t, firstBlock.Hash, txInfo.Block.Hash)
}

// TestApplyTxBatchDuplicateUnminedRejectsMutation verifies that a duplicate
// unconfirmed batch member cannot mutate label or credit metadata for a
// transaction already stored as unconfirmed.
func TestApplyTxBatchDuplicateUnminedRejectsMutation(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams).Maybe()
	store := NewStore(dbConn, txStore, addrStore)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 65)
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: []byte{0x51}})

	const originalLabel = "original"

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003400, 0),
			Status:   db.TxStatusPending,
			Label:    originalLabel,
		}},
	})
	require.NoError(t, err)

	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003500, 0),
			Status:   db.TxStatusPending,
			Label:    "mutated",
		}},
	})
	require.ErrorIs(t, err, db.ErrTxAlreadyExists)

	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003600, 0),
			Status:   db.TxStatusPending,
			Label:    originalLabel,
			Credits:  map[uint32]address.Address{0: nil},
		}},
	})
	require.ErrorIs(t, err, db.ErrTxAlreadyExists)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, txInfo.Block)
	require.Equal(t, db.TxStatusPending, txInfo.Status)
	require.Equal(t, originalLabel, txInfo.Label)
}

// TestApplyTxBatchRecordsTxAndSyncedTo verifies that kvdb.Store applies
// transaction notifications and sync-tip updates atomically.
func TestApplyTxBatchRecordsTxAndSyncedTo(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	addr, script := newTestAddressScript(t)
	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Internal").Return(true).Maybe()
	managedAddr.On("Address").Return(addr).Maybe()
	managedAddr.On("AddrType").Return(waddrmgr.WitnessPubKey).Maybe()
	managedAddr.On("Imported").Return(false).Maybe()
	managedAddr.On("InternalAccount").Return(uint32(0)).Maybe()
	managedAddr.On("Compressed").Return(true).Maybe()
	managedAddr.On("AddrHash").Return([]byte(nil)).Maybe()
	managedAddr.On("Used", mock.Anything).Return(false).Maybe()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	addrStore.On("Address", mock.Anything, mock.Anything).
		Return(managedAddr, nil)
	addrStore.On("MarkUsed", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{}).Maybe()
	addrStore.On("SetSyncedTo", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{}).Maybe()
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{63},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: script})

	syncedTo := &db.Block{
		Hash:      chainhash.Hash{64},
		Height:    144,
		Timestamp: time.Unix(1710003200, 0),
	}
	label := "batch label"
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003100, 0),
			Status:   db.TxStatusPublished,
			Label:    label,
			Credits:  map[uint32]address.Address{0: addr},
		}},
		SyncedTo: syncedTo,
	})
	require.NoError(t, err)

	txid := txMsg.TxHash()
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &txid)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Equal(t, label, details.Label)
		require.Len(t, details.Credits, 1)
		require.True(t, details.Credits[0].Change)

		return nil
	})
	require.NoError(t, err)
	addrStore.AssertCalled(t, "MarkUsed", mock.Anything, mock.Anything)
	addrStore.AssertCalled(
		t, "SetSyncedTo", mock.Anything,
		mock.MatchedBy(func(bs *waddrmgr.BlockStamp) bool {
			return bs.Height == int32(syncedTo.Height)
		}),
	)
}

// TestApplyTxBatchResolvesCreditCandidates verifies kvdb resolves notification
// credit candidates inside the batch write before recording credits.
func TestApplyTxBatchResolvesCreditCandidates(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	addr, script := newTestAddressScript(t)
	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Internal").Return(true).Maybe()
	managedAddr.On("Address").Return(addr).Maybe()
	managedAddr.On("AddrType").Return(waddrmgr.WitnessPubKey).Maybe()
	managedAddr.On("Imported").Return(false).Maybe()
	managedAddr.On("InternalAccount").Return(uint32(0)).Maybe()
	managedAddr.On("Compressed").Return(true).Maybe()
	managedAddr.On("AddrHash").Return([]byte(nil)).Maybe()
	managedAddr.On("Used", mock.Anything).Return(false).Maybe()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	addrStore.On("Address", mock.Anything, addr).Return(
		managedAddr, nil,
	).Twice()
	addrStore.On("MarkUsed", mock.Anything, addr).Return(nil).Once()
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{65},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: script})

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003110, 0),
			Status:   db.TxStatusPublished,
			CreditCandidates: map[uint32][]address.Address{
				0: {addr},
			},
		}},
	})
	require.NoError(t, err)

	txid := txMsg.TxHash()
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &txid)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Len(t, details.Credits, 1)
		require.True(t, details.Credits[0].Change)

		return nil
	})
	require.NoError(t, err)

	addrStore.AssertExpectations(t)
}

// TestApplyTxBatchRestoresSyncedToOnFailure verifies that a batch failure after
// SetSyncedTo restores the address manager's in-memory synced tip to match the
// rolled-back walletdb state.
func TestApplyTxBatchRestoresSyncedToOnFailure(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(mgr.Close)

	preBatchTip := mgr.SyncedTo()
	syncedTo := someBlock(t, 300)

	// The sync-tip update advances the live tip and then fails, so the whole
	// batch unwinds after the in-memory advance.
	failStore := &succeedThenFailSyncedAddrStore{Manager: mgr}
	store := NewStore(dbConn, nil, failStore)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		SyncedTo: syncedTo,
	})
	require.ErrorIs(t, err, errInducedFailure)

	// The live tip must be restored to the pre-batch value, not left at the
	// rolled-back synced block.
	require.Equal(t, preBatchTip, mgr.SyncedTo())

	// The persisted tip must also match the pre-batch value. Reopen the
	// manager from the rolled-back bucket rather than reading the live cache.
	var reopenedTip waddrmgr.BlockStamp

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)
		require.NotNil(t, ns)

		reopened, err := waddrmgr.Open(
			ns, []byte("pub"), &chaincfg.SimNetParams,
		)
		if err != nil {
			return err
		}
		defer reopened.Close()

		reopenedTip = reopened.SyncedTo()

		return nil
	})
	require.NoError(t, err)

	require.Equal(t, preBatchTip.Height, reopenedTip.Height)
	require.Equal(t, preBatchTip.Hash, reopenedTip.Hash)

	// As a positive control, a fully-successful batch through the real
	// manager must advance the live tip to the synced block.
	successStore := NewStore(dbConn, nil, mgr)
	err = successStore.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		SyncedTo: syncedTo,
	})
	require.NoError(t, err)
	require.Equal(t, syncedTo.Height, uint32(mgr.SyncedTo().Height))
	require.Equal(t, syncedTo.Hash, mgr.SyncedTo().Hash)
}

// TestApplyTxBatchRestoresWriteLockedSyncedToOnFailure verifies that a failed
// batch restores the sync tip snapshot captured inside the walletdb write
// transaction, not a stale tip observed before another writer commits.
func TestApplyTxBatchRestoresWriteLockedSyncedToOnFailure(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(mgr.Close)

	preBatchTip := waddrmgr.BlockStamp{
		Height:    100,
		Hash:      chainhash.Hash{81},
		Timestamp: time.Unix(1710004300, 0),
	}
	writeSyncedTo(t, dbConn, mgr, preBatchTip)
	require.Equal(t, preBatchTip, mgr.SyncedTo())

	writeLockedTip := waddrmgr.BlockStamp{
		Height:    101,
		Hash:      chainhash.Hash{82},
		Timestamp: time.Unix(1710004400, 0),
	}
	failDB := &beforeUpdateDB{
		DB: dbConn,
		before: func() {
			writeSyncedTo(t, dbConn, mgr, writeLockedTip)
		},
	}

	addrStore := &succeedThenFailSyncedAddrStore{Manager: mgr}
	store := NewStore(failDB, nil, addrStore)
	syncedTo := &db.Block{
		Hash:      chainhash.Hash{83},
		Height:    102,
		Timestamp: time.Unix(1710004500, 0),
	}

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		SyncedTo: syncedTo,
	})
	require.ErrorIs(t, err, errInducedFailure)
	require.Equal(t, writeLockedTip, mgr.SyncedTo())
}

// TestApplyTxBatchSkipsStaleSyncedToRestore verifies that the failed-batch
// restore path does not overwrite a newer live tip committed after the failed
// update has returned.
func TestApplyTxBatchSkipsStaleSyncedToRestore(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(mgr.Close)

	preBatchTip := waddrmgr.BlockStamp{
		Height:    100,
		Hash:      chainhash.Hash{84},
		Timestamp: time.Unix(1710004600, 0),
	}
	writeSyncedTo(t, dbConn, mgr, preBatchTip)
	require.Equal(t, preBatchTip, mgr.SyncedTo())

	newerTip := waddrmgr.BlockStamp{
		Height:    101,
		Hash:      chainhash.Hash{85},
		Timestamp: time.Unix(1710004700, 0),
	}
	addrStore := &succeedThenFailSyncedAddrStore{
		Manager: mgr,
		beforeRestore: func() {
			writeSyncedTo(t, dbConn, mgr, newerTip)
		},
	}
	store := NewStore(dbConn, nil, addrStore)
	syncedTo := &db.Block{
		Hash:      chainhash.Hash{86},
		Height:    102,
		Timestamp: time.Unix(1710004800, 0),
	}

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		SyncedTo: syncedTo,
	})
	require.ErrorIs(t, err, errInducedFailure)
	require.Equal(t, newerTip, mgr.SyncedTo())
}

// TestGetWalletWaitsForFailedSyncTipRestore verifies that GetWallet cannot
// expose the in-memory sync tip written by a walletdb transaction that later
// fails.
func TestGetWalletWaitsForFailedSyncTipRestore(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(mgr.Close)

	previousTip := waddrmgr.BlockStamp{
		Height:    100,
		Hash:      chainhash.Hash{87},
		Timestamp: time.Unix(1710004900, 0),
	}
	writeSyncedTo(t, dbConn, mgr, previousTip)

	type walletRead struct {
		info *db.WalletInfo
		err  error
	}

	readStarted := make(chan struct{})
	readResult := make(chan walletRead, 1)

	var store *Store

	addrStore := &succeedThenFailSyncedAddrStore{
		Manager: mgr,
		beforeRestore: func() {
			go func() {
				close(readStarted)

				info, err := store.GetWallet(
					t.Context(), "default",
				)
				readResult <- walletRead{info: info, err: err}
			}()

			<-readStarted

			select {
			case <-readResult:
				t.Fatal("GetWallet returned before sync tip restore")

			case <-time.After(100 * time.Millisecond):
			}
		},
	}
	store = NewStore(dbConn, nil, addrStore)

	attemptedTip := &db.Block{
		Hash:      chainhash.Hash{88},
		Height:    101,
		Timestamp: time.Unix(1710005000, 0),
	}
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		SyncedTo: attemptedTip,
	})
	require.ErrorIs(t, err, errInducedFailure)

	var result walletRead
	select {
	case result = <-readResult:

	case <-time.After(time.Second):
		t.Fatal("GetWallet remained blocked after sync tip restore")
	}

	require.NoError(t, result.err)
	require.NotNil(t, result.info.SyncedTo)
	require.Equal(t, uint32(previousTip.Height),
		result.info.SyncedTo.Height)
	require.Equal(t, previousTip.Hash, result.info.SyncedTo.Hash)
}

// TestApplyTxBatchEmptyNoAddrStore verifies that a batch with no transactions
// and no sync-tip update returns nil without an address manager and without
// opening a write transaction. The store is built with a nil addrStore and the
// db has no namespaces, so any attempt to open the addrmgr bucket would fail;
// a nil error therefore proves the empty batch short-circuits before
// walletdb.Update.
func TestApplyTxBatchEmptyNoAddrStore(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	// Deliberately create no namespaces and pass a nil addrStore: an empty
	// batch must touch neither.
	store := NewStore(dbConn, nil, nil)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{WalletID: 0})
	require.NoError(t, err)
}

// TestApplyTxBatchCreditlessNoAddrStore verifies that a transaction-only batch
// with no credits records through wtxmgr without an address manager or addrmgr
// namespace.
func TestApplyTxBatchCreditlessNoAddrStore(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 87)
	txMsg.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: []byte{0x51}})
	txHash := txMsg.TxHash()

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710004900, 0),
			Status:   db.TxStatusPublished,
		}},
	})
	require.NoError(t, err)

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		txmgrNs := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, txmgrNs)

		details, err := txStore.TxDetails(txmgrNs, &txHash)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Empty(t, details.Credits)

		return nil
	})
	require.NoError(t, err)
}

// TestApplyTxBatchSyncTipOnlyDoesNotRequireTxStore verifies a sync-tip-only
// batch does not require the legacy wtxmgr namespace.
func TestApplyTxBatchSyncTipOnlyDoesNotRequireTxStore(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)

	syncedTo := &db.Block{
		Hash:      chainhash.Hash{78},
		Height:    144,
		Timestamp: time.Unix(1710004400, 0),
	}
	addrStore := &bwmock.AddrStore{}
	addrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{})
	addrStore.On("SetSyncedTo", mock.Anything, mock.MatchedBy(
		func(bs *waddrmgr.BlockStamp) bool {
			return bs.Height == int32(syncedTo.Height) &&
				bs.Hash == syncedTo.Hash
		},
	)).Return(nil)
	store := NewStore(dbConn, nil, addrStore)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		SyncedTo: syncedTo,
	})
	require.NoError(t, err)
	addrStore.AssertExpectations(t)
}

// TestApplyTxBatchRejectsMismatchedWalletID verifies kvdb enforces the shared
// batch wallet-id invariant before opening a write transaction.
func TestApplyTxBatchRejectsMismatchedWalletID(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	store := NewStore(dbConn, nil, nil)
	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{75},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: []byte{0x51}})

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 1,
			Tx:       txMsg,
			Received: time.Unix(1710004000, 0),
			Status:   db.TxStatusPublished,
		}},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)
}

// TestApplyScanBatchRejectsMismatchedWalletID verifies kvdb rejects a scan
// batch whose transactions are owned by a wallet other than the batch wallet.
// The test database has no namespaces, so ErrInvalidParam also proves the guard
// runs before opening a write transaction or touching the address manager.
func TestApplyScanBatchRejectsMismatchedWalletID(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := &bwmock.AddrStore{}
	store := NewStore(dbConn, nil, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{76},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: []byte{0x51}})

	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 1,
			Tx:       txMsg,
			Received: time.Unix(1710004050, 0),
			Status:   db.TxStatusPublished,
		}},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)
}

// TestApplyScanBatchRejectsNilTx verifies that a scan batch containing a nil Tx
// is rejected with ErrInvalidParam instead of panicking while reordering the
// batch parents-first.
func TestApplyScanBatchRejectsNilTx(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := &bwmock.AddrStore{}
	store := NewStore(dbConn, nil, addrStore)

	validTx := &wire.MsgTx{Version: 1}
	validTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{77},
	}})
	validTx.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: []byte{0x51}})

	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{
			{
				WalletID: 0,
				Tx:       validTx,
				Received: time.Unix(1710004100, 0),
				Status:   db.TxStatusPublished,
			},
			{
				WalletID: 0,
				Tx:       nil,
				Received: time.Unix(1710004101, 0),
				Status:   db.TxStatusPublished,
			},
		},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)
}

// recordMinedTx records a wallet transaction with one credit, mined in the
// given block, and returns its hash.
func recordMinedTx(t *testing.T, dbConn walletdb.DB, txStore *wtxmgr.Store,
	block wtxmgr.BlockMeta) chainhash.Hash {

	t.Helper()

	msg := wire.NewMsgTx(2)
	msg.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{0xEE}},
	})
	msg.AddTxOut(&wire.TxOut{Value: 4_000, PkScript: []byte{0x51}})

	rec, err := wtxmgr.NewTxRecordFromMsgTx(msg, block.Time)
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)

		err := txStore.InsertTx(ns, rec, &block)
		if err != nil {
			return err
		}

		return txStore.AddCredit(ns, rec, &block, 0, false)
	})
	require.NoError(t, err)

	return rec.Hash
}

// requireMinedIn asserts that the transaction is still recorded in block.
func requireMinedIn(t *testing.T, dbConn walletdb.DB, txStore *wtxmgr.Store,
	txHash chainhash.Hash, block wtxmgr.Block) {

	t.Helper()

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		details, err := txStore.TxDetails(
			tx.ReadBucket(wtxmgrNamespaceKey), &txHash,
		)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Equal(t, block, details.Block.Block)

		return nil
	})
	require.NoError(t, err)
}

// TestApplyScanBatchRejectsStaleBlock verifies that a scan batch replacing a
// block the tx store still records fails with ErrBlockMismatch and writes
// nothing, so the syncer disconnects the stale block first, as it does for the
// SQL backends. A batch that repeats the recorded block still applies.
func TestApplyScanBatchRejectsStaleBlock(t *testing.T) {
	t.Parallel()

	// Arrange: record a wallet transaction mined in block 103.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	mgr := newAddrStore(t, dbConn)
	t.Cleanup(mgr.Close)
	store := NewStore(dbConn, txStore, mgr)

	stale := wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Height: 103, Hash: chainhash.Hash{0xA3}},
		Time:  time.Unix(103, 0),
	}
	txHash := recordMinedTx(t, dbConn, txStore, stale)
	tip := mgr.SyncedTo()

	scopedMgr, err := mgr.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
	require.NoError(t, err)

	keyCount := externalKeyCount(
		t, dbConn, scopedMgr, waddrmgr.DefaultAccountNum,
	)

	// Act: scan a replacement block at the same height, together with a
	// horizon the batch would otherwise extend.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		Horizons: []db.ScanHorizon{{
			Scope:       db.KeyScopeBIP0084,
			Account:     waddrmgr.DefaultAccountNum,
			AccountName: waddrmgr.DefaultAccountName,
			Branch:      waddrmgr.ExternalBranch,
			Index:       keyCount + 5,
		}},
		SyncedBlocks: []db.Block{{
			Hash:      chainhash.Hash{0xB3},
			Height:    103,
			Timestamp: time.Unix(103, 0),
		}},
	})

	// Assert: the rejected batch leaves the horizon, the sync tip and the
	// recorded block unchanged, and the recorded block itself still
	// applies.
	require.ErrorIs(t, err, db.ErrBlockMismatch)
	require.Equal(t, keyCount, externalKeyCount(
		t, dbConn, scopedMgr, waddrmgr.DefaultAccountNum,
	))
	require.Equal(t, tip, mgr.SyncedTo())
	requireMinedIn(t, dbConn, txStore, txHash, stale.Block)

	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		SyncedBlocks: []db.Block{{
			Hash:      stale.Hash,
			Height:    103,
			Timestamp: stale.Time,
		}},
	})
	require.NoError(t, err)
	require.Equal(t, int32(103), mgr.SyncedTo().Height)
}

// TestApplyTxBatchRejectsStaleSyncedTo verifies that a live batch whose sync
// tip replaces a block the tx store still records fails with ErrBlockMismatch
// and writes nothing, as the SQL backends do when they ensure the tip block.
func TestApplyTxBatchRejectsStaleSyncedTo(t *testing.T) {
	t.Parallel()

	// Arrange: record a wallet transaction mined in block 103.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	mgr := newAddrStore(t, dbConn)
	t.Cleanup(mgr.Close)
	store := NewStore(dbConn, txStore, mgr)

	stale := wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Height: 103, Hash: chainhash.Hash{0xA3}},
		Time:  time.Unix(103, 0),
	}
	txHash := recordMinedTx(t, dbConn, txStore, stale)
	tip := mgr.SyncedTo()

	// Act: advance the live tip to a replacement block at that height.
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		SyncedTo: &db.Block{
			Hash:      chainhash.Hash{0xB3},
			Height:    103,
			Timestamp: time.Unix(103, 0),
		},
	})

	// Assert: the tip and the recorded block are unchanged.
	require.ErrorIs(t, err, db.ErrBlockMismatch)
	require.Equal(t, tip, mgr.SyncedTo())
	requireMinedIn(t, dbConn, txStore, txHash, stale.Block)
}

// TestApplyScanBatchEvictsHorizonOnPostExtensionReadError verifies that kvdb
// evicts live derived-address state if an account-state read fails after a scan
// horizon extension mutates the address manager cache.
func TestApplyScanBatchEvictsHorizonOnPostExtensionReadError(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	addrStore := &bwmock.AddrStore{}
	scopedMgr := &bwmock.AccountStore{}
	addrStore.On("FetchScopedKeyManager", waddrmgr.KeyScopeBIP0084).
		Return(scopedMgr, nil).Once()
	scopedMgr.On("AccountProperties", mock.Anything, uint32(0)).Return(
		&waddrmgr.AccountProperties{ExternalKeyCount: 4}, nil,
	).Once()
	scopedMgr.On("ExtendAddresses", mock.Anything, uint32(0), uint32(10),
		waddrmgr.ExternalBranch).Return(nil).Once()
	scopedMgr.On("AccountProperties", mock.Anything, uint32(0)).Return(
		(*waddrmgr.AccountProperties)(nil), errAccountProperties,
	).Once()
	scopedMgr.On(
		"EvictDerivedAddresses", uint32(0), waddrmgr.ExternalBranch,
		uint32(4), uint32(waddrmgr.MaxAddressesPerAccount+1),
	).Once()
	scopedMgr.On("InvalidateAccountCache", uint32(0)).Once()

	store := NewStore(dbConn, txStore, addrStore)
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Horizons: []db.ScanHorizon{{
			Scope:   db.KeyScopeBIP0084,
			Account: 0,
			Branch:  waddrmgr.ExternalBranch,
			Index:   10,
		}},
	})
	require.ErrorIs(t, err, errAccountProperties)

	addrStore.AssertExpectations(t)
	scopedMgr.AssertExpectations(t)
}

// TestApplyTxBatchRejectsNilTx verifies that a multi-transaction batch
// containing a nil Tx is rejected with ErrInvalidParam instead of panicking.
// ApplyTxBatch reorders the batch parents-first before applying it, and that
// sort dereferences each transaction's Tx; without an up-front nil check the
// sort would panic on the nil member rather than returning a validation error.
func TestApplyTxBatchRejectsNilTx(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	store := NewStore(dbConn, nil, nil)

	validTx := &wire.MsgTx{Version: 1}
	validTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{77},
	}})
	validTx.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: []byte{0x51}})

	// The batch carries two transactions but the second has a nil Tx. The
	// parents-first sort runs before the per-tx request validation, so this
	// must be caught by the up-front guard rather than panicking.
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{
			{
				WalletID: 0,
				Tx:       validTx,
				Received: time.Unix(1710004100, 0),
				Status:   db.TxStatusPublished,
			},
			{
				WalletID: 0,
				Tx:       nil,
				Received: time.Unix(1710004101, 0),
				Status:   db.TxStatusPublished,
			},
		},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)
}

// TestApplyTxBatchConfirmedChildBeforeParentSpendsParent verifies that a
// confirmed child spends its parent's credit whether they arrive together or
// in separate payloads, including a later-block child and promotion without
// repeating the parent credit metadata.
func TestApplyTxBatchConfirmedChildBeforeParentSpendsParent(t *testing.T) {
	t.Parallel()

	// The rows select the same transaction identities in different payload
	// orders; ownership need not be repeated when an unmined parent confirms.
	const (
		child = iota
		parent
		unminedParent
	)

	tests := []struct {
		name          string
		batchSizes    []int
		childBlock    *db.Block
		order         []int
		parentCredits map[uint32]address.Address
	}{
		{
			name:          "single payload",
			batchSizes:    []int{2},
			childBlock:    someBlock(t, 200),
			order:         []int{child, parent},
			parentCredits: map[uint32]address.Address{0: nil},
		},
		{
			name:          "split same block",
			batchSizes:    []int{1, 1},
			childBlock:    someBlock(t, 200),
			order:         []int{child, parent},
			parentCredits: map[uint32]address.Address{0: nil},
		},
		{
			name:          "split later block",
			batchSizes:    []int{1, 1},
			childBlock:    someBlock(t, 201),
			order:         []int{child, parent},
			parentCredits: map[uint32]address.Address{0: nil},
		},
		{
			name:       "promoted parent",
			batchSizes: []int{1, 1, 1},
			childBlock: someBlock(t, 201),
			order:      []int{unminedParent, child, parent},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Use real transaction persistence and nil-credit
			// ownership so only the two required chain-parameter reads are
			// mocked. The child spends the parent's wallet-owned output.
			dbConn, cleanup := newTestDB(t)
			t.Cleanup(cleanup)
			newAddrmgrNamespace(t, dbConn)
			txStore := newTxStore(t, dbConn)
			_, script := newTestAddressScript(t)
			addrStore := &bwmock.AddrStore{}
			addrStore.On("ChainParams").
				Return(&chaincfg.RegressionNetParams).Twice()
			store := NewStore(dbConn, txStore, addrStore)

			parentTx := wire.NewMsgTx(1)
			parentTx.AddTxIn(&wire.TxIn{
				PreviousOutPoint: wire.OutPoint{
					Hash: chainhash.Hash{91},
				},
			})
			parentTx.AddTxOut(&wire.TxOut{
				Value: 10_000, PkScript: script,
			})
			parentOut := wire.OutPoint{Hash: parentTx.TxHash()}
			childTx := wire.NewMsgTx(1)
			childTx.AddTxIn(&wire.TxIn{PreviousOutPoint: parentOut})
			childTx.AddTxOut(&wire.TxOut{
				Value: 9_000, PkScript: script,
			})
			childOut := wire.OutPoint{Hash: childTx.TxHash()}
			candidates := []db.CreateTxParams{
				{
					Tx:       childTx,
					Received: time.Unix(1710005100, 0),
					Block:    test.childBlock,
					Status:   db.TxStatusPublished,
					Credits:  map[uint32]address.Address{0: nil},
				},
				{
					Tx:       parentTx,
					Received: time.Unix(1710005101, 0),
					Block:    someBlock(t, 200),
					Status:   db.TxStatusPublished,
					Credits:  test.parentCredits,
				},
				{
					Tx:       parentTx,
					Received: time.Unix(1710005099, 0),
					Status:   db.TxStatusPublished,
					Credits:  map[uint32]address.Address{0: nil},
				},
			}

			transactions := make([]db.CreateTxParams, len(test.order))
			for i, index := range test.order {
				transactions[i] = candidates[index]
			}

			// Act: Commit the reversed transactions in the supplied payload
			// sizes; the promotion row first records ownership unmined, then
			// confirms without repeating it after the child is already mined.
			offset := 0
			for _, size := range test.batchSizes {
				batch := transactions[offset : offset+size]
				err := store.ApplyTxBatch(
					t.Context(), db.TxBatchParams{
						Transactions: batch,
					},
				)
				require.NoError(t, err)

				offset += size
			}

			// Assert: A confirmed child's spend excludes its parent from
			// both the unspent set and the public mined balance, regardless
			// of the payload or block boundary used to discover the credit.
			err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
				ns := tx.ReadBucket(wtxmgrNamespaceKey)
				unspent, err := txStore.UnspentOutputs(ns)
				require.NoError(t, err)
				require.Len(t, unspent, 1)
				require.Equal(
					t, childOut, unspent[0].OutPoint,
				)

				balance, err := txStore.Balance(
					ns, 1, int32(test.childBlock.Height),
				)
				require.NoError(t, err)
				require.Equal(t, btcutil.Amount(9_000), balance)

				return nil
			})
			require.NoError(t, err)
			addrStore.AssertExpectations(t)
		})
	}
}

// TestApplyScanBatchConfirmedChildBeforeParentSpendsParent verifies that a
// scan batch listing a confirmed child before its in-batch confirmed parent
// still records the child's spend of the parent's wallet-owned output.
// ApplyScanBatch sorts the transaction batch parents-first before writing
// through the same legacy transaction path as ApplyTxBatch.
func TestApplyScanBatchConfirmedChildBeforeParentSpendsParent(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	addr, script := newTestAddressScript(t)
	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Internal").Return(true).Maybe()
	managedAddr.On("Address").Return(addr).Maybe()
	managedAddr.On("AddrType").Return(waddrmgr.WitnessPubKey).Maybe()
	managedAddr.On("Imported").Return(false).Maybe()
	managedAddr.On("InternalAccount").Return(uint32(0)).Maybe()
	managedAddr.On("Compressed").Return(true).Maybe()
	managedAddr.On("AddrHash").Return([]byte(nil)).Maybe()
	managedAddr.On("Used", mock.Anything).Return(false).Maybe()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	addrStore.On("Address", mock.Anything, mock.Anything).
		Return(managedAddr, nil)
	addrStore.On("MarkUsed", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SetSyncedTo", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{}).Maybe()
	store := NewStore(dbConn, txStore, addrStore)

	// The parent spends an external input and credits the wallet at output 0.
	parentTx := &wire.MsgTx{Version: 1}
	parentTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{93},
	}})
	parentTx.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: script})
	parentOutPoint := wire.OutPoint{Hash: parentTx.TxHash(), Index: 0}

	// The child spends the parent's wallet-owned output and credits the wallet
	// at its own output 0.
	childTx := &wire.MsgTx{Version: 1}
	childTx.AddTxIn(&wire.TxIn{PreviousOutPoint: parentOutPoint})
	childTx.AddTxOut(&wire.TxOut{Value: 9_000, PkScript: script})
	childOutPoint := wire.OutPoint{Hash: childTx.TxHash(), Index: 0}

	block := db.Block{
		Hash:      chainhash.Hash{94},
		Height:    201,
		Timestamp: time.Unix(1710005200, 0),
	}

	// Deliberately list the confirmed child before its in-batch confirmed
	// parent. A caller-order apply would record the child first and drop its
	// spend of the not-yet-stored parent output.
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{
			{
				WalletID: 0,
				Tx:       childTx,
				Received: time.Unix(1710005300, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: addr},
			},
			{
				WalletID: 0,
				Tx:       parentTx,
				Received: time.Unix(1710005301, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: addr},
			},
		},
		SyncedBlocks: []db.Block{block},
	})
	require.NoError(t, err)

	// The parent output must be spent and the child output unspent: only the
	// child's own credit should remain in the unspent set. Without the
	// parents-first ordering the parent output would be left unspent and both
	// outputs would appear in the unspent set.
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		unspent, err := txStore.UnspentOutputs(ns)
		require.NoError(t, err)

		unspentSet := make(map[wire.OutPoint]struct{}, len(unspent))
		for _, credit := range unspent {
			unspentSet[credit.OutPoint] = struct{}{}
		}

		require.NotContains(t, unspentSet, parentOutPoint)
		require.Contains(t, unspentSet, childOutPoint)

		return nil
	})
	require.NoError(t, err)
}

// TestApplyTxBatchPersistsPendingStatus verifies kvdb batch writes round-trip
// pending transactions through the status side bucket.
func TestApplyTxBatchPersistsPendingStatus(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)
	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams).Maybe()
	store := NewStore(dbConn, txStore, addrStore)

	// The transaction spends a wallet credit so the store keeps it, since
	// it deletes unanchored foreign unmined records.
	txMsg := newOwnedSpendTx(t, dbConn, txStore, 76)
	txMsg.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: []byte{0x51}})

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710004200, 0),
			Status:   db.TxStatusPending,
		}},
	})
	require.NoError(t, err)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: 0,
		Txid:     txMsg.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPending, info.Status)
}

// TestApplyTxBatchCreditAddrMismatch verifies that the batch credit path
// rejects a credit whose address the output script does not pay, with the same
// ErrInvalidParam the CreateTx path returns. This guards against recording a
// UTXO owned by an unrelated address.
func TestApplyTxBatchCreditAddrMismatch(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	// The output pays to one address, but the credit claims otherAddr,
	// which the output script does not contain.
	_, script := newTestAddressScript(t)
	otherAddr, _ := newTestAddressScript(t)

	// Register no Address/MarkUsed expectations: validation must reject the
	// mismatch before the address manager is consulted.
	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{67},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 7_000, PkScript: script})

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003600, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: otherAddr},
		}},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)

	// The mismatch must be caught before any address-manager access.
	addrStore.AssertNotCalled(t, "Address", mock.Anything, mock.Anything)
	addrStore.AssertNotCalled(t, "MarkUsed", mock.Anything, mock.Anything)
}

// TestApplyTxBatchCreditNilFallback verifies that a nil credit address in the
// batch path records the credit via the output's own script, matching the
// CreateTx fallback and the SQL backends. The nil path must not consult the
// address manager (no Address/MarkUsed lookup) and must not panic.
func TestApplyTxBatchCreditNilFallback(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	_, script := newTestAddressScript(t)

	// A non-nil addrStore is required because the batch is non-empty, but
	// the nil-credit path must only read ChainParams and never resolve or
	// mark an address. Register no Address/MarkUsed expectations so a
	// regression that consults the address manager surfaces here.
	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{68},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 4_000, PkScript: script})

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003700, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
	})
	require.NoError(t, err)

	// The credit is recorded from the output index alone, with change
	// cleared because there is no resolved derivation branch.
	txid := txMsg.TxHash()
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &txid)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Len(t, details.Credits, 1)
		require.Equal(t, uint32(0), details.Credits[0].Index)
		require.False(t, details.Credits[0].Change)

		return nil
	})
	require.NoError(t, err)

	// The address manager must not have been consulted for a nil credit.
	addrStore.AssertNotCalled(t, "Address", mock.Anything, mock.Anything)
	addrStore.AssertNotCalled(t, "MarkUsed", mock.Anything, mock.Anything)
}

// TestApplyScanBatchRecordsTxAndSyncedBlocks verifies that kvdb.Store applies
// scan-discovered transactions and connected sync blocks in one write batch.
func TestApplyScanBatchRecordsTxAndSyncedBlocks(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	addr, script := newTestAddressScript(t)
	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Internal").Return(false).Maybe()
	managedAddr.On("Address").Return(addr).Maybe()
	managedAddr.On("AddrType").Return(waddrmgr.WitnessPubKey).Maybe()
	managedAddr.On("Imported").Return(false).Maybe()
	managedAddr.On("InternalAccount").Return(uint32(0)).Maybe()
	managedAddr.On("Compressed").Return(true).Maybe()
	managedAddr.On("AddrHash").Return([]byte(nil)).Maybe()
	managedAddr.On("Used", mock.Anything).Return(false).Maybe()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	addrStore.On("Address", mock.Anything, mock.Anything).
		Return(managedAddr, nil)
	addrStore.On("MarkUsed", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SetSyncedTo", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{}).Maybe()
	store := NewStore(dbConn, txStore, addrStore)

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{65},
	}})
	txMsg.AddTxOut(&wire.TxOut{Value: 11_000, PkScript: script})

	syncedBlocks := []db.Block{{
		Hash:      chainhash.Hash{66},
		Height:    145,
		Timestamp: time.Unix(1710003300, 0),
	}, {
		Hash:      chainhash.Hash{67},
		Height:    146,
		Timestamp: time.Unix(1710003400, 0),
	}}
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Transactions: []db.CreateTxParams{{
			WalletID: 0,
			Tx:       txMsg,
			Received: time.Unix(1710003350, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: addr},
		}},
		SyncedBlocks: syncedBlocks,
	})
	require.NoError(t, err)

	txid := txMsg.TxHash()
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		details, err := txStore.TxDetails(ns, &txid)
		require.NoError(t, err)
		require.NotNil(t, details)
		require.Len(t, details.Credits, 1)

		return nil
	})
	require.NoError(t, err)
	addrStore.AssertCalled(t, "MarkUsed", mock.Anything, mock.Anything)
	addrStore.AssertCalled(
		t, "SetSyncedTo", mock.Anything,
		mock.MatchedBy(func(bs *waddrmgr.BlockStamp) bool {
			return bs.Height == int32(146)
		}),
	)
}

// TestApplyScanBatchHorizonRollbackSafety verifies that when a recovery scan
// batch fails after its horizon extension has already advanced the scoped
// manager's in-memory address state, the live manager does not keep reporting
// the unpersisted horizon advance once walletdb rolls the batch back.
func TestApplyScanBatchHorizonRollbackSafety(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	// newSpendableAddrMgr creates the addrmgr namespace and a real manager
	// with the default account already present on every default scope.
	addrStore := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = addrStore.Lock()
		addrStore.Close()
	})
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, addrStore)

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return addrStore.Unlock(ns, testPrivPass)
	})
	require.NoError(t, err)

	const account = waddrmgr.DefaultAccountNum

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := addrStore.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	// The fresh default account has not derived any external addresses yet.
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, account))

	const horizonIndex = 9

	horizon := db.ScanHorizon{
		Scope:   db.KeyScope(scope),
		Account: account,
		// AccountName carries the account's durable identity; it is
		// always set, even for the default account, so resolution never
		// has to guess whether the masked Account number is trustworthy.
		AccountName: waddrmgr.DefaultAccountName,
		Branch:      waddrmgr.ExternalBranch,
		Index:       horizonIndex,
	}

	// A synced block whose height overflows the legacy int32 height domain
	// fails the synced-block step, which runs after the horizon extension
	// has already mutated the manager's in-memory address state.
	overflowBlock := db.Block{
		Hash:      chainhash.Hash{0xAB},
		Height:    uint32(math.MaxInt32) + 1,
		Timestamp: time.Unix(1_700_000_000, 0),
	}

	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID:     0,
		Horizons:     []db.ScanHorizon{horizon},
		SyncedBlocks: []db.Block{overflowBlock},
	})
	require.Error(t, err)

	// The live manager must not observe the rolled-back horizon advance, and
	// the persisted addrmgr bucket must not record any derived external
	// addresses either.
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, account))

	// As a positive control, the same horizon extension applied without the
	// failing block must succeed and advance the external next index past the
	// recovered child, proving the rollback path above did not simply skip the
	// extension and that the invalidated cache reloads cleanly.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Horizons: []db.ScanHorizon{horizon},
	})
	require.NoError(t, err)
	require.Equal(
		t, uint32(horizonIndex+1),
		externalKeyCount(t, dbConn, scopedMgr, account),
	)
}

// externalKeyCount reports the number of external keys the scoped manager
// considers derived for the account, read through the live manager so any
// unpersisted in-memory advance would be observable.
func externalKeyCount(t *testing.T, dbConn walletdb.DB,
	scopedMgr waddrmgr.AccountStore, account uint32) uint32 {

	t.Helper()

	var count uint32

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		props, err := scopedMgr.AccountProperties(ns, account)
		if err != nil {
			return err
		}

		count = props.ExternalKeyCount

		return nil
	})
	require.NoError(t, err)

	return count
}

// failOnSyncedBlockStore wraps a real address manager and fails the SetSyncedTo
// call at index failAt (zero-based), delegating every other call to the
// embedded manager. This lets a scan-batch test commit some real in-memory
// state and then fail mid-batch so the rollback path can be exercised against a
// genuine manager rather than a mock.
type failOnSyncedBlockStore struct {
	*waddrmgr.Manager

	failAt int
	calls  int
}

// SetSyncedTo delegates to the real manager until the configured failure index,
// at which point it returns an induced error without writing.
func (f *failOnSyncedBlockStore) SetSyncedTo(ns walletdb.ReadWriteBucket,
	bs *waddrmgr.BlockStamp) error {

	defer func() { f.calls++ }()

	if f.calls == f.failAt {
		return errInducedFailure
	}

	return f.Manager.SetSyncedTo(ns, bs)
}

// TestApplyScanBatchRollsBackDerivedAddressCache verifies that when a scan
// batch extends an address horizon and then fails later in the same update, the
// rolled-back scan-derived address is neither observable through the live
// manager's account next-index nor returned by Address, even though the horizon
// extension had already mutated the manager's in-memory state.
func TestApplyScanBatchRollsBackDerivedAddressCache(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return mgr.Unlock(ns, testPrivPass)
	})
	require.NoError(t, err)

	const account = waddrmgr.DefaultAccountNum

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	// The fresh default account has not derived any external addresses yet.
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, account))

	// Re-derive the address the horizon extension below would cache so the
	// test can assert it is unreachable after the rolled-back batch.
	const horizonIndex = 6

	scanAddr, _, err := scopedMgr.DeriveAddr(
		account, waddrmgr.ExternalBranch, horizonIndex,
	)
	require.NoError(t, err)

	// The first synced block fails, so the batch unwinds after the horizon
	// extension has already advanced the manager's in-memory state.
	addrStore := &failOnSyncedBlockStore{Manager: mgr, failAt: 0}
	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, addrStore)

	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Horizons: []db.ScanHorizon{{
			Scope:       db.KeyScope(scope),
			Account:     account,
			AccountName: waddrmgr.DefaultAccountName,
			Branch:      waddrmgr.ExternalBranch,
			Index:       horizonIndex,
		}},
		SyncedBlocks: []db.Block{*someBlock(t, 100)},
	})
	require.Error(t, err)

	// The persisted next index must reload to zero, proving the horizon
	// advance did not survive the rollback.
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, account))

	// The rolled-back scan-derived address must not be returned by Address.
	// Address consults the in-memory cache before the bucket, so a stale
	// cache entry would surface here even though the bucket was rolled back.
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		_, err := mgr.Address(ns, scanAddr)

		return err
	})
	require.Error(t, err)
}

// TestApplyScanBatchRollsBackSyncedTip verifies that a multi-block scan batch
// that advances one synced block and then fails on a later block leaves both
// the persisted synced tip and the live manager's in-memory SyncedTo at the
// pre-batch value. A fully-successful batch must still advance SyncedTo.
func TestApplyScanBatchRollsBackSyncedTip(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	txStore := newTxStore(t, dbConn)

	preBatchTip := mgr.SyncedTo()

	firstBlock := someBlock(t, 200)
	secondBlock := someBlock(t, 201)

	// The second synced block fails, after the first has already advanced
	// both the bucket and the in-memory tip.
	failStore := &failOnSyncedBlockStore{Manager: mgr, failAt: 1}
	store := NewStore(dbConn, txStore, failStore)

	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID:     0,
		SyncedBlocks: []db.Block{*firstBlock, *secondBlock},
	})
	require.Error(t, err)

	// The in-memory tip must be restored to the pre-batch value, not left at
	// the first block whose bucket write was rolled back.
	require.Equal(t, preBatchTip, mgr.SyncedTo())

	// The persisted tip must also match the pre-batch value. Open a fresh
	// manager on the same database so the synced tip is read straight from
	// the rolled-back bucket rather than from the live manager's memory.
	var reopened *waddrmgr.Manager

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		var oerr error

		reopened, oerr = waddrmgr.Open(
			ns, []byte("pub"), &chaincfg.SimNetParams,
		)

		return oerr
	})
	require.NoError(t, err)
	t.Cleanup(reopened.Close)

	require.Equal(t, preBatchTip.Height, reopened.SyncedTo().Height)
	require.Equal(t, preBatchTip.Hash, reopened.SyncedTo().Hash)

	// As a positive control, a fully-successful batch through the real
	// manager must advance SyncedTo to the final block.
	successStore := NewStore(dbConn, txStore, mgr)
	err = successStore.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID:     0,
		SyncedBlocks: []db.Block{*firstBlock, *secondBlock},
	})
	require.NoError(t, err)
	require.Equal(t, secondBlock.Height, uint32(mgr.SyncedTo().Height))
	require.Equal(t, secondBlock.Hash, mgr.SyncedTo().Hash)
}

// recordEvictScopedMgr wraps a real AccountStore so a scan-batch test can both
// observe the index range passed to EvictDerivedAddresses and simulate a
// post-extension next index that advanced past the requested horizon (as
// happens when ExtendAddresses skips HD-invalid children). The first
// AccountProperties read (the pre-extension snapshot) is delegated unchanged;
// the second read (the post-extension re-read) reports postExtNextIndex so the
// rollback range under test is forced to extend beyond horizon.Index+1.
type recordEvictScopedMgr struct {
	waddrmgr.AccountStore

	branch           uint32
	postExtNextIndex uint32

	propCalls int

	evictFrom uint32
	evictTo   uint32
	evicted   bool
}

// AccountProperties delegates the pre-extension read to the real manager and
// overrides the external/internal key count on the post-extension re-read so
// the test can assert the rollback range tracks the advanced next index.
func (r *recordEvictScopedMgr) AccountProperties(ns walletdb.ReadBucket,
	account uint32) (*waddrmgr.AccountProperties, error) {

	props, err := r.AccountStore.AccountProperties(ns, account)
	if err != nil {
		return nil, err
	}

	r.propCalls++

	// The first call is the pre-extension snapshot; leave it untouched. The
	// second call is the post-extension re-read the fix relies on.
	if r.propCalls >= 2 {
		if r.branch == waddrmgr.InternalBranch {
			props.InternalKeyCount = r.postExtNextIndex
		} else {
			props.ExternalKeyCount = r.postExtNextIndex
		}
	}

	return props, nil
}

// EvictDerivedAddresses records the half-open range the rollback evicts so the
// test can assert it covers the advanced next index, not horizon.Index+1.
func (r *recordEvictScopedMgr) EvictDerivedAddresses(account, branch, fromIndex,
	toIndex uint32) {

	r.evicted = true
	r.evictFrom = fromIndex
	r.evictTo = toIndex

	r.AccountStore.EvictDerivedAddresses(
		account, branch, fromIndex, toIndex,
	)
}

// recordEvictAddrStore wraps a real AddrStore and returns the same
// recordEvictScopedMgr spy from FetchScopedKeyManager so a scan-batch test can
// inspect the rollback eviction range.
type recordEvictAddrStore struct {
	waddrmgr.AddrStore

	spy *recordEvictScopedMgr
}

// FetchScopedKeyManager returns the recording spy wrapping the real scoped
// manager so the test observes the eviction range the rollback uses.
func (r *recordEvictAddrStore) FetchScopedKeyManager(
	scope waddrmgr.KeyScope) (waddrmgr.AccountStore, error) {

	realMgr, err := r.AddrStore.FetchScopedKeyManager(scope)
	if err != nil {
		return nil, err
	}

	r.spy.AccountStore = realMgr

	return r.spy, nil
}

// TestApplyScanBatchRollbackEvictsThroughAdvancedNextIndex verifies that when a
// horizon extension advances the branch's next index past horizon.Index+1 (as
// when ExtendAddresses skips HD-invalid children), a failed batch evicts every
// derived child through the actual advanced next index, not just the requested
// horizon child. The rollback must re-read the post-extension next index rather
// than assuming horizon.Index+1.
func TestApplyScanBatchRollbackEvictsThroughAdvancedNextIndex(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return mgr.Unlock(ns, testPrivPass)
	})
	require.NoError(t, err)

	const (
		account      = waddrmgr.DefaultAccountNum
		horizonIndex = 5

		// The post-extension next index lands two past horizon.Index+1,
		// emulating ExtendAddresses skipping HD-invalid children at
		// indices 6 and 7 before settling on 8.
		advancedNextIndex = horizonIndex + 3
	)

	// Wrap the real manager so the post-extension AccountProperties re-read
	// reports the advanced next index and the eviction range is recorded.
	spy := &recordEvictScopedMgr{
		branch:           waddrmgr.ExternalBranch,
		postExtNextIndex: advancedNextIndex,
	}
	addrStore := &recordEvictAddrStore{AddrStore: mgr, spy: spy}

	scope := waddrmgr.KeyScopeBIP0084

	// A synced block whose height overflows the legacy int32 height domain
	// fails the batch after the horizon extension has already advanced the
	// manager's in-memory address state, forcing the rollback path.
	overflowBlock := db.Block{
		Hash:      chainhash.Hash{0xCD},
		Height:    uint32(math.MaxInt32) + 1,
		Timestamp: time.Unix(1_700_000_000, 0),
	}

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, addrStore)

	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Horizons: []db.ScanHorizon{{
			Scope:       db.KeyScope(scope),
			Account:     account,
			AccountName: waddrmgr.DefaultAccountName,
			Branch:      waddrmgr.ExternalBranch,
			Index:       horizonIndex,
		}},
		SyncedBlocks: []db.Block{overflowBlock},
	})
	require.Error(t, err)

	// The rollback must have evicted from the pre-extension next index (0)
	// through the advanced post-extension next index, covering the invalid-
	// child-skip children, not just horizon.Index+1.
	require.True(t, spy.evicted)
	require.Equal(t, uint32(0), spy.evictFrom)
	require.Equal(t, uint32(advancedNextIndex), spy.evictTo)
	require.Greater(t, spy.evictTo, uint32(horizonIndex+1))
}

// TestApplyScanBatchRejectsInvalidBranch verifies that ApplyScanBatch rejects a
// horizon whose branch is neither external nor internal, mirroring the SQL
// backend's ExtendScanHorizon, and that the malformed branch does not extend
// either the external or internal horizon state.
func TestApplyScanBatchRejectsInvalidBranch(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return mgr.Unlock(ns, testPrivPass)
	})
	require.NoError(t, err)

	const account = waddrmgr.DefaultAccountNum

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, account))
	require.Zero(t, internalKeyCount(t, dbConn, scopedMgr, account))

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, mgr)

	// Branch 2 is neither external (0) nor internal (1); the legacy
	// ExtendAddresses would coerce it to external, but the store must reject
	// it as an invalid param instead.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Horizons: []db.ScanHorizon{{
			Scope:       db.KeyScope(scope),
			Account:     account,
			AccountName: waddrmgr.DefaultAccountName,
			Branch:      2,
			Index:       9,
		}},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)

	// Neither branch's horizon state may have advanced.
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, account))
	require.Zero(t, internalKeyCount(t, dbConn, scopedMgr, account))
}

// internalKeyCount reports the number of internal keys the scoped manager
// considers derived for the account, read through the live manager so any
// unpersisted in-memory advance would be observable.
func internalKeyCount(t *testing.T, dbConn walletdb.DB,
	scopedMgr waddrmgr.AccountStore, account uint32) uint32 {

	t.Helper()

	var count uint32

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		props, err := scopedMgr.AccountProperties(ns, account)
		if err != nil {
			return err
		}

		count = props.InternalKeyCount

		return nil
	})
	require.NoError(t, err)

	return count
}

// importWatchOnlyXpubAccount imports a watch-only ("imported xpub") account
// onto the given scope and returns its real waddrmgr account number. The
// account key is derived from an independent master seed so the imported
// account is distinct from the wallet's own derived accounts; what matters for
// the scan-horizon path is only that it is a valid, child-derivable account
// xpub the manager can extend.
func importWatchOnlyXpubAccount(t *testing.T, dbConn walletdb.DB,
	mgr *waddrmgr.Manager, scope waddrmgr.KeyScope,
	name string) uint32 {

	t.Helper()

	// Derive m/scope.Purpose'/scope.Coin'/0' from a distinct seed and
	// neuter it so the manager stores a watch-only account public key.
	seed := bytes.Repeat([]byte{0xC3}, hdkeychain.RecommendedSeedLen)
	master, err := hdkeychain.NewMaster(seed, &chaincfg.SimNetParams)
	require.NoError(t, err)

	purposeKey, err := master.DeriveNonStandard(
		scope.Purpose + hdkeychain.HardenedKeyStart,
	)
	require.NoError(t, err)

	coinKey, err := purposeKey.DeriveNonStandard(
		scope.Coin + hdkeychain.HardenedKeyStart,
	)
	require.NoError(t, err)

	acctKey, err := coinKey.DeriveNonStandard(hdkeychain.HardenedKeyStart)
	require.NoError(t, err)

	acctPub, err := acctKey.Neuter()
	require.NoError(t, err)

	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	var account uint32

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

		account, err = scopedMgr.NewAccountWatchingOnly(
			ns, name, acctPub, 0, nil,
		)

		return err
	})
	require.NoError(t, err)

	return account
}

// TestApplyScanBatchHorizonResolvesImportedAccountByName verifies that a
// horizon emitted for an imported account, whose Account number has been masked
// to 0 (the default derived account's number), is resolved by its durable
// AccountName and extends the imported account's branch rather than the default
// account's.
func TestApplyScanBatchHorizonResolvesImportedAccountByName(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	// Import a watch-only account; it receives a real, non-zero waddrmgr
	// number, but the AccountInfo contract masks imported numbers to 0.
	const importedName = "imported-xpub"

	importedAccount := importWatchOnlyXpubAccount(
		t, dbConn, mgr, scope, importedName,
	)
	require.NotEqual(t, uint32(waddrmgr.DefaultAccountNum), importedAccount)

	// Neither the default nor the imported account has derived an external
	// address yet.
	require.Zero(t, externalKeyCount(
		t, dbConn, scopedMgr, waddrmgr.DefaultAccountNum,
	))
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, importedAccount))

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, mgr)

	const horizonIndex = 4

	// The horizon mirrors what the AccountInfo contract emits for an
	// imported account: Account masked to 0, identity carried by name.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Horizons: []db.ScanHorizon{{
			Scope:       db.KeyScope(scope),
			Account:     0,
			AccountName: importedName,
			Branch:      waddrmgr.ExternalBranch,
			Index:       horizonIndex,
		}},
	})
	require.NoError(t, err)

	// The imported account's branch must have advanced past the recovered
	// child, while the default account (number 0) must remain untouched:
	// resolving the masked number 0 directly would have extended it.
	require.Equal(t, uint32(horizonIndex+1), externalKeyCount(
		t, dbConn, scopedMgr, importedAccount,
	))
	require.Zero(t, externalKeyCount(
		t, dbConn, scopedMgr, waddrmgr.DefaultAccountNum,
	))
}

// TestApplyScanBatchHorizonResolvesDerivedAccountByNumber verifies that a
// horizon for a derived account whose name matches its real account number
// extends that derived account, confirming the name resolution agrees with the
// number fast path for non-imported accounts.
func TestApplyScanBatchHorizonResolvesDerivedAccountByNumber(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return mgr.Unlock(ns, testPrivPass)
	})
	require.NoError(t, err)

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	// Create a second derived account so resolution must distinguish it from
	// the default account by both its non-zero number and its name.
	const derivedName = "derived-1"

	props := createLegacyAccount(t, dbConn, mgr, scope, derivedName)
	derivedAccount := props.AccountNumber
	require.NotEqual(t, uint32(waddrmgr.DefaultAccountNum), derivedAccount)

	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, derivedAccount))

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, mgr)

	const horizonIndex = 3

	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Horizons: []db.ScanHorizon{{
			Scope:       db.KeyScope(scope),
			Account:     derivedAccount,
			AccountName: derivedName,
			Branch:      waddrmgr.ExternalBranch,
			Index:       horizonIndex,
		}},
	})
	require.NoError(t, err)

	require.Equal(t, uint32(horizonIndex+1), externalKeyCount(
		t, dbConn, scopedMgr, derivedAccount,
	))
	// The default account must not have been touched.
	require.Zero(t, externalKeyCount(
		t, dbConn, scopedMgr, waddrmgr.DefaultAccountNum,
	))
}

// TestApplyScanBatchHorizonMissingNameErrors verifies that a horizon naming an
// account that no longer exists (e.g. a rename racing the scan) fails the batch
// instead of silently extending the default account, which shares the masked
// Account number 0.
func TestApplyScanBatchHorizonMissingNameErrors(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return mgr.Unlock(ns, testPrivPass)
	})
	require.NoError(t, err)

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	require.Zero(t, externalKeyCount(
		t, dbConn, scopedMgr, waddrmgr.DefaultAccountNum,
	))

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, mgr)

	// The horizon carries a name no account holds and the masked number 0.
	// Resolution must surface the lookup miss instead of extending the
	// default account that happens to own number 0.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: 0,
		Horizons: []db.ScanHorizon{{
			Scope:       db.KeyScope(scope),
			Account:     0,
			AccountName: "does-not-exist",
			Branch:      waddrmgr.ExternalBranch,
			Index:       7,
		}},
	})
	require.Error(t, err)

	// The default account (number 0) must not have absorbed the extension.
	require.Zero(t, externalKeyCount(
		t, dbConn, scopedMgr, waddrmgr.DefaultAccountNum,
	))
}

// TestApplyScanBatchHorizonTracksRenamedAccountByID verifies that a horizon
// carrying AccountID still extends and credits the original KVDB account even
// after the account is renamed and another account reuses its old name.
func TestApplyScanBatchHorizonTracksRenamedAccountByID(t *testing.T) {
	t.Parallel()

	// Arrange: Import an XPub account, capture its AccountID and unstored
	// child payment script, rename it, and reuse its old name on a second
	// derived account before committing the scan batch.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	mgr := newSpendableAddrMgr(t, dbConn)
	t.Cleanup(func() {
		_ = mgr.Lock()
		mgr.Close()
	})

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	store := NewStore(dbConn, newTxStore(t, dbConn), mgr)

	targetName := "target"
	targetSlot := importWatchOnlyXpubAccount(
		t, dbConn, mgr, scope, targetName,
	)

	info, err := store.GetAccount(t.Context(), db.GetAccountQuery{
		Scope:       db.KeyScope(scope),
		Name:        &targetName,
		SkipBalance: true,
	})
	require.NoError(t, err)
	require.NotNil(t, info.AccountID)
	require.Equal(t, targetSlot, *info.AccountID)

	const childIndex = 4

	var payAddr address.Address

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		managedAddr, deriveErr := scopedMgr.DeriveFromKeyPath(
			ns, waddrmgr.DerivationPath{
				InternalAccount: targetSlot,
				Index:           childIndex,
			},
		)
		if deriveErr != nil {
			return deriveErr
		}

		payAddr = managedAddr.Address()

		return nil
	})
	require.NoError(t, err)

	script, err := txscript.PayToAddrScript(payAddr)
	require.NoError(t, err)

	err = store.RenameAccount(t.Context(), db.RenameAccountParams{
		Scope:   db.KeyScope(scope),
		OldName: targetName,
		NewName: "renamed",
	})
	require.NoError(t, err)

	otherSlot := createLegacyAccount(
		t, dbConn, mgr, scope, targetName,
	).AccountNumber
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, targetSlot))
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, otherSlot))

	msg := wire.NewMsgTx(1)
	msg.AddTxIn(wire.NewTxIn(
		&wire.OutPoint{
			Hash: chainhash.Hash{93},
		}, nil, nil,
	))
	msg.AddTxOut(wire.NewTxOut(10_000, script))

	now := time.Unix(1710005200, 0)

	// Act: Commit the stale-name horizon alongside the confirmed payment
	// paying an unstored child of the renamed account.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		Horizons: []db.ScanHorizon{
			{
				Scope:       db.KeyScope(scope),
				AccountID:   info.AccountID,
				Account:     targetSlot,
				AccountName: info.AccountName,
				Branch:      waddrmgr.ExternalBranch,
				Index:       childIndex,
			},
		},
		Transactions: []db.CreateTxParams{
			{
				Tx:       msg,
				Received: now,
				Block: &db.Block{
					Hash:      chainhash.Hash{94},
					Height:    1,
					Timestamp: now,
				},
				Status: db.TxStatusPublished,
				CreditCandidates: map[uint32][]address.Address{
					0: {payAddr},
				},
			},
		},
	})
	require.NoError(t, err)

	// Assert: Only the renamed target slot extends its branch and credits
	// the confirmed UTXO, leaving the name-reusing account untouched.
	utxos, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{})
	require.NoError(t, err)
	require.Equal(t, uint32(childIndex+1), externalKeyCount(
		t, dbConn, scopedMgr, targetSlot,
	))
	require.Zero(t, externalKeyCount(t, dbConn, scopedMgr, otherSlot))
	require.Len(t, utxos, 1)
	require.Equal(t, msg.TxHash(), utxos[0].OutPoint.Hash)
}

// TestDeleteUnminedTxRemovesBranch verifies that kvdb.Store removes one unmined
// transaction together with the descendant that depends on it.
func TestDeleteUnminedTxRemovesBranch(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	root := &wire.MsgTx{Version: 1}
	root.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{71},
	}})
	root.AddTxOut(&wire.TxOut{Value: 9_000, PkScript: []byte{0x51}})
	rootRec, err := wtxmgr.NewTxRecordFromMsgTx(root, time.Now())
	require.NoError(t, err)

	child := &wire.MsgTx{Version: 1}
	child.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: rootRec.Hash,
	}})
	child.AddTxOut(&wire.TxOut{Value: 8_000, PkScript: []byte{0x52}})
	childRec, err := wtxmgr.NewTxRecordFromMsgTx(child, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		err := txStore.InsertTx(ns, rootRec, nil)
		if err != nil {
			return err
		}

		return txStore.InsertTx(ns, childRec, nil)
	})
	require.NoError(t, err)

	err = store.DeleteUnminedTx(
		t.Context(), db.DeleteUnminedTxParams{
			WalletID: 0,
			Txid:     rootRec.Hash,
		},
	)
	require.NoError(t, err)

	// The legacy store keeps no invalid history, so both rows are gone.
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		for _, hash := range []chainhash.Hash{rootRec.Hash, childRec.Hash} {
			details, err := txStore.TxDetails(ns, &hash)
			require.NoError(t, err)
			require.Nil(t, details)
		}

		return nil
	})
	require.NoError(t, err)

	// Removing the root again finds no row, which is the same identity SQL
	// now reports for a root it retained as terminal.
	err = store.DeleteUnminedTx(
		t.Context(), db.DeleteUnminedTxParams{
			WalletID: 0,
			Txid:     rootRec.Hash,
		},
	)
	require.ErrorIs(t, err, db.ErrTxNotFound)
	require.NotErrorIs(t, err, db.ErrDeleteRequiresUnmined)
}

// TestDeleteUnminedTxRejectsConfirmed verifies that confirmed transactions
// cannot be removed through the unmined-only kvdb path.
func TestDeleteUnminedTxRejectsConfirmed(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	rec := insertConfirmedTx(t, dbConn, txStore, 145)

	err := store.DeleteUnminedTx(
		t.Context(), db.DeleteUnminedTxParams{
			WalletID: 0,
			Txid:     rec.Hash,
		},
	)
	require.ErrorIs(t, err, db.ErrDeleteRequiresUnmined)
}

// TestDisconnectBlockIdentities verifies public recovery independently of the
// manager's progress, including sparse history, empty blocks and stale events.
func TestDisconnectBlockIdentities(t *testing.T) {
	t.Parallel()

	// Describe mined input and expected output as data so every scenario
	// uses the same real-store setup and transaction-detail assertions.
	type minedRecord struct {
		height     int32
		seed       byte
		wantHeight int32
	}

	cases := []struct {
		name           string
		tipHeight      int32
		tipSeed        byte
		tipTimestamp   int64
		history        []minedRecord
		failCommit     bool
		wantTipHeight  int32
		canonicalThird *chainhash.Hash
		omitThird      bool
	}{
		{
			name:          "history ahead of tip",
			tipHeight:     1,
			tipSeed:       1,
			tipTimestamp:  123,
			wantTipHeight: 1,
			history: []minedRecord{
				{
					height:     2,
					seed:       2,
					wantHeight: -1,
				},
			},
		},
		{
			name:           "sparse manager with canonical descendant",
			tipHeight:      3,
			tipSeed:        3,
			tipTimestamp:   456,
			wantTipHeight:  3,
			canonicalThird: &chainhash.Hash{31, 3},
			history: []minedRecord{
				{
					height:     2,
					seed:       2,
					wantHeight: -1,
				},
				{
					height:     3,
					seed:       3,
					wantHeight: 3,
				},
			},
		},
		{
			name:          "replacement with exact manager rewind",
			tipHeight:     2,
			tipSeed:       2,
			tipTimestamp:  456,
			wantTipHeight: 1,
			history: []minedRecord{
				{
					height:     2,
					seed:       22,
					wantHeight: 2,
				},
			},
		},
		{
			name:          "stale disconnect preserves replacement",
			tipHeight:     2,
			tipSeed:       22,
			tipTimestamp:  456,
			wantTipHeight: 2,
			history: []minedRecord{
				{
					height:     2,
					seed:       22,
					wantHeight: 2,
				},
			},
		},
		{
			name:          "known empty block detaches descendants",
			tipHeight:     2,
			tipSeed:       2,
			tipTimestamp:  456,
			wantTipHeight: 1,
			history: []minedRecord{
				{
					height:     3,
					seed:       3,
					wantHeight: -1,
				},
			},
		},
		{
			name:          "incomplete snapshot preserves history",
			tipHeight:     2,
			tipSeed:       2,
			tipTimestamp:  456,
			omitThird:     true,
			wantTipHeight: 2,
			history: []minedRecord{
				{
					height:     2,
					seed:       2,
					wantHeight: 2,
				},
				{
					height:     3,
					seed:       3,
					wantHeight: 3,
				},
			},
		},
		{
			name:          "failed commit restores live tip and history",
			tipHeight:     2,
			tipSeed:       2,
			tipTimestamp:  456,
			failCommit:    true,
			wantTipHeight: 2,
			history: []minedRecord{
				{
					height:     2,
					seed:       2,
					wantHeight: 2,
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange real stores with separately seeded manager/mined
			// identities and the same failure-injection wrapper in every
			// case. Inputs vary record identities, snapshot coverage and
			// commit failure.
			conn, cleanup := newTestDB(t)
			t.Cleanup(cleanup)
			mgr := newAddrStore(t, conn)
			t.Cleanup(mgr.Close)
			txs := newTxStore(t, conn)
			previous := waddrmgr.BlockStamp{
				Height:    1,
				Hash:      chainhash.Hash{31, 1},
				Timestamp: time.Unix(123, 0).UTC(),
			}
			writeSyncedTo(t, conn, mgr, previous)

			tip := waddrmgr.BlockStamp{
				Height:    tc.tipHeight,
				Hash:      chainhash.Hash{31, tc.tipSeed},
				Timestamp: time.Unix(tc.tipTimestamp, 0).UTC(),
			}
			writeSyncedTo(t, conn, mgr, tip)

			// Credit each record so a detached one stays as unmined
			// history rather than being removed as foreign.
			records := make([]*wtxmgr.TxRecord, len(tc.history))
			for i, item := range tc.history {
				records[i] = insertOwnedConfirmedTxWithSeed(
					t, conn, txs, item.height, item.seed,
				)
			}

			canonical := map[uint32]*chainhash.Hash{
				2: {31, 22},
				3: tc.canonicalThird,
			}
			// Omission is unknown, unlike the explicit nil used for a
			// height proven above the source tip in other cases.
			if tc.omitThird {
				delete(canonical, 3)
			}

			retained, err := db.BlockFromBlockStamp(previous)
			require.NoError(t, err)

			backing := &commitFailDB{DB: conn, failNext: tc.failCommit}
			store := NewStore(backing, txs, mgr)

			// Act through the public Store capability, without consulting
			// buckets or using the manager tip as the mined identity.
			err = store.DisconnectBlock(t.Context(), 0, db.Block{
				Height: 2,
				Hash:   chainhash.Hash{31, 2},
			}, retained, canonical)

			// Assert persistence and live state agree immediately; a later
			// rescan must not be needed to repair a partially applied write.
			switch {
			case tc.failCommit:
				require.ErrorIs(t, err, errInjectedCommit)
			case tc.omitThird:
				require.ErrorIs(t, err, db.ErrInvalidParam)
			default:
				require.NoError(t, err)
			}

			wantTip := tip
			if tc.wantTipHeight == 1 {
				wantTip = previous
			}

			require.Equal(t, wantTip, mgr.SyncedTo())

			err = walletdb.View(conn, func(tx walletdb.ReadTx) error {
				ns := tx.ReadBucket(wtxmgrNamespaceKey)
				for i, item := range tc.history {
					detail, err := txs.TxDetails(ns, &records[i].Hash)
					require.NoError(t, err)
					require.NotNil(t, detail)
					require.Equal(t, item.wantHeight, detail.Block.Height)

					if tc.omitThird {
						require.Equal(
							t, chainhash.Hash{31, item.seed},
							detail.Block.Hash,
						)
					}
				}

				return nil
			})
			require.NoError(t, err)
			_, err = store.ListTxns(t.Context(), db.ListTxnsQuery{
				EndHeight: math.MaxInt32,
			})
			require.NoError(t, err)
		})
	}
}

// TestDisconnectBlockIdentityError preserves history when manager identity is
// unreadable for a genuine database failure rather than a missing old hash.
func TestDisconnectBlockIdentityError(t *testing.T) {
	t.Parallel()

	// Arrange real mined history and a mock manager that reports a database
	// failure for the disconnected height; missing hashes alone are tolerated.
	conn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	newAddrmgrNamespace(t, conn)
	txs := newTxStore(t, conn)
	record := insertConfirmedTxWithSeed(t, conn, txs, 2, 2)
	mgr := &bwmock.AddrStore{}
	t.Cleanup(func() { mgr.AssertExpectations(t) })
	mgr.On("SyncedTo").Return(waddrmgr.BlockStamp{Height: 3}).Once()
	mgr.On("BlockHash", mock.Anything, int32(2)).Return(
		(*chainhash.Hash)(nil), errInducedFailure,
	).Once()
	store := NewStore(conn, txs, mgr)

	// Act on an independently matching mined identity with unreadable manager
	// history; recovery must preserve the causal error instead of guessing.
	err := store.DisconnectBlock(t.Context(), 0, db.Block{
		Height: 2,
		Hash:   chainhash.Hash{31, 2},
	}, nil, nil)

	// Assert that no transaction moved to unmined on the failed operation.
	require.ErrorIs(t, err, errInducedFailure)
	err = walletdb.View(conn, func(tx walletdb.ReadTx) error {
		detail, err := txs.TxDetails(
			tx.ReadBucket(wtxmgrNamespaceKey), &record.Hash,
		)
		require.NoError(t, err)
		require.Equal(t, int32(2), detail.Block.Height)

		return nil
	})
	require.NoError(t, err)
}

// TestListTxDetailsAccountNames verifies that KVDB ListTxDetails resolves
// AccountName on OwnedOutputs and spend-only OwnedInputs for both derived
// accounts and raw imported addresses.
func TestListTxDetailsAccountNames(t *testing.T) {
	t.Parallel()

	// Arrange: Derive a BIP84 savings address and import a separate raw
	// public key so the funding and spend txns touch both accounts.
	acctStore, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	store := NewStore(acctStore.db, newTxStore(t, acctStore.db), mgr)
	acctNum := createDerivedAccount(
		t, acctStore.db, mgr, waddrmgr.KeyScopeBIP0084,
		savingsAccountName,
	)
	bip84Mgr, err := mgr.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
	require.NoError(t, err)

	impKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	var (
		derivedAddr, importedAddr     address.Address
		derivedScript, importedScript []byte
	)

	require.NoError(t, walletdb.Update(acctStore.db,
		func(tx walletdb.ReadWriteTx) error {
			ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

			addrs, err := bip84Mgr.NextExternalAddresses(ns, acctNum, 1)
			require.NoError(t, err)

			derivedAddr = addrs[0].Address()
			derivedScript, err = txscript.PayToAddrScript(derivedAddr)
			require.NoError(t, err)

			imp, err := bip84Mgr.ImportPublicKey(
				ns, impKey.PubKey(), nil,
			)
			require.NoError(t, err)

			importedAddr = imp.Address()
			importedScript, err = txscript.PayToAddrScript(importedAddr)

			return err
		},
	))

	// Record a funding tx paying both addresses and a spend-only tx.
	fundingTx := wire.NewMsgTx(wire.TxVersion)
	fundingTx.AddTxIn(wire.NewTxIn(
		wire.NewOutPoint(&chainhash.Hash{91}, 0), nil, nil,
	))
	fundingTx.AddTxOut(wire.NewTxOut(10_000, derivedScript))
	fundingTx.AddTxOut(wire.NewTxOut(20_000, importedScript))
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		Tx:       fundingTx,
		Received: time.Unix(1710005000, 0),
		Status:   db.TxStatusPending,
		Credits: map[uint32]address.Address{
			0: derivedAddr,
			1: importedAddr,
		},
	}))

	fundingHash := fundingTx.TxHash()
	spendTx := wire.NewMsgTx(wire.TxVersion)
	spendTx.AddTxIn(wire.NewTxIn(
		wire.NewOutPoint(&fundingHash, 0), nil, nil,
	))
	spendTx.AddTxIn(wire.NewTxIn(
		wire.NewOutPoint(&fundingHash, 1), nil, nil,
	))
	spendTx.AddTxOut(wire.NewTxOut(29_000, []byte{0x51}))
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		Tx:       spendTx,
		Received: time.Unix(1710005010, 0),
		Status:   db.TxStatusPending,
	}))

	// Act: List unmined tx details through the KVDB store adapter.
	details, err := store.ListTxDetails(t.Context(), db.ListTxDetailsQuery{
		StartHeight: -1,
		EndHeight:   -1,
	})

	// Assert: Both OwnedOutputs on the funding tx and OwnedInputs on the
	// spend-only tx carry their owning account names.
	const imported = db.DefaultImportedAccountName

	require.NoError(t, err)
	require.Len(t, details, 2)

	byHash := map[chainhash.Hash]db.TxDetailInfo{
		details[0].Hash: details[0],
		details[1].Hash: details[1],
	}

	require.Equal(t, []db.TxOwnedOutput{
		{
			Index:       0,
			Amount:      10_000,
			AccountName: savingsAccountName,
		},
		{
			Index:       1,
			Amount:      20_000,
			AccountName: imported,
		},
	}, byHash[fundingHash].OwnedOutputs)
	require.Empty(t, byHash[fundingHash].OwnedInputs)
	require.Empty(t, byHash[spendTx.TxHash()].OwnedOutputs)
	require.Equal(t, []db.TxOwnedInput{
		{
			Index:       0,
			Amount:      10_000,
			AccountName: savingsAccountName,
		},
		{
			Index:       1,
			Amount:      20_000,
			AccountName: imported,
		},
	}, byHash[spendTx.TxHash()].OwnedInputs)
}

// txDetailsMockStore delegates wtxmgr.TxStore operations to a real store while
// routing TxDetails calls through an embedded mock.Mock so tests can assert
// exact parent-lookup call expectations.
type txDetailsMockStore struct {
	wtxmgr.TxStore
	mock.Mock
}

// Compile-time assertion ensuring txDetailsMockStore implements
// wtxmgr.TxStore.
var _ wtxmgr.TxStore = (*txDetailsMockStore)(nil)

// TxDetails records the parent lookup on the embedded mock and delegates to the
// wrapped real store.
func (m *txDetailsMockStore) TxDetails(ns walletdb.ReadBucket,
	txHash *chainhash.Hash) (*wtxmgr.TxDetails, error) {

	m.Called(ns, txHash)

	return m.TxStore.TxDetails(ns, txHash)
}

// TestListTxDetailsInputAccountsReuseListedParents verifies that an owned
// input gets the same account name whether ListTxDetails listed its parent
// earlier in the call or has to read the parent itself, and guards that parent
// TxDetails reads are skipped when the parent was already listed (0 lookups vs
// 2 lookups when excluded).
func TestListTxDetailsInputAccountsReuseListedParents(t *testing.T) {
	t.Parallel()

	// Arrange: Fund a derived savings address and an imported key in a
	// mined tx, then spend both outputs in an unmined tx through the real
	// baseTxStore. Wrap baseTxStore in separate mock spies so the
	// full-history listing forbids any TxDetails parent lookup while the
	// unmined-only listing expects exactly two lookups for fundingHash.
	acctStore, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	baseTxStore := newTxStore(t, acctStore.db)
	setupStore := NewStore(acctStore.db, baseTxStore, mgr)
	acctNum := createDerivedAccount(
		t, acctStore.db, mgr, waddrmgr.KeyScopeBIP0084,
		savingsAccountName,
	)
	bip84Mgr, err := mgr.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
	require.NoError(t, err)

	impKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	var (
		derivedAddr, importedAddr     address.Address
		derivedScript, importedScript []byte
	)

	require.NoError(t, walletdb.Update(acctStore.db,
		func(tx walletdb.ReadWriteTx) error {
			ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

			addrs, err := bip84Mgr.NextExternalAddresses(ns, acctNum, 1)
			require.NoError(t, err)

			derivedAddr = addrs[0].Address()
			derivedScript, err = txscript.PayToAddrScript(derivedAddr)
			require.NoError(t, err)

			imp, err := bip84Mgr.ImportPublicKey(
				ns, impKey.PubKey(), nil,
			)
			require.NoError(t, err)

			importedAddr = imp.Address()
			importedScript, err = txscript.PayToAddrScript(importedAddr)

			return err
		},
	))

	fundingTx := wire.NewMsgTx(wire.TxVersion)
	fundingTx.AddTxIn(wire.NewTxIn(
		wire.NewOutPoint(&chainhash.Hash{92}, 0), nil, nil,
	))
	fundingTx.AddTxOut(wire.NewTxOut(10_000, derivedScript))
	fundingTx.AddTxOut(wire.NewTxOut(20_000, importedScript))
	require.NoError(t, setupStore.ApplyTxBatch(t.Context(), db.TxBatchParams{
		Transactions: []db.CreateTxParams{{
			Tx:       fundingTx,
			Received: time.Unix(1710005000, 0),
			Block: &db.Block{
				Hash:      chainhash.Hash{93},
				Height:    1,
				Timestamp: time.Unix(1710005000, 0),
			},
			Status: db.TxStatusPublished,
			Credits: map[uint32]address.Address{
				0: derivedAddr,
				1: importedAddr,
			},
		}},
	}))

	fundingHash := fundingTx.TxHash()
	spendTx := wire.NewMsgTx(wire.TxVersion)
	spendTx.AddTxIn(wire.NewTxIn(
		wire.NewOutPoint(&fundingHash, 1), nil, nil,
	))
	spendTx.AddTxIn(wire.NewTxIn(
		wire.NewOutPoint(&fundingHash, 0), nil, nil,
	))
	spendTx.AddTxOut(wire.NewTxOut(29_000, []byte{0x51}))
	require.NoError(t, setupStore.CreateTx(t.Context(), db.CreateTxParams{
		Tx:       spendTx,
		Received: time.Unix(1710005010, 0),
		Status:   db.TxStatusPending,
	}))

	withParentTxStore := &txDetailsMockStore{
		TxStore: baseTxStore,
	}
	withParentStore := NewStore(acctStore.db, withParentTxStore, mgr)

	withoutParentTxStore := &txDetailsMockStore{
		TxStore: baseTxStore,
	}
	t.Cleanup(func() {
		withoutParentTxStore.AssertExpectations(t)
	})
	withoutParentTxStore.On("TxDetails", mock.Anything, &fundingHash).
		Return().Times(2)

	withoutParentStore := NewStore(acctStore.db, withoutParentTxStore, mgr)

	// spendInputs lists the given range on targetStore and returns the
	// spend's owned inputs.
	spendInputs := func(targetStore *Store, start, end int32,
		wantLen int) []db.TxOwnedInput {

		t.Helper()

		details, err := targetStore.ListTxDetails(
			t.Context(), db.ListTxDetailsQuery{
				StartHeight: start,
				EndHeight:   end,
			},
		)
		require.NoError(t, err)
		require.Len(t, details, wantLen)

		for _, detail := range details {
			if detail.Hash == spendTx.TxHash() {
				return detail.OwnedInputs
			}
		}

		require.Fail(t, "spend tx not listed")

		return nil
	}

	// Act: List the whole history through withParentStore (parent listed
	// before the spend) and then only the unmined spend through
	// withoutParentStore (parent excluded from range).
	withParent := spendInputs(withParentStore, 0, -1, 2)
	withoutParent := spendInputs(withoutParentStore, -1, -1, 1)

	// Assert: Both listings return matching per-output account names. Any
	// unexpected TxDetails lookup on withParentStore already fails in
	// m.Called during Act, while cleanup verifies exactly 2 lookups on
	// withoutParentStore.
	want := []db.TxOwnedInput{
		{
			Index:       0,
			Amount:      20_000,
			AccountName: db.DefaultImportedAccountName,
		},
		{
			Index:       1,
			Amount:      10_000,
			AccountName: savingsAccountName,
		},
	}
	require.Equal(t, want, withParent)
	require.Equal(t, want, withoutParent)
}

// countingBucket is a fake read bucket that counts how often each nested
// bucket is opened.
type countingBucket struct {
	walletdb.ReadBucket

	children map[string]*countingBucket
	values   map[string][]byte
	opens    map[string]int
}

// newCountingBucket returns an empty countingBucket.
func newCountingBucket() *countingBucket {
	return &countingBucket{
		children: make(map[string]*countingBucket),
		values:   make(map[string][]byte),
		opens:    make(map[string]int),
	}
}

// NestedReadBucket counts the open and returns the child for key, or a nil
// interface when there is none.
func (c *countingBucket) NestedReadBucket(key []byte) walletdb.ReadBucket {
	c.opens[string(key)]++

	child, ok := c.children[string(key)]
	if !ok {
		return nil
	}

	return child
}

// Get returns the value stored under key.
func (c *countingBucket) Get(key []byte) []byte {
	return c.values[string(key)]
}

// TestMemoReadBucketOpensNestedOnce verifies that memoReadBucket opens each
// nested bucket of the wrapped bucket at most once, at every depth, while
// reads still reach the wrapped buckets. ListTxDetails relies on it to stop
// owner resolution from reopening the address manager's scope and index
// buckets for every address, and waddrmgr checks a missing bucket with == nil,
// so a missing bucket must still come back as a nil interface.
func TestMemoReadBucketOpensNestedOnce(t *testing.T) {
	t.Parallel()

	// Arrange: Build a root with a scope bucket that holds an index bucket
	// with one value.
	root := newCountingBucket()
	scope := newCountingBucket()
	index := newCountingBucket()
	root.children["scope"] = scope
	scope.children["index"] = index
	index.values["addr"] = []byte{1}

	memo := newMemoReadBucket(root)

	// Act: Resolve the index and a missing bucket three times, as three
	// owner lookups would.
	for range 3 {
		scopeBucket := memo.NestedReadBucket([]byte("scope"))
		require.NotNil(t, scopeBucket)

		indexBucket := scopeBucket.NestedReadBucket([]byte("index"))
		require.NotNil(t, indexBucket)
		require.Equal(t, []byte{1}, indexBucket.Get([]byte("addr")))

		// require.Nil also accepts a typed nil, so check that the
		// missing bucket is not a nil *memoReadBucket.
		for _, missing := range []walletdb.ReadBucket{
			memo.NestedReadBucket([]byte("missing")),
			scopeBucket.NestedReadBucket([]byte("missing")),
		} {
			require.Nil(t, missing)

			_, typed := missing.(*memoReadBucket)
			require.False(t, typed)
		}
	}

	// Assert: Each nested bucket, found or missing, was opened once.
	require.Equal(t, map[string]int{"scope": 1, "missing": 1}, root.opens)
	require.Equal(t, map[string]int{"index": 1, "missing": 1}, scope.opens)
}

// newConflictTestStore returns a kvdb Store whose address store resolves
// every lookup to addr, so a test can record wallet credits through the
// batch API without a real address manager.
func newConflictTestStore(t *testing.T) (*Store, address.Address, []byte) {
	t.Helper()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	newAddrmgrNamespace(t, dbConn)
	txStore := newTxStore(t, dbConn)

	addr, script := newTestAddressScript(t)
	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Internal").Return(true).Maybe()
	managedAddr.On("Address").Return(addr).Maybe()
	managedAddr.On("AddrType").Return(waddrmgr.WitnessPubKey).Maybe()
	managedAddr.On("Imported").Return(false).Maybe()
	managedAddr.On("InternalAccount").Return(uint32(0)).Maybe()
	managedAddr.On("Compressed").Return(true).Maybe()
	managedAddr.On("AddrHash").Return([]byte(nil)).Maybe()
	managedAddr.On("Used", mock.Anything).Return(false).Maybe()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("ChainParams").Return(&chaincfg.RegressionNetParams)
	addrStore.On("Address", mock.Anything, mock.Anything).
		Return(managedAddr, nil)
	addrStore.On("MarkUsed", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SetSyncedTo", mock.Anything, mock.Anything).Return(nil)
	addrStore.On("SyncedTo").Return(waddrmgr.BlockStamp{}).Maybe()

	return NewStore(dbConn, txStore, addrStore), addr, script
}

// TestApplyTxBatchRejectsUnminedCompetitorOfConfirmedSpend verifies that an
// unmined notification for a transaction that spends a wallet output already
// spent by a confirmed transaction is rejected with ErrTxInputConflict, the
// same error the SQL stores return.
//
// The syncer reads block events and mempool transactions from two channels,
// so a mempool notification for the losing side of a double spend can be
// applied after the block that confirmed the winner. That block already
// removed the loser as a double spend, so without this check the late
// notification would record it again as unmined, and its wallet outputs would
// show up as spendable coins that can never confirm. The syncer drops a
// notification rejected with ErrTxInputConflict as stale.
func TestApplyTxBatchRejectsUnminedCompetitorOfConfirmedSpend(t *testing.T) {
	t.Parallel()

	store, addr, script := newConflictTestStore(t)
	ctx := t.Context()

	// The funding transaction pays one wallet output in block 100.
	funding := &wire.MsgTx{Version: 2}
	funding.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{0x71},
	}})
	funding.AddTxOut(&wire.TxOut{Value: 50_000, PkScript: script})
	coin := wire.OutPoint{Hash: funding.TxHash(), Index: 0}

	// Both competitors spend the coin. The winner pays an external script
	// and the loser pays the wallet, so only the loser carries a credit.
	winner := &wire.MsgTx{Version: 2}
	winner.AddTxIn(&wire.TxIn{PreviousOutPoint: coin})
	winner.AddTxOut(&wire.TxOut{Value: 49_000, PkScript: []byte{0x51}})

	loser := &wire.MsgTx{Version: 2}
	loser.AddTxIn(&wire.TxIn{PreviousOutPoint: coin})
	loser.AddTxOut(&wire.TxOut{Value: 48_000, PkScript: script})

	// A second wallet output that nothing has spent, used to check that
	// the conflict check does not reject an ordinary unmined spend.
	other := &wire.MsgTx{Version: 2}
	other.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{0x72},
	}})
	other.AddTxOut(&wire.TxOut{Value: 30_000, PkScript: script})
	spendOther := &wire.MsgTx{Version: 2}
	spendOther.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: other.TxHash(), Index: 0,
	}})
	spendOther.AddTxOut(&wire.TxOut{Value: 29_000, PkScript: script})

	block100 := &db.Block{
		Hash: chainhash.Hash{0x80}, Height: 100,
		Timestamp: time.Unix(1710000000, 0),
	}
	block101 := &db.Block{
		Hash: chainhash.Hash{0x81}, Height: 101,
		Timestamp: time.Unix(1710000600, 0),
	}

	credit := map[uint32]address.Address{0: addr}
	err := store.ApplyTxBatch(ctx, db.TxBatchParams{
		Transactions: []db.CreateTxParams{
			{
				Tx: funding, Received: block100.Timestamp,
				Block: block100, Status: db.TxStatusPublished,
				Credits: credit,
			},
			{
				Tx: other, Received: block100.Timestamp,
				Block: block100, Status: db.TxStatusPublished,
				Credits: credit,
			},
		},
		SyncedTo: block100,
	})
	require.NoError(t, err)

	// The winner confirms in block 101 and spends the coin.
	err = store.ApplyTxBatch(ctx, db.TxBatchParams{
		Transactions: []db.CreateTxParams{{
			Tx: winner, Received: block101.Timestamp,
			Block: block101, Status: db.TxStatusPublished,
		}},
		SyncedTo: block101,
	})
	require.NoError(t, err)

	// A late mempool notification for the loser must be rejected.
	err = store.ApplyTxBatch(ctx, db.TxBatchParams{
		Transactions: []db.CreateTxParams{{
			Tx: loser, Received: block101.Timestamp,
			Status: db.TxStatusPending, Credits: credit,
		}},
	})
	require.ErrorIs(t, err, db.ErrTxInputConflict)

	_, err = store.GetTx(ctx, db.GetTxQuery{Txid: loser.TxHash()})
	require.ErrorIs(t, err, db.ErrTxNotFound)

	_, err = store.GetUtxo(ctx, db.GetUtxoQuery{
		OutPoint: wire.OutPoint{Hash: loser.TxHash(), Index: 0},
	})
	require.ErrorIs(t, err, db.ErrUtxoNotFound)

	// The direct CreateTx path, which records a wallet publish, must reject
	// the loser the same way.
	err = store.CreateTx(ctx, db.CreateTxParams{
		Tx: loser, Received: block101.Timestamp,
		Status: db.TxStatusPending, Credits: credit,
	})
	require.ErrorIs(t, err, db.ErrTxInputConflict)

	// An unmined spend of a confirmed output that is still unspent is
	// recorded as usual.
	err = store.ApplyTxBatch(ctx, db.TxBatchParams{
		Transactions: []db.CreateTxParams{{
			Tx: spendOther, Received: block101.Timestamp,
			Status: db.TxStatusPending, Credits: credit,
		}},
	})
	require.NoError(t, err)

	txInfo, err := store.GetTx(ctx, db.GetTxQuery{Txid: spendOther.TxHash()})
	require.NoError(t, err)
	require.Nil(t, txInfo.Block)

	// Once block 101 is disconnected the winner is unmined again and the
	// coin is unspent on chain, so the loser is a valid competitor and must
	// be accepted.
	err = store.DisconnectBlock(
		ctx, 0, *block101, block100,
		map[uint32]*chainhash.Hash{101: nil},
	)
	require.NoError(t, err)

	err = store.ApplyTxBatch(ctx, db.TxBatchParams{
		Transactions: []db.CreateTxParams{{
			Tx: loser, Received: block101.Timestamp,
			Status: db.TxStatusPending, Credits: credit,
		}},
	})
	require.NoError(t, err)

	txInfo, err = store.GetTx(ctx, db.GetTxQuery{Txid: loser.TxHash()})
	require.NoError(t, err)
	require.Nil(t, txInfo.Block)
}
