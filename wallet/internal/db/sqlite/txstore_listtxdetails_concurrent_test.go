package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"github.com/stretchr/testify/require"
)

// rowsHookOps runs afterRows once, after ListTxDetails reads its transaction
// rows and before it loads their owned edges.
type rowsHookOps struct {
	*listTxDetailsOps

	afterRows func()
}

// ListUnmined reads the rows without a block, then runs the hook.
func (o *rowsHookOps) ListUnmined(ctx context.Context,
	walletID uint32) ([]db.TxDetailBase, error) {

	rows, err := o.listTxDetailsOps.ListUnmined(ctx, walletID)
	o.runHook()

	return rows, err
}

// ListConfirmed reads the confirmed rows, then runs the hook.
func (o *rowsHookOps) ListConfirmed(ctx context.Context, walletID uint32,
	startHeight, endHeight int32, reverse bool) ([]db.TxDetailBase, error) {

	rows, err := o.listTxDetailsOps.ListConfirmed(
		ctx, walletID, startHeight, endHeight, reverse,
	)
	o.runHook()

	return rows, err
}

// runHook runs afterRows the first time it is called.
func (o *rowsHookOps) runHook() {
	if o.afterRows == nil {
		return
	}

	hook := o.afterRows
	o.afterRows = nil

	hook()
}

// TestListTxDetailsKeepsOutputsOfTxConfirmedMidRead verifies that an
// unmined-only read keeps a row's owned outputs when the row confirms between
// the row read and the output read.
//
// SQLite reads run as separate statements, so a write can commit between
// them. The output read must follow the selected rows, not their block state.
func TestListTxDetailsKeepsOutputsOfTxConfirmedMidRead(t *testing.T) {
	t.Parallel()

	// Arrange: Record one unmined transaction crediting the wallet, and
	// confirm it right after ListTxDetails reads its row.
	store, walletID, pkScript := newOwnedOutputTestStore(t)
	tx := newOwnedOutputTestTx(1, 7_000, pkScript)
	recordOwnedOutputTestTx(t, store, walletID, tx, nil)
	block := newOwnedOutputTestBlock(t, store, walletID, 200)

	ops := newRowsHookOps(store, func() {
		recordOwnedOutputTestTx(t, store, walletID, tx, block)
	})

	// Act: List the unmined range.
	details, err := db.ListTxDetailsWithOps(
		t.Context(), db.ListTxDetailsQuery{
			WalletID:    walletID,
			StartHeight: -1,
			EndHeight:   -1,
		}, ops,
	)

	// Assert: The row read before the confirmation keeps its credit.
	require.NoError(t, err)
	require.Len(t, details, 1)
	require.Equal(t, tx.TxHash(), details[0].Hash)
	require.Equal(t, []db.TxOwnedOutput{{
		Index:       0,
		Amount:      btcutil.Amount(7_000),
		AccountName: "default",
	}}, details[0].OwnedOutputs)
}

// TestListTxDetailsKeepsOutputsOfTxDisconnectedMidRead verifies that a
// confirmed-range read keeps a row's owned outputs when its block disconnects
// between the row read and the output read.
func TestListTxDetailsKeepsOutputsOfTxDisconnectedMidRead(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm one transaction crediting the wallet, and disconnect
	// its block right after ListTxDetails reads its row.
	store, walletID, pkScript := newOwnedOutputTestStore(t)
	block := newOwnedOutputTestBlock(t, store, walletID, 300)
	tx := newOwnedOutputTestTx(2, 9_000, pkScript)
	recordOwnedOutputTestTx(t, store, walletID, tx, block)

	ops := newRowsHookOps(store, func() {
		require.NoError(t, store.DisconnectBlock(
			t.Context(), walletID, *block, nil,
			map[uint32]*chainhash.Hash{block.Height: nil},
		))
	})

	// Act: List the block's height.
	details, err := db.ListTxDetailsWithOps(
		t.Context(), db.ListTxDetailsQuery{
			WalletID:    walletID,
			StartHeight: int32(block.Height),
			EndHeight:   int32(block.Height),
		}, ops,
	)

	// Assert: The row read before the disconnect keeps its credit.
	require.NoError(t, err)
	require.Len(t, details, 1)
	require.Equal(t, tx.TxHash(), details[0].Hash)
	require.Equal(t, []db.TxOwnedOutput{{
		Index:       0,
		Amount:      btcutil.Amount(9_000),
		AccountName: "default",
	}}, details[0].OwnedOutputs)
}

// TestListTxDetailsKeepsOutputsOfTxReadTwice verifies that a row returned by
// both the confirmed and unmined reads of one mixed-range call carries its
// owned outputs once per row, not once per read.
func TestListTxDetailsKeepsOutputsOfTxReadTwice(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm one transaction crediting the wallet, and disconnect
	// its block between the confirmed read and the unmined read.
	store, walletID, pkScript := newOwnedOutputTestStore(t)
	block := newOwnedOutputTestBlock(t, store, walletID, 400)
	tx := newOwnedOutputTestTx(3, 11_000, pkScript)
	recordOwnedOutputTestTx(t, store, walletID, tx, block)

	ops := newRowsHookOps(store, func() {
		require.NoError(t, store.DisconnectBlock(
			t.Context(), walletID, *block, nil,
			map[uint32]*chainhash.Hash{block.Height: nil},
		))
	})

	// Act: List the block's height through the unmined rows.
	details, err := db.ListTxDetailsWithOps(
		t.Context(), db.ListTxDetailsQuery{
			WalletID:    walletID,
			StartHeight: int32(block.Height),
			EndHeight:   -1,
		}, ops,
	)

	// Assert: Both reads return the row, since they share no snapshot, and
	// each copy carries the credit once.
	require.NoError(t, err)
	require.Len(t, details, 2)

	credit := []db.TxOwnedOutput{{
		Index:       0,
		Amount:      btcutil.Amount(11_000),
		AccountName: "default",
	}}

	for _, detail := range details {
		require.Equal(t, tx.TxHash(), detail.Hash)
		require.Equal(t, credit, detail.OwnedOutputs)
	}
}

// TestListTxDetailsSkipsEdgesOfTxRecordedMidRead verifies that rows deleted
// between the row read and the edge reads do not pick up the owned edges of a
// transaction recorded after them.
//
// The reads share no snapshot, so this relies on SQLite never reusing a
// deleted transaction's row ID.
func TestListTxDetailsSkipsEdgesOfTxRecordedMidRead(t *testing.T) {
	t.Parallel()

	// Arrange: Record an unmined parent crediting the wallet and a child
	// spending it. Right after ListTxDetails reads their rows, delete both
	// and record a new transaction crediting the wallet.
	store, walletID, pkScript := newOwnedOutputTestStore(t)

	parent := newOwnedOutputTestTx(4, 7_000, pkScript)
	recordOwnedOutputTestTx(t, store, walletID, parent, nil)

	child := wire.NewMsgTx(2)
	child.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: parent.TxHash(),
	}})
	child.AddTxOut(&wire.TxOut{Value: 6_000, PkScript: []byte{0x51}})
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       child,
		Received: time.Unix(1710000900, 0),
		Status:   db.TxStatusPublished,
	}))
	childID := ownedOutputTestTxID(t, store, walletID, child.TxHash())

	newTx := newOwnedOutputTestTx(5, 99_000, pkScript)

	ops := newRowsHookOps(store, func() {
		require.NoError(t, store.DeleteUnminedTx(
			t.Context(), db.DeleteUnminedTxParams{
				WalletID: walletID,
				Txid:     parent.TxHash(),
			},
		))
		recordOwnedOutputTestTx(t, store, walletID, newTx, nil)
		require.Greater(
			t, ownedOutputTestTxID(t, store, walletID, newTx.TxHash()),
			childID,
		)
	})

	// Act: List the wallet's unmined range.
	details, err := db.ListTxDetailsWithOps(
		t.Context(), db.ListTxDetailsQuery{
			WalletID:    walletID,
			StartHeight: -1,
			EndHeight:   -1,
		}, ops,
	)

	// Assert: The stale rows carry no owned edges: their own were deleted
	// with them, and the new transaction's credit is not theirs.
	require.NoError(t, err)
	require.Len(t, details, 2)

	for _, detail := range details {
		require.Contains(
			t, []chainhash.Hash{parent.TxHash(), child.TxHash()},
			detail.Hash,
		)
		require.Empty(t, detail.OwnedOutputs)
		require.Empty(t, detail.OwnedInputs)
	}
}

// newRowsHookOps wraps the store's ListTxDetails ops with afterRows.
func newRowsHookOps(store *Store, afterRows func()) *rowsHookOps {
	return &rowsHookOps{
		listTxDetailsOps: &listTxDetailsOps{
			txDetailEdgesOps: txDetailEdgesOps{q: store.queries},
		},
		afterRows: afterRows,
	}
}

// newOwnedOutputTestStore creates a store with one wallet and one derived
// address in its default account, and returns that address's script.
func newOwnedOutputTestStore(t *testing.T) (*Store, uint32, []byte) {
	t.Helper()

	dbID, err := db.NewDatabaseIdentity(&chaincfg.RegressionNetParams, nil)
	require.NoError(t, err)

	store, err := NewStore(t.Context(), Config{
		DBPath:   filepath.Join(t.TempDir(), "test.db"),
		Identity: dbID,
		DeriveAddress: func(_ context.Context,
			params db.AddressDerivationParams) (*db.DerivedAddressData,
			error) {

			pkScript := make([]byte, 22)
			pkScript[1] = 0x14
			pkScript[2] = byte(params.Index)

			return &db.DerivedAddressData{ScriptPubKey: pkScript}, nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, store.Close())
	})

	wallet, err := store.CreateWallet(
		t.Context(), testWalletParams("wallet-owned-outputs-mid-read"),
	)
	require.NoError(t, err)

	_, err = store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: wallet.ID,
			Scope:    db.KeyScopeBIP0084,
			Name:     "default",
		},
		func(context.Context, db.KeyScope, uint32,
			bool) (*db.DerivedAccountData, error) {

			return &db.DerivedAccountData{
				PublicKey:           make([]byte, 33),
				EncryptedPrivateKey: []byte{1},
			}, nil
		},
	)
	require.NoError(t, err)

	addr, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			WalletID:    wallet.ID,
			Scope:       db.KeyScopeBIP0084,
			AccountName: "default",
		},
	)
	require.NoError(t, err)

	return store, wallet.ID, addr.ScriptPubKey
}

// newOwnedOutputTestBlock records one wallet block at height.
func newOwnedOutputTestBlock(t *testing.T, store *Store, walletID uint32,
	height uint32) *db.Block {

	t.Helper()

	block := &db.Block{
		Hash:      chainhash.Hash{byte(height), byte(height >> 8), 0xb1},
		Height:    height,
		Timestamp: time.Unix(1710000000+int64(height), 0),
	}

	err := store.execWrite(t.Context(), func(qtx *sqlc.Queries) error {
		return ensureBlockExists(t.Context(), qtx, walletID, block)
	})
	require.NoError(t, err)

	return block
}

// newOwnedOutputTestTx builds one transaction paying value to pkScript.
func newOwnedOutputTestTx(seed byte, value int64,
	pkScript []byte) *wire.MsgTx {

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{seed},
	}})
	tx.AddTxOut(&wire.TxOut{Value: value, PkScript: pkScript})

	return tx
}

// recordOwnedOutputTestTx records tx with output 0 credited to the wallet,
// confirmed in block when block is not nil.
func recordOwnedOutputTestTx(t *testing.T, store *Store, walletID uint32,
	tx *wire.MsgTx, block *db.Block) {

	t.Helper()

	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000800, 0),
		Block:    block,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	}))
}

// ownedOutputTestTxID returns the row ID of the wallet's transaction.
func ownedOutputTestTxID(t *testing.T, store *Store, walletID uint32,
	txHash chainhash.Hash) int64 {

	t.Helper()

	var id int64

	err := store.db.QueryRowContext(
		t.Context(),
		"SELECT id FROM transactions WHERE wallet_id = ? AND tx_hash = ?",
		walletID, txHash[:],
	).Scan(&id)
	require.NoError(t, err)

	return id
}
