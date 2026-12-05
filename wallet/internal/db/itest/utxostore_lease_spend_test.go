//go:build itest

package itest

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// newLeasedSpendFixture creates two wallet UTXOs, leases the first without
// expiry and the second for a duration, and returns an unrecorded transaction
// spending both.
func newLeasedSpendFixture(t *testing.T, store db.Store,
	name string) (uint32, []wire.OutPoint, *wire.MsgTx) {

	t.Helper()

	walletID, outPoints := newLeaseSetFixture(t, store, name, 2)

	_, err := store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		ID:       db.LockID{1},
		OutPoint: outPoints[0],
		NoExpiry: true,
	})
	require.NoError(t, err)

	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		ID:       db.LockID{1},
		OutPoint: outPoints[1],
		Duration: time.Hour,
	})
	require.NoError(t, err)

	spend := newRegularTx(
		outPoints, []*wire.TxOut{{Value: 15_000, PkScript: []byte{0x51}}},
	)

	return walletID, outPoints, spend
}

// TestConfirmedSpendDeletesLeases verifies that recording a confirmed spend
// deletes the leases on its inputs under either expiration policy, so they
// do not return when the spend is later disconnected and removed.
func TestConfirmedSpendDeletesLeases(t *testing.T) {
	t.Parallel()

	// Arrange: Lease two outputs and build a transaction spending both.
	store := NewTestStore(t)
	walletID, _, spend := newLeasedSpendFixture(
		t, store, "wallet-lease-confirmed-spend",
	)
	block := CreateBlockFixture(t, store.Queries(), walletID, 500)

	// Act: Record the spend as confirmed, then disconnect and remove it.
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       spend,
		Received: time.Unix(1710001900, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	err = store.DisconnectBlock(
		t.Context(), walletID, block, nil,
		map[uint32]*chainhash.Hash{block.Height: nil},
	)
	require.NoError(t, err)

	err = store.DeleteTx(t.Context(), db.DeleteTxParams{
		WalletID: walletID,
		Txid:     spend.TxHash(),
	})
	require.NoError(t, err)

	utxos, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: walletID,
	})
	require.NoError(t, err)

	// Assert: Both outputs are unspent again and neither is leased.
	require.Len(t, utxos, 2)
	require.Empty(t, leasedByID(t, store, walletID))
}

// TestUpdateTxConfirmedSpendDeletesLeases verifies that confirming a recorded
// spend through UpdateTx deletes the leases on its inputs.
func TestUpdateTxConfirmedSpendDeletesLeases(t *testing.T) {
	t.Parallel()

	// Arrange: Lease two outputs and record an unconfirmed spend of both.
	store := NewTestStore(t)
	walletID, _, spend := newLeasedSpendFixture(
		t, store, "wallet-lease-update-confirmed-spend",
	)
	block := CreateBlockFixture(t, store.Queries(), walletID, 500)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       spend,
		Received: time.Unix(1710001900, 0),
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	// Act: Confirm the spend, then disconnect and remove it.
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     spend.TxHash(),
		State: &db.UpdateTxState{
			Block:  &block,
			Status: db.TxStatusPublished,
		},
	})
	require.NoError(t, err)

	err = store.DisconnectBlock(
		t.Context(), walletID, block, nil,
		map[uint32]*chainhash.Hash{block.Height: nil},
	)
	require.NoError(t, err)

	err = store.DeleteTx(t.Context(), db.DeleteTxParams{
		WalletID: walletID,
		Txid:     spend.TxHash(),
	})
	require.NoError(t, err)

	utxos, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: walletID,
	})
	require.NoError(t, err)

	// Assert: Both outputs are unspent again and neither is leased.
	require.Len(t, utxos, 2)
	require.Empty(t, leasedByID(t, store, walletID))
}

// TestUnconfirmedSpendKeepsLeases verifies that recording an unconfirmed
// spend keeps the leases on its inputs, so they reserve the outputs again
// once the spend is removed.
func TestUnconfirmedSpendKeepsLeases(t *testing.T) {
	t.Parallel()

	// Arrange: Lease two outputs and build a transaction spending both.
	store := NewTestStore(t)
	walletID, outPoints, spend := newLeasedSpendFixture(
		t, store, "wallet-lease-unconfirmed-spend",
	)

	// Act: Record the spend unconfirmed, then remove it.
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       spend,
		Received: time.Unix(1710001900, 0),
		Status:   db.TxStatusPending,
	})
	require.NoError(t, err)

	err = store.DeleteTx(t.Context(), db.DeleteTxParams{
		WalletID: walletID,
		Txid:     spend.TxHash(),
	})
	require.NoError(t, err)

	// Assert: Both leases are active again.
	require.Equal(t, map[wire.OutPoint]db.LockID{
		outPoints[0]: {1}, outPoints[1]: {1},
	}, leasedByID(t, store, walletID))
}

// TestUpdateTxUnconfirmedSpendKeepsLeases verifies that rewriting a recorded
// spend's state without a block keeps the leases on its inputs.
func TestUpdateTxUnconfirmedSpendKeepsLeases(t *testing.T) {
	t.Parallel()

	// Arrange: Lease two outputs and record an unconfirmed spend of both.
	store := NewTestStore(t)
	walletID, outPoints, spend := newLeasedSpendFixture(
		t, store, "wallet-lease-update-unconfirmed-spend",
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       spend,
		Received: time.Unix(1710001900, 0),
		Status:   db.TxStatusPending,
	})
	require.NoError(t, err)

	// Act: Rewrite the spend's state without a block, then remove it.
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     spend.TxHash(),
		State:    &db.UpdateTxState{Status: db.TxStatusPublished},
	})
	require.NoError(t, err)

	err = store.DeleteTx(t.Context(), db.DeleteTxParams{
		WalletID: walletID,
		Txid:     spend.TxHash(),
	})
	require.NoError(t, err)

	// Assert: Both leases are active again.
	require.Equal(t, map[wire.OutPoint]db.LockID{
		outPoints[0]: {1}, outPoints[1]: {1},
	}, leasedByID(t, store, walletID))
}

// TestConfirmedSpendKeepsUnrelatedAndOtherWalletLeases verifies that confirming
// a spend deletes only the spending wallet's leases on spent inputs, keeping
// unrelated same-wallet leases and other-wallet leases intact even when both
// wallets record the same funding outpoint and spending transaction.
func TestConfirmedSpendKeepsUnrelatedAndOtherWalletLeases(t *testing.T) {
	t.Parallel()

	// Arrange: Record one shared funding tx whose output 0 is credited and
	// leased in both wallets (same outpoint) and whose output 1 is an
	// unrelated leased output in wallet A.
	store := NewTestStore(t)
	scope := db.KeyScopeBIP0084
	wA := newWallet(t, store, "wallet-lease-isolation-a")
	wB := newWallet(t, store, "wallet-lease-isolation-b")
	createDerivedAccount(t, store, wA, scope, "default")
	createDerivedAccount(t, store, wB, scope, "default")
	addrA := newDerivedAddress(t, store, wA, scope, "default", false)
	addrB := newDerivedAddress(t, store, wB, scope, "default", false)
	require.Equal(t, addrA.ScriptPubKey, addrB.ScriptPubKey)

	received := time.Unix(1710001900, 0)
	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 10_000, PkScript: addrA.ScriptPubKey},
			{Value: 10_001, PkScript: addrA.ScriptPubKey},
		},
	)
	sharedOut := wire.OutPoint{Hash: funding.TxHash(), Index: 0}
	unrelatedOut := wire.OutPoint{Hash: funding.TxHash(), Index: 1}

	for _, p := range []db.CreateTxParams{
		{
			WalletID: wA, Tx: funding, Received: received,
			Status:  db.TxStatusPublished,
			Credits: map[uint32]address.Address{0: nil, 1: nil},
		},
		{
			WalletID: wB, Tx: funding, Received: received,
			Status:  db.TxStatusPublished,
			Credits: map[uint32]address.Address{0: nil},
		},
	} {
		require.NoError(t, store.CreateTx(t.Context(), p))
	}

	for _, p := range []db.LeaseOutputParams{
		{
			WalletID: wA, ID: db.LockID{1},
			OutPoint: sharedOut, Duration: time.Hour,
		},
		{
			WalletID: wA, ID: db.LockID{2},
			OutPoint: unrelatedOut, NoExpiry: true,
		},
		{
			WalletID: wB, ID: db.LockID{3},
			OutPoint: sharedOut, NoExpiry: true,
		},
	} {
		_, err := store.LeaseOutput(t.Context(), p)
		require.NoError(t, err)
	}

	// Record the same spend unconfirmed in wallet B so wallet B shares the
	// exact spender hash, input row, and leased outpoint before wallet A
	// confirms the spend.
	spend := newRegularTx(
		[]wire.OutPoint{sharedOut},
		[]*wire.TxOut{{Value: 9_000, PkScript: []byte{0x51}}},
	)
	unconfirmedB := db.CreateTxParams{
		WalletID: wB, Tx: spend, Received: received,
		Status: db.TxStatusPublished,
	}
	require.NoError(t, store.CreateTx(t.Context(), unconfirmedB))

	blockA := CreateBlockFixture(t, store.Queries(), wA, 500)

	// Act: Confirm the spend in wallet A, disconnect and remove it from wallet
	// A, and remove wallet B's unconfirmed copy so surviving leases are active.
	confirmedA := db.CreateTxParams{
		WalletID: wA, Tx: spend, Block: &blockA, Received: received,
		Status: db.TxStatusPublished,
	}
	require.NoError(t, store.CreateTx(t.Context(), confirmedA))

	err := store.DisconnectBlock(
		t.Context(), wA, blockA, nil,
		map[uint32]*chainhash.Hash{blockA.Height: nil},
	)
	require.NoError(t, err)

	for _, walletID := range []uint32{wA, wB} {
		del := db.DeleteTxParams{WalletID: walletID, Txid: spend.TxHash()}
		require.NoError(t, store.DeleteTx(t.Context(), del))
	}

	// Assert: Wallet A removed only the spent outpoint's lease while keeping
	// its unrelated lease, and wallet B kept its lease on the shared outpoint.
	wantA := map[wire.OutPoint]db.LockID{unrelatedOut: {2}}
	require.Equal(t, wantA, leasedByID(t, store, wA))

	wantB := map[wire.OutPoint]db.LockID{sharedOut: {3}}
	require.Equal(t, wantB, leasedByID(t, store, wB))
}
