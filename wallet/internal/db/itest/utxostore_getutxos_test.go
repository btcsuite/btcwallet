//go:build itest

package itest

import (
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestGetUtxosMatchesGetUtxo verifies that GetUtxos answers each outpoint
// exactly as GetUtxo does, in query order, and leaves a nil entry for every
// outpoint GetUtxo reports as not found. Explicit coin selection relies on
// that to keep its per-outpoint eligibility errors unchanged.
func TestGetUtxosMatchesGetUtxo(t *testing.T) {
	t.Parallel()

	// Arrange: A confirmed funding tx with two credits, an unconfirmed
	// spend of the first that pays change back to the wallet, and an
	// outpoint the wallet has never seen.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-utxos")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	block100 := CreateBlockFixture(t, store.Queries(), walletID, 100)
	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 15000, PkScript: addr.ScriptPubKey},
			{Value: 25000, PkScript: addr.ScriptPubKey},
		},
	)
	err := store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: funding,
			Received: time.Unix(1710002000, 0), Block: &block100,
			Status:  db.TxStatusPublished,
			Credits: map[uint32]address.Address{0: nil, 1: nil},
		},
	)
	require.NoError(t, err)

	op0 := wire.OutPoint{Hash: funding.TxHash(), Index: 0}
	op1 := wire.OutPoint{Hash: funding.TxHash(), Index: 1}
	spend := newRegularTx(
		[]wire.OutPoint{op0},
		[]*wire.TxOut{{Value: 14000, PkScript: addr.ScriptPubKey}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: spend,
			Received: time.Unix(1710002010, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		},
	)
	require.NoError(t, err)

	// Lease the second credit so the comparison also covers IsLocked, the
	// verdict explicit coin selection rejects a leased outpoint on.
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		OutPoint: op1,
		ID:       db.LockID{1},
		Duration: 30 * time.Minute,
	})
	require.NoError(t, err)

	change := wire.OutPoint{Hash: spend.TxHash(), Index: 0}
	query := []wire.OutPoint{change, randomOutPoint(), op1, op0, op1}

	// Act: Resolve the whole list in one call.
	got, err := store.GetUtxos(
		t.Context(), db.GetUtxosQuery{
			WalletID: walletID, OutPoints: query,
		},
	)

	// Assert: Each entry equals the point read of its outpoint.
	require.NoError(t, err)
	require.Len(t, got, len(query))

	for i, outPoint := range query {
		want, err := store.GetUtxo(
			t.Context(), db.GetUtxoQuery{
				WalletID: walletID, OutPoint: outPoint,
			},
		)
		if errors.Is(err, db.ErrUtxoNotFound) {
			require.Nil(t, got[i], "outpoint %v", outPoint)

			continue
		}

		require.NoError(t, err)
		require.Equal(t, want, got[i], "outpoint %v", outPoint)
	}

	// The scenario must exercise both outcomes the comparison relies on.
	require.NotNil(t, got[0])
	require.Nil(t, got[1])
	require.NotNil(t, got[2])
	require.Nil(t, got[3])
	require.False(t, got[0].IsLocked)
	require.True(t, got[2].IsLocked)
	require.True(t, got[4].IsLocked)
}
