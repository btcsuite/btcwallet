//go:build itest

package itest

import (
	"slices"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/txauthor"
	"github.com/stretchr/testify/require"
)

// TestCreateTxStoresBoundaryOutputAmounts verifies that both ends of the valid
// amount range survive admission and are stored as credits unchanged.
func TestCreateTxStoresBoundaryOutputAmounts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value int64
	}{
		{
			name:  "zero output",
			value: 0,
		},
		{
			name:  "maximum output",
			value: btcutil.MaxSatoshi,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Pay the boundary amount to a wallet address.
			store := NewTestStore(t)
			walletID := newWallet(t, store, "wallet-boundary-amounts")
			createDerivedAccount(
				t, store, walletID, db.KeyScopeBIP0084, "default",
			)
			addr := newDerivedAddress(
				t, store, walletID, db.KeyScopeBIP0084, "default", false,
			)
			tx := newRegularTx(
				[]wire.OutPoint{randomOutPoint()},
				[]*wire.TxOut{{
					Value: tc.value, PkScript: addr.ScriptPubKey,
				}},
			)

			// Act: Record the tx and its credit.
			err := store.CreateTx(t.Context(), db.CreateTxParams{
				WalletID: walletID,
				Tx:       tx,
				Received: time.Unix(1710007000, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			})

			// Assert: The stored credit carries the exact amount.
			require.NoError(t, err)

			utxo, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
				WalletID: walletID,
				OutPoint: wire.OutPoint{Hash: tx.TxHash()},
			})
			require.NoError(t, err)
			require.Equal(t, btcutil.Amount(tc.value), utxo.Amount)
		})
	}
}

// TestCreateTxRejectsInvalidOutputAmounts verifies that a direct write with an
// out-of-range output or total is refused and leaves no tx row.
func TestCreateTxRejectsInvalidOutputAmounts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		values  []int64
		wantErr error
	}{
		{
			name:    "negative output",
			values:  []int64{1000, -1},
			wantErr: txauthor.ErrOutputValueNegative,
		},
		{
			name:    "output above maximum",
			values:  []int64{btcutil.MaxSatoshi + 1},
			wantErr: txauthor.ErrOutputValueExceedsMax,
		},
		{
			name:    "total above maximum",
			values:  []int64{btcutil.MaxSatoshi, 1},
			wantErr: txauthor.ErrOutputTotalExceedsMax,
		},
		{
			// 4393 maximum outputs wrap an unchecked int64 sum.
			name:    "overflowing total",
			values:  slices.Repeat([]int64{btcutil.MaxSatoshi}, 4393),
			wantErr: txauthor.ErrOutputTotalExceedsMax,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Credit the wallet, since the store keeps no
			// unmined tx without a wallet credit or spend and would
			// report it missing even if admission accepted it.
			store := NewTestStore(t)
			walletID := newWallet(t, store, "wallet-invalid-amounts")
			createDerivedAccount(
				t, store, walletID, db.KeyScopeBIP0084, "default",
			)
			addr := newDerivedAddress(
				t, store, walletID, db.KeyScopeBIP0084, "default", false,
			)

			tx := newRegularTx([]wire.OutPoint{randomOutPoint()}, nil)
			for _, value := range tc.values {
				tx.AddTxOut(wire.NewTxOut(value, addr.ScriptPubKey))
			}

			// Act: Attempt to record it.
			err := store.CreateTx(t.Context(), db.CreateTxParams{
				WalletID: walletID,
				Tx:       tx,
				Received: time.Unix(1710007000, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			})

			// Assert: The amount is the cause and nothing was stored.
			require.ErrorIs(t, err, db.ErrInvalidParam)
			require.ErrorIs(t, err, tc.wantErr)

			_, err = store.GetTx(t.Context(), db.GetTxQuery{
				WalletID: walletID,
				Txid:     tx.TxHash(),
			})
			require.ErrorIs(t, err, db.ErrTxNotFound)
		})
	}
}

// TestApplyTxBatchRejectsInvalidOutputAmount verifies that one out-of-range
// member rolls back the valid member written before it and the sync tip.
func TestApplyTxBatchRejectsInvalidOutputAmount(t *testing.T) {
	t.Parallel()

	// Arrange: Put a valid member ahead of an over-maximum one. Crediting the
	// wallet makes the valid member one the store would otherwise keep.
	store := NewTestStore(t)
	walletName := "wallet-batch-invalid-amount"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	validTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)
	invalidTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: btcutil.MaxSatoshi + 1}},
	)
	syncedTo := NewBlockFixture(220)

	// Act: Apply both members with a new sync tip.
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{
			{
				WalletID: walletID,
				Tx:       validTx,
				Received: time.Unix(1710007100, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			},
			{
				WalletID: walletID,
				Tx:       invalidTx,
				Received: time.Unix(1710007101, 0),
				Status:   db.TxStatusPending,
			},
		},
		SyncedTo: &syncedTo,
	})

	// Assert: Neither the members nor the sync tip persist.
	require.ErrorIs(t, err, txauthor.ErrOutputValueExceedsMax)

	txns, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		UnminedOnly: true,
	})
	require.NoError(t, err)
	require.Empty(t, txns)

	info, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.Nil(t, info.SyncedTo)
}

// TestApplyScanBatchRejectsInvalidOutputAmount verifies that one out-of-range
// member rolls back the valid member written before it and the synced block.
func TestApplyScanBatchRejectsInvalidOutputAmount(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm a valid member ahead of an over-maximum one.
	store := NewTestStore(t)
	walletName := "wallet-scan-invalid-amount"
	walletID := newWallet(t, store, walletName)
	validTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()}, []*wire.TxOut{{Value: 8000}},
	)
	invalidTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: btcutil.MaxSatoshi + 1}},
	)
	block := NewBlockFixture(221)

	// Act: Apply both members with their synced block.
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{
			{
				WalletID: walletID,
				Tx:       validTx,
				Received: time.Unix(1710007200, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
			},
			{
				WalletID: walletID,
				Tx:       invalidTx,
				Received: time.Unix(1710007201, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
			},
		},
		SyncedBlocks: []db.Block{block},
	})

	// Assert: Neither the members nor the synced block persist.
	require.ErrorIs(t, err, txauthor.ErrOutputValueExceedsMax)

	txns, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		StartHeight: block.Height,
		EndHeight:   block.Height,
	})
	require.NoError(t, err)
	require.Empty(t, txns)

	info, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.Nil(t, info.SyncedTo)
}
