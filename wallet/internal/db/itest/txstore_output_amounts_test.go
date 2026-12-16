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

// TestCreateTxOutputAmounts verifies that direct CreateTx stores output sets
// within the money range and rejects out-of-range sets without writing any tx
// or credit row.
func TestCreateTxOutputAmounts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		values  []int64
		wantErr error
	}{
		{
			name:   "ordinary output accepted",
			values: []int64{2500, 1000},
		},
		{
			name:   "zero output accepted",
			values: []int64{0},
		},
		{
			name:   "maximum output accepted",
			values: []int64{btcutil.MaxSatoshi},
		},
		{
			name:   "outputs totaling maximum accepted",
			values: []int64{btcutil.MaxSatoshi - 1, 1},
		},
		{
			name:    "negative output rejected",
			values:  []int64{1000, -1},
			wantErr: txauthor.ErrOutputValueNegative,
		},
		{
			name:    "output above maximum rejected",
			values:  []int64{btcutil.MaxSatoshi + 1},
			wantErr: txauthor.ErrOutputValueExceedsMax,
		},
		{
			name:    "output total above maximum rejected",
			values:  []int64{btcutil.MaxSatoshi, 1},
			wantErr: txauthor.ErrOutputTotalExceedsMax,
		},
		{
			// 4393 maximum outputs wrap an unchecked int64 sum.
			name:    "overflowing output total rejected",
			values:  slices.Repeat([]int64{btcutil.MaxSatoshi}, 4393),
			wantErr: txauthor.ErrOutputTotalExceedsMax,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Output 0 pays a wallet address so an accepted
			// insert also writes a credit carrying that amount.
			store := NewTestStore(t)
			walletID := newWallet(t, store, "wallet-output-amounts")
			script := newOutputAmountsScript(t, store, walletID)
			tx := newOutputAmountsTx(script, tc.values)

			// Act: Record the tx through direct CreateTx.
			err := store.CreateTx(t.Context(), db.CreateTxParams{
				WalletID: walletID,
				Tx:       tx,
				Received: time.Unix(1710007000, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			})

			// Assert: Accepted sets store the credit amount; rejected sets
			// leave neither the tx nor its credit behind.
			outPoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
			if tc.wantErr == nil {
				require.NoError(t, err)

				utxo, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
					WalletID: walletID,
					OutPoint: outPoint,
				})
				require.NoError(t, err)
				require.Equal(
					t, btcutil.Amount(tc.values[0]), utxo.Amount,
				)

				return
			}

			require.ErrorIs(t, err, db.ErrInvalidParam)
			require.ErrorIs(t, err, tc.wantErr)
			requireTxNotStored(t, store, walletID, tx)
			require.False(t, walletUtxoExists(t, store, walletID, outPoint))
		})
	}
}

// TestApplyTxBatchRejectsInvalidOutputAmount verifies that one out-of-range
// member fails the whole runtime batch: the valid member written before it and
// the batch sync tip are rolled back with it.
func TestApplyTxBatchRejectsInvalidOutputAmount(t *testing.T) {
	t.Parallel()

	// Arrange: A credited valid member is followed by an over-maximum one.
	store := NewTestStore(t)
	walletName := "wallet-batch-output-amounts"
	walletID := newWallet(t, store, walletName)
	script := newOutputAmountsScript(t, store, walletID)
	validTx := newOutputAmountsTx(script, []int64{7000})
	invalidTx := newOutputAmountsTx(
		script, []int64{btcutil.MaxSatoshi + 1},
	)
	syncedTo := NewBlockFixture(220)
	before := getWalletSyncedTo(t, store, walletName)

	// Act: Apply both members in one runtime batch.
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
				Credits:  map[uint32]address.Address{0: nil},
			},
		},
		SyncedTo: &syncedTo,
	})

	// Assert: Nothing from the batch persists.
	require.ErrorIs(t, err, db.ErrInvalidParam)
	require.ErrorIs(t, err, txauthor.ErrOutputValueExceedsMax)

	for _, tx := range []*wire.MsgTx{validTx, invalidTx} {
		requireTxNotStored(t, store, walletID, tx)
		require.False(t, walletUtxoExists(
			t, store, walletID, wire.OutPoint{Hash: tx.TxHash()},
		))
	}

	require.Equal(t, before, getWalletSyncedTo(t, store, walletName))
}

// TestApplyScanBatchRejectsInvalidOutputAmount verifies that one out-of-range
// member fails the whole scan batch: the valid member written before it and
// the synced blocks are rolled back with it.
func TestApplyScanBatchRejectsInvalidOutputAmount(t *testing.T) {
	t.Parallel()

	// Arrange: A credited valid member is followed by a member whose total
	// exceeds the maximum, both confirmed in the batch's synced block.
	store := NewTestStore(t)
	walletName := "wallet-scan-output-amounts"
	walletID := newWallet(t, store, walletName)
	script := newOutputAmountsScript(t, store, walletID)
	validTx := newOutputAmountsTx(script, []int64{8000})
	invalidTx := newOutputAmountsTx(
		script, []int64{btcutil.MaxSatoshi, 1},
	)
	block := NewBlockFixture(221)
	before := getWalletSyncedTo(t, store, walletName)

	// Act: Apply both members in one scan batch.
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{
			{
				WalletID: walletID,
				Tx:       validTx,
				Received: time.Unix(1710007200, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: nil},
			},
			{
				WalletID: walletID,
				Tx:       invalidTx,
				Received: time.Unix(1710007201, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: nil},
			},
		},
		SyncedBlocks: []db.Block{block},
	})

	// Assert: Nothing from the batch persists.
	require.ErrorIs(t, err, db.ErrInvalidParam)
	require.ErrorIs(t, err, txauthor.ErrOutputTotalExceedsMax)

	for _, tx := range []*wire.MsgTx{validTx, invalidTx} {
		requireTxNotStored(t, store, walletID, tx)
		require.False(t, walletUtxoExists(
			t, store, walletID, wire.OutPoint{Hash: tx.TxHash()},
		))
	}

	require.Equal(t, before, getWalletSyncedTo(t, store, walletName))
}

// newOutputAmountsScript creates a derived wallet address and returns its
// script for output-amount fixtures to pay.
func newOutputAmountsScript(t *testing.T, store db.Store,
	walletID uint32) []byte {

	t.Helper()

	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	return addr.ScriptPubKey
}

// newOutputAmountsTx builds a tx with one output per value, all paying script,
// from a fresh outpoint so fixtures never conflict.
func newOutputAmountsTx(script []byte, values []int64) *wire.MsgTx {
	outputs := make([]*wire.TxOut, 0, len(values))
	for _, value := range values {
		outputs = append(outputs, wire.NewTxOut(value, script))
	}

	return newRegularTx([]wire.OutPoint{randomOutPoint()}, outputs)
}

// requireTxNotStored asserts that the wallet has no row for tx.
func requireTxNotStored(t *testing.T, store db.TxStore, walletID uint32,
	tx *wire.MsgTx) {

	t.Helper()

	_, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
}

// getWalletSyncedTo returns the wallet's current sync tip.
func getWalletSyncedTo(t *testing.T, store db.WalletStore,
	name string) *db.Block {

	t.Helper()

	info, err := store.GetWallet(t.Context(), name)
	require.NoError(t, err)

	return info.SyncedTo
}
