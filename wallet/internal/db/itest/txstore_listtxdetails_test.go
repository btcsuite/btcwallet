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

// TestListTxDetailsOwnedOutputsPerRow verifies that ListTxDetails attaches
// each row's own owned outputs, in output-index order, when one range returns
// confirmed and unmined rows together.
//
// Scenario:
//   - Two transactions confirmed in consecutive blocks and one unmined
//     transaction each pay one wallet address twice, with distinct amounts.
//
// Setup:
//   - Record each transaction with credits for outputs 0 and 1.
//
// Action:
//   - List from the first block through the unmined rows.
//
// Assertions:
//   - The rows come back in tx-reader order, each carrying its own two
//     outputs in output-index order.
func TestListTxDetailsOwnedOutputsPerRow(t *testing.T) {
	t.Parallel()

	// Arrange: Record two confirmed wallet payments and one unmined one.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-tx-details-per-row")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "rows")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "rows", false,
	)

	const firstHeight = 400

	newPayment := func(amount int64) *wire.MsgTx {
		return newRegularTx(
			[]wire.OutPoint{randomOutPoint()},
			[]*wire.TxOut{
				{Value: amount, PkScript: addr.ScriptPubKey},
				{Value: amount + 1, PkScript: addr.ScriptPubKey},
			},
		)
	}
	credits := map[uint32]address.Address{0: nil, 1: nil}

	first := newPayment(10_000)
	firstBlock := CreateBlockFixture(
		t, store.Queries(), walletID, firstHeight,
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       first,
		Received: time.Unix(1710003000, 0),
		Block:    &firstBlock,
		Status:   db.TxStatusPublished,
		Credits:  credits,
	}))

	second := newPayment(20_000)
	secondBlock := CreateBlockFixture(
		t, store.Queries(), walletID, firstHeight+1,
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       second,
		Received: time.Unix(1710003001, 0),
		Block:    &secondBlock,
		Status:   db.TxStatusPublished,
		Credits:  credits,
	}))

	unmined := newPayment(30_000)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       unmined,
		Received: time.Unix(1710003010, 0),
		Status:   db.TxStatusPending,
		Credits:  credits,
	}))

	// Act: List the confirmed blocks followed by the unmined rows.
	details, err := store.ListTxDetails(t.Context(), db.ListTxDetailsQuery{
		WalletID:    walletID,
		StartHeight: firstHeight,
		EndHeight:   -1,
	})

	// Assert: Each row carries its own outputs in output-index order.
	require.NoError(t, err)

	type rowOutputs struct {
		hash    chainhash.Hash
		outputs []db.TxOwnedOutput
	}

	got := make([]rowOutputs, 0, len(details))
	for _, detail := range details {
		got = append(got, rowOutputs{detail.Hash, detail.OwnedOutputs})
	}

	require.Equal(t, []rowOutputs{
		{first.TxHash(), []db.TxOwnedOutput{
			{Index: 0, Amount: 10_000, AccountName: "rows"},
			{Index: 1, Amount: 10_001, AccountName: "rows"},
		}},
		{second.TxHash(), []db.TxOwnedOutput{
			{Index: 0, Amount: 20_000, AccountName: "rows"},
			{Index: 1, Amount: 20_001, AccountName: "rows"},
		}},
		{unmined.TxHash(), []db.TxOwnedOutput{
			{Index: 0, Amount: 30_000, AccountName: "rows"},
			{Index: 1, Amount: 30_001, AccountName: "rows"},
		}},
	}, got)
}
