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

// TestListTxDetailsOwnedInputsSharedParent verifies that ListTxDetails
// resolves owned inputs from a parent outside the requested range, and never
// includes another wallet's credit from the same parent.
//
// Scenario:
//   - One parent transaction pays an address in each of two wallets. A child
//     recorded only in the first wallet, one block later, spends an external
//     outpoint and then both parent outputs.
//
// Setup:
//   - Record the parent in both wallets with each wallet's own credit, then
//     the child in the first wallet.
//
// Action:
//   - Query only the child's block in the first wallet.
//
// Assertions:
//   - The child carries only its second input, which spends the first
//     wallet's credit.
func TestListTxDetailsOwnedInputsSharedParent(t *testing.T) {
	t.Parallel()

	// Arrange: Give each wallet one credit from the same parent.
	store := NewTestStore(t)

	const parentHeight = 700

	walletIDs := make([]uint32, 0, 2)
	parentOutputs := make([]*wire.TxOut, 0, 2)

	for i, name := range []string{
		"wallet-list-tx-details-shared-parent-a",
		"wallet-list-tx-details-shared-parent-b",
	} {
		id := newWallet(t, store, name)
		createDerivedAccount(t, store, id, db.KeyScopeBIP0084, "shared")
		addr := newDerivedAddress(
			t, store, id, db.KeyScopeBIP0084, "shared", false,
		)

		walletIDs = append(walletIDs, id)
		parentOutputs = append(parentOutputs, &wire.TxOut{
			Value: int64(60000 + i), PkScript: addr.ScriptPubKey,
		})
	}

	parent := newRegularTx([]wire.OutPoint{randomOutPoint()}, parentOutputs)
	for i, id := range walletIDs {
		block := CreateBlockFixture(t, store.Queries(), id, parentHeight)
		require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: id,
			Tx:       parent,
			Received: time.Unix(1710006000, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{uint32(i): nil},
		}))
	}

	child := newRegularTx(
		[]wire.OutPoint{
			randomOutPoint(),
			{Hash: parent.TxHash(), Index: 0},
			{Hash: parent.TxHash(), Index: 1},
		},
		[]*wire.TxOut{{Value: 119000, PkScript: []byte{0x51}}},
	)
	childBlock := CreateBlockFixture(
		t, store.Queries(), walletIDs[0], parentHeight+1,
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletIDs[0],
		Tx:       child,
		Received: time.Unix(1710006010, 0),
		Block:    &childBlock,
		Status:   db.TxStatusPublished,
	}))

	// Act: Read the child's block in the first wallet.
	details, err := store.ListTxDetails(t.Context(), db.ListTxDetailsQuery{
		WalletID:    walletIDs[0],
		StartHeight: parentHeight + 1,
		EndHeight:   parentHeight + 1,
	})

	// Assert: Only the first wallet's credit is an owned input.
	require.NoError(t, err)
	require.Len(t, details, 1)
	require.Equal(t, child.TxHash(), details[0].Hash)
	require.Equal(t, []db.TxOwnedInput{
		{Index: 1, Amount: 60000, AccountName: "shared"},
	}, details[0].OwnedInputs)
}
