//go:build itest

package itest

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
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

// TestListTxDetailsLabelFilter verifies that a ListTxDetails label keeps only
// the wallet's rows whose label matches it exactly and that fall in the
// requested range, in the order the unfiltered range returns them.
//
// Scenario:
//   - Block H holds A ("batch"), B ("other") and C ("batch"), in that order.
//     Block H+1 holds D ("batch").
//   - Unmined rows E ("batch"), F (no label), G ("BATCH") and E2 ("batch")
//     arrive in that order, so the unmined leg lists them newest first.
//   - Another wallet holds one confirmed row at H and one unmined row, both
//     labeled "batch".
//
// Setup:
//   - Record every transaction with one credit so each stays wallet history.
//
// Action:
//   - List one range and label per case.
//
// Assertions:
//   - Each case returns exactly the matching hashes in tx-reader order, and
//     a label without matches returns an empty, non-nil slice.
func TestListTxDetailsLabelFilter(t *testing.T) {
	t.Parallel()

	// Arrange: Record the labeled confirmed and unmined rows.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-tx-details-label")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "labels")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "labels", false,
	)

	otherWallet := newWallet(t, store, "wallet-list-tx-details-label-other")
	createDerivedAccount(t, store, otherWallet, db.KeyScopeBIP0084, "labels")
	otherAddr := newDerivedAddress(
		t, store, otherWallet, db.KeyScopeBIP0084, "labels", false,
	)

	const height = 900

	block := CreateBlockFixture(t, store.Queries(), walletID, height)
	nextBlock := CreateBlockFixture(t, store.Queries(), walletID, height+1)
	otherBlock := CreateBlockFixture(t, store.Queries(), otherWallet, height)

	// record stores one payment to a wallet's address in the given block, or
	// unmined when the block is nil. Each call gets a later receive time.
	var received int64 = 1710009000

	record := func(walletID uint32, addr *db.AddressInfo, block *db.Block,
		label string) chainhash.Hash {

		t.Helper()

		tx := newRegularTx(
			[]wire.OutPoint{randomOutPoint()},
			[]*wire.TxOut{{Value: 10_000, PkScript: addr.ScriptPubKey}},
		)

		params := db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(received, 0),
			Block:    block,
			Status:   db.TxStatusPending,
			Label:    label,
			Credits:  map[uint32]address.Address{0: nil},
		}
		if block != nil {
			params.Status = db.TxStatusPublished
		}

		require.NoError(t, store.CreateTx(t.Context(), params))

		received++

		return tx.TxHash()
	}

	a := record(walletID, addr, &block, "batch")
	record(walletID, addr, &block, "other")
	c := record(walletID, addr, &block, "batch")
	d := record(walletID, addr, &nextBlock, "batch")
	e := record(walletID, addr, nil, "batch")
	record(walletID, addr, nil, "")
	g := record(walletID, addr, nil, "BATCH")
	e2 := record(walletID, addr, nil, "batch")

	otherMined := record(otherWallet, otherAddr, &otherBlock, "batch")
	otherUnmined := record(otherWallet, otherAddr, nil, "batch")

	tests := []struct {
		name        string
		walletID    uint32
		startHeight int32
		endHeight   int32
		label       string
		want        []chainhash.Hash
	}{
		{
			name:        "unmined only",
			walletID:    walletID,
			startHeight: -1,
			endHeight:   -1,
			label:       "batch",
			want:        []chainhash.Hash{e2, e},
		},
		{
			name:        "range excludes later block",
			walletID:    walletID,
			startHeight: height,
			endHeight:   height,
			label:       "batch",
			want:        []chainhash.Hash{a, c},
		},
		{
			name:        "range excludes earlier block",
			walletID:    walletID,
			startHeight: height + 1,
			endHeight:   height + 1,
			label:       "batch",
			want:        []chainhash.Hash{d},
		},
		{
			name:        "confirmed reverse range",
			walletID:    walletID,
			startHeight: height + 1,
			endHeight:   height,
			label:       "batch",
			want:        []chainhash.Hash{d, a, c},
		},
		{
			name:        "confirmed then unmined",
			walletID:    walletID,
			startHeight: height,
			endHeight:   -1,
			label:       "batch",
			want:        []chainhash.Hash{a, c, d, e2, e},
		},
		{
			name:        "unmined then reverse confirmed",
			walletID:    walletID,
			startHeight: -1,
			endHeight:   height,
			label:       "batch",
			want:        []chainhash.Hash{e2, e, d, a, c},
		},
		{
			name:        "case sensitive",
			walletID:    walletID,
			startHeight: height,
			endHeight:   -1,
			label:       "BATCH",
			want:        []chainhash.Hash{g},
		},
		{
			name:        "no match",
			walletID:    walletID,
			startHeight: height,
			endHeight:   -1,
			label:       "missing",
			want:        []chainhash.Hash{},
		},
		{
			// The other wallet's rows exist, so the cases above also
			// prove that they never leak into this wallet's results.
			name:        "other wallet",
			walletID:    otherWallet,
			startHeight: height,
			endHeight:   -1,
			label:       "batch",
			want:        []chainhash.Hash{otherMined, otherUnmined},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: List the range with the case's label.
			details, err := store.ListTxDetails(
				t.Context(), db.ListTxDetailsQuery{
					WalletID:    test.walletID,
					StartHeight: test.startHeight,
					EndHeight:   test.endHeight,
					Label:       test.label,
				},
			)

			// Assert: Only matching rows remain, in tx-reader order.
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

// TestListTxDetailsOwnedInputsListedParent verifies that ListTxDetails
// resolves owned inputs whose parent is also a listed row, alongside inputs
// whose parent is outside the range, in input-index order.
//
// Scenario:
//   - An older parent pays the first wallet once. A newer parent pays the
//     first wallet ten times, the second wallet once, and one external
//     script. A child one block later spends those outputs out of order.
//
// Setup:
//   - Record the older parent, then the newer parent in both wallets with
//     each wallet's own credits, then the child in the first wallet.
//
// Action:
//   - List the newer parent's block and the child's block in the first
//     wallet, leaving the older parent outside the range.
//
// Assertions:
//   - The newer parent carries only the first wallet's outputs, in
//     output-index order.
//   - The child carries the first wallet's credits from both parents, in
//     input-index order, and none for the second wallet's credit, the
//     external output, or the external input.
func TestListTxDetailsOwnedInputsListedParent(t *testing.T) {
	t.Parallel()

	// Arrange: Record an older and a newer parent, then the child.
	store := NewTestStore(t)

	walletIDs := make([]uint32, 0, 2)
	addrs := make([][]byte, 0, 2)

	for _, name := range []string{
		"wallet-list-tx-details-listed-parent-a",
		"wallet-list-tx-details-listed-parent-b",
	} {
		id := newWallet(t, store, name)
		createDerivedAccount(t, store, id, db.KeyScopeBIP0084, "listed")
		addr := newDerivedAddress(
			t, store, id, db.KeyScopeBIP0084, "listed", false,
		)

		walletIDs = append(walletIDs, id)
		addrs = append(addrs, addr.ScriptPubKey)
	}

	const olderHeight = 800

	older := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 70_000, PkScript: addrs[0]}},
	)
	olderBlock := CreateBlockFixture(
		t, store.Queries(), walletIDs[0], olderHeight,
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletIDs[0],
		Tx:       older,
		Received: time.Unix(1710008000, 0),
		Block:    &olderBlock,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	}))

	// Outputs 0-9 pay the first wallet, 10 the second, and 11 nobody.
	// Credits are inserted in map order, and ten of them make an order that
	// matches output order unlikely.
	const firstCreditCount = 10

	newerOutputs := make([]*wire.TxOut, 0, firstCreditCount+2)
	firstCredits := make(map[uint32]address.Address, firstCreditCount)
	wantOutputs := make([]db.TxOwnedOutput, 0, firstCreditCount)

	for i := range uint32(firstCreditCount) {
		amount := 80_000 + int64(i)
		newerOutputs = append(newerOutputs, &wire.TxOut{
			Value: amount, PkScript: addrs[0],
		})
		firstCredits[i] = nil
		wantOutputs = append(wantOutputs, db.TxOwnedOutput{
			Index:       i,
			Amount:      btcutil.Amount(amount),
			AccountName: "listed",
		})
	}

	newerOutputs = append(newerOutputs,
		&wire.TxOut{Value: 80_010, PkScript: addrs[1]},
		&wire.TxOut{Value: 80_011, PkScript: []byte{0x51}},
	)

	newer := newRegularTx([]wire.OutPoint{randomOutPoint()}, newerOutputs)
	newerCredits := []map[uint32]address.Address{firstCredits, {10: nil}}

	for i, id := range walletIDs {
		block := CreateBlockFixture(t, store.Queries(), id, olderHeight+1)
		require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: id,
			Tx:       newer,
			Received: time.Unix(1710008010, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  newerCredits[i],
		}))
	}

	newerHash := newer.TxHash()
	child := newRegularTx(
		[]wire.OutPoint{
			{Hash: newerHash, Index: 3},
			{Hash: older.TxHash(), Index: 0},
			{Hash: newerHash, Index: 10},
			randomOutPoint(),
			{Hash: newerHash, Index: 0},
			{Hash: newerHash, Index: 11},
		},
		[]*wire.TxOut{{Value: 230_000, PkScript: []byte{0x51}}},
	)
	childBlock := CreateBlockFixture(
		t, store.Queries(), walletIDs[0], olderHeight+2,
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletIDs[0],
		Tx:       child,
		Received: time.Unix(1710008020, 0),
		Block:    &childBlock,
		Status:   db.TxStatusPublished,
	}))

	// Act: List the newer parent and the child in the first wallet.
	details, err := store.ListTxDetails(t.Context(), db.ListTxDetailsQuery{
		WalletID:    walletIDs[0],
		StartHeight: olderHeight + 1,
		EndHeight:   olderHeight + 2,
	})

	// Assert: Each row carries only the first wallet's edges, in order.
	require.NoError(t, err)
	require.Len(t, details, 2)

	require.Equal(t, newerHash, details[0].Hash)
	require.Equal(t, wantOutputs, details[0].OwnedOutputs)

	require.Equal(t, child.TxHash(), details[1].Hash)
	require.Equal(t, []db.TxOwnedInput{
		{Index: 0, Amount: 80_003, AccountName: "listed"},
		{Index: 1, Amount: 70_000, AccountName: "listed"},
		{Index: 4, Amount: 80_000, AccountName: "listed"},
	}, details[1].OwnedInputs)
}
