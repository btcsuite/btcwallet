//go:build itest && !race

package itest

import (
	"slices"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

const (
	// sqliteMaxVariables is the most bound variables SQLite accepts in one
	// statement.
	sqliteMaxVariables = 32_766

	// largeListTxsPerBlock spreads large fixtures across blocks the way a
	// synced wallet records them.
	largeListTxsPerBlock = 10

	// largeListFirstHeight is the first block height of a large fixture.
	largeListFirstHeight = 300

	// largeListBatchSize bounds each scan batch; one batch per fixture makes
	// setup grow quadratically.
	largeListBatchSize = 500
)

// largeListFixture records wallet transactions confirmed in consecutive blocks.
type largeListFixture struct {
	store    db.Store
	walletID uint32
	addr     *db.AddressInfo

	// newBlock records one wallet block at the given height.
	newBlock func(height uint32) db.Block
}

// newLargeListFixture creates one wallet with one derived address that large
// list fixtures pay and spend.
func newLargeListFixture(t *testing.T, name string) *largeListFixture {
	t.Helper()

	store := NewTestStore(t)
	walletID := newWallet(t, store, name)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "large")

	return &largeListFixture{
		store:    store,
		walletID: walletID,
		addr: newDerivedAddress(
			t, store, walletID, db.KeyScopeBIP0084, "large", false,
		),
		newBlock: func(height uint32) db.Block {
			return CreateBlockFixture(
				t, store.Queries(), walletID, height,
			)
		},
	}
}

// confirm records txns in order, largeListTxsPerBlock per block, crediting
// output 0 of the first transaction to the fixture address. It returns the
// last height used.
func (f *largeListFixture) confirm(t *testing.T,
	txns []*wire.MsgTx) uint32 {

	t.Helper()

	received := time.Unix(1710004000, 0)
	params := make([]db.CreateTxParams, 0, len(txns))

	var block db.Block
	for i, tx := range txns {
		if i%largeListTxsPerBlock == 0 {
			height := largeListFirstHeight + uint32(i/largeListTxsPerBlock)
			block = f.newBlock(height)
		}

		txBlock := block
		param := db.CreateTxParams{
			WalletID: f.walletID,
			Tx:       tx,
			Received: received,
			Block:    &txBlock,
			Status:   db.TxStatusPublished,
		}

		if i == 0 {
			param.Credits = map[uint32]address.Address{0: nil}
		}

		params = append(params, param)
	}

	for chunk := range slices.Chunk(params, largeListBatchSize) {
		require.NoError(t, f.store.ApplyScanBatch(
			t.Context(), db.ScanBatchParams{
				WalletID:     f.walletID,
				Transactions: chunk,
			},
		))
	}

	return block.Height
}

// TestListTxDetailsManyInputTxns verifies that ListTxDetails reads a range
// whose inputs reference more distinct previous transactions than SQLite can
// bind in one statement.
//
// Scenario:
//   - A wallet history of consolidation-sized transactions references more
//     previous transactions in total than SQLite's bound-variable limit.
//
// Setup:
//   - Confirm one transaction paying a wallet address, then enough external
//     transactions with inputsPerTx inputs each to cross the limit. Few large
//     transactions keep setup fast, since each insert checks the wallet's
//     recorded inputs.
//   - The last transaction also spends the wallet output as its final input.
//   - Excluded from race builds: the serial setup adds no race coverage and
//     runs for minutes under the detector.
//
// Action:
//   - List every confirmed transaction detail.
//
// Assertions:
//   - Every transaction is returned, with the wallet output on the first and
//     the wallet input on the last.
func TestListTxDetailsManyInputTxns(t *testing.T) {
	t.Parallel()

	const (
		inputsPerTx = 330
		spendCount  = sqliteMaxVariables/inputsPerTx + 1
	)

	// Arrange: Fund the wallet, then confirm enough multi-input spends to
	// reference more previous transactions than SQLite can bind.
	f := newLargeListFixture(t, "wallet-list-tx-details-many-inputs")

	randomInputs := func(count int) []wire.OutPoint {
		inputs := make([]wire.OutPoint, 0, count)
		for range count {
			inputs = append(inputs, randomOutPoint())
		}

		return inputs
	}
	external := []*wire.TxOut{{Value: 1_000, PkScript: []byte{0x51}}}

	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 10_000, PkScript: f.addr.ScriptPubKey}},
	)
	txns := []*wire.MsgTx{funding}

	for range spendCount - 1 {
		txns = append(txns, newRegularTx(randomInputs(inputsPerTx), external))
	}

	// The last spend also takes the wallet output as its final input.
	lastInputs := append(
		randomInputs(inputsPerTx-1), wire.OutPoint{Hash: funding.TxHash()},
	)
	txns = append(txns, newRegularTx(lastInputs, external))

	require.Greater(t, spendCount*inputsPerTx, sqliteMaxVariables)

	lastHeight := f.confirm(t, txns)

	// Act: List every confirmed transaction detail.
	details, err := f.store.ListTxDetails(
		t.Context(), db.ListTxDetailsQuery{
			WalletID:    f.walletID,
			StartHeight: largeListFirstHeight,
			EndHeight:   int32(lastHeight),
		},
	)

	// Assert: Both wallet edges survive the large input set.
	require.NoError(t, err)
	require.Len(t, details, len(txns))

	require.Equal(t, funding.TxHash(), details[0].Hash)
	require.Equal(t, []db.TxOwnedOutput{{
		Index: 0, Amount: 10_000, AccountName: "large",
	}}, details[0].OwnedOutputs)

	last := details[len(details)-1]
	require.Equal(t, txns[len(txns)-1].TxHash(), last.Hash)
	require.Equal(t, []db.TxOwnedInput{{
		Index: inputsPerTx - 1, Amount: 10_000, AccountName: "large",
	}}, last.OwnedInputs)
}
