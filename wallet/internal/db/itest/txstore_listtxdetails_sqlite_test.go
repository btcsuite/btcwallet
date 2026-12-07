//go:build itest && !test_db_postgres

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

// TestListTxDetailsManyTxns verifies that ListTxDetails reads a range holding
// more transactions than SQLite can bind in one statement.
//
// Scenario:
//   - A wallet history holds more confirmed transactions than SQLite's
//     bound-variable limit.
//
// Setup:
//   - Confirm one transaction paying a wallet address, then external coinbase
//     transactions until the count crosses the limit. Coinbase rows record no
//     inputs, which keeps setup fast and leaves only the transaction count
//     large.
//   - The last transaction spends the wallet output.
//
// Action:
//   - List every confirmed transaction detail.
//
// Assertions:
//   - Every transaction is returned, with the wallet output on the first and
//     the wallet input on the last.
func TestListTxDetailsManyTxns(t *testing.T) {
	t.Parallel()

	const txCount = sqliteMaxVariables + 1

	// Arrange: Fund the wallet, then confirm enough transactions to exceed
	// what SQLite can bind, ending with the wallet spend.
	f := newLargeListFixture(t, "wallet-list-tx-details-many-txns")

	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 10_000, PkScript: f.addr.ScriptPubKey}},
	)
	txns := []*wire.MsgTx{funding}

	for range txCount - 2 {
		coinbase := newCoinbaseTx([]byte{0x51})
		coinbase.TxIn[0].SignatureScript = RandomBytes(8)
		txns = append(txns, coinbase)
	}

	txns = append(txns, newRegularTx(
		[]wire.OutPoint{{Hash: funding.TxHash()}},
		[]*wire.TxOut{{Value: 9_000, PkScript: []byte{0x51}}},
	))

	lastHeight := f.confirm(t, txns)

	// Act: List every confirmed transaction detail.
	details, err := f.store.ListTxDetails(
		t.Context(), db.ListTxDetailsQuery{
			WalletID:    f.walletID,
			StartHeight: largeListFirstHeight,
			EndHeight:   int32(lastHeight),
		},
	)

	// Assert: The whole range is returned with both wallet edges.
	require.NoError(t, err)
	require.Len(t, details, txCount)

	require.Equal(t, funding.TxHash(), details[0].Hash)
	require.Equal(t, []db.TxOwnedOutput{{
		Index: 0, Amount: 10_000, AccountName: "large",
	}}, details[0].OwnedOutputs)

	last := details[txCount-1]
	require.Equal(t, txns[txCount-1].TxHash(), last.Hash)
	require.Equal(t, []db.TxOwnedInput{{
		Index: 0, Amount: 10_000, AccountName: "large",
	}}, last.OwnedInputs)
}
