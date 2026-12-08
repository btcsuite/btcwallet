//go:build itest && !test_db_postgres && !race

package itest

import (
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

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
//   - Excluded from race builds: the serial setup adds no race coverage and
//     exceeds the 20-minute test timeout under the detector.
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
