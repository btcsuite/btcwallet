//go:build itest

package itest

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestListTxDetailsOwnedOutputsByRange verifies that ListTxDetails attaches
// owned outputs to every row selected by each tx-reader range shape.
//
// Scenario:
//   - Three confirmed transactions at consecutive heights and one unmined
//     transaction each pay one wallet address twice.
//
// Setup:
//   - Record each transaction with credits for outputs 0 and 1.
//
// Action:
//   - Query single-block, full, reversed, open-ended and unmined-only ranges.
//
// Assertions:
//   - Each range returns its rows in tx-reader order, and every row carries
//     its own owned outputs in output-index order.
func TestListTxDetailsOwnedOutputsByRange(t *testing.T) {
	t.Parallel()

	// Arrange: Record one wallet-paying tx per block and one unmined tx.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-tx-details-range")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "range")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "range", false,
	)

	const firstHeight = 400

	amounts := make(map[*wire.MsgTx]btcutil.Amount)
	newPayment := func(amount btcutil.Amount) *wire.MsgTx {
		tx := newRegularTx(
			[]wire.OutPoint{randomOutPoint()},
			[]*wire.TxOut{
				{Value: int64(amount), PkScript: addr.ScriptPubKey},
				{Value: int64(amount) + 1, PkScript: addr.ScriptPubKey},
			},
		)
		amounts[tx] = amount

		return tx
	}

	confirmed := make([]*wire.MsgTx, 0, 3)
	for i := range 3 {
		block := CreateBlockFixture(
			t, store.Queries(), walletID, uint32(firstHeight+i),
		)
		tx := newPayment(btcutil.Amount(10000 + i))
		require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710003000+int64(i), 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil, 1: nil},
		}))
		confirmed = append(confirmed, tx)
	}

	unmined := newPayment(20000)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       unmined,
		Received: time.Unix(1710003010, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil, 1: nil},
	}))

	tx400, tx401, tx402 := confirmed[0], confirmed[1], confirmed[2]

	tests := []struct {
		name  string
		start int32
		end   int32
		want  []*wire.MsgTx
	}{
		{
			name:  "single block",
			start: firstHeight + 1,
			end:   firstHeight + 1,
			want:  []*wire.MsgTx{tx401},
		},
		{
			name:  "full range",
			start: firstHeight,
			end:   firstHeight + 2,
			want:  []*wire.MsgTx{tx400, tx401, tx402},
		},
		{
			name:  "reversed range",
			start: firstHeight + 2,
			end:   firstHeight,
			want:  []*wire.MsgTx{tx402, tx401, tx400},
		},
		{
			name:  "open end includes unmined last",
			start: firstHeight + 1,
			end:   -1,
			want:  []*wire.MsgTx{tx401, tx402, unmined},
		},
		{
			name:  "open start includes unmined first",
			start: -1,
			end:   firstHeight + 1,
			want:  []*wire.MsgTx{unmined, tx402, tx401},
		},
		{
			name:  "unmined only",
			start: -1,
			end:   -1,
			want:  []*wire.MsgTx{unmined},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Act: Read the range through ListTxDetails.
			details, err := store.ListTxDetails(
				t.Context(), db.ListTxDetailsQuery{
					WalletID:    walletID,
					StartHeight: test.start,
					EndHeight:   test.end,
				},
			)
			require.NoError(t, err)

			// Assert: Rows keep tx-reader order and carry their outputs.
			require.Len(t, details, len(test.want))

			for i, tx := range test.want {
				require.Equal(t, tx.TxHash(), details[i].Hash)
				require.Equal(t, []db.TxOwnedOutput{
					{
						Index:       0,
						Amount:      amounts[tx],
						AccountName: "range",
					},
					{
						Index:       1,
						Amount:      amounts[tx] + 1,
						AccountName: "range",
					},
				}, details[i].OwnedOutputs)
			}
		})
	}
}

// TestListTxDetailsOwnedOutputsSharedTx verifies that two wallets recording
// the same transaction each see only their own owned outputs.
//
// Scenario:
//   - One transaction pays an address in each of two wallets.
//
// Setup:
//   - Record the transaction in both wallets, confirmed at the same height,
//     with a credit for that wallet's output only.
//
// Action:
//   - Query the confirming block in one wallet and an open-ended range in the
//     other.
//
// Assertions:
//   - Each wallet returns the transaction with only its own owned output.
func TestListTxDetailsOwnedOutputsSharedTx(t *testing.T) {
	t.Parallel()

	// Arrange: Give each wallet one address paid by the same transaction.
	store := NewTestStore(t)

	const height = 500

	type walletFixture struct {
		id   uint32
		addr *db.AddressInfo
	}

	newFixture := func(name string) walletFixture {
		id := newWallet(t, store, name)
		createDerivedAccount(t, store, id, db.KeyScopeBIP0084, "shared")

		return walletFixture{
			id: id,
			addr: newDerivedAddress(
				t, store, id, db.KeyScopeBIP0084, "shared", false,
			),
		}
	}

	first := newFixture("wallet-list-tx-details-shared-a")
	second := newFixture("wallet-list-tx-details-shared-b")

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 30000, PkScript: first.addr.ScriptPubKey},
			{Value: 40000, PkScript: second.addr.ScriptPubKey},
		},
	)

	for i, w := range []walletFixture{first, second} {
		block := CreateBlockFixture(t, store.Queries(), w.id, height)
		require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: w.id,
			Tx:       tx,
			Received: time.Unix(1710004000, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{uint32(i): nil},
		}))
	}

	// Act: Read the confirming block from each wallet.
	firstDetails, err := store.ListTxDetails(
		t.Context(), db.ListTxDetailsQuery{
			WalletID: first.id, StartHeight: height, EndHeight: height,
		},
	)
	require.NoError(t, err)

	secondDetails, err := store.ListTxDetails(
		t.Context(), db.ListTxDetailsQuery{
			WalletID: second.id, StartHeight: height, EndHeight: -1,
		},
	)
	require.NoError(t, err)

	// Assert: Each wallet sees the shared tx with only its own output.
	require.Len(t, firstDetails, 1)
	require.Equal(t, tx.TxHash(), firstDetails[0].Hash)
	require.Equal(t, []db.TxOwnedOutput{
		{Index: 0, Amount: 30000, AccountName: "shared"},
	}, firstDetails[0].OwnedOutputs)

	require.Len(t, secondDetails, 1)
	require.Equal(t, tx.TxHash(), secondDetails[0].Hash)
	require.Equal(t, []db.TxOwnedOutput{
		{Index: 1, Amount: 40000, AccountName: "shared"},
	}, secondDetails[0].OwnedOutputs)
}
