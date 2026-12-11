package wallet

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// expectPreflightRefusal makes the next mempool acceptance check refuse a tx
// with the given mapped error.
func expectPreflightRefusal(client *bwmock.Chain, reason string,
	mapped error) {

	client.On("TestMempoolAccept", mock.Anything, float64(0)).Return(
		[]*btcjson.TestMempoolAcceptResult{
			{Allowed: false, RejectReason: reason},
		}, nil,
	).Once()
	client.On("MapRPCErr", mock.Anything).Return(mapped).Once()
}

// storeConfirmedFunding records a confirmed tx paying 40,000 sats to a fresh
// "funding" account script and returns the script and the credited outpoint.
func storeConfirmedFunding(t *testing.T, w *Wallet) ([]byte, wire.OutPoint) {
	t.Helper()

	script, _, _ := storeFundingCredits(t, w)

	fork := db.Block{
		Hash:      *chainParams.GenesisHash,
		Timestamp: chainParams.GenesisBlock.Header.Timestamp,
	}
	block := db.Block{
		Height: 1, Hash: chainhash.Hash{41}, Timestamp: time.Unix(1, 0),
	}

	funding := wire.NewMsgTx(wire.TxVersion)
	funding.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{42}},
	})
	funding.AddTxOut(wire.NewTxOut(40_000, script))

	err := w.store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID:     w.id,
		SyncedBlocks: []db.Block{fork, block},
		Transactions: []db.CreateTxParams{{
			WalletID: w.id,
			Tx:       funding,
			Block:    &block,
			Status:   db.TxStatusPublished,
			Received: time.Unix(1, 0),
			Credits:  map[uint32]address.Address{0: nil},
		}},
	})
	require.NoError(t, err)

	return script, wire.OutPoint{Hash: funding.TxHash()}
}

// recordPublished stores tx as a Published unmined wallet tx crediting output
// zero.
func recordPublished(t *testing.T, w *Wallet, tx *wire.MsgTx) {
	t.Helper()

	err := w.store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: w.id,
		Tx:       tx,
		Received: time.Now(),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)
}

// txStatus returns the stored status of a wallet tx.
func txStatus(t *testing.T, w *Wallet, hash chainhash.Hash) db.TxStatus {
	t.Helper()

	info, err := w.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: w.id,
		Txid:     hash,
	})
	require.NoError(t, err)

	return info.Status
}

// TestRebroadcastMissingInputsInvalidatesPhantomPayment covers the incoming
// payment a sender replaced away (btcwallet#1620). The replacement spends
// only the sender's coin, so the wallet never sees it confirm, and the dead
// payment would otherwise stay a spendable unconfirmed coin forever. When the
// backend refuses the payment for missing inputs, the retry must mark it
// Failed so its output is no longer offered.
func TestRebroadcastMissingInputsInvalidatesPhantomPayment(t *testing.T) {
	t.Parallel()

	// Arrange: Record a Published payment to the wallet that spends a
	// foreign coin, and make the backend refuse it for missing inputs.
	client := createTestChain(t)
	w := createSQLiteWallet(t, client)
	script, _, _ := storeFundingCredits(t, w)

	payment := wire.NewMsgTx(wire.TxVersion)
	payment.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{7}},
	})
	payment.AddTxOut(wire.NewTxOut(25_000, script))
	recordPublished(t, w, payment)

	paymentOut := wire.OutPoint{Hash: payment.TxHash()}
	_, err := w.store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: w.id, OutPoint: paymentOut,
	})
	require.NoError(t, err)

	expectPreflightRefusal(client, "missing-inputs", chain.ErrMissingInputs)

	// Act: Run the background retry for the payment.
	err = w.rebroadcast(t.Context(), payment)

	// Assert: The retry succeeds, the payment is Failed, and its output
	// is no longer a wallet UTXO. No relay was attempted.
	require.NoError(t, err)
	require.Equal(t, db.TxStatusFailed, txStatus(t, w, payment.TxHash()))

	_, err = w.store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: w.id, OutPoint: paymentOut,
	})
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestRebroadcastMissingInputsReleasesWalletCoin covers the reorg variant of
// btcwallet#1620: a wallet tx spending a confirmed wallet coin and a foreign
// coin is reorged out, and the new chain spends only the foreign coin. The
// wallet coin must not stay locked behind the dead spender.
func TestRebroadcastMissingInputsReleasesWalletCoin(t *testing.T) {
	t.Parallel()

	// Arrange: Spend a confirmed wallet coin together with a foreign coin
	// in a Published tx, and make the backend refuse it.
	client := createTestChain(t)
	w := createSQLiteWallet(t, client)
	script, coin := storeConfirmedFunding(t, w)

	spend := wire.NewMsgTx(wire.TxVersion)
	spend.AddTxIn(wire.NewTxIn(&coin, nil, nil))
	spend.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{8}},
	})
	spend.AddTxOut(wire.NewTxOut(50_000, script))
	recordPublished(t, w, spend)

	_, err := w.store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: w.id, OutPoint: coin,
	})
	require.ErrorIs(t, err, db.ErrUtxoNotFound)

	expectPreflightRefusal(
		client, "bad-txns-inputs-missingorspent",
		chain.ErrMissingInputsOrSpent,
	)

	// Act: Run the background retry for the dead spend.
	err = w.rebroadcast(t.Context(), spend)

	// Assert: The spend is Failed and the confirmed wallet coin is a UTXO
	// again.
	require.NoError(t, err)
	require.Equal(t, db.TxStatusFailed, txStatus(t, w, spend.TxHash()))

	utxo, err := w.store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: w.id, OutPoint: coin,
	})
	require.NoError(t, err)
	require.Equal(t, coin, utxo.OutPoint)
}

// TestRebroadcastMissingInputsKeepsUnconfirmedWalletParent verifies that a
// missing-inputs refusal stays history-neutral when the tx spends a wallet-
// known parent that is still unconfirmed, so a wallet-built chain is judged by
// its parent rather than by the parent's mempool eviction.
func TestRebroadcastMissingInputsKeepsUnconfirmedWalletParent(t *testing.T) {
	t.Parallel()

	// Arrange: Record a Published child spending an unconfirmed wallet
	// credit and make the backend refuse the child for missing inputs.
	client := createTestChain(t)
	w := createSQLiteWallet(t, client)
	script, unconfirmed, _ := storeFundingCredits(t, w)

	spend := wire.NewMsgTx(wire.TxVersion)
	spend.AddTxIn(wire.NewTxIn(&unconfirmed, nil, nil))
	spend.AddTxOut(wire.NewTxOut(15_000, script))
	recordPublished(t, w, spend)

	expectPreflightRefusal(client, "missing-inputs", chain.ErrMissingInputs)

	// Act: Run the background retry for the child tx.
	err := w.rebroadcast(t.Context(), spend)

	// Assert: The refusal is returned and the child remains Published.
	require.ErrorIs(t, err, chain.ErrMissingInputs)
	require.Equal(t, db.TxStatusPublished, txStatus(t, w, spend.TxHash()))
}

// TestRebroadcastRefusalKeepsHistory checks that non-missing-input refusals
// stay history-neutral because they do not prove the tx can never confirm.
func TestRebroadcastRefusalKeepsHistory(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		reason string
		mapped error
	}{
		{
			name:   "mempool conflict",
			reason: "txn-mempool-conflict",
			mapped: chain.ErrMempoolConflict,
		},
		{
			name:   "fee too low",
			reason: "min relay fee not met",
			mapped: chain.ErrMinRelayFeeNotMet,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Record a Published tx spending a foreign
			// coin and make preflight return a history-neutral
			// refusal.
			client := createTestChain(t)
			w := createSQLiteWallet(t, client)
			script, _, _ := storeFundingCredits(t, w)

			input := wire.OutPoint{Hash: chainhash.Hash{9}}

			spend := wire.NewMsgTx(wire.TxVersion)
			spend.AddTxIn(wire.NewTxIn(&input, nil, nil))
			spend.AddTxOut(wire.NewTxOut(15_000, script))
			recordPublished(t, w, spend)

			expectPreflightRefusal(client, tc.reason, tc.mapped)

			// Act: Run the background retry for the tx.
			err := w.rebroadcast(t.Context(), spend)

			// Assert: The refusal is reported and the spend stays
			// Published.
			require.ErrorIs(t, err, tc.mapped)
			require.Equal(
				t, db.TxStatusPublished,
				txStatus(t, w, spend.TxHash()),
			)
		})
	}
}

// TestBroadcastTrackedDeadTxInvalidates checks that a caller republishing a
// tracked tx whose inputs the backend reports spent gets the same cleanup as
// the background retry, rather than leaving the dead tx listed until the
// wallet next re-enters live mode, while still reporting the refusal so a
// caller such as lnd can react to the double spend.
func TestBroadcastTrackedDeadTxInvalidates(t *testing.T) {
	t.Parallel()

	// Arrange: Track a Published payment spending a foreign coin and make
	// the backend refuse it for missing inputs.
	client := createTestChain(t)
	w := createSQLiteWallet(t, client)
	script, _, _ := storeFundingCredits(t, w)

	payment := wire.NewMsgTx(wire.TxVersion)
	payment.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{10}},
	})
	payment.AddTxOut(wire.NewTxOut(25_000, script))
	recordPublished(t, w, payment)

	expectPreflightRefusal(client, "missing-inputs", chain.ErrMissingInputs)

	// Act: Republish the tracked tx explicitly.
	err := w.Broadcast(t.Context(), payment, "")

	// Assert: The caller still sees the refusal, without the retained
	// marker, no relay was attempted, and the payment is Failed.
	require.ErrorIs(t, err, chain.ErrMissingInputs)
	require.NotErrorIs(t, err, ErrTxRetained)
	require.Equal(t, db.TxStatusFailed, txStatus(t, w, payment.TxHash()))
}
