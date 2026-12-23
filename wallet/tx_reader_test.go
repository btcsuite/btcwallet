// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestTxSubscriptionCancel verifies concurrent and repeated cancellation joins
// cleanup through the public function without requiring a channel consumer.
func TestTxSubscriptionCancel(t *testing.T) {
	t.Parallel()

	// Arrange: The started fixture owns Wallet teardown and mock checks. Two
	// callers share the cleanup function to exercise overlapping requests.
	w, _ := createStartedWalletWithMocks(t)
	events, cancel, err := w.SubscribeTxns(t.Context())
	require.NoError(t, err)

	completed := make(chan struct{}, 2)

	// Act: Concurrent cancellation must converge on one closure, and a later
	// call must remain safe after the original requests have completed.
	for range 2 {
		go func() {
			cancel()

			completed <- struct{}{}
		}()
	}

	for range 2 {
		select {
		case <-completed:
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent cancellation did not complete")
		}
	}

	cancel()

	// Assert: Cleanup is synchronous, so the channel is already closed when
	// either caller returns; no consumer was needed to let cleanup finish.
	_, open := <-events
	require.False(t, open)
}

// TestTxSubscriptionContextCancellation verifies caller cancellation closes the
// stream through its admitted handler, without an explicit cleanup request.
func TestTxSubscriptionContextCancellation(t *testing.T) {
	t.Parallel()

	// Arrange: Use a separate context to end the stream while leaving the
	// fixture's Wallet alive; its existing cleanup verifies mock expectations.
	w, _ := createStartedWalletWithMocks(t)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	events, stop, err := w.SubscribeTxns(ctx)
	require.NoError(t, err)

	// Act: End the caller context rather than invoking explicit cleanup.
	cancel()

	// Assert: Bound the asynchronous handler's closure, then verify explicit
	// cleanup is safe after that independent termination path has completed.
	select {
	case _, open := <-events:
		require.False(t, open)
	case <-time.After(5 * time.Second):
		t.Fatal("subscription did not close after context cancellation")
	}

	stop()
}

// TestTxSubscriptionWalletStop verifies shutdown joins stream closure and
// rejects
// new subscriptions, while existing cleanup functions remain safe after Stop.
func TestTxSubscriptionWalletStop(t *testing.T) {
	t.Parallel()

	// Arrange: Register before shutdown; the fixture already owns dependency
	// teardown so this test needs only the public subscription results.
	w, _ := createStartedWalletWithMocks(t)
	events, cancel, err := w.SubscribeTxns(t.Context())
	require.NoError(t, err)

	// Act: Finish shutdown, invoke cleanup with the loop stopped, and try to
	// register again. No request may be left waiting for that stopped loop.
	require.NoError(t, w.stop())
	cancel()

	next, stop, err := w.SubscribeTxns(t.Context())

	// Assert: Stop joined closure and new registration returns only the
	// lifecycle error, without an event channel or unusable cleanup function.
	require.ErrorIs(t, err, ErrWalletStopped)
	require.Nil(t, next)
	require.Nil(t, stop)

	_, open := <-events
	require.False(t, open)
}

// TestTxStatusString tests the caller-facing string form for every public
// transaction status and for an unsupported numeric value.
func TestTxStatusString(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		status TxStatus
		want   string
	}{
		{
			name:   "unknown",
			status: TxStatusUnknown,
			want:   "unknown",
		}, {
			name:   "pending",
			status: TxStatusPending,
			want:   "pending",
		}, {
			name:   "published",
			status: TxStatusPublished,
			want:   "published",
		}, {
			name:   "replaced",
			status: TxStatusReplaced,
			want:   "replaced",
		}, {
			name:   "failed",
			status: TxStatusFailed,
			want:   "failed",
		}, {
			name:   "orphaned",
			status: TxStatusOrphaned,
			want:   "orphaned",
		}, {
			name:   "unsupported",
			status: TxStatus(255),
			want:   "unknown",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Select the public status whose caller-facing form
			// is under test.
			status := tc.status

			// Act: Render the status without exposing its numeric code.
			result := status.String()

			// Assert: Check the stable public status name.
			require.Equal(t, tc.want, result)
		})
	}
}

// TestBuildTxDetailFromStore tests the detailed store-backed tx builder.
func TestBuildTxDetailFromStore(t *testing.T) {
	t.Parallel()

	// Create the various test cases.
	minedDetails, minedTxDetail := createMinedTxDetail(t)
	unminedDetails, unminedTxDetail := createUnminedTxDetail(t)
	unminedNoFeeDetails, unminedNoFeeTxDetail := createUnminedTxDetail(t)
	unminedNoFeeDetails.Debits = nil
	unminedNoFeeTxDetail.Fee = 0
	unminedNoFeeTxDetail.FeeRate = btcunit.ZeroSatPerVByte
	unminedNoFeeTxDetail.Value = unminedNoFeeDetails.Credits[0].Amount +
		unminedNoFeeDetails.Credits[1].Amount
	unminedNoFeeTxDetail.PrevOuts[0].IsOurs = false

	testCases := []struct {
		name             string
		details          *wtxmgr.TxDetails
		expectedTxDetail *TxDetail
	}{
		{
			name:             "mined tx",
			details:          minedDetails,
			expectedTxDetail: minedTxDetail,
		},
		{
			name:             "unmined tx",
			details:          unminedDetails,
			expectedTxDetail: unminedTxDetail,
		},
		{
			name:             "unmined tx no fee",
			details:          unminedNoFeeDetails,
			expectedTxDetail: unminedNoFeeTxDetail,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Arrange: Create a test wallet with mocks.
			w, _ := createStartedWalletWithMocks(t)
			currentHeight := int32(1)

			// Act: Build the TxDetail.
			result, err := w.buildTxDetailFromStore(
				txDetailInfoFromLegacy(tc.details), currentHeight,
			)

			// Assert: Check that the correct details are returned.
			require.NoError(t, err)
			require.Equal(t, tc.expectedTxDetail, result)
		})
	}
}

// TestBuildTxDetailFromStoreRequiresMsgTx tests that store rows must include a
// parsed transaction.
func TestBuildTxDetailFromStoreRequiresMsgTx(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store detail row that violates the MsgTx contract.
	minedDetails, _ := createMinedTxDetail(t)
	txDetails := txDetailInfoFromLegacy(minedDetails)
	txDetails.MsgTx = nil
	w, _ := createStartedWalletWithMocks(t)

	// Act: Build the TxDetail from the malformed store row.
	_, err := w.buildTxDetailFromStore(txDetails, 1)

	// Assert: Check that the contract violation is reported.
	require.ErrorIs(t, err, ErrNilTxDetailMsgTx)
}

// TestBuildTxDetailFromStoreRequiresValidStatus tests that unsupported store
// statuses cannot silently convert to the public pending status.
func TestBuildTxDetailFromStoreRequiresValidStatus(t *testing.T) {
	t.Parallel()

	// Arrange: Create a store detail row with an unsupported status.
	minedDetails, _ := createMinedTxDetail(t)
	txDetails := txDetailInfoFromLegacy(minedDetails)
	txDetails.Status = db.TxStatus(255)
	w, _ := createStartedWalletWithMocks(t)

	// Act: Build the public detail from the malformed store row.
	_, err := w.buildTxDetailFromStore(txDetails, 1)

	// Assert: Check that the unsupported status fails closed.
	require.ErrorIs(t, err, ErrInvalidTxStatus)
}

// TestGetTxPropagatesNilMsgTx tests that GetTx returns store detail contract
// violations to callers.
func TestGetTxPropagatesNilMsgTx(t *testing.T) {
	t.Parallel()

	// Arrange: Mock a store detail row that omits the parsed transaction.
	minedDetails, _ := createMinedTxDetail(t)
	txDetails := txDetailInfoFromLegacy(minedDetails)
	txDetails.MsgTx = nil
	w, mocks := createStartedWalletWithMocks(t)
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     *TstTxHash,
	}).Return(txDetails, nil).Once()

	// Act: Get the transaction through the public wallet method.
	_, err := w.GetTx(t.Context(), *TstTxHash)

	// Assert: Check that the contract violation is propagated.
	require.ErrorIs(t, err, ErrNilTxDetailMsgTx)
}

// TestListTxnsPropagatesNilMsgTx tests that ListTxns returns store detail
// contract violations to callers.
func TestListTxnsPropagatesNilMsgTx(t *testing.T) {
	t.Parallel()

	// Arrange: Mock one listed store detail row that omits the parsed
	// transaction.
	minedDetails, _ := createMinedTxDetail(t)
	txDetails := txDetailInfoFromLegacy(minedDetails)
	txDetails.MsgTx = nil
	w, mocks := createStartedWalletWithMocks(t)
	mocks.store.On("ListTxDetails", mock.Anything, db.ListTxDetailsQuery{
		WalletID:    w.id,
		StartHeight: 0,
		EndHeight:   1000,
	}).Return([]db.TxDetailInfo{*txDetails}, nil).Once()

	// Act: List transactions through the public wallet method.
	_, err := w.ListTxns(t.Context(), TxQuery{EndHeight: 1000})

	// Assert: Check that the contract violation is propagated.
	require.ErrorIs(t, err, ErrNilTxDetailMsgTx)
}

// TestGetTxSuccess tests the GetTx method of the wallet for success scenarios.
func TestGetTxSuccess(t *testing.T) {
	t.Parallel()

	minedDetails, minedTxDetail := createMinedTxDetail(t)
	unminedDetails, unminedTxDetail := createUnminedTxDetail(t)

	testCases := []struct {
		name             string
		mockDetails      *db.TxDetailInfo
		expectedTxDetail *TxDetail
	}{
		{
			name:             "mined tx",
			mockDetails:      txDetailInfoFromLegacy(minedDetails),
			expectedTxDetail: minedTxDetail,
		},
		{
			name:             "unmined tx",
			mockDetails:      txDetailInfoFromLegacy(unminedDetails),
			expectedTxDetail: unminedTxDetail,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Arrange: Create a test wallet with mocks.
			w, mocks := createStartedWalletWithMocks(t)
			// SyncedTo is mocked in createStartedWalletWithMocks (height 1).

			mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
				WalletID: w.id,
				Txid:     *TstTxHash,
			}).Return(tc.mockDetails, nil).Once()

			// Act: Get the transaction.
			details, err := w.GetTx(t.Context(), *TstTxHash)

			// Assert: Check that the correct details are returned.
			require.NoError(t, err)
			require.Equal(t, tc.expectedTxDetail, details)
		})
	}
}

// TestGetTxUsesStoreSyncedHeight verifies that SQL-mode GetTx computes
// confirmations from the store detail's inline SyncedHeight without calling
// GetWallet.
func TestGetTxUsesStoreSyncedHeight(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		syncedHeight  int32
		expectedConfs int32
	}{
		{
			name:          "inline synced tip",
			syncedHeight:  10,
			expectedConfs: 10,
		},
		{
			name:          "unknown synced tip",
			syncedHeight:  -1,
			expectedConfs: 0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Start a SQL-mode mock wallet (addrStore == nil)
			// with only a GetTxDetail expectation so any GetWallet call
			// fails. The transaction is mined at height 1.
			minedDetails, _ := createMinedTxDetail(t)
			storeDetails := txDetailInfoFromLegacy(minedDetails)
			storeDetails.SyncedHeight = tc.syncedHeight
			w, mocks := createStartedSQLWalletWithMocks(t)
			mocks.store.On(
				"GetTxDetail", mock.Anything, db.GetTxDetailQuery{
					WalletID: w.id,
					Txid:     *TstTxHash,
				},
			).Return(storeDetails, nil).Once()

			// Act: Get the transaction through the SQL-mode wallet.
			details, err := w.GetTx(t.Context(), *TstTxHash)

			// Assert: Confirmations reflect the inline SyncedHeight.
			require.NoError(t, err)
			require.Equal(t, tc.expectedConfs, details.Confirmations)
		})
	}
}

// TestGetTxStatus tests that GetTx preserves every persisted transaction
// status through the wallet-owned public contract.
func TestGetTxStatus(t *testing.T) {
	t.Parallel()

	// Keep the exhaustive store-to-wallet mapping in one test so a new
	// database state cannot silently map to the public zero value.
	testCases := []struct {
		name       string
		dbStatus   db.TxStatus
		wantStatus TxStatus
	}{
		{
			name:       "pending",
			dbStatus:   db.TxStatusPending,
			wantStatus: TxStatusPending,
		}, {
			name:       "published",
			dbStatus:   db.TxStatusPublished,
			wantStatus: TxStatusPublished,
		}, {
			name:       "replaced",
			dbStatus:   db.TxStatusReplaced,
			wantStatus: TxStatusReplaced,
		}, {
			name:       "failed",
			dbStatus:   db.TxStatusFailed,
			wantStatus: TxStatusFailed,
		}, {
			name:       "orphaned",
			dbStatus:   db.TxStatusOrphaned,
			wantStatus: TxStatusOrphaned,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Mock one store detail with the selected status.
			legacyDetails, _ := createUnminedTxDetail(t)
			storeDetails := txDetailInfoFromLegacy(legacyDetails)
			storeDetails.Status = tc.dbStatus
			w, mocks := createStartedWalletWithMocks(t)
			mocks.store.On(
				"GetTxDetail", mock.Anything, db.GetTxDetailQuery{
					WalletID: w.id,
					Txid:     *TstTxHash,
				},
			).Return(storeDetails, nil).Once()

			// Act: Get the transaction through the public wallet API.
			details, err := w.GetTx(t.Context(), *TstTxHash)

			// Assert: Check that the public status matches the store row.
			require.NoError(t, err)
			require.Equal(t, tc.wantStatus, details.Status)
		})
	}
}

// TestGetTxNotFound tests that GetTx maps a store miss to ErrTxNotFound and
// skips any follow-up wallet lookup on SQL wallets.
func TestGetTxNotFound(t *testing.T) {
	t.Parallel()

	// Arrange: Use a SQL-mode mock wallet with only a GetTxDetail miss
	// expectation so any unexpected GetWallet lookup fails the test.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     *TstTxHash,
	}).Return(nil, db.ErrTxNotFound).Once()

	// Act: Attempt to get the transaction.
	_, err := w.GetTx(t.Context(), *TstTxHash)

	// Assert that the correct error is returned.
	require.ErrorIs(t, err, ErrTxNotFound)
}

// TestListTxnsSuccess tests the ListTxns method of the wallet.
func TestListTxnsSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: Create a test wallet with mocks and a mock tx record.
	w, mocks := createStartedWalletWithMocks(t)
	_, expectedTxDetail := createMinedTxDetail(t)

	// SyncedTo is mocked in createStartedWalletWithMocks (height 1).

	minedDetails, _ := createMinedTxDetail(t)
	mocks.store.On("ListTxDetails", mock.Anything, db.ListTxDetailsQuery{
		WalletID:    w.id,
		StartHeight: 0,
		EndHeight:   1000,
	}).Return([]db.TxDetailInfo{*txDetailInfoFromLegacy(minedDetails)}, nil).
		Once()

	// Act: List txns.
	details, err := w.ListTxns(t.Context(), TxQuery{EndHeight: 1000})

	// Assert: Check that the correct details are returned.
	require.NoError(t, err)
	require.Len(t, details, 1)
	require.Equal(t, expectedTxDetail, details[0])
}

// TestListTxnsStatus tests that ListTxns preserves every persisted transaction
// status through the wallet-owned public contract.
func TestListTxnsStatus(t *testing.T) {
	t.Parallel()

	// Arrange: Build five listed store rows from one valid transaction
	// fixture, assigning every persisted status once so one call exercises
	// the complete list conversion path.
	legacyDetails, _ := createUnminedTxDetail(t)
	baseDetails := *txDetailInfoFromLegacy(legacyDetails)

	pendingDetails := baseDetails
	pendingDetails.Status = db.TxStatusPending

	publishedDetails := baseDetails
	publishedDetails.Status = db.TxStatusPublished

	replacedDetails := baseDetails
	replacedDetails.Status = db.TxStatusReplaced

	failedDetails := baseDetails
	failedDetails.Status = db.TxStatusFailed

	orphanedDetails := baseDetails
	orphanedDetails.Status = db.TxStatusOrphaned

	storeDetails := []db.TxDetailInfo{
		pendingDetails,
		publishedDetails,
		replacedDetails,
		failedDetails,
		orphanedDetails,
	}

	w, mocks := createStartedWalletWithMocks(t)
	mocks.store.On(
		"ListTxDetails", mock.Anything, db.ListTxDetailsQuery{
			WalletID:    w.id,
			StartHeight: 0,
			EndHeight:   1000,
		},
	).Return(storeDetails, nil).Once()

	// Act: List every transaction through one public wallet call.
	details, err := w.ListTxns(t.Context(), TxQuery{EndHeight: 1000})

	// Assert: Check that every returned row preserves its corresponding
	// persisted status in order.
	require.NoError(t, err)
	require.Len(t, details, len(storeDetails))

	require.Equal(t, TxStatusPending, details[0].Status)
	require.Equal(t, TxStatusPublished, details[1].Status)
	require.Equal(t, TxStatusReplaced, details[2].Status)
	require.Equal(t, TxStatusFailed, details[3].Status)
	require.Equal(t, TxStatusOrphaned, details[4].Status)
}

// TestListTxnsAccountFilter verifies that TxQuery.Account filters listed txns
// by wallet-owned outputs and inputs and returns an empty slice on no match.
// It also checks that TxQuery.Label reaches the store query.
func TestListTxnsAccountFilter(t *testing.T) {
	t.Parallel()

	// Arrange: Build three distinct txns with distinct standard P2WPKH
	// scripts, real hashes, serialized bytes, and matching ownership edges.
	newDetail := func(prev wire.OutPoint, scriptTag byte, outAmt int64,
		outAcct, inAcct string, inAmt int64) db.TxDetailInfo {

		pkScript := append(
			[]byte{txscript.OP_0, txscript.OP_DATA_20},
			bytes.Repeat([]byte{scriptTag}, 20)...,
		)
		msgTx := wire.NewMsgTx(2)
		msgTx.AddTxIn(wire.NewTxIn(&prev, nil, nil))
		msgTx.AddTxOut(wire.NewTxOut(outAmt, pkScript))

		var raw bytes.Buffer
		require.NoError(t, msgTx.Serialize(&raw))

		detail := db.TxDetailInfo{
			Hash:         msgTx.TxHash(),
			MsgTx:        msgTx,
			SerializedTx: raw.Bytes(),
			Received:     time.Unix(1710005000, 0),
			Status:       db.TxStatusPending,
		}
		if outAcct != "" {
			detail.OwnedOutputs = []db.TxOwnedOutput{{
				Index:       0,
				Amount:      btcutil.Amount(outAmt),
				AccountName: outAcct,
			}}
		}

		if inAcct != "" {
			detail.OwnedInputs = []db.TxOwnedInput{{
				Index:       0,
				Amount:      btcutil.Amount(inAmt),
				AccountName: inAcct,
			}}
		}

		return detail
	}

	outputOnly := newDetail(
		wire.OutPoint{Hash: chainhash.Hash{1}}, 0x11, 10_000,
		"savings", "", 0,
	)
	inputOnly := newDetail(
		wire.OutPoint{Hash: outputOnly.Hash}, 0x22, 9_000,
		"", "savings", 10_000,
	)
	otherAcct := newDetail(
		wire.OutPoint{Hash: chainhash.Hash{3}}, 0x33, 20_000,
		"other", "", 0,
	)
	records := []db.TxDetailInfo{outputOnly, inputOnly, otherAcct}

	testCases := []struct {
		name       string
		account    string
		label      string
		wantHashes []chainhash.Hash
	}{
		{
			name:       "output and spend-only input match",
			account:    "savings",
			wantHashes: []chainhash.Hash{outputOnly.Hash, inputOnly.Hash},
		},
		{
			name:       "unknown account returns empty slice",
			account:    "unknown",
			wantHashes: []chainhash.Hash{},
		},
		{
			name:       "label forwarded to store",
			account:    "savings",
			label:      "batch",
			wantHashes: []chainhash.Hash{outputOnly.Hash, inputOnly.Hash},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Configure the mocked store to return all three
			// distinct transaction rows for the forwarded query.
			w, mocks := createStartedWalletWithMocks(t)
			mocks.store.On(
				"ListTxDetails", mock.Anything,
				db.ListTxDetailsQuery{
					WalletID:  w.id,
					EndHeight: -1,
					Label:     tc.label,
				},
			).Return(records, nil).Once()

			// Act: Query tx history filtered by the requested account
			// and label.
			details, err := w.ListTxns(t.Context(), TxQuery{
				EndHeight: -1,
				Account:   tc.account,
				Label:     tc.label,
			})

			// Assert: Only txns matching the account's owned edges are
			// returned in order.
			require.NoError(t, err)

			got := make([]chainhash.Hash, 0, len(details))
			for _, detail := range details {
				got = append(got, detail.Hash)
			}

			require.Equal(t, tc.wantHashes, got)
		})
	}
}

// createUnminedTxDetail creates a test transaction that sends funds from the
// wallet to two of its own addresses. The transaction is unmined and has no
// confirmations.
//
// The transaction details are as follows:
//   - The transaction has one input, which is owned by the wallet.
//   - The transaction has two outputs, both of which are owned by the wallet.
//   - The total value of the outputs (totalCredits) is the sum of the two
//     output amounts.
//   - The total value of the inputs (debitAmt) is the sum of the credits plus
//     a fee.
//   - The net value of the transaction from the wallet's perspective (Value) is
//     totalCredits - debitAmt, which is equal to -fee.
func createUnminedTxDetail(t *testing.T) (*wtxmgr.TxDetails, *TxDetail) {
	t.Helper()

	// Create a deterministic timestamp for the test tx record.
	txTime := time.Unix(1616161616, 0)
	rec, err := wtxmgr.NewTxRecord(TstSerializedTx, txTime)
	require.NoError(t, err)

	// Deserialize the test transaction to avoid using a global variable.
	tx, err := btcutil.NewTxFromBytes(TstSerializedTx)
	require.NoError(t, err)

	msgTx := tx.MsgTx()

	// The credits are the sum of all outputs of the test tx.
	var totalCredits btcutil.Amount
	for _, txOut := range msgTx.TxOut {
		totalCredits += btcutil.Amount(txOut.Value)
	}

	// The debit amount is the total credit amount plus a fee.
	fee := btcutil.Amount(1000)
	debitAmt := totalCredits + fee
	testLabel := "test"

	out0Amt := btcutil.Amount(msgTx.TxOut[0].Value)
	out1Amt := btcutil.Amount(msgTx.TxOut[1].Value)

	// Create a fully populated TxDetail for the unmined case.
	unminedDetails := &wtxmgr.TxDetails{
		TxRecord: *rec,
		Block: wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Height: -1,
			},
		},
		Credits: []wtxmgr.CreditRecord{
			{
				Index:  0,
				Amount: out0Amt,
			},
			{
				Index:  1,
				Amount: out1Amt,
			},
		},
		Debits: []wtxmgr.DebitRecord{
			{
				Index:  0,
				Amount: debitAmt,
			},
		},
		Label: testLabel,
	}

	// Manually build the expected outputs for the test tx.
	expectedOutputs := make([]Output, len(msgTx.TxOut))
	for i, txOut := range msgTx.TxOut {
		_, addrs, _, err := txscript.ExtractPkScriptAddrs(
			txOut.PkScript, &chaincfg.RegressionNetParams,
		)
		require.NoError(t, err)

		expectedOutputs[i] = Output{
			Type:      2,
			Addresses: addrs,
			PkScript:  txOut.PkScript,
			Index:     i,
			Amount:    btcutil.Amount(txOut.Value),
			IsOurs:    true,
		}
	}

	// Manually build the expected previous outputs for the test tx.
	expectedPrevOuts := []PrevOut{
		{
			OutPoint: msgTx.TxIn[0].PreviousOutPoint,
			IsOurs:   true,
		},
	}

	// Define the expected TxDetail for the unmined case.
	weight := btcunit.NewWeightUnit(uint64(blockchain.GetTransactionWeight(
		btcutil.NewTx(&rec.MsgTx),
	)))
	unminedTxDetail := &TxDetail{
		Hash:          *TstTxHash,
		RawTx:         TstSerializedTx,
		Label:         testLabel,
		Status:        TxStatusPublished,
		Value:         totalCredits - debitAmt,
		Fee:           fee,
		FeeRate:       btcunit.CalcSatPerVByte(fee, weight.ToVB()),
		Confirmations: 0,
		Weight:        weight,
		ReceivedTime:  txTime,
		Outputs:       expectedOutputs,
		PrevOuts:      expectedPrevOuts,
	}

	return unminedDetails, unminedTxDetail
}

// createMinedTxDetail builds on createUnminedTxDetail to create a mined
// transaction. The transaction has one confirmation.
func createMinedTxDetail(t *testing.T) (*wtxmgr.TxDetails, *TxDetail) {
	t.Helper()

	minedDetails, minedTxDetail := createUnminedTxDetail(t)
	// Set height to 1 to match the default SyncedTo mock (height 1).
	minedDetails.Block.Height = 1
	minedDetails.Block.Time = time.Unix(1616161617, 0)
	minedTxDetail.Confirmations = 1
	minedTxDetail.Block = &BlockDetails{
		Height:    1,
		Timestamp: minedDetails.Block.Time.Unix(),
	}

	return minedDetails, minedTxDetail
}

// txDetailInfoFromLegacy converts one legacy wtxmgr transaction fixture into
// the db-native detail shape consumed by store-backed reader tests.
func txDetailInfoFromLegacy(details *wtxmgr.TxDetails) *db.TxDetailInfo {
	var block *db.Block
	if details.Block.Height >= 0 {
		block = &db.Block{
			Hash:      details.Block.Hash,
			Height:    uint32(details.Block.Height),
			Timestamp: details.Block.Time,
		}
	}

	ownedInputs := make([]db.TxOwnedInput, 0, len(details.Debits))
	for _, debit := range details.Debits {
		ownedInputs = append(ownedInputs, db.TxOwnedInput{
			Index:  debit.Index,
			Amount: debit.Amount,
		})
	}

	ownedOutputs := make([]db.TxOwnedOutput, 0, len(details.Credits))
	for _, credit := range details.Credits {
		ownedOutputs = append(ownedOutputs, db.TxOwnedOutput{
			Index:  credit.Index,
			Amount: credit.Amount,
		})
	}

	return &db.TxDetailInfo{
		Hash:         details.Hash,
		MsgTx:        &details.MsgTx,
		SerializedTx: details.SerializedTx,
		Received:     details.Received,
		Block:        block,
		Status:       db.TxStatusPublished,
		Label:        details.Label,
		OwnedInputs:  ownedInputs,
		OwnedOutputs: ownedOutputs,
	}
}

// receiveTxSubscription bounds a public stream receive so a missing
// notification fails the test without hiding payload assertions in a helper.
func receiveTxSubscription(t *testing.T, events <-chan *TxEvent) *TxEvent {
	t.Helper()

	select {
	case notification, open := <-events:
		require.True(t, open, "subscription ended")

		return notification
	case <-time.After(5 * time.Second):
		t.Fatal("transaction subscription did not deliver")

		return nil
	}
}

// TestPopulateOutputsOwnership verifies that populateOutputs marks IsOurs
// accurately for both small unsorted linear scans (<= smallOwnedEdgeLimit)
// and large unsorted map fallbacks (> smallOwnedEdgeLimit).
func TestPopulateOutputsOwnership(t *testing.T) {
	t.Parallel()

	// Arrange: Build one P2WPKH output script reusable across outputs so
	// index matching stays independent of script parsing.
	script := make([]byte, 22)
	script[0] = txscript.OP_0
	script[1] = 0x14

	tests := []struct {
		name         string
		totalOutputs int
		owned        []uint32
		wantOurs     map[int]bool
	}{
		{
			name:         "small unsorted linear scan",
			totalOutputs: 5,
			owned:        []uint32{3, 0, 4},
			wantOurs:     map[int]bool{0: true, 3: true, 4: true},
		},
		{
			name:         "large unsorted map fallback",
			totalOutputs: 12,
			owned:        []uint32{11, 2, 9, 0, 7, 4, 10, 1, 6},
			wantOurs: map[int]bool{
				0: true, 1: true, 2: true, 4: true, 6: true,
				7: true, 9: true, 10: true, 11: true,
			},
		},
	}

	w := &Wallet{
		cfg: Config{
			ChainParams: &chaincfg.RegressionNetParams,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build a MsgTx with totalOutputs outputs and
			// matching unsorted db.TxOwnedOutput entries.
			msgTx := wire.NewMsgTx(wire.TxVersion)
			for range tc.totalOutputs {
				msgTx.AddTxOut(&wire.TxOut{
					Value:    1_000,
					PkScript: script,
				})
			}

			owned := make([]db.TxOwnedOutput, len(tc.owned))
			for i, idx := range tc.owned {
				owned[i] = db.TxOwnedOutput{Index: idx}
			}

			details := &TxDetail{}

			// Act: Map the fixture's sparse, unsorted owned output
			// indices onto all tx outputs through populateOutputs'
			// linear-scan or map lookup path.
			w.populateOutputs(details, msgTx, owned)

			// Assert: Every output index reports the expected IsOurs
			// value.
			require.Len(t, details.Outputs, tc.totalOutputs)

			for i, out := range details.Outputs {
				require.Equal(t, tc.wantOurs[i], out.IsOurs)
			}
		})
	}
}

// TestPopulatePrevOutsOwnership verifies that populatePrevOuts marks IsOurs
// accurately for both small unsorted linear scans (<= smallOwnedEdgeLimit)
// and large unsorted map fallbacks (> smallOwnedEdgeLimit).
func TestPopulatePrevOutsOwnership(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare table cases for small unsorted linear scans and
	// large unsorted map fallbacks.
	tests := []struct {
		name        string
		totalInputs int
		owned       []uint32
		wantOurs    map[int]bool
	}{
		{
			name:        "small unsorted linear scan",
			totalInputs: 5,
			owned:       []uint32{4, 1},
			wantOurs:    map[int]bool{1: true, 4: true},
		},
		{
			name:        "large unsorted map fallback",
			totalInputs: 12,
			owned:       []uint32{10, 3, 8, 0, 6, 1, 11, 5, 7},
			wantOurs: map[int]bool{
				0: true, 1: true, 3: true, 5: true, 6: true,
				7: true, 8: true, 10: true, 11: true,
			},
		},
	}

	w := &Wallet{}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build a MsgTx with distinct input prevouts
			// and unsorted db.TxOwnedInput entries.
			msgTx := wire.NewMsgTx(wire.TxVersion)
			for i := range tc.totalInputs {
				msgTx.AddTxIn(&wire.TxIn{
					PreviousOutPoint: wire.OutPoint{
						Hash:  chainhash.Hash{byte(i + 1)},
						Index: uint32(i),
					},
				})
			}

			owned := make([]db.TxOwnedInput, len(tc.owned))
			for i, idx := range tc.owned {
				owned[i] = db.TxOwnedInput{Index: idx}
			}

			details := &TxDetail{}

			// Act: Map the fixture's sparse, unsorted owned input
			// indices onto all tx prevouts through populatePrevOuts'
			// linear-scan or map lookup path.
			w.populatePrevOuts(details, msgTx, owned)

			// Assert: Every prevout index preserves its outpoint
			// and reports the expected IsOurs value.
			require.Len(t, details.PrevOuts, tc.totalInputs)

			for i, prev := range details.PrevOuts {
				require.Equal(t, tc.wantOurs[i], prev.IsOurs)
				require.Equal(
					t, uint32(i), prev.OutPoint.Index,
				)
			}
		})
	}
}
