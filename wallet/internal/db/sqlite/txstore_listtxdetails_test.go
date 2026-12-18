package sqlite

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"github.com/stretchr/testify/require"
)

// TestListTxDetailsReturnsRowsWithoutBlock verifies that the detail
// path returns the same no-confirming-block history as the summary
// path, including retained failed rows.
func TestListTxDetailsReturnsRowsWithoutBlock(t *testing.T) {
	t.Parallel()

	// Arrange: Create one confirmed transaction plus two rows
	// without confirming blocks, one still pending and one
	// retained as failed history.
	//
	// The store deletes unanchored foreign unmined rows, so both rows
	// without blocks pay a wallet-owned script and record a credit.
	store, walletID, pkScript := newOwnedOutputTestStore(t)

	confirmedBlock := &db.Block{
		Hash:      chainhash.Hash{90},
		Height:    200,
		Timestamp: time.Unix(1710000790, 0),
	}

	err := store.execWrite(t.Context(), func(qtx *sqlc.Queries) error {
		return ensureBlockExists(
			t.Context(), qtx, walletID, confirmedBlock,
		)
	})
	require.NoError(t, err)

	confirmedTx := newListTxDetailsTestTx(1, 7_000, 0x51)
	unminedTx := newOwnedOutputTestTx(2, 8_000, pkScript)
	failedTx := newOwnedOutputTestTx(3, 8_100, pkScript)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       confirmedTx,
		Received: time.Unix(1710000800, 0),
		Block:    confirmedBlock,
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       unminedTx,
		Received: time.Unix(1710000810, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       failedTx,
		Received: time.Unix(1710000815, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.execWrite(t.Context(), func(qtx *sqlc.Queries) error {
		failedHash := failedTx.TxHash()

		meta, err := qtx.GetTransactionMetaByHash(
			t.Context(), sqlc.GetTransactionMetaByHashParams{
				WalletID: int64(walletID),
				TxHash:   failedHash[:],
			},
		)
		if err != nil {
			return err
		}

		_, err = qtx.UpdateTransactionStatusByIDs(
			t.Context(), sqlc.UpdateTransactionStatusByIDsParams{
				Status:   int64(db.TxStatusFailed),
				WalletID: int64(walletID),
				TxIds:    []int64{meta.ID},
			},
		)

		return err
	})
	require.NoError(t, err)

	// Act: Query the wallet tx-reader unmined range through the detail path.
	details, err := store.ListTxDetails(t.Context(), db.ListTxDetailsQuery{
		WalletID:    walletID,
		StartHeight: -1,
		EndHeight:   -1,
	})

	// Assert: The detail path returns the same rows without
	// confirming blocks as the summary path, including retained
	// failed history.
	require.NoError(t, err)
	require.Len(t, details, 2)

	statusesByHash := make(map[chainhash.Hash]db.TxStatus, len(details))
	for _, detail := range details {
		require.Nil(t, detail.Block)
		statusesByHash[detail.Hash] = detail.Status
	}

	require.Equal(t, db.TxStatusPending, statusesByHash[unminedTx.TxHash()])
	require.Equal(t, db.TxStatusFailed, statusesByHash[failedTx.TxHash()])
}

// newTestStore gives an isolated Store its required regression identity.
func newTestStore(t *testing.T) (*Store, func()) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "test.db")
	dbID, err := db.NewDatabaseIdentity(&chaincfg.RegressionNetParams, nil)
	require.NoError(t, err)

	store, err := NewStore(t.Context(), Config{DBPath: dbPath, Identity: dbID})
	require.NoError(t, err)

	return store, func() {
		_ = store.Close()
	}
}

// testWalletParams builds one minimal wallet creation request for SQLite tx
// detail tests.
func testWalletParams(name string) db.CreateWalletParams {
	return db.CreateWalletParams{
		Name:                     name,
		ManagerVersion:           1,
		EncryptedMasterPrivKey:   []byte{1},
		MasterPubKey:             []byte{2},
		MasterKeyPrivParams:      []byte{3},
		EncryptedCryptoPrivKey:   []byte{4},
		EncryptedCryptoScriptKey: []byte{5},
	}
}

// newListTxDetailsTestTx builds one deterministic non-coinbase transaction
// fixture with a unique previous outpoint and one output.
func newListTxDetailsTestTx(seed byte, value int64, script byte) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{seed},
	}})
	tx.AddTxOut(&wire.TxOut{Value: value, PkScript: []byte{script}})

	return tx
}
