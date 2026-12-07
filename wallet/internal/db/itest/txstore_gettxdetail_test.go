//go:build itest

package itest

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestGetTxDetailOwnedEdges verifies that GetTxDetail returns a transaction's
// owned outputs and inputs, with account names, in index order.
//
// Scenario:
//   - A funding transaction pays a derived address and a raw imported
//     address. A spend uses an unknown outpoint, then the imported credit,
//     then the derived credit.
//
// Setup:
//   - Record the funding transaction with credits for outputs 0 and 1, then
//     the spend.
//
// Action:
//   - Read both transactions through GetTxDetail.
//
// Assertions:
//   - The funding detail carries outputs 0 and 1 and no inputs.
//   - The spend detail carries inputs 1 and 2, each paired with the credit
//     its outpoint names.
func TestGetTxDetailOwnedEdges(t *testing.T) {
	t.Parallel()

	// Arrange: Fund a derived and an imported address, then spend both
	// credits in reverse output order after an unknown outpoint.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-tx-detail-edges")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "savings")
	derivedAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "savings", false,
	)

	importedScript := RandomBytes(22)
	_, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:            walletID,
			AddressType:         db.WitnessPubKey,
			PubKey:              RandomBytes(33),
			ScriptPubKey:        importedScript,
			EncryptedPrivateKey: RandomBytes(32),
		},
	)
	require.NoError(t, err)

	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 10000, PkScript: derivedAddr.ScriptPubKey},
			{Value: 20000, PkScript: importedScript},
		},
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       funding,
		Received: time.Unix(1710007000, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil, 1: nil},
	}))

	spend := newRegularTx(
		[]wire.OutPoint{
			randomOutPoint(),
			{Hash: funding.TxHash(), Index: 1},
			{Hash: funding.TxHash(), Index: 0},
		},
		[]*wire.TxOut{{Value: 29000, PkScript: []byte{0x51}}},
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       spend,
		Received: time.Unix(1710007010, 0),
		Status:   db.TxStatusPending,
	}))

	// Act: Read both transactions by hash.
	fundingDetail, err := store.GetTxDetail(
		t.Context(), db.GetTxDetailQuery{
			WalletID: walletID,
			Txid:     funding.TxHash(),
		},
	)
	require.NoError(t, err)

	spendDetail, err := store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: walletID,
		Txid:     spend.TxHash(),
	})
	require.NoError(t, err)

	// Assert: Each detail carries only its own owned edges.
	require.Equal(t, []db.TxOwnedOutput{
		{Index: 0, Amount: 10000, AccountName: "savings"},
		{
			Index:       1,
			Amount:      20000,
			AccountName: db.DefaultImportedAccountName,
		},
	}, fundingDetail.OwnedOutputs)
	require.Empty(t, fundingDetail.OwnedInputs)

	require.Empty(t, spendDetail.OwnedOutputs)
	require.Equal(t, []db.TxOwnedInput{
		{
			Index:       1,
			Amount:      20000,
			AccountName: db.DefaultImportedAccountName,
		},
		{Index: 2, Amount: 10000, AccountName: "savings"},
	}, spendDetail.OwnedInputs)
}

// TestGetTxDetailSharedTxAcrossWallets verifies that GetTxDetail reports only
// the requested wallet's edges when two wallets record the same transactions.
//
// Scenario:
//   - One parent transaction pays one address in each of two wallets. A child
//     spends both parent outputs and is recorded in both wallets.
//
// Setup:
//   - Record the parent and the child in both wallets, crediting each wallet
//     with its own parent output.
//
// Action:
//   - Read the parent and the child in the first wallet.
//
// Assertions:
//   - The parent carries only the first wallet's output.
//   - The child carries only the input that spends the first wallet's credit.
func TestGetTxDetailSharedTxAcrossWallets(t *testing.T) {
	t.Parallel()

	// Arrange: Give each wallet one credit from the same parent, then record
	// a child spending both credits in both wallets.
	store := NewTestStore(t)

	walletIDs := make([]uint32, 0, 2)
	parentOutputs := make([]*wire.TxOut, 0, 2)

	for i, name := range []string{
		"wallet-get-tx-detail-shared-a",
		"wallet-get-tx-detail-shared-b",
	} {
		id := newWallet(t, store, name)
		createDerivedAccount(t, store, id, db.KeyScopeBIP0084, "shared")
		addr := newDerivedAddress(
			t, store, id, db.KeyScopeBIP0084, "shared", false,
		)

		walletIDs = append(walletIDs, id)
		parentOutputs = append(parentOutputs, &wire.TxOut{
			Value: int64(70000 + i), PkScript: addr.ScriptPubKey,
		})
	}

	parent := newRegularTx([]wire.OutPoint{randomOutPoint()}, parentOutputs)
	child := newRegularTx(
		[]wire.OutPoint{
			{Hash: parent.TxHash(), Index: 1},
			{Hash: parent.TxHash(), Index: 0},
		},
		[]*wire.TxOut{{Value: 139000, PkScript: []byte{0x51}}},
	)

	for i, id := range walletIDs {
		require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: id,
			Tx:       parent,
			Received: time.Unix(1710008000, 0),
			Status:   db.TxStatusPending,
			Credits:  map[uint32]address.Address{uint32(i): nil},
		}))
		require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: id,
			Tx:       child,
			Received: time.Unix(1710008010, 0),
			Status:   db.TxStatusPending,
		}))
	}

	// Act: Read the parent and the child in the first wallet.
	parentDetail, err := store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: walletIDs[0],
		Txid:     parent.TxHash(),
	})
	require.NoError(t, err)

	childDetail, err := store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: walletIDs[0],
		Txid:     child.TxHash(),
	})
	require.NoError(t, err)

	// Assert: Neither detail includes the second wallet's credit.
	require.Equal(t, []db.TxOwnedOutput{
		{Index: 0, Amount: 70000, AccountName: "shared"},
	}, parentDetail.OwnedOutputs)
	require.Equal(t, []db.TxOwnedInput{
		{Index: 1, Amount: 70000, AccountName: "shared"},
	}, childDetail.OwnedInputs)
}
