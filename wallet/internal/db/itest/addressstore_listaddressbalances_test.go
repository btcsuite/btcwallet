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

// TestListAddressBalancesMatchesListedCredits verifies that the account
// balance aggregate counts exactly the credits ListUTXOs lists for the
// account, minus conflict-affected ones.
//
// Scenario:
//   - The account holds confirmed and unconfirmed published credits, a pending
//     credit, a credit spent by a published child, two competing unconfirmed
//     branches, and a published credit whose ancestor failed. Another account
//     in the same scope is funded too.
//
// Assertions:
//   - Only confirmed, unconfirmed eligible and unspent credits count.
//   - Pending, spent, ineligible and conflict-affected credits and the other
//     account's funds are absent.
//   - The result equals summing the account's ListUTXOs listing without its
//     HasConflictingTx rows, which is the contract ListAddresses relies on.
func TestListAddressBalancesMatchesListedCredits(t *testing.T) {
	t.Parallel()

	// Arrange: Two funded accounts in one scope, with every credit state
	// that ListUTXOs distinguishes.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-address-balances")
	scope := db.KeyScopeBIP0084

	createDerivedAccount(t, store, walletID, scope, "default")
	createDerivedAccount(t, store, walletID, scope, "savings")

	addrOne := newDerivedAddress(t, store, walletID, scope, "default", false)
	addrTwo := newDerivedAddress(t, store, walletID, scope, "default", false)
	savings := newDerivedAddress(t, store, walletID, scope, "savings", false)

	block := CreateBlockFixture(t, store.Queries(), walletID, 300)
	firstCredit := map[uint32]address.Address{0: nil}
	record := func(tx *wire.MsgTx, status db.TxStatus, confirmedIn *db.Block,
		credits map[uint32]address.Address) {

		t.Helper()

		err := store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710003000, 0),
			Block:    confirmedIn,
			Status:   status,
			Credits:  credits,
		})
		require.NoError(t, err)
	}

	// Confirmed credits on both default addresses and one later spent.
	confirmed := newRegularTx(
		[]wire.OutPoint{randomOutPoint()}, []*wire.TxOut{
			{Value: 10000, PkScript: addrOne.ScriptPubKey},
			{Value: 3000, PkScript: addrTwo.ScriptPubKey},
			{Value: 7000, PkScript: addrTwo.ScriptPubKey},
		},
	)
	record(
		confirmed, db.TxStatusPublished, &block,
		map[uint32]address.Address{0: nil, 1: nil, 2: nil},
	)

	// A published child spends the 7,000-sat credit to a foreign script.
	spender := newRegularTx(
		[]wire.OutPoint{{Hash: confirmed.TxHash(), Index: 2}},
		[]*wire.TxOut{{Value: 6500, PkScript: RandomBytes(22)}},
	)
	record(spender, db.TxStatusPublished, nil, nil)

	// An eligible unconfirmed credit counts; a pending one is not listed.
	unconfirmed := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 2000, PkScript: addrOne.ScriptPubKey}},
	)
	record(unconfirmed, db.TxStatusPublished, nil, firstCredit)

	pending := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 4000, PkScript: addrOne.ScriptPubKey}},
	)
	record(pending, db.TxStatusPending, nil, firstCredit)

	// Two published branches compete for one outpoint, so both are listed
	// as conflict-affected and contribute no balance.
	shared := randomOutPoint()
	branchA := newRegularTx(
		[]wire.OutPoint{shared},
		[]*wire.TxOut{{Value: 6000, PkScript: addrTwo.ScriptPubKey}},
	)
	branchB := branchA.Copy()
	branchB.TxOut[0].Value = 5000

	record(branchA, db.TxStatusPublished, nil, firstCredit)
	record(branchB, db.TxStatusPublished, nil, firstCredit)

	// A published child keeps its status after its ancestor fails, but the
	// failed ancestry makes its credit ineligible. The ancestor pays an
	// output of a separate owned account, because the store deletes
	// unanchored foreign unmined rows.
	ancestor := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 1500)},
	)
	record(ancestor, db.TxStatusPublished, nil, firstCredit)

	orphanedChild := newRegularTx(
		[]wire.OutPoint{{Hash: ancestor.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 1000, PkScript: addrOne.ScriptPubKey}},
	)
	record(orphanedChild, db.TxStatusPublished, nil, firstCredit)
	setTxStatus(t, store, walletID, ancestor.TxHash(), db.TxStatusFailed)

	other := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 8000, PkScript: savings.ScriptPubKey}},
	)
	record(other, db.TxStatusPublished, &block, firstCredit)

	// Act: Read the default account's balances.
	balances, err := store.ListAddressBalances(
		t.Context(), db.ListAddressBalancesQuery{
			WalletID:    walletID,
			Scope:       scope,
			AccountName: "default",
		},
	)
	require.NoError(t, err)

	// Assert: Explicit sums for the counted credits only.
	require.Equal(t, map[string]btcutil.Amount{
		string(addrOne.ScriptPubKey): 12000,
		string(addrTwo.ScriptPubKey): 3000,
	}, balances)

	// Assert: The aggregate equals the ListUTXOs-derived sums it replaces.
	name := "default"
	utxos, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID:    walletID,
		Scope:       &scope,
		AccountName: &name,
	})
	require.NoError(t, err)

	listed := make(map[string]btcutil.Amount)
	for _, utxo := range utxos {
		if utxo.HasConflictingTx {
			continue
		}

		listed[string(utxo.PkScript)] += utxo.Amount
	}

	require.Equal(t, listed, balances)

	// Act: Read each address separately. The first has pending and
	// ineligible credits, and the second has spent and conflicting credits.
	scripts := [][]byte{addrOne.ScriptPubKey, addrTwo.ScriptPubKey}
	for _, script := range scripts {
		info, err := store.GetAddress(t.Context(), db.GetAddressQuery{
			WalletID:       walletID,
			ScriptPubKey:   script,
			IncludeBalance: true,
		})

		// Assert: The point read reports the same eligible sum for just
		// this script, even though other addresses also have credits.
		require.NoError(t, err)
		require.Equal(t, balances[string(script)], info.Balance)
	}
}

// TestListAddressBalancesUnknownAccount verifies that an account absent from
// the scope yields an empty result instead of an error or another account's
// balances.
func TestListAddressBalancesUnknownAccount(t *testing.T) {
	t.Parallel()

	// Arrange: Fund the default account so a mis-resolved account would
	// return its balance.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-address-balances-miss")
	scope := db.KeyScopeBIP0084

	createDerivedAccount(t, store, walletID, scope, "default")
	addr := newDerivedAddress(t, store, walletID, scope, "default", false)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 9000, PkScript: addr.ScriptPubKey}},
	)
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710003100, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	// Act: Read an account name that does not exist in the scope.
	balances, err := store.ListAddressBalances(
		t.Context(), db.ListAddressBalancesQuery{
			WalletID:    walletID,
			Scope:       scope,
			AccountName: "missing",
		},
	)

	// Assert: No error and no balances.
	require.NoError(t, err)
	require.Empty(t, balances)
}
