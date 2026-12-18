package kvdb

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/stretchr/testify/require"
)

// TestListAddressBalances verifies that the legacy store sums the named
// account's listed credits per script, skipping contingent change and credits
// owned by another account in the same scope.
func TestListAddressBalances(t *testing.T) {
	t.Parallel()

	// Arrange: Fund two default-account addresses, the first one twice,
	// and one address of a second account, then add two competing branches
	// paying the first default address.
	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	var savings uint32

	err = walletdb.Update(store.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

		var err error

		savings, err = scopedMgr.NewAccount(ns, "savings")

		return err
	})
	require.NoError(t, err)

	pkScriptAt := func(outPoint wire.OutPoint) []byte {
		t.Helper()

		credit, err := store.GetUtxo(
			t.Context(), db.GetUtxoQuery{OutPoint: outPoint},
		)
		require.NoError(t, err)

		return credit.PkScript
	}

	first := pkScriptAt(creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(1000), 1, false,
	))
	second := pkScriptAt(creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(300), 1, false,
	))
	_ = creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, savings, btcutil.Amount(200), 1,
		false,
	)
	_ = insertBalanceCredit(
		t, store.db, mgr, txStore, first, btcutil.Amount(250), 1, false,
	)

	branchA := wire.NewMsgTx(wire.TxVersion)
	branchA.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: [32]byte{98}}, nil, nil))
	branchA.AddTxOut(wire.NewTxOut(6000, first))
	params := db.CreateTxParams{
		Tx:       branchA,
		Received: time.Now(),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	}
	require.NoError(t, store.CreateTx(t.Context(), params))

	branchB := branchA.Copy()
	branchB.TxOut[0].Value = 5000
	params.Tx = branchB
	require.NoError(t, store.CreateTx(t.Context(), params))

	// Act: Read the default account's balances.
	balances, err := store.ListAddressBalances(
		t.Context(), db.ListAddressBalancesQuery{
			Scope:       db.KeyScopeBIP0084,
			AccountName: waddrmgr.DefaultAccountName,
		},
	)
	require.NoError(t, err)

	// Assert: Each default script sums its safe confirmed credits; the
	// competing branches and the savings account contribute nothing.
	require.Equal(t, map[string]btcutil.Amount{
		string(first):  1250,
		string(second): 300,
	}, balances)
}
