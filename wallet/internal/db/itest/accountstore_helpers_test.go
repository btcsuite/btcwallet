//go:build itest

package itest

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// Test account names reused across the DB integration tests.
const (
	defaultAccountName  = "default"
	fundedAccountName   = "funded"
	hardwareAccountName = "hardware"
)

// newWallet creates a new wallet with the given name using the provided
// store and returns its ID.
func newWallet(t *testing.T, store db.WalletStore, name string) uint32 {
	t.Helper()

	walletParams := CreateWalletParamsFixture(name)
	walletInfo, err := store.CreateWallet(t.Context(), walletParams)
	require.NoError(t, err)

	return walletInfo.ID
}

// newWatchOnlyWallet creates a watch-only wallet and returns its ID. It is the
// watch-only counterpart of newWallet and used by tests that exercise
// imported-account or imported-address flows that require public-only material
// — combinations the ADR 0012 spendable-wallet invariant rejects on a normal
// wallet.
func newWatchOnlyWallet(t *testing.T, store db.WalletStore,
	name string) uint32 {

	t.Helper()

	walletInfo, err := store.CreateWallet(
		t.Context(), CreateWatchOnlyWalletParams(name),
	)
	require.NoError(t, err)

	return walletInfo.ID
}

// createAllAccounts creates all accounts from AllAccountCases for the
// given wallet ID using the provided account store. AllAccountCases now
// only contains spendable-compatible accounts (derived +
// imported-with-private-keys); tests that need to exercise watch-only
// accounts create them on a watch-only wallet directly via the
// PublicOnlyImportedAccountCases slice.
func createAllAccounts(t *testing.T, store db.AccountStore, walletID uint32) {
	t.Helper()

	for _, tc := range AllAccountCases {
		if !tc.IsImported {
			params := tc.DerivedParams(walletID)
			_, err := store.CreateDerivedAccount(
				t.Context(), params, SpendableDeriveFn(),
			)
			require.NoError(t, err)
		} else {
			params := tc.ImportedParams(walletID)
			_, err := store.CreateImportedAccount(t.Context(), params)
			require.NoError(t, err)
		}
	}
}

// getAccountQueryByName creates a GetAccountQuery for looking up an account
// by name within a specific wallet and scope.
func getAccountQueryByName(walletID uint32, scope db.KeyScope,
	name string) db.GetAccountQuery {

	return db.GetAccountQuery{
		WalletID: walletID,
		Scope:    scope,
		Name:     &name,
	}
}

// getAccountQueryByNumber creates a GetAccountQuery for looking up an
// account by account number within a specific wallet and scope.
func getAccountQueryByNumber(walletID uint32, scope db.KeyScope,
	num uint32) db.GetAccountQuery {

	return db.GetAccountQuery{
		WalletID:      walletID,
		Scope:         scope,
		AccountNumber: &num,
	}
}

// accountNumberNotNil requires a derived account number and returns its value.
func accountNumberNotNil(t *testing.T, accountNumber *uint32) uint32 {
	t.Helper()

	require.NotNil(t, accountNumber)

	return *accountNumber
}

// createDerivedAccount creates a new derived account with the given name,
// scope, and wallet ID using the provided account store.
func createDerivedAccount(t *testing.T, store db.AccountStore, walletID uint32,
	scope db.KeyScope, name string) {

	t.Helper()

	_, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     name,
		},
		SpendableDeriveFn(),
	)
	require.NoError(t, err)
}

// CreateImportedAccount creates a new imported account with the given name,
// scope, and wallet ID using the provided account store. The caller passes the
// wallet's watch-only state explicitly to keep optional secret fixtures out
// of watch-only wallets. Signing-wallet fixtures retain optional encrypted
// material; imported provenance remains external in either case.
func CreateImportedAccount(t *testing.T, store db.AccountStore, walletID uint32,
	scope db.KeyScope, name string, watchOnly bool) {

	t.Helper()

	params := db.CreateImportedAccountParams{
		WalletID:  walletID,
		Name:      name,
		Scope:     scope,
		PublicKey: RandomBytes(32),
	}
	if !watchOnly {
		params.EncryptedPrivateKey = RandomBytes(32)
	}

	_, err := store.CreateImportedAccount(t.Context(), params)
	require.NoError(t, err)
}

// requireAccountMatches asserts that the provided AccountInfo matches the
// expected AccountTestCase's core identity fields and creation timestamp.
func requireAccountMatches(t *testing.T, info *db.AccountInfo,
	tc AccountTestCase) {

	t.Helper()

	require.Equal(t, tc.Name, info.AccountName)
	require.Equal(t, tc.Scope, info.KeyScope)
	require.Equal(t, tc.IsImported, info.IsImported)

	// Verify CreatedAt is populated and not in the future. The account may
	// have been created several seconds earlier in the test when parallel
	// database setup runs under the race detector, so a strict "recent"
	// assertion here is unnecessarily flaky.
	require.False(t, info.CreatedAt.IsZero(), "CreatedAt should be set")
	require.False(t, info.CreatedAt.After(time.Now().Add(5*time.Second)),
		"CreatedAt should not be in the future")
}

// requireAccountPropertiesMatches asserts that the provided AccountInfo
// matches the expected AccountTestCase's core identity fields and creation
// timestamp.
func requireAccountPropertiesMatches(t *testing.T, props *db.AccountInfo,
	tc AccountTestCase) {

	t.Helper()

	require.Equal(t, tc.Name, props.AccountName)
	require.Equal(t, tc.Scope, props.KeyScope)
	require.Equal(t, tc.IsImported, props.IsImported)

	// Verify CreatedAt is populated and not in the future. Imported-account
	// test fixtures can be created well before these assertions run under
	// heavy CI contention, so only the forward-time invariant is stable here.
	require.False(t, props.CreatedAt.IsZero(), "CreatedAt should be set")
	require.False(t, props.CreatedAt.After(time.Now().Add(5*time.Second)),
		"CreatedAt should not be in the future")
}

// ownedAccountSeq numbers the accounts ownedOutput creates, so one test can
// call it more than once for the same wallet.
var ownedAccountSeq atomic.Uint64

// ownedOutput returns an output of the given value that pays a fresh derived
// address of the wallet. A transaction recorded with such an output and a
// matching Credits entry is owned, so the store keeps it as unmined. The store
// deletes an unmined transaction that creates and spends no credit and that no
// live wallet transaction anchors, so fixtures that need an unmined row use
// this instead of a script the wallet does not own.
func ownedOutput(t *testing.T, store interface {
	db.AccountStore
	db.AddressStore
}, walletID uint32, value int64) *wire.TxOut {

	t.Helper()

	name := fmt.Sprintf("owned-%d", ownedAccountSeq.Add(1))
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, name)
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, name, false,
	)

	return &wire.TxOut{Value: value, PkScript: addr.ScriptPubKey}
}
