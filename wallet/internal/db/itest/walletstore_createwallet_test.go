//go:build itest

package itest

import (
	"bytes"
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestCreateWallet verifies that CreateWallet correctly creates a wallet
// and returns its information.
func TestCreateWallet(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	params := CreateWalletParamsFixture("test-wallet")
	info, err := store.CreateWallet(t.Context(), params)
	require.NoError(t, err)
	require.NotNil(t, info)

	require.Equal(t, uint32(1), info.ID, "first wallet ID should be 1")
	require.Equal(t, params.Name, info.Name)
	require.Equal(t, params.IsImported, info.IsImported)
	require.Equal(t, params.ManagerVersion, info.ManagerVersion)
	require.Equal(t, params.IsWatchOnly, info.IsWatchOnly)

	require.Nil(t, info.SyncedTo)
	require.Nil(t, info.BirthdayBlock)
	require.True(t, info.Birthday.IsZero())
}

// TestCreateWalletWithBirthday checks that CreateWallet correctly sets the
// wallet's birthday timestamp.
func TestCreateWalletWithBirthday(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	params := CreateWalletParamsFixture("birthday-wallet")
	birthday := time.Now().UTC().Add(-30 * 24 * time.Hour)
	params.Birthday = birthday

	info, err := store.CreateWallet(t.Context(), params)
	require.NoError(t, err)
	require.NotNil(t, info)

	require.Equal(t, birthday.Unix(), info.Birthday.Unix())
	require.Nil(t, info.BirthdayBlock)
}

// TestCreateWalletDuplicateName verifies an occupied name retains the shared
// duplicate identity, SQL classification and constraint accounting.
func TestCreateWalletDuplicateName(t *testing.T) {
	t.Parallel()

	// Arrange: Occupy the name, then snapshot counters so a duplicate must
	// retain both its shared identity and normal constraint accounting.
	store := NewTestStore(t)
	params := CreateWalletParamsFixture("duplicate-wallet")
	_, err := store.CreateWallet(t.Context(), params)
	require.NoError(t, err)

	before := store.StatsSnapshot()

	// Act: Repeat the same creation request against the occupied name.
	duplicate, err := store.CreateWallet(t.Context(), params)

	// Assert: Domain matching must retain the SQL wrapper and the duplicate's
	// single constraint count; callers receive no newly created Wallet.
	require.ErrorIs(t, err, db.ErrWalletExists)
	requireConstraintSQLError(t, err)
	require.Nil(t, duplicate)

	after := store.StatsSnapshot()
	require.Equal(t, before.Errors.Constraint+1, after.Errors.Constraint)
}

// TestCreateWalletPreservesOtherUniqueErrors verifies uniqueness outside the
// wallet-name index remains a SQL constraint error rather than a duplicate.
func TestCreateWalletPreservesOtherUniqueErrors(t *testing.T) {
	t.Parallel()

	// Arrange: Add an independent unique index so a different wallet name can
	// fail at the same insert without colliding with the name admission rule.
	store := NewTestStore(t)
	params := CreateWalletParamsFixture("original-wallet")
	_, err := store.CreateWallet(t.Context(), params)
	require.NoError(t, err)
	_, err = store.DB().ExecContext(t.Context(),
		"CREATE UNIQUE INDEX uidx_test_wallets_version "+
			"ON wallets (manager_version)",
	)
	require.NoError(t, err)

	replacement := CreateWalletParamsFixture("different-wallet")

	// Act: Collide only with the injected non-name constraint.
	created, err := store.CreateWallet(t.Context(), replacement)

	// Assert: Keep the original SQL classification without reporting that the
	// distinct name was already occupied or returning a created wallet.
	requireConstraintSQLError(t, err)
	require.NotErrorIs(t, err, db.ErrWalletExists)
	require.Nil(t, created)
}

// TestCreateWalletVariants tests different wallet types.
func TestCreateWalletVariants(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		params func(string) db.CreateWalletParams
	}{
		{
			name:   "imported wallet",
			params: CreateImportedWalletParams,
		},
		{
			name:   "watch-only wallet",
			params: CreateWatchOnlyWalletParams,
		},
		{
			name:   "standard wallet",
			params: CreateWalletParamsFixture,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			params := tc.params(tc.name)
			store := NewTestStore(t)

			info, err := store.CreateWallet(t.Context(), params)
			require.NoError(t, err)
			require.NotNil(t, info)
			require.Equal(t, params.IsImported, info.IsImported)
			require.Equal(t, params.IsWatchOnly, info.IsWatchOnly)
		})
	}
}

// TestCreateWatchOnlyWalletSecrets verifies that watch-only wallet creation
// requires script-encryption material while rejecting private wallet secrets.
func TestCreateWatchOnlyWalletSecrets(t *testing.T) {
	t.Parallel()

	t.Run("create with no private secrets succeeds", func(t *testing.T) {
		t.Parallel()

		store := NewTestStore(t)

		params := CreateWatchOnlyWalletParams("watch-only-create-ok")
		info, err := store.CreateWallet(t.Context(), params)
		require.NoError(t, err)
		require.NotNil(t, info)
		require.True(t, info.IsWatchOnly)
	})

	t.Run(
		"create with missing passphrase params is rejected",
		func(t *testing.T) {
			t.Parallel()

			store := NewTestStore(t)

			params := CreateWatchOnlyWalletParams("watch-only-create-empty")
			params.MasterKeyPrivParams = []byte{}

			_, err := store.CreateWallet(t.Context(), params)
			require.ErrorIs(t, err, db.ErrMissingField)
			require.ErrorContains(
				t, err,
				"wallet \"watch-only-create-empty\" master private parameters",
			)
		})

	t.Run(
		"create with passphrase params and script key succeeds",
		func(t *testing.T) {
			t.Parallel()

			store := NewTestStore(t)

			params := CreateWatchOnlyWalletParams("watch-only-create-script")
			params.MasterKeyPrivParams = RandomBytes(16)
			params.EncryptedCryptoScriptKey = RandomBytes(32)

			info, err := store.CreateWallet(t.Context(), params)
			require.NoError(t, err)
			require.NotNil(t, info)
			require.True(t, info.IsWatchOnly)

			seed, err := store.GetEncryptedHDSeed(t.Context(), info.ID)
			require.Nil(t, seed)
			require.ErrorIs(t, err, db.ErrSecretNotFound)
		})

	t.Run("create with private secrets is rejected", func(t *testing.T) {
		t.Parallel()

		store := NewTestStore(t)

		params := CreateWatchOnlyWalletParams("watch-only-create-reject")
		params.EncryptedCryptoPrivKey = RandomBytes(32)

		_, err := store.CreateWallet(t.Context(), params)
		require.Error(t, err)
		require.ErrorIs(t, err, db.ErrWatchOnlyViolation)
	})
}

// TestCreateSpendableWalletRejectsIncompleteSecrets verifies that spendable
// wallet creation rejects missing private wallet secret material.
func TestCreateSpendableWalletRejectsIncompleteSecrets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		mutate      func(*db.CreateWalletParams)
		wantErr     error
		wantContain string
	}{
		{
			name: "missing encrypted private crypto key",
			mutate: func(params *db.CreateWalletParams) {
				params.EncryptedCryptoPrivKey = nil
			},
			wantErr:     db.ErrMissingField,
			wantContain: "private crypto key",
		},
		{
			name: "missing encrypted master HD private key",
			mutate: func(params *db.CreateWalletParams) {
				params.EncryptedMasterPrivKey = nil
			},
			wantErr:     db.ErrMissingField,
			wantContain: "master HD private key",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			store := NewTestStore(t)
			params := CreateWalletParamsFixture(test.name)
			test.mutate(&params)

			_, err := store.CreateWallet(t.Context(), params)

			require.ErrorIs(t, err, test.wantErr)
			require.ErrorContains(t, err, test.wantContain)
		})
	}
}

// TestCreateWalletWithInitialAccounts verifies that CreateWallet commits all
// four default derived accounts, their fingerprints, and their encrypted
// secrets atomically inside the wallet creation transaction.
func TestCreateWalletWithInitialAccounts(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare spendable wallet creation params carrying account-0
	// material for all four canonical default scopes.
	store := NewTestStore(t)
	deriveFn := SpendableDeriveFn()
	params := CreateWalletParamsFixture("genesis-default-accounts")

	for _, scope := range waddrmgr.DefaultKeyScopes {
		dbScope := db.KeyScope(scope)
		derived, err := deriveFn(t.Context(), dbScope, 0, false)
		require.NoError(t, err)

		params.InitialAccounts = append(
			params.InitialAccounts, db.InitialDerivedAccount{
				Scope:   dbScope,
				Derived: derived,
			},
		)
	}

	// Act: Create the wallet with its initial accounts in one transaction.
	info, err := store.CreateWallet(t.Context(), params)
	require.NoError(t, err)

	// Assert: All four default accounts exist with matching public keys,
	// fingerprints, and persisted encrypted account secrets.
	accounts, err := store.ListAccounts(t.Context(), db.ListAccountsQuery{
		WalletID:    info.ID,
		SkipBalance: true,
	})
	require.NoError(t, err)
	require.Len(t, accounts, len(waddrmgr.DefaultKeyScopes))

	for _, initAcct := range params.InitialAccounts {
		acctNum := uint32(waddrmgr.DefaultAccountNum)
		got, err := store.GetAccount(t.Context(), db.GetAccountQuery{
			WalletID:      info.ID,
			Scope:         initAcct.Scope,
			AccountNumber: &acctNum,
			SkipBalance:   true,
		})
		require.NoError(t, err)
		require.Equal(t, waddrmgr.DefaultAccountName, got.AccountName)
		require.Equal(t, initAcct.Derived.PublicKey, got.PublicKey)
		require.NotNil(t, got.MasterKeyFingerprint)
		require.Equal(
			t, initAcct.Derived.MasterKeyFingerprint,
			*got.MasterKeyFingerprint,
		)

		secret, err := store.GetAccountSecret(
			t.Context(), db.GetAccountSecretQuery{
				WalletID:      info.ID,
				Scope:         initAcct.Scope,
				AccountNumber: acctNum,
			},
		)
		require.NoError(t, err)
		require.Equal(
			t, initAcct.Derived.EncryptedPrivateKey,
			secret.EncryptedPrivateKey,
		)
	}
}

// TestCreateWalletWithInitialAccountsRollback verifies that a failure while
// inserting an initial derived account rolls back the entire wallet creation
// transaction so no partial wallet row survives.
func TestCreateWalletWithInitialAccountsRollback(t *testing.T) {
	t.Parallel()

	// Arrange: Provide one valid initial account followed by an invalid
	// entry with nil derived data so the second insert fails mid-tx.
	store := NewTestStore(t)
	deriveFn := SpendableDeriveFn()
	validDerived, err := deriveFn(t.Context(), db.KeyScopeBIP0084, 0, false)
	require.NoError(t, err)

	params := CreateWalletParamsFixture("genesis-rollback")
	params.InitialAccounts = []db.InitialDerivedAccount{
		{
			Scope:   db.KeyScopeBIP0084,
			Derived: validDerived,
		},
		{
			Scope:   db.KeyScopeBIP0086,
			Derived: nil,
		},
	}

	// Act: Attempt atomic wallet creation with the failing second account.
	info, err := store.CreateWallet(t.Context(), params)

	// Assert: Creation fails and no wallet row was committed.
	require.ErrorIs(t, err, db.ErrNilDerivedAccountData)
	require.Nil(t, info)

	_, getErr := store.GetWallet(t.Context(), params.Name)
	require.ErrorIs(t, getErr, db.ErrWalletNotFound)
}

// genesisImportKeys returns n distinct account XPubs for genesis imports.
func genesisImportKeys(t *testing.T, n int) [][]byte {
	t.Helper()

	master, err := hdkeychain.NewMaster(
		bytes.Repeat([]byte{0xDD}, 32), &chaincfg.SimNetParams,
	)
	require.NoError(t, err)
	root, err := master.Neuter()
	require.NoError(t, err)

	keys := make([][]byte, 0, n)
	for i := range n {
		child, err := root.Derive(uint32(i))
		require.NoError(t, err)

		keys = append(keys, []byte(child.String()))
	}

	return keys
}

// TestCreateWalletWithInitialImportedAccounts verifies that a watch-only
// genesis commits every prepared import with its number, schema and policy,
// leaves the scope cursors alone, and that a reopened Store reads them back.
func TestCreateWalletWithInitialImportedAccounts(t *testing.T) {
	t.Parallel()

	// Arrange: Mix numberless, numbered, overridden and custom-scope imports
	// with both NoChainSync values.
	store, reopen := newReopenableTestStore(t, mockDeriveFunc())
	keys := genesisImportKeys(t, 4)
	number := uint32(3)
	fingerprint := uint32(0)
	witness := db.ScopeAddrMap[db.KeyScopeBIP0084]
	mixed := db.ScopeAddrMap[db.KeyScopeBIP0049Plus]
	custom := db.KeyScope{Purpose: 1017, Coin: 0}

	params := CreateWatchOnlyWalletParams("shell-genesis")
	params.InitialImportedAccounts = []db.CreateImportedAccountParams{
		{
			Name:      "inferred",
			Scope:     db.KeyScopeBIP0084,
			PublicKey: keys[0],
		},
		{
			Name:              "numbered",
			Scope:             db.KeyScopeBIP0084,
			AccountNumber:     &number,
			MasterFingerprint: &fingerprint,
			PublicKey:         keys[1],
			NoChainSync:       true,
		},
		{
			Name:       "override",
			Scope:      db.KeyScopeBIP0084,
			PublicKey:  keys[2],
			AddrSchema: &mixed,
		},
		{
			Name:        "custom",
			Scope:       custom,
			PublicKey:   keys[3],
			AddrSchema:  &witness,
			NoChainSync: true,
		},
	}

	// Act: Create the wallet, then read it back through a fresh Store.
	info, err := store.CreateWallet(t.Context(), params)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	store = reopen()
	accounts, err := store.ListAccounts(
		t.Context(), db.ListAccountsQuery{WalletID: info.ID},
	)
	require.NoError(t, err)

	// Assert: Every import persisted exactly as requested.
	require.Len(t, accounts, len(params.InitialImportedAccounts))

	byName := make(map[string]db.AccountInfo, len(accounts))
	for _, acct := range accounts {
		byName[acct.AccountName] = acct
	}

	for i, want := range params.InitialImportedAccounts {
		got, ok := byName[want.Name]
		require.True(t, ok, want.Name)
		require.True(t, got.IsImported, want.Name)
		require.Equal(t, want.Scope, got.KeyScope, want.Name)
		require.Equal(t, keys[i], got.PublicKey, want.Name)
		require.Equal(t, want.AccountNumber, got.AccountNumber, want.Name)
		require.Equal(t, want.MasterFingerprint,
			got.MasterKeyFingerprint, want.Name)
		require.Equal(t, want.NoChainSync, got.NoChainSync, want.Name)
	}

	require.Equal(t, witness, byName["inferred"].AddrSchema)
	require.Equal(t, mixed, byName["override"].AddrSchema)
	require.Equal(t, witness, byName["custom"].AddrSchema)

	// Imports never advance a scope's derived account cursor.
	var bip84Next, customNext int64

	err = store.DB().QueryRowContext(t.Context(), `
		SELECT (SELECT next_account_number FROM key_scopes
		        WHERE purpose = 84 AND coin_type = 0),
		       (SELECT next_account_number FROM key_scopes
		        WHERE purpose = 1017 AND coin_type = 0)
	`).Scan(&bip84Next, &customNext)
	require.NoError(t, err)
	require.Zero(t, bip84Next)
	require.Zero(t, customNext)
}

// TestCreateWalletWithInitialImportedAccountsRollback verifies that an import
// refused after the wallet and an earlier import were inserted rolls back the
// whole genesis.
func TestCreateWalletWithInitialImportedAccountsRollback(t *testing.T) {
	t.Parallel()

	// Arrange: Reuse the first import's key, so the second insert fails
	// inside the genesis transaction after the first one was inserted.
	store := NewTestStore(t)
	keys := genesisImportKeys(t, 1)
	params := CreateWatchOnlyWalletParams("shell-genesis-rollback")
	params.InitialImportedAccounts = []db.CreateImportedAccountParams{
		{
			Name:      "owner",
			Scope:     db.KeyScopeBIP0084,
			PublicKey: keys[0],
		},
		{
			Name:      "candidate",
			Scope:     db.KeyScopeBIP0084,
			PublicKey: keys[0],
		},
	}

	// Act: Attempt the genesis.
	info, err := store.CreateWallet(t.Context(), params)

	// Assert: Creation fails with the refusal's identity and leaves no row
	// in any table genesis writes.
	require.ErrorIs(t, err, db.ErrAccountIdentityCollision)
	require.ErrorContains(t, err, `"candidate"`)
	require.Nil(t, info)

	_, err = store.GetWallet(t.Context(), params.Name)
	require.ErrorIs(t, err, db.ErrWalletNotFound)

	assertNoWalletGenesis(t, store.DB())
}

// assertNoWalletGenesis checks every SQL table the genesis transaction writes.
func assertNoWalletGenesis(t *testing.T, conn *sql.DB) {
	t.Helper()

	var counts [6]int64

	err := conn.QueryRowContext(t.Context(), `
		SELECT (SELECT count(*) FROM wallets),
		       (SELECT count(*) FROM wallet_secrets),
		       (SELECT count(*) FROM wallet_sync_states),
		       (SELECT count(*) FROM key_scopes),
		       (SELECT count(*) FROM accounts),
		       (SELECT count(*) FROM account_secrets)
	`).Scan(
		&counts[0], &counts[1], &counts[2], &counts[3], &counts[4],
		&counts[5],
	)
	require.NoError(t, err)
	require.Equal(t, [6]int64{}, counts)
}

// walletCreateClaimContext cancels the caller when the genesis claim samples
// its error. With afterSample set, the claim sees the caller still live.
//
//nolint:containedctx // Wrap the caller to control its Err observation.
type walletCreateClaimContext struct {
	context.Context

	cancel      context.CancelFunc
	afterSample bool
	once        sync.Once
}

// Err measures the caller status on the chosen side of cancellation.
func (c *walletCreateClaimContext) Err() error {
	if c.afterSample {
		err := c.Context.Err()
		c.once.Do(c.cancel)

		return err
	}

	c.once.Do(c.cancel)

	return c.Context.Err()
}

// TestCreateWalletCancelBeforeClaim verifies that a caller canceled at the
// claim leaves no genesis rows after reopening the Store.
func TestCreateWalletCancelBeforeClaim(t *testing.T) {
	t.Parallel()

	// Arrange: Give a shell wallet one initial import. Cancel the caller
	// before the claim samples it.
	store, reopen := newReopenableTestStore(t, mockDeriveFunc())

	caller, cancel := context.WithCancel(t.Context())
	defer cancel()

	admission, release := db.NewWalletCreateAdmission(
		&walletCreateClaimContext{Context: caller, cancel: cancel},
		t.Context(),
	)
	defer release()

	params := CreateWatchOnlyWalletParams("cancel-genesis")
	params.Admission = admission
	params.InitialImportedAccounts = []db.CreateImportedAccountParams{{
		Name:        "initial",
		Scope:       db.KeyScopeBIP0084,
		PublicKey:   genesisImportKeys(t, 1)[0],
		NoChainSync: true,
	}}

	// Act: Run the real write, then reopen the Store.
	info, err := store.CreateWallet(admission.Context(), params)

	require.ErrorIs(t, caller.Err(), context.Canceled)
	require.NoError(t, store.Close())

	store = reopen()

	// Assert: The caller won, so no genesis table has a row.
	require.Nil(t, info)
	require.ErrorIs(t, err, context.Canceled)
	assertNoWalletGenesis(t, store.DB())
}

// TestCreateWalletCancelAfterClaim verifies that a caller canceled after the
// claim still gets the committed wallet and its initial import.
func TestCreateWalletCancelAfterClaim(t *testing.T) {
	t.Parallel()

	// Arrange: Give a shell wallet one initial import. Cancel the caller
	// just after the claim samples it.
	store, reopen := newReopenableTestStore(t, mockDeriveFunc())

	caller, cancel := context.WithCancel(t.Context())
	defer cancel()

	admission, release := db.NewWalletCreateAdmission(
		&walletCreateClaimContext{
			Context: caller, cancel: cancel, afterSample: true,
		},
		t.Context(),
	)
	defer release()

	params := CreateWatchOnlyWalletParams("cancel-genesis")
	params.Admission = admission
	params.InitialImportedAccounts = []db.CreateImportedAccountParams{{
		Name:        "initial",
		Scope:       db.KeyScopeBIP0084,
		PublicKey:   genesisImportKeys(t, 1)[0],
		NoChainSync: true,
	}}

	// Act: Run the real write, then reopen the Store.
	info, err := store.CreateWallet(admission.Context(), params)

	require.ErrorIs(t, caller.Err(), context.Canceled)
	require.NoError(t, store.Close())

	store = reopen()

	// Assert: The claim won, so the wallet and its import committed.
	require.NoError(t, err)

	reopened, err := store.GetWallet(t.Context(), params.Name)
	require.NoError(t, err)
	require.Equal(t, info.ID, reopened.ID)

	accounts, err := store.ListAccounts(t.Context(),
		db.ListAccountsQuery{WalletID: reopened.ID})
	require.NoError(t, err)
	require.Len(t, accounts, 1)
}
