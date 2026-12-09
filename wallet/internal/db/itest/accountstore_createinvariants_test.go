//go:build itest

package itest

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestCreateAccounts verifies that Create**Account correctly creates accounts
// across all standard key scopes between multiple wallets.
func TestCreateAccounts(t *testing.T) {
	t.Parallel()
	store := NewTestStore(t)

	// Create 3 wallets to ensure wallet_id scoping works.
	for i := range 3 {
		walletID := newWallet(t, store, "wallet-"+strconv.Itoa(i))

		for _, tc := range DerivedAccountCases {
			params := tc.DerivedParams(walletID)
			info, err := store.CreateDerivedAccount(
				t.Context(), params, SpendableDeriveFn(),
			)
			require.NoError(t, err)
			require.NotNil(t, info)
			requireAccountMatches(t, info, tc)
		}

		for _, tc := range ImportedAccountCases {
			params := tc.ImportedParams(walletID)
			props, err := store.CreateImportedAccount(t.Context(), params)
			require.NoError(t, err)
			require.NotNil(t, props)
			requireAccountPropertiesMatches(t, props, tc)
			require.NotEmpty(t, props.PublicKey)
		}
	}
}

// TestAccountCreatedAtTimestamp verifies that accounts have their CreatedAt
// field properly set and that it reflects the order of account creation.
func TestAccountCreatedAtTimestamp(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	walletID := newWallet(t, store, "wallet-created-at")

	scope := db.KeyScopeBIP0084

	type createdAccount struct {
		info        db.AccountInfo
		createdNear time.Time
	}

	accounts := make([]createdAccount, 0, 3)
	for i := range 3 {
		createdNear := time.Now()
		params := db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     fmt.Sprintf("account-%d", i),
		}
		info, err := store.CreateDerivedAccount(
			t.Context(), params, SpendableDeriveFn(),
		)
		require.NoError(t, err)

		accounts = append(
			accounts, createdAccount{
				info:        *info,
				createdNear: createdNear,
			},
		)
	}

	// Verify all accounts have CreatedAt populated.
	for i, acc := range accounts {
		require.False(t, acc.info.CreatedAt.IsZero(),
			"account %d should have CreatedAt set", i)
		require.WithinDuration(t, acc.createdNear, acc.info.CreatedAt,
			5*time.Second, "account %d CreatedAt should track creation", i)
	}

	require.False(
		t, accounts[0].info.CreatedAt.After(accounts[1].info.CreatedAt),
		"account 0 should not have CreatedAt after account 1")
	require.False(
		t, accounts[1].info.CreatedAt.After(accounts[2].info.CreatedAt),
		"account 1 should not have CreatedAt after account 2")
}

// TestAccountWalletIDImmutable verifies that raw account reparenting updates
// cannot change wallet ownership after insert.
func TestAccountWalletIDImmutable(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()

	sourceWalletID := newWallet(t, store, "account-wallet-immutable-source")
	targetWalletID := newWallet(t, store, "account-wallet-immutable-target")

	CreateImportedAccount(
		t, store, sourceWalletID, db.KeyScopeBIP0084, "source-imported",
		false,
	)
	createDerivedAccount(
		t, store, targetWalletID, db.KeyScopeBIP0084, "target-derived",
	)

	sourceScopeID := GetKeyScopeID(
		t, queries, sourceWalletID, db.KeyScopeBIP0084,
	)
	targetScopeID := GetKeyScopeID(
		t, queries, targetWalletID, db.KeyScopeBIP0084,
	)
	sourceAccountID := GetAccountID(
		t, queries, sourceScopeID, "source-imported",
	)

	err := reparentAccountRaw(
		t, store.DB(), sourceAccountID, targetWalletID, targetScopeID,
	)
	require.Error(t, err)
	requireDriverConstraintError(t, err)

	accountInfo, err := store.GetAccount(
		t.Context(), getAccountQueryByName(
			sourceWalletID, db.KeyScopeBIP0084, "source-imported",
		),
	)
	require.NoError(t, err)
	require.NotNil(t, accountInfo)
	require.Equal(t, "source-imported", accountInfo.AccountName)
	require.Equal(
		t, sourceAccountID,
		GetAccountID(t, queries, sourceScopeID, "source-imported"),
	)
}

// TestAccountIDImmutable verifies that raw account primary-key updates cannot
// change account identity after insert.
func TestAccountIDImmutable(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	walletID := newWallet(t, store, "account-id-immutable")

	accountName := "immutable-id-account"
	CreateImportedAccount(
		t, store, walletID, db.KeyScopeBIP0084, accountName, false,
	)

	scopeID := GetKeyScopeID(t, queries, walletID, db.KeyScopeBIP0084)
	accountID := GetAccountID(t, queries, scopeID, accountName)

	err := updateAccountIDRaw(t, store.DB(), accountID, accountID+1000)
	require.Error(t, err)
	requireDriverConstraintError(t, err)

	accountInfo, err := store.GetAccount(
		t.Context(), getAccountQueryByName(
			walletID, db.KeyScopeBIP0084, accountName,
		),
	)
	require.NoError(t, err)
	require.NotNil(t, accountInfo.AccountID)
	require.Equal(t, uint32(accountID), *accountInfo.AccountID)
}

// TestDerivedAccountNumberImmutable verifies that account numbers are
// insert-only because they are structural account identity.
func TestDerivedAccountNumberImmutable(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	walletID := newWallet(t, store, "derived-account-row-immutable")

	accountName := "derived-identity-account"
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, accountName)

	scopeID := GetKeyScopeID(t, queries, walletID, db.KeyScopeBIP0084)
	accountID := GetAccountID(t, queries, scopeID, accountName)

	err := updateDerivedAccountNumberRaw(t, store.DB(), accountID, 99)
	require.Error(t, err)
	requireDriverConstraintError(t, err)
}

// TestAccountNoChainSyncConstraints verifies direct SQL receives the false
// default but cannot store NULL or update an existing policy.
func TestAccountNoChainSyncConstraints(t *testing.T) {
	t.Parallel()

	// Arrange: create one true-valued account for the immutable update.
	// Store creation always includes a typed bool and exposes no policy
	// mutation, so backend fixture helpers use raw SQL to reach the schema
	// default, NULL rejection, and update trigger that the API cannot exercise.
	store, reopen := newReopenableTestStore(t, mockDeriveFunc())
	walletID := newWallet(t, store, "account-no-chain-sync-constraints")
	scope := db.KeyScopeBIP0084
	_, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID:    walletID,
			Scope:       scope,
			Name:        "immutable-policy",
			NoChainSync: true,
		}, SpendableDeriveFn(),
	)
	require.NoError(t, err)
	scopeID := GetKeyScopeID(t, store.Queries(), walletID, scope)
	accountID := GetAccountID(
		t, store.Queries(), scopeID, "immutable-policy",
	)

	// Act: use matching backend fixtures to omit the column, insert NULL, and
	// update the persisted true value without leaking SQL dialect details here.
	defaultErr := createImportedAccountRaw(
		t, store.DB(), walletID, scopeID, "defaulted",
	)
	nullErr := createImportedAccountWithNullNoChainSyncRaw(
		t, store.DB(), walletID, scopeID, "null-insert",
	)
	updateErr := updateAccountNoChainSyncRaw(
		t, store.DB(), accountID, false,
	)

	// Raw inserts bypass the Store cache; reopen to load them.
	store = reopen()

	defaulted, defaultReadErr := store.GetAccount(
		t.Context(), getAccountQueryByName(walletID, scope, "defaulted"),
	)
	immutable, immutableReadErr := store.GetAccount(
		t.Context(), getAccountQueryByName(
			walletID, scope, "immutable-policy",
		),
	)

	// Assert: successful omission resolves false, while each rejection carries
	// the exact native code for its intended rule and leaves true unchanged.
	require.NoError(t, defaultErr)
	require.NoError(t, defaultReadErr)
	require.False(t, defaulted.NoChainSync)
	requireDriverConstraintError(t, nullErr, driverConstraintNotNull)
	requireDriverConstraintError(t, updateErr, driverConstraintImmutable)
	require.NoError(t, immutableReadErr)
	require.True(t, immutable.NoChainSync)
}

// TestCreateDerivedAccountIgnoresImportedAccounts verifies that imported
// accounts do not consume the persisted next derived-account number.
func TestCreateDerivedAccountIgnoresImportedAccounts(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "mixed-account-number-wallet")

	first, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    db.KeyScopeBIP0084,
			Name:     "derived-0",
		},
		SpendableDeriveFn(),
	)
	require.NoError(t, err)
	require.Equal(t, uint32(0), accountNumberNotNil(t, first.AccountNumber))

	props, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			WalletID:            walletID,
			Scope:               db.KeyScopeBIP0084,
			Name:                "imported-account",
			PublicKey:           RandomBytes(32),
			EncryptedPrivateKey: RandomBytes(32),
		},
	)
	require.NoError(t, err)
	require.Nil(t, props.AccountNumber)

	second, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    db.KeyScopeBIP0084,
			Name:     "derived-1",
		},
		SpendableDeriveFn(),
	)
	require.NoError(t, err)
	require.Equal(t, uint32(1), accountNumberNotNil(t, second.AccountNumber))
}

// TestWatchOnlyHierarchyAccountRules is the canonical wallet-to-account
// watch-only matrix for derived and imported accounts.
func TestWatchOnlyHierarchyAccountRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		walletParams    func(string) db.CreateWalletParams
		wantWatchOnly   bool
		wantErr         error
		createAccountFn func(*testing.T, db.AccountStore, uint32) (bool, error)
	}{
		{
			name:          "standard wallet derived account is spendable",
			walletParams:  CreateWalletParamsFixture,
			wantWatchOnly: false,
			createAccountFn: func(t *testing.T, store db.AccountStore,
				walletID uint32) (bool, error) {

				t.Helper()
				info, err := store.CreateDerivedAccount(
					t.Context(), db.CreateDerivedAccountParams{
						WalletID: walletID,
						Scope:    db.KeyScopeBIP0084,
						Name:     "drv-std",
					},
					SpendableDeriveFn(),
				)
				if err != nil {
					return false, err
				}

				return info.IsWatchOnly, nil
			},
		},
		{
			name:          "watch-only wallet derived account is watch-only",
			walletParams:  CreateWatchOnlyWalletParams,
			wantWatchOnly: true,
			createAccountFn: func(t *testing.T, store db.AccountStore,
				walletID uint32) (bool, error) {

				t.Helper()
				info, err := store.CreateDerivedAccount(
					t.Context(), db.CreateDerivedAccountParams{
						WalletID: walletID,
						Scope:    db.KeyScopeBIP0084,
						Name:     "drv-wo",
					},
					SpendableDeriveFn(),
				)
				if err != nil {
					return false, err
				}

				return info.IsWatchOnly, nil
			},
		},
		{
			name: "standard wallet imported account with " +
				"private key remains external",
			walletParams:  CreateWalletParamsFixture,
			wantWatchOnly: true,
			createAccountFn: func(t *testing.T, store db.AccountStore,
				walletID uint32) (bool, error) {

				t.Helper()
				props, err := store.CreateImportedAccount(
					t.Context(), db.CreateImportedAccountParams{
						WalletID:            walletID,
						Name:                "imported-xpub",
						Scope:               db.KeyScopeBIP0084,
						PublicKey:           RandomBytes(32),
						EncryptedPrivateKey: RandomBytes(32),
					},
				)
				if err != nil {
					return false, err
				}

				return props.IsWatchOnly, nil
			},
		},
		{
			name: "standard wallet imported account without " +
				"private key is watch-only",
			walletParams:  CreateWalletParamsFixture,
			wantWatchOnly: true,
			createAccountFn: func(t *testing.T, store db.AccountStore,
				walletID uint32) (bool, error) {

				t.Helper()
				props, err := store.CreateImportedAccount(
					t.Context(), db.CreateImportedAccountParams{
						WalletID:  walletID,
						Name:      "imported-xpub",
						Scope:     db.KeyScopeBIP0084,
						PublicKey: RandomBytes(32),
					},
				)
				if err != nil {
					return false, err
				}

				return props.IsWatchOnly, nil
			},
		},
		{
			name: "watch-only wallet imported account without " +
				"private key is watch-only",
			walletParams:  CreateWatchOnlyWalletParams,
			wantWatchOnly: true,
			createAccountFn: func(t *testing.T, store db.AccountStore,
				walletID uint32) (bool, error) {

				t.Helper()
				props, err := store.CreateImportedAccount(
					t.Context(), db.CreateImportedAccountParams{
						WalletID:  walletID,
						Name:      "imported-xpub",
						Scope:     db.KeyScopeBIP0084,
						PublicKey: RandomBytes(32),
					},
				)
				if err != nil {
					return false, err
				}

				return props.IsWatchOnly, nil
			},
		},
		{
			name: "watch-only wallet imported account with " +
				"private key is rejected",
			walletParams: CreateWatchOnlyWalletParams,
			wantErr:      db.ErrWatchOnlyViolation,
			createAccountFn: func(t *testing.T, store db.AccountStore,
				walletID uint32) (bool, error) {

				t.Helper()
				props, err := store.CreateImportedAccount(
					t.Context(), db.CreateImportedAccountParams{
						WalletID:            walletID,
						Name:                "hardware",
						Scope:               db.KeyScopeBIP0084,
						PublicKey:           RandomBytes(32),
						EncryptedPrivateKey: RandomBytes(32),
					},
				)
				if err != nil {
					return false, err
				}

				return props.IsWatchOnly, nil
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange the persisted wallet mode selected by this case.
			store := NewTestStore(t)

			walletInfo, err := store.CreateWallet(
				t.Context(), tc.walletParams("watch-only-account-matrix"),
			)
			require.NoError(t, err)

			// Act through the account creation API for the chosen provenance.
			isWatchOnly, err := tc.createAccountFn(t, store, walletInfo.ID)

			// Assert custody separately from admission: signing wallets admit
			// external keys, while watch-only wallets still refuse secrets.
			require.ErrorIs(t, err, tc.wantErr)

			if tc.wantErr != nil {
				return
			}

			require.Equal(t, tc.wantWatchOnly, isWatchOnly)
		})
	}
}

// TestReservedImportedAliasNameRejected verifies that the wallet-level raw
// import alias name (db.DefaultImportedAccountName) is reserved: neither a
// caller-initiated derived account nor a caller-initiated imported (xpub)
// account may occupy that slot. Both public account-creation APIs must reject
// it with db.ErrReservedAccountName.
func TestReservedImportedAliasNameRejected(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-reserved-alias-name")
	scope := db.KeyScopeBIP0084

	// A derived account cannot claim the reserved alias name.
	_, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     db.DefaultImportedAccountName,
		},
		SpendableDeriveFn(),
	)
	require.ErrorIs(t, err, db.ErrReservedAccountName)

	// An imported (xpub) account cannot claim the reserved alias name
	// either, even with otherwise-valid spendable key material.
	_, err = store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			WalletID:            walletID,
			Scope:               scope,
			Name:                db.DefaultImportedAccountName,
			PublicKey:           RandomBytes(32),
			EncryptedPrivateKey: RandomBytes(32),
		},
	)
	require.ErrorIs(t, err, db.ErrReservedAccountName)

	// The reserved name remains available for the raw-import address alias.
	info, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:            walletID,
			AddressType:         db.WitnessPubKey,
			PubKey:              RandomBytes(33),
			ScriptPubKey:        RandomBytes(32),
			EncryptedPrivateKey: RandomBytes(32),
		},
	)
	require.NoError(t, err)
	require.Empty(t, info.AccountName)
}

// TestPathBoundAccountShape admits imported numbered accounts while retaining
// the schema's requirement that wallet-derived accounts have a real number.
func TestPathBoundAccountShape(t *testing.T) {
	t.Parallel()

	// Arrange: one watch-only scope supports both the invalid row and
	// the valid numbered import used as its control.
	store := NewTestStore(t)
	walletID := newWatchOnlyWallet(t, store, "account-shape")
	CreateImportedAccount(t, store, walletID, db.KeyScopeBIP0084,
		"numberless", true)

	// Act: insert a derived row without a number directly. Store creation
	// always allocates one, so only raw SQL can reach this schema CHECK.
	_, rootErr := store.DB().ExecContext(t.Context(), `
		INSERT INTO accounts (wallet_id, scope_id, account_name, is_derived)
		SELECT wallet_id, id, 'missing-number', TRUE FROM key_scopes
	`)
	// The Store supports the valid numbered shape, so use its import method
	// rather than bypassing account creation for this acceptance control.
	number := uint32(7)
	_, suppliedErr := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			WalletID:      walletID,
			Scope:         db.KeyScopeBIP0084,
			Name:          "supplied-number",
			AccountNumber: &number,
			PublicKey:     RandomBytes(33),
		},
	)

	// Assert: imported account numbers preserve the wallet-derived constraint.
	requireDriverConstraintError(t, rootErr)
	require.NoError(t, suppliedErr)
}
