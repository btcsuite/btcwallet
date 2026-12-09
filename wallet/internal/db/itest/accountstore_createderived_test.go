//go:build itest

package itest

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestCreateDerivedAccountRejectsWalletScopeMismatch verifies that the
// composite wallet/scope invariant is enforced by the database on direct
// derived-account inserts.
func TestCreateDerivedAccountRejectsWalletScopeMismatch(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	firstWalletID := newWallet(
		t, store, "wallet-raw-derived-account-mismatch-a",
	)
	secondWalletID := newWallet(
		t, store, "wallet-raw-derived-account-mismatch-b",
	)
	createDerivedAccount(
		t, store, firstWalletID, db.KeyScopeBIP0084, "seed-derived-scope",
	)

	firstScopeID := GetKeyScopeID(t, queries, firstWalletID, db.KeyScopeBIP0084)

	err := createDerivedAccountRaw(
		t, store.DB(), secondWalletID, firstScopeID, 0, "raw-derived-mismatch",
	)
	require.Error(t, err)
	require.ErrorContains(t, err, "constraint")
}

// TestWatchOnlyAccountSecretTriggers verifies that account_secrets rejects
// watch-only parent accounts while still allowing inserts and updates for
// non-watch-only parents.
func TestWatchOnlyAccountSecretTriggers(t *testing.T) {
	t.Parallel()

	t.Run("watch-only insert is rejected", func(t *testing.T) {
		t.Parallel()

		store := NewTestStore(t)
		queries := store.Queries()

		walletInfo, err := store.CreateWallet(
			t.Context(),
			CreateWatchOnlyWalletParams("watch-only-account-insert"),
		)
		require.NoError(t, err)

		props, err := store.CreateImportedAccount(
			t.Context(), db.CreateImportedAccountParams{
				WalletID:  walletInfo.ID,
				Name:      "watch-only-imported",
				Scope:     db.KeyScopeBIP0084,
				PublicKey: RandomBytes(32),
			},
		)
		require.NoError(t, err)
		require.True(t, props.IsWatchOnly)

		scopeID := GetKeyScopeID(t, queries, walletInfo.ID, db.KeyScopeBIP0084)
		accountID := GetAccountID(t, queries, scopeID, "watch-only-imported")

		err = insertAccountSecretRaw(
			t, store.DB(), accountID, RandomBytes(32),
		)
		require.Error(t, err)
		requireDriverConstraintError(t, err)
	})

	t.Run(
		"watch-only empty-but-non-nil insert is rejected",
		func(t *testing.T) {
			t.Parallel()

			store := NewTestStore(t)
			queries := store.Queries()

			walletInfo, err := store.CreateWallet(
				t.Context(),
				CreateWatchOnlyWalletParams("watch-only-account-empty"),
			)
			require.NoError(t, err)

			props, err := store.CreateImportedAccount(
				t.Context(), db.CreateImportedAccountParams{
					WalletID:  walletInfo.ID,
					Name:      "watch-only-empty",
					Scope:     db.KeyScopeBIP0084,
					PublicKey: RandomBytes(32),
				},
			)
			require.NoError(t, err)
			require.True(t, props.IsWatchOnly)

			scopeID := GetKeyScopeID(
				t, queries, walletInfo.ID, db.KeyScopeBIP0084,
			)
			accountID := GetAccountID(
				t, queries, scopeID, "watch-only-empty",
			)

			err = insertAccountSecretRaw(t, store.DB(), accountID, []byte{})
			require.Error(t, err)
			requireDriverConstraintError(t, err)
		},
	)

	t.Run("non-watch-only update succeeds", func(t *testing.T) {
		t.Parallel()

		store := NewTestStore(t)
		queries := store.Queries()
		walletID := newWallet(t, store, "spendable-account-secret")

		// Arrange an optional Store-level account secret in a signing wallet.
		// The secret trigger permits this storage; numberless imported accounts
		// still lack the wallet-root path required by the public signer.
		props, err := store.CreateImportedAccount(
			t.Context(), db.CreateImportedAccountParams{
				WalletID:            walletID,
				Name:                "spendable-imported",
				Scope:               db.KeyScopeBIP0084,
				PublicKey:           RandomBytes(32),
				EncryptedPrivateKey: RandomBytes(32),
			},
		)
		require.NoError(t, err)
		require.True(t, props.IsWatchOnly)

		scopeID := GetKeyScopeID(t, queries, walletID, db.KeyScopeBIP0084)
		accountID := GetAccountID(t, queries, scopeID, "spendable-imported")

		// Act by updating the already stored secret through the SQL trigger.
		err = updateAccountSecretRaw(
			t, store.DB(), accountID, RandomBytes(32),
		)

		// Assert the signing-wallet trigger still permits updating a secret.
		require.NoError(t, err)
	})
}

// TestCreateDerivedAccountErrors verifies that CreateDerivedAccount returns
// appropriate errors for invalid inputs.
func TestCreateDerivedAccountErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		params  db.CreateDerivedAccountParams
		wantErr error
	}{
		{
			name: "missing name",
			params: db.CreateDerivedAccountParams{
				Scope: db.KeyScopeBIP0084,
				Name:  "",
			},
			wantErr: db.ErrMissingAccountName,
		},
		{
			name: "unknown scope",
			params: db.CreateDerivedAccountParams{
				Scope: db.KeyScope{Purpose: 999, Coin: 999},
				Name:  "unknown-scope-account",
			},
			wantErr: db.ErrUnknownKeyScope,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := NewTestStore(t)
			walletID := newWallet(t, store, tc.name+"-wallet")
			tc.params.WalletID = walletID

			info, err := store.CreateDerivedAccount(
				t.Context(), tc.params, SpendableDeriveFn(),
			)
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, info)
		})
	}
}

// TestCreateDerivedAccountPersistsNoChainSync verifies both policy values pass
// through the real SQL derived-account create and read paths unchanged.
func TestCreateDerivedAccountPersistsNoChainSync(t *testing.T) {
	t.Parallel()

	// Arrange: create one isolated wallet and two valid derived-account
	// requests that differ only in the policy value being persisted.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "derived-no-chain-sync")
	falseParams := db.CreateDerivedAccountParams{
		WalletID:    walletID,
		Scope:       db.KeyScopeBIP0084,
		Name:        "derived-policy-false",
		NoChainSync: false,
	}
	trueParams := falseParams
	trueParams.Name = "derived-policy-true"
	trueParams.NoChainSync = true

	// Act: create both accounts and independently reload each row through the
	// normal Store read path.
	createdFalse, createFalseErr := store.CreateDerivedAccount(
		t.Context(), falseParams, SpendableDeriveFn(),
	)
	createdTrue, createTrueErr := store.CreateDerivedAccount(
		t.Context(), trueParams, SpendableDeriveFn(),
	)
	loadedFalse, loadFalseErr := store.GetAccount(
		t.Context(), getAccountQueryByName(
			walletID, falseParams.Scope, falseParams.Name,
		),
	)
	loadedTrue, loadTrueErr := store.GetAccount(
		t.Context(), getAccountQueryByName(
			walletID, trueParams.Scope, trueParams.Name,
		),
	)

	// Assert: both creation results and both fresh reads retain their exact
	// values, covering the default and non-default policies equally.
	require.NoError(t, createFalseErr)
	require.NoError(t, createTrueErr)
	require.NoError(t, loadFalseErr)
	require.NoError(t, loadTrueErr)
	require.False(t, createdFalse.NoChainSync)
	require.True(t, createdTrue.NoChainSync)
	require.False(t, loadedFalse.NoChainSync)
	require.True(t, loadedTrue.NoChainSync)
}

// TestCreateDerivedAccountMissingWallet verifies that CreateDerivedAccount
// returns ErrWalletNotFound when the wallet does not exist.
func TestCreateDerivedAccountMissingWallet(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	params := db.CreateDerivedAccountParams{
		WalletID: 99999,
		Scope:    db.KeyScopeBIP0084,
		Name:     "missing-wallet-account",
	}

	info, err := store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)
	require.ErrorIs(t, err, db.ErrWalletNotFound)
	require.Nil(t, info)
}

// TestCreateDerivedAccountDuplicateName verifies that creating a derived
// account with a duplicate name in the same scope fails.
func TestCreateDerivedAccountDuplicateName(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	walletID := newWallet(t, store, "duplicate-name-wallet")

	params := db.CreateDerivedAccountParams{
		WalletID: walletID,
		Scope:    db.KeyScopeBIP0084,
		Name:     "duplicate-account",
	}

	_, err := store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)
	require.NoError(t, err)

	// Attempt to create second account with same name in same scope.
	_, err = store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)

	require.ErrorIs(t, err, db.ErrAccountNameConflict)
	requireConstraintSQLError(t, err)
}

// TestCreateDerivedAccountSameNameDifferentScopes verifies that accounts with
// the same name can exist in different scopes.
func TestCreateDerivedAccountSameNameDifferentScopes(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	walletID := newWallet(t, store, "multi-scope-wallet")

	accountName := "shared-name"
	scopes := []db.KeyScope{
		db.KeyScopeBIP0084,
		db.KeyScopeBIP0086,
		db.KeyScopeBIP0044,
		db.KeyScopeBIP0049Plus,
	}

	for _, scope := range scopes {
		params := db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     accountName,
		}

		info, err := store.CreateDerivedAccount(
			t.Context(), params, SpendableDeriveFn(),
		)
		require.NoError(t, err)
		require.Equal(t, accountName, info.AccountName)
		require.Equal(t, scope, info.KeyScope)
	}
}

// TestCreateDerivedAccountSequentialNumbers verifies that derived accounts
// within the same scope receive sequential account numbers starting from 0.
func TestCreateDerivedAccountSequentialNumbers(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	walletID := newWallet(t, store, "sequential-wallet")

	scope := db.KeyScopeBIP0084

	const numAccounts = 5

	for i := range numAccounts {
		params := db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     "account-" + strconv.Itoa(i),
		}

		info, err := store.CreateDerivedAccount(
			t.Context(), params, SpendableDeriveFn(),
		)
		require.NoError(t, err)
		require.Equal(t, uint32(i), accountNumberNotNil(t, info.AccountNumber),
			"account %d should have number %d", i, i)
	}
}

// TestCreateDerivedAccountMaxAccountNumber verifies that CreateDerivedAccount
// allocates the last valid account number and then reports overflow on the
// next allocation.
func TestCreateDerivedAccountMaxAccountNumber(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	walletID := newWallet(t, store, "max-account-wallet")

	// Arrange: create a derived account and seed the scope near the limit.
	createDerivedAccount(
		t, store, walletID, db.KeyScopeBIP0084, "seed-derived-account",
	)
	scopeID := GetKeyScopeID(t, queries, walletID, db.KeyScopeBIP0084)
	CreateAccountWithNumber(
		t, queries, scopeID, db.MaxAccountNumber-1, "account-max-minus-one",
	)
	UpdateKeyScopeNextAccountNumber(t, store.DB(), scopeID, db.MaxAccountNumber)

	// Act: allocate the last valid account number.
	info, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    db.KeyScopeBIP0084,
			Name:     "account-max",
		},
		SpendableDeriveFn(),
	)

	// Assert: the max allocation succeeds, and the next one fails.
	require.NoError(t, err)
	require.Equal(t, db.MaxAccountNumber,
		accountNumberNotNil(t, info.AccountNumber))

	_, err = store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    db.KeyScopeBIP0084,
			Name:     "account-overflow",
		},
		SpendableDeriveFn(),
	)
	require.ErrorIs(t, err, db.ErrMaxAccountNumberReached)
}

// TestCreateDerivedAccountConcurrent verifies that concurrent account creation
// yields unique, sequential account numbers without errors.
func TestCreateDerivedAccountConcurrent(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	walletID := newWallet(t, store, "concurrent-wallet")

	scope := db.KeyScopeBIP0084

	const workers = 20

	type createResult struct {
		number *uint32
		err    error
	}

	resultCh := make(chan createResult, workers)

	var wg sync.WaitGroup

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	for i := range workers {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			info, err := store.CreateDerivedAccount(
				ctx, db.CreateDerivedAccountParams{
					WalletID: walletID,
					Scope:    scope,
					Name:     "acct-concurrent-" + strconv.Itoa(i),
				},
				SpendableDeriveFn(),
			)
			if err != nil {
				resultCh <- createResult{err: err}
				return
			}

			resultCh <- createResult{
				number: info.AccountNumber,
			}
		}(i)
	}

	wg.Wait()
	close(resultCh)

	results := make([]uint32, 0, workers)
	for result := range resultCh {
		require.NoError(t, result.err)
		results = append(results, accountNumberNotNil(t, result.number))
	}

	require.Len(t, results, workers)

	// Verify all numbers are unique and sequential.
	sort.Slice(
		results, func(i, j int) bool {
			return results[i] < results[j]
		},
	)

	for i := range workers {
		require.Equal(t, uint32(i), results[i])
	}
}

// TestCreateDerivedAccountExactConcurrent verifies a sparse first account and
// competing exact/sequential requests share one monotonic allocation cursor.
func TestCreateDerivedAccountExactConcurrent(t *testing.T) {
	t.Parallel()

	// Arrange: use a new scope to prove sparse creation needs no fillers.
	store := NewTestStore(t)
	number := uint32(7)
	params := db.CreateDerivedAccountParams{
		WalletID:      newWallet(t, store, "exact-race"),
		Scope:         db.KeyScopeBIP0084,
		Name:          "sparse",
		AccountNumber: &number,
	}
	first, err := store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)
	require.NoError(t, err)
	require.Equal(t, number, *first.AccountNumber)

	var count int

	err = store.DB().QueryRowContext(
		t.Context(), "SELECT count(*) FROM accounts",
	).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	type result struct {
		info  *db.AccountInfo
		err   error
		exact bool
	}

	results := make(chan result, 2)
	start := make(chan struct{})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Act: release both bounded requests together. Buffered results let both
	// workers exit before the owner asserts outcomes; no worker calls FailNow.
	number++

	for i := range 2 {
		request := params

		request.Name = "racer-" + strconv.Itoa(i)
		if i == 1 {
			request.AccountNumber = nil
		}

		go func() {
			<-start

			info, err := store.CreateDerivedAccount(
				ctx, request, SpendableDeriveFn(),
			)
			results <- result{info, err, request.AccountNumber != nil}
		}()
	}

	close(start)

	outcomes := []result{<-results, <-results}

	// Assert: only exact allocation may lose to a number conflict. Every
	// success is unique and the next sequential allocation follows their max.
	seen := map[uint32]bool{7: true}

	largest := uint32(7)
	for _, outcome := range outcomes {
		if outcome.err != nil {
			require.True(t, outcome.exact)
			require.ErrorIs(t, outcome.err, db.ErrAccountNumberConflict)
			require.Nil(t, outcome.info)

			continue
		}

		n := *outcome.info.AccountNumber
		require.False(t, seen[n])
		seen[n] = true
		largest = max(largest, n)
	}

	params.AccountNumber = nil
	params.Name = "next"
	next, err := store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)
	require.NoError(t, err)
	require.Equal(t, largest+1, *next.AccountNumber)
}

// TestCreateDerivedAccountExactRollback verifies that either uniqueness
// constraint rolls back the complete account write and its cursor update.
func TestCreateDerivedAccountExactRollback(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		number uint32
		want   error
	}{
		{
			name:   "taken",
			number: 7,
			want:   db.ErrAccountNameConflict,
		},
		{
			name:   "occupied number",
			number: 0,
			want:   db.ErrAccountNumberConflict,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: each constraint gets an independent account zero;
			// exact seven collides by name, while zero collides by number.
			store := NewTestStore(t)
			params := db.CreateDerivedAccountParams{
				WalletID: newWallet(t, store, "exact-rollback"),
				Scope:    db.KeyScopeBIP0084,
				Name:     "taken",
			}
			_, err := store.CreateDerivedAccount(
				t.Context(), params, SpendableDeriveFn(),
			)
			require.NoError(t, err)

			params.Name = test.name
			params.AccountNumber = &test.number

			// Act: attempt the conflicting exact creation in a real write
			// transaction, including derivation and secret persistence.
			info, err := store.CreateDerivedAccount(
				t.Context(), params, SpendableDeriveFn(),
			)

			// Assert: the conflict returns no account and leaves the one
			// original account, secret and scope cursor unchanged.
			requireConstraintSQLError(t, err)
			require.ErrorIs(t, err, test.want)
			require.Nil(t, info)

			// Raw counts expose orphan secrets and the allocation cursor,
			// which normal account reads cannot observe independently.
			var accounts, secrets, next int

			err = store.DB().QueryRowContext(t.Context(), `
				SELECT (SELECT count(*) FROM accounts),
				       (SELECT count(*) FROM account_secrets),
				       (SELECT next_account_number FROM key_scopes)
			`).Scan(&accounts, &secrets, &next)
			require.NoError(t, err)
			require.Equal(t, 1, accounts)
			require.Equal(t, 1, secrets)
			require.Equal(t, 1, next)
		})
	}
}

// TestCreateDerivedAccountInvalidChildRollback verifies the derivation
// failures the workflow must not skip: an unavailable child for an exact
// request, and an unmarked invalid child for a sequential one. Each request
// derives once, returns the callback error, and preserves both stored key
// material and the pre-request cursor.
func TestCreateDerivedAccountInvalidChildRollback(t *testing.T) {
	t.Parallel()

	exact := uint32(7)

	tests := []struct {
		name       string
		number     *uint32
		failNumber uint32
		deriveErr  error
	}{
		{
			name:       "exact unavailable child",
			number:     &exact,
			failNumber: exact,
			deriveErr: fmt.Errorf("%w: %w", db.ErrAccountChildUnavailable,
				hdkeychain.ErrInvalidChild),
		},
		{
			name:       "sequential unmarked child",
			failNumber: 1,
			deriveErr:  hdkeychain.ErrInvalidChild,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: account zero fixes the durable cursor at one before
			// the request would advance it past the failed child.
			store := NewTestStore(t)
			params := db.CreateDerivedAccountParams{
				WalletID: newWallet(t, store, "invalid-child"),
				Scope:    db.KeyScopeBIP0084,
				Name:     "existing",
			}
			_, err := store.CreateDerivedAccount(
				t.Context(), params, SpendableDeriveFn(),
			)
			require.NoError(t, err)

			params.Name = "invalid child"
			params.AccountNumber = test.number

			// Only the requested or next number fails. Any later number
			// derives valid material, so a skip would succeed instead of
			// returning the error, and a retry would raise the call count.
			valid := SpendableDeriveFn()

			var calls int

			deriveFn := func(ctx context.Context, scope db.KeyScope,
				number uint32, watchOnly bool) (*db.DerivedAccountData, error) {

				calls++

				if number == test.failNumber {
					return nil, test.deriveErr
				}

				return valid(ctx, scope, number, watchOnly)
			}

			// Act: fail derivation after allocation so rollback must undo
			// the cursor update as well as avoid a partial account.
			info, err := store.CreateDerivedAccount(
				t.Context(), params, deriveFn,
			)

			// Assert: derive once, preserve the callback error, and return
			// no account. Physical counts and cursor reads expose partial
			// writes hidden by account reads.
			require.ErrorIs(t, err, hdkeychain.ErrInvalidChild)
			require.Nil(t, info)
			require.Equal(t, 1, calls)

			var accounts, secrets, next int

			err = store.DB().QueryRowContext(t.Context(), `
				SELECT (SELECT count(*) FROM accounts),
				       (SELECT count(*) FROM account_secrets),
				       (SELECT next_account_number FROM key_scopes)
			`).Scan(&accounts, &secrets, &next)
			require.NoError(t, err)
			require.Equal(t, 1, accounts)
			require.Equal(t, 1, secrets)
			require.Equal(t, 1, next)
		})
	}
}

// TestCreateDerivedAccountSkipsUnavailableChild verifies that sequential
// creation moves past an unavailable account child and keeps that number
// consumed, so the scope never offers it again.
func TestCreateDerivedAccountSkipsUnavailableChild(t *testing.T) {
	t.Parallel()

	// Arrange: account zero exists, and derivation rejects account one.
	store := NewTestStore(t)
	params := db.CreateDerivedAccountParams{
		WalletID: newWallet(t, store, "skip-child"),
		Scope:    db.KeyScopeBIP0084,
		Name:     "existing",
	}
	_, err := store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)
	require.NoError(t, err)

	deriveFn := unavailableAccountChildFn(1)

	// Act: create the next sequential account.
	params.Name = "after skip"
	info, err := store.CreateDerivedAccount(t.Context(), params, deriveFn)

	// Assert: the account takes number two, and a later sequential request
	// continues after it instead of returning to the skipped number.
	require.NoError(t, err)
	require.Equal(t, uint32(2), accountNumberNotNil(t, info.AccountNumber))

	params.Name = "next"
	next, err := store.CreateDerivedAccount(t.Context(), params, deriveFn)
	require.NoError(t, err)
	require.Equal(t, uint32(3), accountNumberNotNil(t, next.AccountNumber))

	_, err = store.GetAccount(
		t.Context(), getAccountQueryByNumber(params.WalletID, params.Scope, 1),
	)
	require.ErrorIs(t, err, db.ErrAccountNotFound)
}

// TestCreateDerivedAccountUnavailableChildBound verifies that sequential
// creation stops after a bounded number of unavailable account children,
// because repeated invalid children indicate a broken derivation source, and
// that the failure rolls back every number it tried.
func TestCreateDerivedAccountUnavailableChildBound(t *testing.T) {
	t.Parallel()

	// Arrange: account zero exists, and derivation rejects every later
	// account child.
	store := NewTestStore(t)
	params := db.CreateDerivedAccountParams{
		WalletID: newWallet(t, store, "skip-bound"),
		Scope:    db.KeyScopeBIP0084,
		Name:     "existing",
	}
	_, err := store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)
	require.NoError(t, err)

	var attempts int

	alwaysUnavailable := func(context.Context, db.KeyScope, uint32,
		bool) (*db.DerivedAccountData, error) {

		attempts++

		return nil, fmt.Errorf("%w: %w", db.ErrAccountChildUnavailable,
			hdkeychain.ErrInvalidChild)
	}

	// Act: request the next sequential account.
	params.Name = "never derivable"
	info, err := store.CreateDerivedAccount(
		t.Context(), params, alwaysUnavailable,
	)

	// Assert: the request gives up after three numbers and returns no
	// account. A later valid request still receives account one, so the
	// failed request consumed none of the numbers it tried.
	require.ErrorIs(t, err, db.ErrAccountChildUnavailable)
	require.Nil(t, info)
	require.Equal(t, 3, attempts)

	params.Name = "after failure"
	next, err := store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)
	require.NoError(t, err)
	require.Equal(t, uint32(1), accountNumberNotNil(t, next.AccountNumber))
}

// TestCreateDerivedAccountSkipExhaustion verifies that skipping the last
// valid account number reports the existing exhaustion identity and rolls
// back the skip instead of consuming the maximum.
func TestCreateDerivedAccountSkipExhaustion(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	walletID := newWallet(t, store, "skip-exhaustion")

	// Arrange: seed the scope so the next sequential number is the maximum.
	createDerivedAccount(
		t, store, walletID, db.KeyScopeBIP0084, "seed-derived-account",
	)
	scopeID := GetKeyScopeID(t, queries, walletID, db.KeyScopeBIP0084)
	CreateAccountWithNumber(
		t, queries, scopeID, db.MaxAccountNumber-1, "account-max-minus-one",
	)
	UpdateKeyScopeNextAccountNumber(t, store.DB(), scopeID, db.MaxAccountNumber)

	params := db.CreateDerivedAccountParams{
		WalletID: walletID,
		Scope:    db.KeyScopeBIP0084,
		Name:     "account-max",
	}

	// Act: derivation rejects the last valid account number.
	info, err := store.CreateDerivedAccount(
		t.Context(), params, unavailableAccountChildFn(db.MaxAccountNumber),
	)

	// Assert: the skip ends at the existing exhaustion boundary. The
	// rollback is observed by allocating the maximum with a fresh source.
	require.ErrorIs(t, err, db.ErrMaxAccountNumberReached)
	require.Nil(t, info)

	info, err = store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)
	require.NoError(t, err)
	require.Equal(
		t, db.MaxAccountNumber, accountNumberNotNil(t, info.AccountNumber),
	)
}

// unavailableAccountChildFn returns spendable account material for every
// account number except unavailable, which it reports as an invalid account
// child the way the SQL key vault does.
func unavailableAccountChildFn(unavailable uint32) db.AccountDerivationFunc {
	valid := SpendableDeriveFn()

	return func(ctx context.Context, scope db.KeyScope, number uint32,
		watchOnly bool) (*db.DerivedAccountData, error) {

		if number == unavailable {
			return nil, fmt.Errorf("%w: %w", db.ErrAccountChildUnavailable,
				hdkeychain.ErrInvalidChild)
		}

		return valid(ctx, scope, number, watchOnly)
	}
}

// TestCreateDerivedAccountExactMaxNumber checks the last accepted account.
func TestCreateDerivedAccountExactMaxNumber(t *testing.T) {
	t.Parallel()

	// Arrange: request the accepted maximum in an unused scope so no existing
	// identity or allocation can hide an off-by-one admission failure.
	store := NewTestStore(t)
	number := db.MaxAccountNumber
	params := db.CreateDerivedAccountParams{
		WalletID:      newWallet(t, store, "max-account"),
		Scope:         db.KeyScopeBIP0084,
		Name:          "last",
		AccountNumber: &number,
	}

	// Act: create the boundary account through the same transactional Store
	// path as other exact requests, with valid spendable material.
	info, err := store.CreateDerivedAccount(
		t.Context(), params, SpendableDeriveFn(),
	)

	// Assert: the accepted maximum is returned without truncation or a
	// sequential fallback; path-validation tests cover the first rejection.
	require.NoError(t, err)
	require.Equal(t, number, *info.AccountNumber)
}

// TestCreateDerivedAccountIdentityRollback checks exact-number precedence and
// rollback of a colliding root account, including a newly requested scope.
func TestCreateDerivedAccountIdentityRollback(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		scope  db.KeyScope
		number uint32
		want   error
	}{
		{
			name:   "vacant custom scope",
			scope:  db.KeyScope{Purpose: 100, Coin: 0},
			number: 7,
			want:   db.ErrAccountIdentityCollision,
		},
		{
			name:  "occupied number wins",
			scope: db.KeyScopeBIP0084,
			want:  db.ErrAccountNumberConflict,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a childless root account owns the callback's XPub.
			// Reusing its XPub forces a collision after allocation.
			store := NewTestStore(t)
			walletID := newWallet(t, store, "derived-identity")
			key, err := hdkeychain.NewMaster(
				RandomBytes(32), &chaincfg.SimNetParams,
			)
			require.NoError(t, err)
			pub, err := key.Neuter()
			require.NoError(t, err)

			derive := func(context.Context, db.KeyScope, uint32,
				bool) (*db.DerivedAccountData, error) {

				return &db.DerivedAccountData{
					PublicKey:           []byte(pub.String()),
					EncryptedPrivateKey: []byte("encrypted account key"),
				}, nil
			}
			params := db.CreateDerivedAccountParams{
				WalletID: walletID,
				Scope:    db.KeyScopeBIP0084,
				Name:     "owner",
			}
			_, err = store.CreateDerivedAccount(t.Context(), params, derive)
			require.NoError(t, err)

			schema := db.ScopeAddrMap[db.KeyScopeBIP0084]
			params.Scope, params.Name = tc.scope, "candidate"
			params.AccountNumber, params.AddrSchema = &tc.number, &schema

			// Act: attempt exact creation with occupied derivation material.
			info, err := store.CreateDerivedAccount(t.Context(), params, derive)

			// Assert: the error commits no scope, cursor, account, secret, or
			// watch row. Raw counts expose effects hidden by account reads.
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, info)

			var accounts, secrets, scopes, addresses, next int

			err = store.DB().QueryRowContext(t.Context(), `
				SELECT (SELECT count(*) FROM accounts),
				       (SELECT count(*) FROM account_secrets),
				       (SELECT count(*) FROM key_scopes),
				       (SELECT count(*) FROM addresses),
				       (SELECT sum(next_account_number) FROM key_scopes)
			`).Scan(&accounts, &secrets, &scopes, &addresses, &next)
			require.NoError(t, err)
			require.Equal(t, 1, accounts)
			require.Equal(t, 1, secrets)
			require.Equal(t, 1, scopes)
			require.Zero(t, addresses)
			require.Equal(t, 1, next)

			params.Scope, params.AccountNumber = db.KeyScopeBIP0084, nil
			created, err := store.CreateDerivedAccount(
				t.Context(), params, SpendableDeriveFn(),
			)
			require.NoError(t, err)
			require.Equal(t, uint32(1), *created.AccountNumber)
		})
	}
}

// TestCreateAccountIdentityConcurrent checks that imported and derived account
// creation participate in the same wallet-wide admission transaction.
func TestCreateAccountIdentityConcurrent(t *testing.T) {
	t.Parallel()

	// Arrange: supply the same real XPub to different creation paths/scopes.
	// Each worker returns through a buffered channel under a bounded context.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "mixed-identity-race")
	key, err := hdkeychain.NewMaster(
		RandomBytes(32), &chaincfg.SimNetParams,
	)
	require.NoError(t, err)
	pub, err := key.Neuter()
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	start := make(chan struct{})
	imported := make(chan error, 1)
	derived := make(chan error, 1)

	go func() {
		<-start

		_, err := store.CreateImportedAccount(
			ctx, db.CreateImportedAccountParams{
				WalletID:            walletID,
				Scope:               db.KeyScopeBIP0049Plus,
				Name:                "import candidate",
				PublicKey:           []byte(pub.String()),
				EncryptedPrivateKey: []byte("encrypted account key"),
			},
		)
		imported <- err
	}()
	go func() {
		<-start

		_, err := store.CreateDerivedAccount(ctx, db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    db.KeyScopeBIP0084,
			Name:     "derived",
		}, func(context.Context, db.KeyScope, uint32,
			bool) (*db.DerivedAccountData, error) {

			return &db.DerivedAccountData{
				PublicKey:           []byte(pub.String()),
				EncryptedPrivateKey: []byte("encrypted account key"),
			}, nil
		})
		derived <- err
	}()

	// Act: let both creation paths compete before joining either worker.
	close(start)

	importErr, deriveErr := <-imported, <-derived

	// Assert: precisely one path wins, with only its account, secret and
	// optional derived allocation committed and no address/watch facts.
	wantNext := 0
	if deriveErr == nil {
		require.ErrorIs(t, importErr, db.ErrAccountIdentityCollision)

		wantNext = 1
	} else {
		require.NoError(t, importErr)
		require.ErrorIs(t, deriveErr, db.ErrAccountIdentityCollision)
	}

	var accounts, secrets, addresses, next int

	err = store.DB().QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM accounts),
		       (SELECT count(*) FROM account_secrets),
		       (SELECT count(*) FROM addresses),
		       (SELECT sum(next_account_number) FROM key_scopes)
	`).Scan(&accounts, &secrets, &addresses, &next)
	require.NoError(t, err)
	require.Equal(t, 1, accounts)
	require.Equal(t, 1, secrets)
	require.Zero(t, addresses)
	require.Equal(t, wantNext, next)
}

// TestCreateDerivedAccountsBatchSuccess verifies atomic 256-account batch
// creation in a single commit and untouched preservation of pre-existing rows.
func TestCreateDerivedAccountsBatchSuccess(t *testing.T) {
	t.Parallel()

	scope1017 := db.KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	schema := db.ScopeAddrMap[db.KeyScopeBIP0084]

	t.Run("256 purpose-1017 accounts", func(t *testing.T) {
		t.Parallel()

		// Arrange: build 256 purpose-1017 account entries for one batch.
		store := NewTestStore(t)
		walletID := newWallet(t, store, "batch-256-sql")
		accts := make([]db.BatchDerivedAccount, 256)
		accts[0] = db.BatchDerivedAccount{
			Name:          "default",
			AccountNumber: 0,
		}

		for i := uint32(1); i < 256; i++ {
			accts[i] = db.BatchDerivedAccount{
				Name:          fmt.Sprintf("act:%d", i),
				AccountNumber: i,
			}
		}

		// Act: create all 256 accounts in one Store batch write.
		got, err := store.CreateDerivedAccounts(
			t.Context(), db.CreateDerivedAccountsParams{
				WalletID:    walletID,
				Scope:       scope1017,
				AddrSchema:  &schema,
				Accounts:    accts,
				NoChainSync: true,
			}, SpendableDeriveFn(),
		)

		// Assert: all 256 rows persist and advance the scope cursor.
		require.NoError(t, err)
		require.Len(t, got, 256)
		require.True(t, got[0].NoChainSync)
		require.True(t, got[255].NoChainSync)

		scopeID := GetKeyScopeID(t, store.Queries(), walletID, scope1017)
		requireScopeBatchState(t, store.DB(), scopeID, 256, 256, 256)

		// Assert: account reads return the committed batch.
		listed, err := store.ListAccounts(
			t.Context(), db.ListAccountsQuery{
				WalletID:    walletID,
				Scope:       &scope1017,
				SkipBalance: true,
			},
		)
		require.NoError(t, err)
		require.Len(t, listed, len(got))

		for i := range got {
			require.Equal(t, got[i].AccountName, listed[i].AccountName)
			require.Equal(t, got[i].AccountNumber, listed[i].AccountNumber)
		}

		last := uint32(255)
		account, err := store.GetAccount(
			t.Context(), db.GetAccountQuery{
				WalletID:      walletID,
				Scope:         scope1017,
				AccountNumber: &last,
				SkipBalance:   true,
			},
		)
		require.NoError(t, err)
		require.Equal(t, "act:255", account.AccountName)
		require.Equal(t, got[255].PublicKey, account.PublicKey)
	})

	t.Run("partial provisioning preserves existing", func(t *testing.T) {
		t.Parallel()

		// Arrange: seed slot 0 with a derived address and snapshot state.
		store := NewTestStore(t)
		walletID := newWallet(t, store, "batch-partial-sql")
		zero := uint32(0)

		_, err := store.CreateDerivedAccount(
			t.Context(), db.CreateDerivedAccountParams{
				WalletID:      walletID,
				Scope:         scope1017,
				AddrSchema:    &schema,
				Name:          "default",
				AccountNumber: &zero,
				NoChainSync:   true,
			}, SpendableDeriveFn(),
		)
		require.NoError(t, err)

		_, err = store.NewDerivedAddress(
			t.Context(), db.NewDerivedAddressParams{
				WalletID:    walletID,
				Scope:       scope1017,
				AccountName: "default",
			},
		)
		require.NoError(t, err)

		acctQuery := db.GetAccountQuery{
			WalletID:      walletID,
			Scope:         scope1017,
			AccountNumber: &zero,
			SkipBalance:   true,
		}
		secQuery := db.GetAccountSecretQuery{
			WalletID:      walletID,
			Scope:         scope1017,
			AccountNumber: zero,
		}

		beforeInfo, err := store.GetAccount(t.Context(), acctQuery)
		require.NoError(t, err)

		beforeSecret, err := store.GetAccountSecret(
			t.Context(), secQuery,
		)
		require.NoError(t, err)

		// Act: run a batch covering existing 0 and missing 1..2.
		got, err := store.CreateDerivedAccounts(
			t.Context(), db.CreateDerivedAccountsParams{
				WalletID:    walletID,
				Scope:       scope1017,
				AddrSchema:  &schema,
				NoChainSync: true,
				Accounts: []db.BatchDerivedAccount{
					{
						Name:          "default",
						AccountNumber: 0,
					},
					{
						Name:          "act:1",
						AccountNumber: 1,
					},
					{
						Name:          "act:2",
						AccountNumber: 2,
					},
				},
			}, SpendableDeriveFn(),
		)

		// Assert: account 0 metadata and secret stayed identical.
		require.NoError(t, err)
		require.Len(t, got, 3)

		afterInfo, err := store.GetAccount(t.Context(), acctQuery)
		require.NoError(t, err)
		require.Equal(t, beforeInfo, afterInfo)

		afterSecret, err := store.GetAccountSecret(
			t.Context(), secQuery,
		)
		require.NoError(t, err)
		require.Equal(t, beforeSecret, afterSecret)

		scopeID := GetKeyScopeID(t, store.Queries(), walletID, scope1017)
		requireScopeBatchState(t, store.DB(), scopeID, 3, 3, 3)
	})

	t.Run("coexists with numbered imported account", func(t *testing.T) {
		t.Parallel()

		// Arrange: occupy imported number 1 while leaving derived slot 1
		// available.
		store := NewTestStore(t)
		walletID := newWallet(t, store, "batch-import-coexist-sql")
		slot1 := uint32(1)

		_, err := store.CreateImportedAccount(
			t.Context(), db.CreateImportedAccountParams{
				WalletID:      walletID,
				Scope:         scope1017,
				Name:          "imp-1",
				AccountNumber: &slot1,
				AddrSchema:    &schema,
				PublicKey:     RandomBytes(33),
			},
		)
		require.NoError(t, err)

		// Act: request derived batch slots 0 and 1 alongside imported number 1.
		got, err := store.CreateDerivedAccounts(
			t.Context(), db.CreateDerivedAccountsParams{
				WalletID:   walletID,
				Scope:      scope1017,
				AddrSchema: &schema,
				Accounts: []db.BatchDerivedAccount{
					{
						Name:          "default",
						AccountNumber: 0,
					},
					{
						Name:          "act:1",
						AccountNumber: 1,
					},
				},
			}, SpendableDeriveFn(),
		)

		// Assert: derived slots 0 and 1 are written while keeping imported 1.
		require.NoError(t, err)
		require.Len(t, got, 2)
		require.Equal(t, uint32(1), *got[1].AccountNumber)
		require.False(t, got[1].IsImported)

		scopeID := GetKeyScopeID(
			t, store.Queries(), walletID, scope1017,
		)
		requireScopeBatchState(t, store.DB(), scopeID, 3, 2, 2)
	})
}

// TestCreateDerivedAccountsBatchError verifies durable SQL rollback when a
// second insert fails inside the batch tx.
func TestCreateDerivedAccountsBatchError(t *testing.T) {
	t.Parallel()

	scope1017 := db.KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	schema := db.ScopeAddrMap[db.KeyScopeBIP0084]

	t.Run("mid-batch insert trigger rolls back", func(t *testing.T) {
		t.Parallel()

		// Arrange: seed slot 0 and install a trigger failing slot 2.
		store := NewTestStore(t)
		walletID := newWallet(t, store, "batch-trigger-rollback-sql")
		zero := uint32(0)

		_, err := store.CreateDerivedAccount(
			t.Context(), db.CreateDerivedAccountParams{
				WalletID:      walletID,
				Scope:         scope1017,
				AddrSchema:    &schema,
				Name:          "default",
				AccountNumber: &zero,
			}, SpendableDeriveFn(),
		)
		require.NoError(t, err)

		scopeID := GetKeyScopeID(
			t, store.Queries(), walletID, scope1017,
		)
		installFailAccountInsertTrigger(t, store.DB(), scopeID, 2)

		// Act: run batch inserting slots 1 and 2 where 2 fails in SQL.
		got, err := store.CreateDerivedAccounts(
			t.Context(), db.CreateDerivedAccountsParams{
				WalletID:   walletID,
				Scope:      scope1017,
				AddrSchema: &schema,
				Accounts: []db.BatchDerivedAccount{
					{
						Name:          "act:1",
						AccountNumber: 1,
					},
					{
						Name:          "act:2",
						AccountNumber: 2,
					},
				},
			}, SpendableDeriveFn(),
		)

		// Assert: tx aborts on constraint error and restores prior rows.
		requireConstraintSQLError(t, err)
		require.Nil(t, got)
		requireScopeBatchState(t, store.DB(), scopeID, 1, 1, 1)
	})
}
