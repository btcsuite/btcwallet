//go:build itest

package itest

import (
	"bytes"
	"context"
	"math"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestCreateImportedAccountRejectsWalletScopeMismatch verifies that the
// composite wallet/scope invariant is enforced by the database on direct
// imported-account inserts.
func TestCreateImportedAccountRejectsWalletScopeMismatch(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	firstWalletID := newWallet(
		t, store, "wallet-raw-imported-account-mismatch-a",
	)
	secondWalletID := newWallet(
		t, store, "wallet-raw-imported-account-mismatch-b",
	)
	CreateImportedAccount(
		t, store, firstWalletID, db.KeyScopeBIP0084, "seed-imported-scope",
		false,
	)

	firstScopeID := GetKeyScopeID(t, queries, firstWalletID, db.KeyScopeBIP0084)

	err := createImportedAccountRaw(
		t, store.DB(), secondWalletID, firstScopeID, "raw-imported-mismatch",
	)
	require.Error(t, err)
	require.ErrorContains(t, err, "constraint")
}

// TestCreateImportedAccountErrors verifies that CreateImportedAccount returns
// appropriate errors for invalid inputs.
func TestCreateImportedAccountErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		params  db.CreateImportedAccountParams
		wantErr error
	}{
		{
			name: "missing name",
			params: db.CreateImportedAccountParams{
				Name:                "",
				Scope:               db.KeyScopeBIP0084,
				PublicKey:           RandomBytes(32),
				EncryptedPrivateKey: RandomBytes(32),
			},
			wantErr: db.ErrMissingAccountName,
		},
		{
			name: "missing public key",
			params: db.CreateImportedAccountParams{
				Name:                "missing-pubkey",
				Scope:               db.KeyScopeBIP0084,
				PublicKey:           nil,
				EncryptedPrivateKey: RandomBytes(32),
			},
			wantErr: db.ErrMissingAccountPublicKey,
		},
		{
			name: "unknown scope",
			params: db.CreateImportedAccountParams{
				Name:                "unknown-scope",
				Scope:               db.KeyScope{Purpose: 999, Coin: 999},
				PublicKey:           RandomBytes(32),
				EncryptedPrivateKey: RandomBytes(32),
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

			props, err := store.CreateImportedAccount(t.Context(), tc.params)
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, props)
		})
	}
}

// TestCreateImportedAccountPersistsNoChainSync verifies both policy values pass
// through the real SQL imported-account create and read paths unchanged.
func TestCreateImportedAccountPersistsNoChainSync(t *testing.T) {
	t.Parallel()

	// Arrange: create one isolated spendable wallet and two valid imported
	// account requests that differ only in the policy value being persisted.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "imported-no-chain-sync-wallet")
	falseParams := db.CreateImportedAccountParams{
		WalletID:            walletID,
		Name:                "imported-policy-false",
		Scope:               db.KeyScopeBIP0084,
		PublicKey:           RandomBytes(32),
		EncryptedPrivateKey: RandomBytes(32),
		NoChainSync:         false,
	}
	trueParams := db.CreateImportedAccountParams{
		WalletID:            walletID,
		Name:                "imported-policy-true",
		Scope:               db.KeyScopeBIP0084,
		PublicKey:           RandomBytes(32),
		EncryptedPrivateKey: RandomBytes(32),
		NoChainSync:         true,
	}

	// Act: create both accounts and independently reload each row through the
	// normal Store read path.
	createdFalse, createFalseErr := store.CreateImportedAccount(
		t.Context(), falseParams,
	)
	createdTrue, createTrueErr := store.CreateImportedAccount(
		t.Context(), trueParams,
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

// TestCreateImportedAccountMissingWallet verifies that CreateImportedAccount
// returns ErrWalletNotFound when the wallet does not exist.
func TestCreateImportedAccountMissingWallet(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	params := db.CreateImportedAccountParams{
		WalletID:            99999,
		Name:                "missing-wallet-imported",
		Scope:               db.KeyScopeBIP0084,
		PublicKey:           RandomBytes(32),
		EncryptedPrivateKey: RandomBytes(32),
	}

	props, err := store.CreateImportedAccount(t.Context(), params)
	require.ErrorIs(t, err, db.ErrWalletNotFound)
	require.Nil(t, props)
}

// TestCreateImportedAccountValidationPrecedesWalletLookup verifies that basic
// input validation still wins over wallet lookup failures.
func TestCreateImportedAccountValidationPrecedesWalletLookup(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	props, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			WalletID:            99999,
			Name:                "",
			Scope:               db.KeyScopeBIP0084,
			PublicKey:           RandomBytes(32),
			EncryptedPrivateKey: RandomBytes(32),
		},
	)
	require.ErrorIs(t, err, db.ErrMissingAccountName)
	require.Nil(t, props)
}

// TestCreateImportedAccountDuplicateName verifies that creating an imported
// account with a duplicate name in the same scope fails.
func TestCreateImportedAccountDuplicateName(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	walletID := newWallet(t, store, "imported-duplicate-name-wallet")

	params := db.CreateImportedAccountParams{
		WalletID:            walletID,
		Name:                "duplicate-imported",
		Scope:               db.KeyScopeBIP0084,
		PublicKey:           RandomBytes(32),
		EncryptedPrivateKey: RandomBytes(32),
	}

	_, err := store.CreateImportedAccount(t.Context(), params)
	require.NoError(t, err)

	// Attempt to create second imported account with same name in same
	// scope.
	params.PublicKey = RandomBytes(32)
	_, err = store.CreateImportedAccount(t.Context(), params)
	require.Error(t, err)
	require.ErrorContains(t, err, "constraint")
}

// TestCreateImportedAccountIdentity tests script ownership admission through
// the concrete Store, including metadata normalization and disjoint branches.
func TestCreateImportedAccountIdentity(t *testing.T) {
	t.Parallel()

	// Arrange: construct equal payloads with different serialization metadata,
	// plus independent public-key and chain-code changes for allowed controls.
	master, err := hdkeychain.NewMaster(
		bytes.Repeat([]byte{0xCC}, 32), &chaincfg.SimNetParams,
	)
	require.NoError(t, err)
	key, err := master.Neuter()
	require.NoError(t, err)
	pub, err := key.ECPubKey()
	require.NoError(t, err)

	alias := hdkeychain.NewExtendedKey(
		chaincfg.MainNetParams.HDPublicKeyID[:], pub.SerializeCompressed(),
		key.ChainCode(), []byte{1, 2, 3, 4}, 3, 42, false,
	)
	other, err := key.Derive(1)
	require.NoError(t, err)

	otherChain := hdkeychain.NewExtendedKey(
		chaincfg.MainNetParams.HDPublicKeyID[:], pub.SerializeCompressed(),
		bytes.Repeat([]byte{0xDD}, 32), []byte{1, 2, 3, 4}, 3, 42, false,
	)
	plus := db.ScopeAddrMap[db.KeyScopeBIP0049Plus]
	strict := db.ScopeAddrSchema{
		ExternalAddrType: db.NestedWitnessPubKey,
		InternalAddrType: db.NestedWitnessPubKey,
	}
	swapped := db.ScopeAddrSchema{
		ExternalAddrType: db.WitnessPubKey,
		InternalAddrType: db.NestedWitnessPubKey,
	}

	tests := []struct {
		name        string
		ownerScope  db.KeyScope
		ownerSchema *db.ScopeAddrSchema
		scope       db.KeyScope
		schema      *db.ScopeAddrSchema
		key         string
		dryRun      bool
		want        error
	}{
		{
			name:       "same scope",
			ownerScope: db.KeyScopeBIP0084,
			scope:      db.KeyScopeBIP0084,
			key:        alias.String(),
			want:       db.ErrAccountIdentityCollision,
		},
		{
			name:       "internal overlap across scopes",
			ownerScope: db.KeyScopeBIP0084,
			scope:      db.KeyScopeBIP0049Plus,
			key:        alias.String(),
			want:       db.ErrAccountIdentityCollision,
		},
		{
			name:       "strict nested disjoint",
			ownerScope: db.KeyScopeBIP0084,
			scope:      db.KeyScopeBIP0049Plus,
			schema:     &strict,
			key:        alias.String(),
		},
		{
			name:        "external overlap",
			ownerScope:  db.KeyScopeBIP0049Plus,
			ownerSchema: &strict,
			scope:       db.KeyScope{Purpose: 100, Coin: 0},
			schema:      &plus,
			key:         alias.String(),
			want:        db.ErrAccountIdentityCollision,
		},
		{
			name:       "cross branch equality is disjoint",
			ownerScope: db.KeyScopeBIP0049Plus,
			scope:      db.KeyScope{Purpose: 100, Coin: 0},
			schema:     &swapped,
			key:        alias.String(),
		},
		{
			name:       "different payload",
			ownerScope: db.KeyScopeBIP0084,
			scope:      db.KeyScopeBIP0084,
			key:        other.String(),
		},
		{
			name:       "same pubkey different chain code",
			ownerScope: db.KeyScopeBIP0084,
			scope:      db.KeyScopeBIP0084,
			key:        otherChain.String(),
		},
		{
			name:       "preview collision",
			ownerScope: db.KeyScopeBIP0084,
			scope:      db.KeyScopeBIP0084,
			key:        alias.String(),
			dryRun:     true,
			want:       db.ErrAccountIdentityCollision,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: the existing owner has no children and is excluded
			// from chain sync, which must not hide its script ownership.
			store := NewTestStore(t)
			walletID := newWallet(t, store, "identity")
			owner := db.CreateImportedAccountParams{
				WalletID:            walletID,
				Name:                "owner",
				Scope:               tc.ownerScope,
				AddrSchema:          tc.ownerSchema,
				PublicKey:           []byte(key.String()),
				EncryptedPrivateKey: RandomBytes(32),
				NoChainSync:         true,
			}
			_, err := store.CreateImportedAccount(t.Context(), owner)
			require.NoError(t, err)

			query := db.ListAccountsQuery{
				WalletID:    walletID,
				SkipBalance: true,
			}
			before, err := store.ListAccounts(t.Context(), query)
			require.NoError(t, err)

			candidate := owner
			candidate.Name, candidate.PublicKey = "candidate", []byte(tc.key)
			candidate.Scope, candidate.AddrSchema = tc.scope, tc.schema
			candidate.MasterFingerprint = uint32Ptr(123)
			candidate.DryRun = tc.dryRun

			// Act: attempt the second import within the real SQL write.
			info, err := store.CreateImportedAccount(t.Context(), candidate)

			// Assert: collisions return no row and no secret or child/watch
			// fact; disjoint identities remain admitted with their secrets.
			require.ErrorIs(t, err, tc.want)
			after, err := store.ListAccounts(t.Context(), query)
			require.NoError(t, err)

			if tc.want != nil {
				require.Nil(t, info)
				require.Equal(t, before, after)
			} else {
				require.NotNil(t, info)
				require.Len(t, after, 2)
			}

			var secrets, addresses, children int

			err = store.DB().QueryRowContext(t.Context(), `
				SELECT (SELECT count(*) FROM account_secrets),
				       (SELECT count(*) FROM addresses),
				       (SELECT count(*) FROM derived_addresses)
			`).Scan(&secrets, &addresses, &children)
			require.NoError(t, err)
			require.Equal(t, len(after), secrets)
			require.Zero(t, addresses)
			require.Zero(t, children)
		})
	}
}

// TestCreateImportedAccountIdentityNamePrecedence verifies that an occupied
// name wins over an overlapping account identity on both SQL stores.
func TestCreateImportedAccountIdentityNamePrecedence(t *testing.T) {
	t.Parallel()

	// Arrange: use one real XPub for an existing imported account and the
	// repeated request, making both the name and script identity occupied.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "identity-name-precedence")
	master, err := hdkeychain.NewMaster(
		bytes.Repeat([]byte{0xCE}, 32), &chaincfg.SimNetParams,
	)
	require.NoError(t, err)
	key, err := master.Neuter()
	require.NoError(t, err)

	params := db.CreateImportedAccountParams{
		WalletID:            walletID,
		Scope:               db.KeyScopeBIP0084,
		Name:                "owner",
		PublicKey:           []byte(key.String()),
		EncryptedPrivateKey: RandomBytes(32),
	}
	_, err = store.CreateImportedAccount(t.Context(), params)
	require.NoError(t, err)

	query := db.ListAccountsQuery{
		WalletID:    walletID,
		SkipBalance: true,
	}
	before, err := store.ListAccounts(t.Context(), query)
	require.NoError(t, err)

	// Act: retry the occupied request to check classification stability.
	for range 2 {
		info, err := store.CreateImportedAccount(t.Context(), params)

		// Assert: each request reports the name conflict and creates no row.
		require.ErrorIs(t, err, db.ErrAccountNameConflict)
		require.Nil(t, info)
	}

	// Assert: neither retry changes the visible account inventory.
	after, err := store.ListAccounts(t.Context(), query)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

// TestCreateImportedAccountIdentityConcurrent checks wallet-wide admission
// when competing imports start together, including duplicate-name precedence.
func TestCreateImportedAccountIdentityConcurrent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		scope db.KeyScope
		other string
		want  error
	}{
		{
			name:  "same scope",
			scope: db.KeyScopeBIP0084,
			other: "second",
			want:  db.ErrAccountIdentityCollision,
		},
		{
			name:  "cross scope",
			scope: db.KeyScopeBIP0049Plus,
			other: "second",
			want:  db.ErrAccountIdentityCollision,
		},
		{
			name:  "occupied name",
			scope: db.KeyScopeBIP0084,
			other: "first",
			want:  db.ErrAccountNameConflict,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: fresh SQL storage and a real XPub isolate each race;
			// buffered results and a bounded context let both workers exit.
			store := NewTestStore(t)
			walletID := newWatchOnlyWallet(t, store, "identity-race")
			key, err := hdkeychain.NewMaster(
				RandomBytes(32), &chaincfg.SimNetParams,
			)
			require.NoError(t, err)
			pub, err := key.Neuter()
			require.NoError(t, err)

			start := make(chan struct{})
			results := make(chan error, 2)

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			for _, params := range []db.CreateImportedAccountParams{
				{
					WalletID:  walletID,
					Scope:     db.KeyScopeBIP0084,
					Name:      "first",
					PublicKey: []byte(pub.String()),
				},
				{
					WalletID:  walletID,
					Scope:     tc.scope,
					Name:      tc.other,
					PublicKey: []byte(pub.String()),
				},
			} {
				go func() {
					<-start

					_, err := store.CreateImportedAccount(ctx, params)
					results <- err
				}()
			}

			// Act: release both competing writes before collecting outcomes.
			close(start)

			firstErr, secondErr := <-results, <-results

			// Assert: one account wins; the loser creates no row or child.
			if firstErr != nil {
				firstErr, secondErr = secondErr, firstErr
			}

			require.NoError(t, firstErr)
			require.ErrorIs(t, secondErr, tc.want)

			var accounts, secrets, addresses, next int

			err = store.DB().QueryRowContext(ctx, `
				SELECT (SELECT count(*) FROM accounts),
				       (SELECT count(*) FROM account_secrets),
				       (SELECT count(*) FROM addresses),
				       (SELECT sum(next_account_number) FROM key_scopes)
			`).Scan(&accounts, &secrets, &addresses, &next)
			require.NoError(t, err)
			require.Equal(t, 1, accounts)
			require.Zero(t, secrets)
			require.Zero(t, addresses)
			require.Zero(t, next)
		})
	}
}

// TestCreateImportedAccountNumberedRollback proves import failures leave
// no account, secret, scope or account-cursor mutation in the SQL transaction.
func TestCreateImportedAccountNumberedRollback(t *testing.T) {
	t.Parallel()

	// Arrange: use equal and distinct XPub payloads to reach occupied-number
	// and cross-scope identity failures independently.
	master, err := hdkeychain.NewMaster(
		bytes.Repeat([]byte{0xCC}, 32), &chaincfg.SimNetParams,
	)
	require.NoError(t, err)
	key, err := master.Neuter()
	require.NoError(t, err)
	other, err := key.Derive(1)
	require.NoError(t, err)

	witness := db.ScopeAddrMap[db.KeyScopeBIP0084]
	custom := db.KeyScope{Purpose: 1017, Coin: 0}

	tests := []struct {
		name          string
		ownerScope    db.KeyScope
		scope         db.KeyScope
		schema        *db.ScopeAddrSchema
		candidateName string
		number        uint32
		key           string
		want          error
	}{
		{
			name:          "duplicate name",
			ownerScope:    db.KeyScopeBIP0084,
			scope:         db.KeyScopeBIP0084,
			candidateName: "owner",
			number:        7,
			key:           other.String(),
			want:          db.ErrAccountNameConflict,
		},
		{
			name:          "identity across scopes",
			ownerScope:    db.KeyScopeBIP0084,
			scope:         custom,
			schema:        &witness,
			candidateName: "numbered-candidate",
			number:        7,
			key:           key.String(),
			want:          db.ErrAccountIdentityCollision,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: retain an existing numbered owner and snapshot every
			// persistent fact the candidate's import transaction can mutate.
			store := NewTestStore(t)
			walletID := newWallet(t, store, "numbered-import-rollback")
			number := uint32(7)
			owner := db.CreateImportedAccountParams{
				WalletID:            walletID,
				Name:                "owner",
				Scope:               tc.ownerScope,
				AccountNumber:       &number,
				PublicKey:           []byte(key.String()),
				EncryptedPrivateKey: RandomBytes(32),
			}
			_, err := store.CreateImportedAccount(t.Context(), owner)
			require.NoError(t, err)

			// Store reads cannot expose orphan secrets, empty scopes or
			// allocation cursors. Count them directly to detect writes
			// leaked by the failed import transaction.
			const counts = `SELECT (SELECT count(*) FROM accounts),
				(SELECT count(*) FROM account_secrets),
				(SELECT count(*) FROM key_scopes),
				(SELECT sum(next_account_number) FROM key_scopes)`

			var before, after [4]int64

			err = store.DB().QueryRowContext(t.Context(), counts).Scan(
				&before[0], &before[1], &before[2], &before[3],
			)
			require.NoError(t, err)

			candidate := owner
			candidate.Name = tc.candidateName
			candidate.Scope = tc.scope
			candidate.AccountNumber = &tc.number
			candidate.AddrSchema = tc.schema
			candidate.PublicKey = []byte(tc.key)

			// Act: reach the concrete backend's numbered import transaction.
			info, err := store.CreateImportedAccount(t.Context(), candidate)

			// Assert: every refusal returns no row and leaves all durable
			// facts unchanged, using the same assertions for each failure.
			require.ErrorIs(t, err, tc.want)

			require.Nil(t, info)

			err = store.DB().QueryRowContext(t.Context(), counts).Scan(
				&after[0], &after[1], &after[2], &after[3],
			)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

// TestCreateImportedAccountNumberedPreview verifies a successful dry run
// returns numbered imported identity while leaving its new scope unpersisted.
func TestCreateImportedAccountNumberedPreview(t *testing.T) {
	t.Parallel()

	// Arrange: a fresh isolated wallet has no account, secret or scope rows.
	// A custom scope makes the preview exercise scope and cursor rollback too.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "numbered-import-preview")
	schema := db.ScopeAddrMap[db.KeyScopeBIP0084]
	number := uint32(7)

	// Act: admit the numbered import with supported encrypted material through
	// the real Store transaction, requesting rollback after validation.
	info, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			WalletID:            walletID,
			Name:                "preview",
			Scope:               db.KeyScope{Purpose: 1017, Coin: 0},
			AccountNumber:       &number,
			AddrSchema:          &schema,
			PublicKey:           RandomBytes(33),
			EncryptedPrivateKey: RandomBytes(32),
			DryRun:              true,
		},
	)

	// Assert: preview success exposes imported identity without committing any
	// of its account, secret, new scope or account-cursor changes.
	require.NoError(t, err)
	require.NotNil(t, info)
	require.True(t, info.IsImported)
	require.Equal(t, number, *info.AccountNumber)

	// No Store read exposes all scope/secret rows or the account cursor.
	// Query them directly so the preview cannot leave hidden writes.
	var counts [4]int64

	err = store.DB().QueryRowContext(t.Context(), `
		SELECT (SELECT count(*) FROM accounts),
		       (SELECT count(*) FROM account_secrets),
		       (SELECT count(*) FROM key_scopes),
		       (SELECT COALESCE(sum(next_account_number), 0) FROM key_scopes)
	`).Scan(&counts[0], &counts[1], &counts[2], &counts[3])
	require.NoError(t, err)
	require.Equal(t, [4]int64{}, counts)
}

// TestCreateImportedAccountNumberedCursor verifies committed numbered imports
// leave the nonzero sequential derived-account cursor untouched, allow
// distinct XPubs to share that slot up to the 31-bit boundary, and coexist with
// the subsequent derived account allocated at that exact cursor.
func TestCreateImportedAccountNumberedCursor(t *testing.T) {
	t.Parallel()

	// Arrange: Advance BIP49's derived cursor to nonzero slot 1 by creating a
	// numberless import and derived account 0 first, then prepare imports
	// sharing slot 1 and the 31-bit boundary.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "numbered-import-cursor")
	scope := db.KeyScopeBIP0049Plus
	CreateImportedAccount(t, store, walletID, scope, "numberless", false)

	firstDerived, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     "derived-zero",
		}, SpendableDeriveFn(),
	)
	require.NoError(t, err)
	require.Equal(t, uint32(0), *firstDerived.AccountNumber)

	mixed := db.ScopeAddrMap[scope]
	slotZero := uint32(0)
	slotOne := uint32(1)
	maxImported := uint32(math.MaxInt32)

	specs := []struct {
		name string
		num  uint32
	}{
		{
			name: "numbered-zero-a",
			num:  slotZero,
		},
		{
			name: "numbered-zero-b",
			num:  slotZero,
		},
		{
			name: "numbered-one",
			num:  slotOne,
		},
		{
			name: "numbered-max-31bit",
			num:  maxImported,
		},
	}

	// Act: Commit coexisting zero-number, slot-1, and 31-bit boundary imports,
	// allocate a child address at the 31-bit boundary and read it back, then
	// allocate the next derived account sequentially.
	results := make([]*db.AccountInfo, len(specs))
	impErrs := make([]error, len(specs))

	for i, spec := range specs {
		num := spec.num
		results[i], impErrs[i] = store.CreateImportedAccount(
			t.Context(), db.CreateImportedAccountParams{
				WalletID:            walletID,
				Scope:               scope,
				Name:                spec.name,
				AccountNumber:       &num,
				AddrSchema:          &mixed,
				PublicKey:           RandomBytes(33),
				EncryptedPrivateKey: RandomBytes(32),
			},
		)
	}

	maxChild, childErr := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			WalletID:    walletID,
			Scope:       scope,
			AccountName: "numbered-max-31bit",
		},
	)
	readChild, readErr := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			WalletID:     walletID,
			ScriptPubKey: maxChild.ScriptPubKey,
		},
	)
	next, nextErr := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     "next",
		}, SpendableDeriveFn(),
	)

	// Assert: Imports retain their supplied indices (including coexisting zeros
	// and max 31-bit child derivation) while the derived cursor allocates 1.
	for i, spec := range specs {
		require.NoError(t, impErrs[i])
		require.True(t, results[i].IsImported)
		require.Equal(t, spec.num, *results[i].AccountNumber)
		require.Equal(t, mixed, results[i].AddrSchema)
	}

	require.NoError(t, childErr)
	require.NoError(t, readErr)
	require.Equal(t, &maxImported, maxChild.AccountNumber)
	require.Equal(t, &maxImported, readChild.AccountNumber)
	require.NoError(t, nextErr)
	require.False(t, next.IsImported)
	require.Equal(t, slotOne, *next.AccountNumber)
}

// TestCreateImportedAccountsBatchSuccess verifies SQLite and PostgreSQL
// atomically import multiple accounts across scopes in one write tx.
func TestCreateImportedAccountsBatchSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: initialize a wallet and prepare two accounts spanning
	// BIP0084 (with secret) and custom scope 1017 (watch-only).
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-batch-import-success")
	schema84 := db.ScopeAddrMap[db.KeyScopeBIP0084]
	scope1017 := db.KeyScope{Purpose: 1017}
	num0, fp, wantSecret := uint32(0), uint32(0x12345678), RandomBytes(32)

	master, err := hdkeychain.NewMaster(
		bytes.Repeat([]byte{0x51}, 32), &chaincfg.SimNetParams,
	)
	require.NoError(t, err)

	xpub84, err := master.Neuter()
	require.NoError(t, err)

	xpub1017, err := xpub84.Derive(1)
	require.NoError(t, err)

	xpub84Bytes := []byte(xpub84.String())
	xpub1017Bytes := []byte(xpub1017.String())

	// Act: run batch import, list accounts, and query the secret row.
	got, err := store.CreateImportedAccounts(t.Context(),
		[]db.CreateImportedAccountParams{
			{
				WalletID: walletID, Scope: db.KeyScopeBIP0084,
				Name: "acct-84", AccountNumber: &num0,
				AddrSchema: &schema84, MasterFingerprint: &fp,
				PublicKey:           xpub84Bytes,
				EncryptedPrivateKey: wantSecret,
			},
			{
				WalletID: walletID, Scope: scope1017,
				Name: "ln-0", AccountNumber: &num0,
				AddrSchema: &schema84, NoChainSync: true,
				PublicKey: xpub1017Bytes,
			},
		},
	)
	listed, listErr := store.ListAccounts(t.Context(), db.ListAccountsQuery{
		WalletID: walletID, SkipBalance: true,
	})

	var (
		secretCount int64
		secretAcct  uint32
		secretBytes []byte
	)

	secretErr := store.DB().QueryRowContext(t.Context(), `
		SELECT (SELECT count(*) FROM account_secrets),
		       account_id, encrypted_private_key
		FROM account_secrets LIMIT 1`,
	).Scan(&secretCount, &secretAcct, &secretBytes)

	// Assert: both committed accounts and the encrypted secret match.
	require.NoError(t, err)
	require.NoError(t, listErr)
	require.NoError(t, secretErr)
	require.Len(t, got, 2)
	require.Len(t, listed, 2)
	require.NotNil(t, listed[0].AccountID)
	require.Equal(t, db.KeyScopeBIP0084, listed[0].KeyScope)
	require.Equal(t, "acct-84", listed[0].AccountName)
	require.Equal(t, &fp, listed[0].MasterKeyFingerprint)
	require.Equal(t, schema84, listed[0].AddrSchema)
	require.Equal(t, xpub84Bytes, listed[0].PublicKey)
	require.False(t, listed[0].NoChainSync)
	require.Equal(t, scope1017, listed[1].KeyScope)
	require.Equal(t, "ln-0", listed[1].AccountName)
	require.Equal(t, schema84, listed[1].AddrSchema)
	require.Equal(t, xpub1017Bytes, listed[1].PublicKey)
	require.True(t, listed[1].NoChainSync)
	require.Equal(t, int64(1), secretCount)
	require.Equal(t, *listed[0].AccountID, secretAcct)
	require.Equal(t, wantSecret, secretBytes)
}

// TestCreateImportedAccountsBatchRollbackError verifies an intra-batch XPub
// collision rolls back all accounts, secrets, and key scopes atomically.
func TestCreateImportedAccountsBatchRollbackError(t *testing.T) {
	t.Parallel()

	// Arrange: prepare a colliding batch with an encrypted secret first.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-batch-import-rollback")

	master, err := hdkeychain.NewMaster(
		bytes.Repeat([]byte{0x61}, 32), &chaincfg.SimNetParams,
	)
	require.NoError(t, err)

	xpub, err := master.Neuter()
	require.NoError(t, err)

	dupXPub := []byte(xpub.String())
	schema84 := db.ScopeAddrMap[db.KeyScopeBIP0084]

	// Act: attempt the colliding batch import and count committed rows.
	got, err := store.CreateImportedAccounts(t.Context(),
		[]db.CreateImportedAccountParams{
			{
				WalletID: walletID, Scope: db.KeyScopeBIP0084,
				Name: "first-import", PublicKey: dupXPub,
				EncryptedPrivateKey: RandomBytes(32),
			},
			{
				WalletID:   walletID,
				Scope:      db.KeyScope{Purpose: 1017},
				Name:       "colliding-import",
				AddrSchema: &schema84, PublicKey: dupXPub,
			},
		},
	)

	var counts [3]int64

	countErr := store.DB().QueryRowContext(t.Context(), `
		SELECT (SELECT count(*) FROM accounts),
		       (SELECT count(*) FROM account_secrets),
		       (SELECT count(*) FROM key_scopes)`,
	).Scan(&counts[0], &counts[1], &counts[2])

	// Assert: identity collision fails and leaves all three tables empty.
	require.ErrorIs(t, err, db.ErrAccountIdentityCollision)
	require.Nil(t, got)
	require.NoError(t, countErr)
	require.Equal(t, [3]int64{}, counts)
}
