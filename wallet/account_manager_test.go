// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestAccountInfoFromStore verifies SQL and modern kvdb snapshots map every
// public semantic field without exposing Store identity. The fixtures cover
// absent, present-zero, and present-nonzero optional values, including a stale
// derived fingerprint that must be replaced by the Wallet-cached value.
func TestAccountInfoFromStore(t *testing.T) {
	t.Parallel()

	// Arrange: Cover scalar copying once, then isolate absent optionals and
	// the wallet fingerprint override without repeating scalar permutations.
	var (
		storeAccountID        = uint32(91)
		storeAccountZero      = uint32(0)
		storeAccountSeven     = uint32(7)
		storeFingerprintZero  = uint32(0)
		storeFingerprintStale = uint32(0xfedcba98)
		publicAccountZero     = AccountNumber(0)
		publicAccountSeven    = AccountNumber(7)
		publicFingerprintZero = MasterFingerprint(0)
		publicFingerprintSet  = MasterFingerprint(0x01020304)
	)

	// The optional-only fixtures leave Store address types at RawPubKey.
	rawSchema := waddrmgr.ScopeAddrSchema{
		ExternalAddrType: waddrmgr.RawPubKey,
		InternalAddrType: waddrmgr.RawPubKey,
	}
	createdAt := time.Date(
		2026, time.August, 15, 9, 30, 0, 0, time.UTC,
	)
	tests := []struct {
		name              string
		walletFingerprint uint32
		store             db.AccountInfo
		want              AccountInfo
	}{
		{
			name: "sql present zero optionals",
			store: db.AccountInfo{
				AccountID:          &storeAccountID,
				AccountNumber:      &storeAccountZero,
				AccountName:        "sql derived",
				ExternalKeyCount:   2,
				InternalKeyCount:   3,
				ImportedKeyCount:   4,
				ConfirmedBalance:   btcutil.Amount(5),
				UnconfirmedBalance: btcutil.Amount(6),
				IsWatchOnly:        true,
				CreatedAt:          createdAt,
				KeyScope: db.KeyScope{
					Purpose: 49,
					Coin:    0,
				},
				AddrSchema: db.ScopeAddrSchema{
					ExternalAddrType: db.NestedWitnessPubKey,
					InternalAddrType: db.WitnessPubKey,
				},
				PublicKey:            []byte{7, 8, 9},
				MasterKeyFingerprint: &storeFingerprintZero,
			},
			want: AccountInfo{
				AccountNumber:      &publicAccountZero,
				AccountName:        "sql derived",
				ExternalKeyCount:   2,
				InternalKeyCount:   3,
				ImportedKeyCount:   4,
				ConfirmedBalance:   btcutil.Amount(5),
				UnconfirmedBalance: btcutil.Amount(6),
				IsWatchOnly:        true,
				CreatedAt:          createdAt,
				KeyScope: waddrmgr.KeyScope{
					Purpose: 49,
					Coin:    0,
				},
				AddrSchema: waddrmgr.ScopeAddrSchema{
					ExternalAddrType: waddrmgr.NestedWitnessPubKey,
					InternalAddrType: waddrmgr.WitnessPubKey,
				},
				PublicKey:            []byte{7, 8, 9},
				MasterKeyFingerprint: &publicFingerprintZero,
			},
		},
		{
			name: "modern kvdb absent optionals",
			store: db.AccountInfo{
				IsImported: true,
			},
			want: AccountInfo{
				IsImported: true,
				AddrSchema: rawSchema,
			},
		},
		{
			name:              "modern kvdb ignores stale fingerprint",
			walletFingerprint: uint32(publicFingerprintSet),
			store: db.AccountInfo{
				AccountNumber:        &storeAccountSeven,
				MasterKeyFingerprint: &storeFingerprintStale,
			},
			want: AccountInfo{
				AddrSchema:           rawSchema,
				AccountNumber:        &publicAccountSeven,
				MasterKeyFingerprint: &publicFingerprintSet,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			w := &Wallet{
				masterFingerprint: test.walletFingerprint,
			}

			// Act: Convert one Store snapshot using the wallet fingerprint.
			got, err := w.accountInfoFromStore(&test.store)

			// Assert: Match only public fields, including nil versus zero.
			require.NoError(t, err)
			require.Equal(t, test.want, *got)
		})
	}
}

// TestAccountInfoFromStoreCopiesMutableFields verifies independently converted
// results do not alias Store-owned optionals or public-key bytes.
func TestAccountInfoFromStoreCopiesMutableFields(t *testing.T) {
	t.Parallel()

	// Arrange: Convert the same mutable Store snapshot into two results.
	accountNumber := uint32(2)
	fingerprint := uint32(3)
	store := db.AccountInfo{
		AccountNumber: &accountNumber,
		IsImported:    true,
		AddrSchema: db.ScopeAddrSchema{
			ExternalAddrType: db.WitnessPubKey,
			InternalAddrType: db.WitnessPubKey,
		},
		PublicKey:            []byte{4, 5, 6},
		MasterKeyFingerprint: &fingerprint,
	}
	w := &Wallet{}

	first, err := w.accountInfoFromStore(&store)
	require.NoError(t, err)
	second, err := w.accountInfoFromStore(&store)
	require.NoError(t, err)

	// Act: Mutate one public result as its caller is entitled to do.
	*first.AccountNumber = AccountNumber(20)
	*first.MasterKeyFingerprint = MasterFingerprint(30)
	first.PublicKey[0] = 40

	// Assert: Neither Store data nor the independent result aliases it.
	require.Equal(t, uint32(2), *store.AccountNumber)
	require.Equal(t, uint32(3), *store.MasterKeyFingerprint)
	require.Equal(t, []byte{4, 5, 6}, store.PublicKey)
	require.Equal(t, AccountNumber(2), *second.AccountNumber)
	require.Equal(t, MasterFingerprint(3), *second.MasterKeyFingerprint)
	require.Equal(t, []byte{4, 5, 6}, second.PublicKey)
}

// testRawXPub returns a deterministic serialized extended public key for the
// given network so mock derived-account fixtures carry a valid xpub/tpub.
func testRawXPub(t *testing.T, params *chaincfg.Params) []byte {
	t.Helper()

	root, err := hdkeychain.NewMaster(fixedTestSeed(), params)
	require.NoError(t, err)

	defer root.Zero()

	pub, err := root.Neuter()
	require.NoError(t, err)

	return []byte(pub.String())
}

// TestFormatDerivedAccountPubKey verifies that accountInfoFromStore applies
// SLIP-0132 version bytes to derived non-watch-only BIP-49 and BIP-84 accounts
// across networks while passing through BIP-44, BIP-86, custom, imported, and
// watch-only accounts untouched.
func TestFormatDerivedAccountPubKey(t *testing.T) {
	t.Parallel()

	// Arrange: Define canonical and custom scopes across networks so every
	// test case starts from a real serialized extended public key.
	customScope := waddrmgr.KeyScope{
		Purpose: 1017,
		Coin:    0,
	}

	tests := []struct {
		name        string
		params      *chaincfg.Params
		scope       waddrmgr.KeyScope
		isImported  bool
		isWatchOnly bool
		wantPrefix  string
	}{
		{
			name:       "mainnet bip49 formats ypub",
			params:     &chaincfg.MainNetParams,
			scope:      waddrmgr.KeyScopeBIP0049Plus,
			wantPrefix: "ypub",
		},
		{
			name:       "mainnet bip84 formats zpub",
			params:     &chaincfg.MainNetParams,
			scope:      waddrmgr.KeyScopeBIP0084,
			wantPrefix: "zpub",
		},
		{
			name:       "mainnet bip44 stays xpub",
			params:     &chaincfg.MainNetParams,
			scope:      waddrmgr.KeyScopeBIP0044,
			wantPrefix: "xpub",
		},
		{
			name:       "mainnet custom scope stays xpub",
			params:     &chaincfg.MainNetParams,
			scope:      customScope,
			wantPrefix: "xpub",
		},
		{
			name:       "testnet3 bip49 formats upub",
			params:     &chaincfg.TestNet3Params,
			scope:      waddrmgr.KeyScopeBIP0049Plus,
			wantPrefix: "upub",
		},
		{
			name:       "signet bip84 formats vpub",
			params:     &chaincfg.SigNetParams,
			scope:      waddrmgr.KeyScopeBIP0084,
			wantPrefix: "vpub",
		},
		{
			name:       "simnet bip84 formats zpub",
			params:     &chaincfg.SimNetParams,
			scope:      waddrmgr.KeyScopeBIP0084,
			wantPrefix: "zpub",
		},
		{
			name:       "imported bip84 passes through",
			params:     &chaincfg.MainNetParams,
			scope:      waddrmgr.KeyScopeBIP0084,
			isImported: true,
			wantPrefix: "xpub",
		},
		{
			name:        "watch-only bip84 passes through",
			params:      &chaincfg.MainNetParams,
			scope:       waddrmgr.KeyScopeBIP0084,
			isWatchOnly: true,
			wantPrefix:  "xpub",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Configure a wallet with the target network
			// and a store account snapshot carrying a raw xpub.
			w := &Wallet{
				cfg: Config{
					ChainParams: tc.params,
				},
			}
			storeInfo := db.AccountInfo{
				IsImported:  tc.isImported,
				IsWatchOnly: tc.isWatchOnly,
				KeyScope:    db.KeyScope(tc.scope),
				AddrSchema: db.ScopeAddrSchema{
					ExternalAddrType: db.WitnessPubKey,
					InternalAddrType: db.WitnessPubKey,
				},
				PublicKey: testRawXPub(t, tc.params),
			}

			// Act: Convert the store snapshot into public AccountInfo.
			got, err := w.accountInfoFromStore(&storeInfo)

			// Assert: Prefix matches the expected SLIP-0132 or raw
			// network version and remains a valid extended key.
			require.NoError(t, err)
			require.True(
				t, strings.HasPrefix(
					string(got.PublicKey), tc.wantPrefix,
				),
				"got %q, want prefix %q",
				string(got.PublicKey), tc.wantPrefix,
			)
			_, err = hdkeychain.NewKeyFromString(
				string(got.PublicKey),
			)
			require.NoError(t, err)
		})
	}
}

// TestAccountInfoFromStoreRejectsInvalidSchema verifies a malformed Store
// schema fails conversion instead of producing a partial public result.
func TestAccountInfoFromStoreRejectsInvalidSchema(t *testing.T) {
	t.Parallel()

	// Arrange: Return an unsupported Store schema through a started wallet
	// so conversion failure must cross the same boundary as lookup failure.
	w, deps := createStartedWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084
	name := testAccountName
	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		Scope: db.KeyScope(scope),
		Name:  &name,
	}).Return(&db.AccountInfo{
		AddrSchema: db.ScopeAddrSchema{
			ExternalAddrType: db.Anchor,
			InternalAddrType: db.WitnessPubKey,
		},
	}, nil).Once()

	// Act: Read through the public API, including Store result conversion.
	got, err := w.GetAccount(
		t.Context(), NewAccountSelectorByName(scope, name),
	)

	// Assert: Retain diagnostics without an internal identity or partial data.
	require.ErrorContains(t, err, "external account address schema")
	require.NotErrorIs(t, err, addresstype.ErrUnknown)
	require.Nil(t, got)
}

// stubAccountDeriveFn holds the master-key material the kvdb
// buildKVDBAccountDeriveFn path consumes.
type stubAccountDeriveFn struct {
	encryptedSeed        []byte
	plaintextMasterKey   []byte
	masterKey            *hdkeychain.ExtendedKey
	masterKeyFingerprint uint32
}

// newStubAccountDeriveFn builds a deterministic master key + the byte
// strings the GetEncryptedHDSeed/Decrypt mocks return.
func newStubAccountDeriveFn(t *testing.T) stubAccountDeriveFn {
	t.Helper()

	masterKey, err := hdkeychain.NewMaster(fixedTestSeed(), &chainParams)
	require.NoError(t, err)

	fingerprint, err := masterKeyFingerprint(masterKey)
	require.NoError(t, err)

	plaintext := []byte(masterKey.String())
	encrypted := append([]byte("enc:"), plaintext...)

	return stubAccountDeriveFn{
		encryptedSeed:        encrypted,
		plaintextMasterKey:   plaintext,
		masterKey:            masterKey,
		masterKeyFingerprint: fingerprint,
	}
}

// expectAccountDeriveSetup supplies the encrypted bytes the kvdb path reads
// before the Store transaction, without expecting key decryption.
func expectAccountDeriveSetup(t *testing.T, deps *mockWalletDeps,
	stub stubAccountDeriveFn) {

	t.Helper()

	deps.store.On("GetEncryptedHDSeed", mock.Anything, uint32(0)).
		Return(append([]byte(nil), stub.encryptedSeed...), nil).Once()
}

// hardenedKey converts a plain BIP32 child index to its hardened
// counterpart by adding hdkeychain.HardenedKeyStart.
func hardenedKey(key uint32) uint32 {
	return key + hdkeychain.HardenedKeyStart
}

// deriveAcctPubKey walks the supplied hardened BIP32 path under root
// using the scope's Purpose+Coin prefix, then returns the public
// (Neuter'd) extended key of the resulting account.
func deriveAcctPubKey(t *testing.T, root *hdkeychain.ExtendedKey,
	scope waddrmgr.KeyScope, paths ...uint32) *hdkeychain.ExtendedKey {

	t.Helper()

	path := []uint32{hardenedKey(scope.Purpose), hardenedKey(scope.Coin)}
	path = append(path, paths...)

	var (
		currentKey = root
		err        error
	)
	for _, pathPart := range path {
		currentKey, err = currentKey.Derive(pathPart)
		require.NoError(t, err)
	}

	// The Neuter() method checks the version and doesn't know any
	// non-standard methods. We need to convert them to standard, neuter,
	// then convert them back with the target extended public key version.
	pubVersionBytes := make([]byte, 4)
	copy(pubVersionBytes, chainParams.HDPublicKeyID[:])

	switch {
	case strings.HasPrefix(root.String(), "uprv"):
		binary.BigEndian.PutUint32(pubVersionBytes, uint32(
			waddrmgr.HDVersionTestNetBIP0049,
		))

	case strings.HasPrefix(root.String(), "vprv"):
		binary.BigEndian.PutUint32(pubVersionBytes, uint32(
			waddrmgr.HDVersionTestNetBIP0084,
		))
	}

	currentKey, err = currentKey.CloneWithVersion(
		chainParams.HDPrivateKeyID[:],
	)
	require.NoError(t, err)
	currentKey, err = currentKey.Neuter()
	require.NoError(t, err)
	currentKey, err = currentKey.CloneWithVersion(pubVersionBytes)
	require.NoError(t, err)

	return currentKey
}

const (
	// testAccountName is a constant for the account name used in the tests.
	testAccountName = "test"
)

// expectAccountNameAvailable makes the account-name preflight report that the
// requested name is unused.
func expectAccountNameAvailable(deps *mockWalletDeps,
	scope waddrmgr.KeyScope, name string) {

	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID:    0,
		Scope:       db.KeyScope(scope),
		Name:        &name,
		SkipBalance: true,
	}).Return((*db.AccountInfo)(nil), db.ErrAccountNotFound).Once()
}

// TestPropertiesToAccountInfoLockedDerivedNotMisclassified verifies that a
// locked derived account is not classified as an imported account.
func TestPropertiesToAccountInfoLockedDerivedNotMisclassified(t *testing.T) {
	t.Parallel()

	const masterFingerprint uint32 = 0xDEADBEEF

	info := propertiesToAccountInfo(&waddrmgr.AccountProperties{
		AccountNumber: 7,
		AccountName:   "locked derived",
		IsWatchOnly:   true,
	}, 123, false, false, masterFingerprint)

	require.NotNil(t, info.AccountNumber)
	require.Equal(t, uint32(7), *info.AccountNumber)
	require.False(t, info.IsImported)
	require.False(t, info.IsWatchOnly)
	require.NotNil(t, info.MasterKeyFingerprint)
	require.Equal(t, masterFingerprint, *info.MasterKeyFingerprint)
}

// TestValidateExtendedPubKeyNil verifies that a nil account key is rejected
// with an error instead of panicking.
func TestValidateExtendedPubKeyNil(t *testing.T) {
	t.Parallel()

	err := validateExtendedPubKey(nil, true, &chaincfg.MainNetParams)
	require.ErrorIs(t, err, ErrInvalidAccountKey)
}

// TestPropertiesToAccountInfoImportedClassifiedAndMasked verifies that an
// imported account keeps imported-only account-info semantics.
func TestPropertiesToAccountInfoImportedClassifiedAndMasked(t *testing.T) {
	t.Parallel()

	const importedFingerprint uint32 = 12345

	info := propertiesToAccountInfo(&waddrmgr.AccountProperties{
		AccountNumber:        7,
		AccountName:          "imported",
		IsWatchOnly:          true,
		MasterKeyFingerprint: importedFingerprint,
	}, 123, true, false, 0xDEADBEEF)

	require.Nil(t, info.AccountNumber)
	require.True(t, info.IsImported)
	require.True(t, info.IsWatchOnly)
	require.Nil(t, info.MasterKeyFingerprint)
}

// TestListAccounts verifies ListAccounts returns account snapshots with the
// wallet-level derived-account master fingerprint applied.
func TestListAccounts(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)

	// Seed a non-zero cached master fingerprint so the derived-account
	// override path in listAccountInfos produces an observable value on
	// each entry.
	const masterFP uint32 = 0xDEADBEEF

	w.masterFingerprint = masterFP
	accountNumber := uint32(0)

	bip84 := db.KeyScope{
		Purpose: waddrmgr.KeyScopeBIP0084.Purpose,
		Coin:    waddrmgr.KeyScopeBIP0084.Coin,
	}

	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 0,
	}).Return([]db.AccountInfo{
		{
			AccountNumber: &accountNumber,
			AccountName:   "default",
			KeyScope:      bip84,
			PublicKey:     testRawXPub(t, w.cfg.ChainParams),
		},
	}, nil).Once()

	accounts, err := w.ListAccounts(t.Context())
	require.NoError(t, err)

	require.Len(t, accounts, 1)
	require.Equal(t, "default", accounts[0].AccountName)
	require.NotNil(t, accounts[0].MasterKeyFingerprint)
	require.Equal(t, MasterFingerprint(masterFP),
		*accounts[0].MasterKeyFingerprint)

	// Arrange: Cancel after the required Store calls have been consumed;
	// the existing Once expectations forbid any additional Store access.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Retry through this method's independent admission boundary.
	_, err = w.ListAccounts(ctx)

	// Assert: Admission preserves cancellation without another Store call.
	require.ErrorIs(t, err, context.Canceled)
}

// TestListAccountsByScope verifies the scope filter narrows the query.
func TestListAccountsByScope(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope{
		Purpose: scope.Purpose,
		Coin:    scope.Coin,
	}
	accountNumber := uint32(0)

	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 0,
		Scope:    &dbScope,
	}).Return([]db.AccountInfo{
		{
			AccountNumber: &accountNumber,
			AccountName:   "default",
			KeyScope:      dbScope,
			PublicKey:     testRawXPub(t, w.cfg.ChainParams),
		},
	}, nil).Once()

	accounts, err := w.ListAccountsByScope(t.Context(), scope)
	require.NoError(t, err)
	require.Len(t, accounts, 1)

	// Arrange: Cancel after the required Store calls have been consumed;
	// the existing Once expectations forbid any additional Store access.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Retry through this method's independent admission boundary.
	_, err = w.ListAccountsByScope(ctx, scope)

	// Assert: Admission preserves cancellation without another Store call.
	require.ErrorIs(t, err, context.Canceled)
}

// TestListAccountsByScopeUnknownScope verifies list failures do not expose
// backend error identities.
func TestListAccountsByScopeUnknownScope(t *testing.T) {
	t.Parallel()

	// Arrange: Require a filtered Store read to fail with its internal scope
	// sentinel.
	w, deps := createStartedWalletWithMocks(t)

	scope := waddrmgr.KeyScope{
		Purpose: 123,
		Coin:    456,
	}
	dbScope := db.KeyScope(scope)
	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 0,
		Scope:    &dbScope,
	}).Return(nil, db.ErrUnknownKeyScope).Once()

	// Act: List the unknown scope through the public read boundary.
	_, err := w.ListAccountsByScope(t.Context(), scope)

	// Assert: Keep the diagnostic text without inventing a validation identity.
	require.ErrorContains(t, err, db.ErrUnknownKeyScope.Error())
	require.NotErrorIs(t, err, db.ErrUnknownKeyScope)
	require.NotErrorIs(t, err, ErrInvalidParam)
}

// TestListAccountsByName verifies the name filter narrows the query.
func TestListAccountsByName(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)

	name := testAccountName
	dbScope := db.KeyScope{
		Purpose: waddrmgr.KeyScopeBIP0084.Purpose,
		Coin:    waddrmgr.KeyScopeBIP0084.Coin,
	}
	accountNumber := uint32(1)

	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 0,
		Name:     &name,
	}).Return([]db.AccountInfo{
		{
			AccountNumber: &accountNumber,
			AccountName:   testAccountName,
			KeyScope:      dbScope,
			PublicKey:     testRawXPub(t, w.cfg.ChainParams),
		},
	}, nil).Once()

	accounts, err := w.ListAccountsByName(t.Context(), testAccountName)
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	require.Equal(t, testAccountName, accounts[0].AccountName)

	// Arrange: Cancel after the required Store calls have been consumed;
	// the existing Once expectations forbid any additional Store access.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Retry through this method's independent admission boundary.
	_, err = w.ListAccountsByName(ctx, testAccountName)

	// Assert: Admission preserves cancellation without another Store call.
	require.ErrorIs(t, err, context.Canceled)
}

// TestListAccountsByNameIncludesImportedPseudoAccount verifies that the
// AccountInfo read surface keeps waddrmgr's legacy imported-address
// pseudo-account queryable by name.
func TestListAccountsByNameIncludesImportedPseudoAccount(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope{
		Purpose: scope.Purpose,
		Coin:    scope.Coin,
	}
	name := waddrmgr.ImportedAddrAccountName

	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 0,
		Name:     &name,
	}).Return([]db.AccountInfo{
		{
			AccountName:      waddrmgr.ImportedAddrAccountName,
			IsImported:       true,
			KeyScope:         dbScope,
			ImportedKeyCount: 2,
		},
	}, nil).Once()

	accounts, err := w.ListAccountsByName(t.Context(), name)
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	require.Equal(t, waddrmgr.ImportedAddrAccountName,
		accounts[0].AccountName)
	require.True(t, accounts[0].IsImported)
	require.Nil(t, accounts[0].AccountNumber)
	require.Equal(t, uint32(2), accounts[0].ImportedKeyCount)
}

// TestListAccountsByNameNoMatch verifies the store-backed API returns an empty
// list when the account name is absent.
func TestListAccountsByNameNoMatch(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)

	name := "non-existent"
	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 0,
		Name:     &name,
	}).Return([]db.AccountInfo(nil), nil).Once()

	accounts, err := w.ListAccountsByName(t.Context(), name)
	require.NoError(t, err)
	require.Empty(t, accounts)
}

// TestGetAccount verifies GetAccount returns the snapshot from a single
// cache.GetAccount read, using the balance attached to that snapshot.
func TestGetAccount(t *testing.T) {
	t.Parallel()

	// Arrange: return a stored exclusion policy on a spendable account so
	// the public snapshot must use persisted data, not custody or a default.
	w, deps := createStartedWalletWithMocks(t)

	// Seed a non-zero cached master fingerprint so the
	// derived-account override path produces an observable value.
	// The mocked store deliberately returns an absent fingerprint,
	// matching a legacy derived row with no kvdb side-bucket entry,
	// so the wallet-level fallback surfaces the value to the caller.
	const masterFP uint32 = 0xDEADBEEF

	w.masterFingerprint = masterFP

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope{
		Purpose: scope.Purpose,
		Coin:    scope.Coin,
	}
	name := testAccountName
	accountNumber := uint32(1)

	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: 0,
		Scope:    dbScope,
		Name:     &name,
	}).Return(&db.AccountInfo{
		AccountNumber:      &accountNumber,
		AccountName:        name,
		KeyScope:           dbScope,
		PublicKey:          testRawXPub(t, w.cfg.ChainParams),
		ConfirmedBalance:   100,
		UnconfirmedBalance: 23,
		NoChainSync:        true,
	}, nil).Once()

	// Act: read the account through the public API and its Store snapshot.
	selector := NewAccountSelectorByName(scope, name)
	info, err := w.GetAccount(t.Context(), selector)

	// Assert: policy, identity, and balances survive the Wallet conversion,
	// and the single expected Store read supplies the complete result.
	require.NoError(t, err)
	require.True(t, info.NoChainSync)
	require.NotNil(t, info.AccountNumber)
	require.Equal(t, AccountNumber(1), *info.AccountNumber)
	require.Equal(t, name, info.AccountName)
	require.Equal(t, btcutil.Amount(100), info.ConfirmedBalance)
	require.Equal(t, btcutil.Amount(23), info.UnconfirmedBalance)
	require.NotNil(t, info.MasterKeyFingerprint)
	require.Equal(t, MasterFingerprint(masterFP),
		*info.MasterKeyFingerprint)

	// Arrange: Cancel after the required Store calls have been consumed;
	// the existing Once expectations forbid any additional Store access.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Retry through this method's independent admission boundary.
	_, err = w.GetAccount(ctx, selector)

	// Assert: Admission preserves cancellation without another Store call.
	require.ErrorIs(t, err, context.Canceled)
}

// TestGetAccountByNumber verifies GetAccount forwards a numeric selector as
// an account-number db.GetAccountQuery and returns the complete snapshot.
func TestGetAccountByNumber(t *testing.T) {
	t.Parallel()

	// Arrange: Expect a numeric lookup query with Name unset and return a
	// populated Store snapshot for account number 1.
	w, deps := createStartedWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope(scope)
	rawNum := uint32(1)
	num := AccountNumber(rawNum)
	name := testAccountName

	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID:      0,
		Scope:         dbScope,
		AccountNumber: &rawNum,
	}).Return(&db.AccountInfo{
		AccountNumber:      &rawNum,
		AccountName:        name,
		KeyScope:           dbScope,
		PublicKey:          testRawXPub(t, w.cfg.ChainParams),
		ConfirmedBalance:   100,
		UnconfirmedBalance: 23,
	}, nil).Once()

	// Act: Query the account through a numeric selector to exercise the
	// request-to-Store db.GetAccountQuery construction and AccountInfo
	// conversion path.
	info, err := w.GetAccount(
		t.Context(), NewAccountSelectorByNumber(scope, num),
	)

	// Assert: The returned snapshot matches the numeric Store entry.
	require.NoError(t, err)
	require.NotNil(t, info.AccountNumber)
	require.Equal(t, num, *info.AccountNumber)
	require.Equal(t, name, info.AccountName)
	require.Equal(t, scope, info.KeyScope)
	require.Equal(t, btcutil.Amount(100), info.ConfirmedBalance)
	require.Equal(t, btcutil.Amount(23), info.UnconfirmedBalance)
}

// TestGetAccountInvalidSelector verifies an invalid AccountSelector is rejected
// with ErrInvalidParam wrapping ErrInvalidAccountSelector before lifecycle or
// Store access.
func TestGetAccountInvalidSelector(t *testing.T) {
	t.Parallel()

	// Arrange: Use an unstarted Wallet with no Store expectations so passing
	// validation or reaching Store fails immediately.
	w, _ := createTestWalletWithMocks(t)

	// Act: Invoke GetAccount with a zero-value selector on an unstarted
	// Wallet so a valid pass or Store access would fail lifecycle checks.
	account, err := w.GetAccount(t.Context(), AccountSelector{})

	// Assert: Validation rejects the selector before lifecycle checks.
	require.Nil(t, account)
	require.ErrorIs(t, err, ErrInvalidParam)
	require.ErrorIs(t, err, ErrInvalidAccountSelector)
	require.NotErrorIs(t, err, ErrStateForbidden)
}

// TestGetAccountIncludesImportedPseudoAccount verifies that the AccountInfo
// read surface keeps waddrmgr's legacy imported-address pseudo-account
// queryable by name.
func TestGetAccountIncludesImportedPseudoAccount(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope{
		Purpose: scope.Purpose,
		Coin:    scope.Coin,
	}
	name := waddrmgr.ImportedAddrAccountName

	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: 0,
		Scope:    dbScope,
		Name:     &name,
	}).Return(&db.AccountInfo{
		AccountName:      waddrmgr.ImportedAddrAccountName,
		IsImported:       true,
		KeyScope:         dbScope,
		ImportedKeyCount: 3,
	}, nil).Once()

	account, err := w.GetAccount(
		t.Context(), NewAccountSelectorByName(scope, name),
	)
	require.NoError(t, err)
	require.Equal(t, waddrmgr.ImportedAddrAccountName, account.AccountName)
	require.True(t, account.IsImported)
	require.Nil(t, account.AccountNumber)
	require.Equal(t, uint32(3), account.ImportedKeyCount)
}

// TestGetAccountErrors verifies lookup failures cross the public boundary
// without exposing Store or legacy manager identities.
func TestGetAccountErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		storeErr error
		want     error
	}{
		{
			name:     "store error",
			storeErr: errDBMock,
		},
		{
			name:     "deadline",
			storeErr: fmt.Errorf("lookup: %w", context.DeadlineExceeded),
			want:     context.DeadlineExceeded,
		},
		{
			name:     "cancellation",
			storeErr: fmt.Errorf("lookup: %w", context.Canceled),
			want:     context.Canceled,
		},
		{
			name: "legacy missing account",
			storeErr: fmt.Errorf("lookup: %w", waddrmgr.ManagerError{
				ErrorCode: waddrmgr.ErrAccountNotFound,
			}),
			want: ErrAccountNotFound,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Start a Wallet and require the exact account query
			// to return the error identity under test once.
			w, deps := createStartedWalletWithMocks(t)
			scope := waddrmgr.KeyScopeBIP0084
			name := testAccountName
			deps.store.On(
				"GetAccount", mock.Anything, db.GetAccountQuery{
					WalletID: 0,
					Scope:    db.KeyScope(scope),
					Name:     &name,
				},
			).Return((*db.AccountInfo)(nil), test.storeErr).Once()

			// Act: Route the lookup through mainLoop and its concurrent
			// account handler.
			_, err := w.GetAccount(
				t.Context(),
				NewAccountSelectorByName(scope, name),
			)

			// Assert: Known outcomes use wallet identities while unknown
			// failures retain only their diagnostic text.
			require.ErrorContains(t, err, test.storeErr.Error())

			if test.want != nil {
				require.ErrorIs(t, err, test.want)
			}

			require.NotErrorIs(t, err, test.storeErr)

			var managerErr waddrmgr.ManagerError
			require.NotErrorAs(t, err, &managerErr)
		})
	}
}

// TestGetAccountLifecycle verifies pre-start and terminal calls are rejected
// before the Store can be reached.
func TestGetAccountLifecycle(t *testing.T) {
	t.Parallel()

	// Arrange: Create a fresh Wallet with no GetAccount expectation because
	// neither lifecycle state should admit Store access.
	w, _ := createTestWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084

	// Act: Attempt a lookup before Start, then make the Wallet terminal and
	// attempt the same lookup through the retained pointer.
	selector := NewAccountSelectorByName(scope, testAccountName)
	_, initializedErr := w.GetAccount(t.Context(), selector)
	require.NoError(t, w.stop())
	_, stoppedErr := w.GetAccount(t.Context(), selector)

	// Assert: Initialized retains the broad state error, terminal access
	// gains the specific sentinel, and neither attempt reaches Store.
	require.ErrorIs(t, initializedErr, ErrStateForbidden)
	require.NotErrorIs(t, initializedErr, ErrWalletStopped)
	require.ErrorIs(t, stoppedErr, ErrWalletStopped)
}

// TestGetAccountConcurrentDrain verifies account lookups overlap, accepted
// work delays Stop, and a late lookup is rejected before Store access.
func TestGetAccountConcurrentDrain(t *testing.T) {
	t.Parallel()

	// Arrange: Block two exact Store calls after they enter. Observing both
	// entries before release proves mainLoop launched the handlers in
	// parallel instead of executing either lookup inline.
	w, deps := createStartedWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084
	name := testAccountName
	accountNumber := uint32(1)
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: 0,
		Scope:    db.KeyScope(scope),
		Name:     &name,
	}).Run(func(mock.Arguments) {
		entered <- struct{}{}
		<-release
	}).Return(&db.AccountInfo{
		AccountNumber: &accountNumber,
		AccountName:   name,
		KeyScope:      db.KeyScope(scope),
		PublicKey:     testRawXPub(t, w.cfg.ChainParams),
	}, nil).Twice()

	selector := NewAccountSelectorByName(scope, name)

	results := make(chan accountResp, 2)

	for range 2 {
		go func() {
			info, err := w.GetAccount(t.Context(), selector)
			results <- accountResp{info: info, err: err}
		}()
	}

	for range 2 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("account lookups did not overlap")
		}
	}

	// Act: Begin Stop while both accepted handlers are blocked, then issue
	// a third lookup after lifetime cancellation has closed admission.
	stopResult := make(chan error, 1)
	go func() {
		stopResult <- w.stop()
	}()

	<-w.lifetimeCtx.Done()
	_, lateErr := w.GetAccount(t.Context(), selector)

	// Assert: The late call is rejected and Stop remains blocked until both
	// accepted handlers deliver ordinary results.
	require.ErrorIs(t, lateErr, ErrWalletStopped)

	select {
	case err := <-stopResult:
		t.Fatalf("Stop returned before account handlers: %v", err)
	default:
	}

	close(release)

	for range 2 {
		result := <-results
		require.NoError(t, result.err)
		require.NotNil(t, result.info)
	}

	require.NoError(t, <-stopResult)
}

// TestGetAccountCanceledCallerDrains verifies caller cancellation does not
// release an accepted lookup from the Wallet's shutdown responsibility.
func TestGetAccountCanceledCallerDrains(t *testing.T) {
	t.Parallel()

	// Arrange: Accept one lookup whose Store call ignores caller
	// cancellation until the test explicitly releases it.
	w, deps := createStartedWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084
	name := testAccountName
	entered := make(chan struct{})
	release := make(chan struct{})
	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: 0,
		Scope:    db.KeyScope(scope),
		Name:     &name,
	}).Run(func(mock.Arguments) {
		close(entered)
		<-release
	}).Return(&db.AccountInfo{
		AccountName: name,
		KeyScope:    db.KeyScope(scope),
		PublicKey:   testRawXPub(t, w.cfg.ChainParams),
	}, nil).Once()

	ctx, cancel := context.WithCancel(t.Context())
	callResult := make(chan error, 1)

	go func() {
		_, err := w.GetAccount(
			ctx, NewAccountSelectorByName(scope, name),
		)
		callResult <- err
	}()

	<-entered

	// Act: Cancel only the caller, wait for its prompt return, then begin
	// Wallet shutdown while the accepted handler still owns Store work.
	cancel()
	require.ErrorIs(t, <-callResult, context.Canceled)

	stopResult := make(chan error, 1)
	go func() {
		stopResult <- w.stop()
	}()

	<-w.lifetimeCtx.Done()

	// Assert: Stop waits after the caller has gone until Store release lets
	// the buffered handler response complete without a stranded goroutine.
	select {
	case err := <-stopResult:
		t.Fatalf("Stop returned before canceled caller's handler: %v", err)
	default:
	}

	close(release)
	require.NoError(t, <-stopResult)
}

// TestNewAccount verifies NewAccount routes through
// w.store.CreateDerivedAccount.
func TestNewAccount(t *testing.T) {
	t.Parallel()

	// Arrange: Admit spendable derivation and require one exact Store write.
	w, deps := createUnlockedWalletWithMocks(t)
	stub := newStubAccountDeriveFn(t)

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope{
		Purpose: scope.Purpose,
		Coin:    scope.Coin,
	}
	accountNumber := uint32(1)

	expectAccountNameAvailable(deps, scope, testAccountName)
	expectAccountDeriveSetup(t, deps, stub)
	// The Store callback owns decryption. Return a fresh plaintext copy so
	// its post-parse zeroing cannot alter the shared derivation fixture.
	deps.vault.On("Decrypt", waddrmgr.CKTPrivate, stub.encryptedSeed).
		Return(append([]byte(nil), stub.plaintextMasterKey...), nil).Once()
	deps.vault.On("Encrypt", waddrmgr.CKTPrivate, mock.Anything).
		Return([]byte("encrypted account"), nil).Once()
	// NewAccount waits for the handler result before these values are asserted.
	var deriveErr error

	deps.store.On("CreateDerivedAccount", mock.Anything,
		db.CreateDerivedAccountParams{
			WalletID:    0,
			Scope:       dbScope,
			Name:        testAccountName,
			NoChainSync: false,
		}, mock.Anything).Return(
		&db.AccountInfo{
			AccountNumber: &accountNumber,
			AccountName:   testAccountName,
			KeyScope:      dbScope,
			PublicKey:     testRawXPub(t, w.cfg.ChainParams),
		}, nil,
	).Once().Run(func(args mock.Arguments) {
		// Model the Store invoking derivation only after admission succeeds.
		deriveFn, ok := args.Get(2).(db.AccountDerivationFunc)
		if ok {
			_, deriveErr = deriveFn(
				t.Context(), dbScope, accountNumber, false,
			)
		}
	})

	// Act: Create the account through the public request path.
	account, err := w.NewAccount(t.Context(), NewAccountParams{
		Scope: scope,
		Name:  testAccountName,
	})

	// Assert: The public result reports the number and default sync policy.
	require.NoError(t, err)
	require.NoError(t, deriveErr)
	require.False(t, account.NoChainSync)
	require.Equal(t, AccountNumber(1), *account.AccountNumber)

	// Arrange: Cancel after the required Store calls have been consumed;
	// the existing Once expectations forbid any additional Store access.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Retry through this method's independent admission boundary.
	_, err = w.NewAccount(ctx, NewAccountParams{
		Scope: scope,
		Name:  testAccountName,
	})

	// Assert: Admission preserves cancellation without another Store call.
	require.ErrorIs(t, err, context.Canceled)
}

// TestNewAccountStoreErrors verifies backend creation outcomes use the public
// account error contract.
func TestNewAccountStoreErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		storeErr error
		want     error
	}{
		// A Store collision must expose only the wallet-owned identity.
		{
			name:     "identity collision",
			storeErr: db.ErrAccountIdentityCollision,
			want:     ErrAccountIdentityCollision,
		},
		{
			name:     "sql duplicate",
			storeErr: db.ErrAccountNameConflict,
			want:     ErrAccountAlreadyExists,
		},
		{
			name:     "occupied number",
			storeErr: db.ErrAccountNumberConflict,
			want:     ErrAccountAlreadyExists,
		},
		{
			name: "indeterminate cancellation",
			storeErr: &dbruntime.AmbiguousTxCommitError{
				Err: context.Canceled,
			},
			want: ErrIndeterminateCommit,
		},
		{
			name:     "sql exhaustion",
			storeErr: db.ErrMaxAccountNumberReached,
			want:     ErrAccountDerivationExhausted,
		},
		{
			name: "legacy exhaustion",
			storeErr: waddrmgr.ManagerError{
				ErrorCode: waddrmgr.ErrAccountNumTooHigh,
			},
			want: ErrAccountDerivationExhausted,
		},
		{
			name:     "unknown scope",
			storeErr: db.ErrUnknownKeyScope,
			want:     ErrInvalidParam,
		},
		{
			name:     "absent legacy scope",
			storeErr: db.ErrAccountNotFound,
			want:     ErrAccountNotFound,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: A failed Store write also supplies a candidate account;
			// the public boundary must discard it when exposing the failure.
			w, deps := createUnlockedWalletWithMocks(t)
			stub := newStubAccountDeriveFn(t)
			scope := waddrmgr.KeyScopeBIP0084

			expectAccountNameAvailable(deps, scope, testAccountName)
			expectAccountDeriveSetup(t, deps, stub)
			deps.store.On(
				"CreateDerivedAccount", mock.Anything, mock.Anything,
				mock.Anything,
			).Return(&db.AccountInfo{}, test.storeErr).Once()

			// Act: Create through the public boundary, not the mapper.
			info, err := w.NewAccount(t.Context(), NewAccountParams{
				Scope: scope,
				Name:  testAccountName,
			})

			// Assert: Expose the public outcome and strip the Store cause.
			require.Nil(t, info)
			require.ErrorIs(t, err, test.want)
			require.NotErrorIs(t, err, test.storeErr)
		})
	}
}

// TestNewAccountWatchOnly verifies name conflicts take precedence over the
// watch-only unsupported-operation error.
func TestNewAccountWatchOnly(t *testing.T) {
	t.Parallel()

	// Arrange: A watch-only wallet has one occupied and one free name.
	w, deps := createStartedWalletWithMocks(t)
	w.isWatchOnly = true
	scope := waddrmgr.KeyScopeBIP0084
	occupied := "occupied"
	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID:    0,
		Scope:       db.KeyScope(scope),
		Name:        &occupied,
		SkipBalance: true,
	}).Return(&db.AccountInfo{}, nil).Once()

	expectAccountNameAvailable(deps, scope, testAccountName)

	// Act: Try the occupied name before the free name, without derivation.
	_, err := w.NewAccount(t.Context(), NewAccountParams{
		Scope: scope,
		Name:  occupied,
	})

	// Assert: Name conflict takes precedence over watch-only refusal.
	require.ErrorIs(t, err, ErrAccountAlreadyExists)

	// Act: The free name reaches the wallet-mode check.
	_, err = w.NewAccount(t.Context(), NewAccountParams{
		Scope: scope,
		Name:  testAccountName,
	})

	// Assert: An available name exposes only the public mode refusal.
	require.ErrorIs(t, err, ErrAccountOperationUnsupported)
	require.NotErrorIs(t, err, errWatchOnlyAccountDerivation)
}

// TestNewAccountLocked verifies vault lock errors become wallet state errors.
func TestNewAccountLocked(t *testing.T) {
	t.Parallel()

	// Arrange: Start locked with no Store calls allowed before unlock.
	w, deps := createStartedWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084

	// Act: Try a valid request and an invalid name while still locked.
	_, lockedErr := w.NewAccount(t.Context(), NewAccountParams{
		Scope: scope,
		Name:  testAccountName,
	})
	_, invalidErr := w.NewAccount(t.Context(), NewAccountParams{
		Scope: scope,
		Name:  "",
	})

	// Assert: Admission refuses signing but still classifies invalid names.
	require.ErrorIs(t, lockedErr, ErrStateForbidden)
	require.ErrorIs(t, invalidErr, ErrInvalidParam)

	// Arrange: Unlock admission but let the Vault report a subsequent lock.
	w.state.toUnlocked()
	expectAccountNameAvailable(deps, scope, testAccountName)
	deps.store.On("GetEncryptedHDSeed", mock.Anything, uint32(0)).
		Return([]byte("encrypted"), nil).Once()
	deps.vault.On("Decrypt", waddrmgr.CKTPrivate, mock.Anything).
		Return(nil, keyvault.ErrVaultLocked).Once()

	// The Store invokes derivation after its scope check. Record the callback
	// error for assertions after the admitted handler returns.
	var deriveErr error

	deps.store.On("CreateDerivedAccount", mock.Anything, mock.Anything,
		mock.Anything).Return(nil, keyvault.ErrVaultLocked).Once().Run(
		func(args mock.Arguments) {
			deriveFn, ok := args.Get(2).(db.AccountDerivationFunc)
			if ok {
				_, deriveErr = deriveFn(
					t.Context(), db.KeyScope(scope), 1, false,
				)
			}
		},
	)

	// Act: Reach the Vault through account creation after admission.
	_, err := w.NewAccount(t.Context(), NewAccountParams{
		Scope: scope,
		Name:  testAccountName,
	})

	// Assert: A later Vault failure has the same wallet-owned state identity.
	require.ErrorIs(t, deriveErr, keyvault.ErrVaultLocked)
	require.ErrorIs(t, err, ErrStateForbidden)
	require.NotErrorIs(t, err, keyvault.ErrVaultLocked)
}

// TestNewAccountNoChainSyncUnsupported verifies sequential creation refuses
// exclusion before preparing secrets or mutating accounts.
func TestNewAccountNoChainSyncUnsupported(t *testing.T) {
	t.Parallel()

	// Arrange: allow the existing admission checks on an unlocked wallet
	// with an available name. Strict mocks have no secret or write
	// expectations, so crossing into creation would fail this test.
	w, deps := createUnlockedSQLWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084

	expectAccountNameAvailable(deps, scope, testAccountName)

	// Act: request exclusion without an exact account number through the
	// admitted public API, which otherwise selects sequential allocation.
	account, err := w.NewAccount(t.Context(), NewAccountParams{
		Scope:       scope,
		Name:        testAccountName,
		NoChainSync: true,
	})

	// Assert: the stable unsupported error returns no account, and only the
	// required read-only admission calls reach the Store and Vault.
	require.ErrorIs(t, err, ErrAccountOperationUnsupported)
	require.Nil(t, account)
}

// TestNewAccountMissingHDSeedDefersToStore verifies that neutered-root kvdb
// wallets can let the store fall back to scoped coin-type key derivation.
func TestNewAccountMissingHDSeedDefersToStore(t *testing.T) {
	t.Parallel()

	// Arrange: Allow derivation admission but return a missing root seed so the
	// Store can use its scoped fallback.
	w, deps := createUnlockedWalletWithMocks(t)

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope{
		Purpose: scope.Purpose,
		Coin:    scope.Coin,
	}
	accountNumber := uint32(1)

	expectAccountNameAvailable(deps, scope, testAccountName)
	deps.store.On("GetEncryptedHDSeed", mock.Anything, uint32(0)).
		Return(nil, db.ErrSecretNotFound).Once()
	deps.store.On("CreateDerivedAccount", mock.Anything,
		db.CreateDerivedAccountParams{
			WalletID: 0,
			Scope:    dbScope,
			Name:     testAccountName,
		}, mock.MatchedBy(func(deriveFn db.AccountDerivationFunc) bool {
			if deriveFn == nil {
				return false
			}

			derived, err := deriveFn(t.Context(), dbScope, 1, false)

			return derived == nil && errors.Is(err, db.ErrSecretNotFound)
		})).Return(&db.AccountInfo{
		AccountNumber: &accountNumber,
		AccountName:   testAccountName,
		KeyScope:      dbScope,
		PublicKey:     testRawXPub(t, w.cfg.ChainParams),
	}, nil).Once()

	// Act: Create the account through the fallback-capable Store call.
	account, err := w.NewAccount(t.Context(), NewAccountParams{
		Scope: scope,
		Name:  testAccountName,
	})

	// Assert: The Store result succeeds despite the absent master seed.
	require.NoError(t, err)
	require.Equal(t, AccountNumber(1), *account.AccountNumber)
}

// TestNewAccountSQLDerivesInVault verifies SQL account creation gets its
// account material from the key vault. Wallet must not read the encrypted HD
// root or decrypt it: the strict mocks expect neither call.
func TestNewAccountSQLDerivesInVault(t *testing.T) {
	t.Parallel()

	// Arrange: The vault serves exactly one derivation for account 1.
	w, deps := createUnlockedSQLWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope(scope)
	accountNumber := uint32(1)
	derived := &db.DerivedAccountData{
		PublicKey:            []byte("account xpub"),
		EncryptedPrivateKey:  []byte("sealed account xprv"),
		MasterKeyFingerprint: 0x01020304,
	}

	expectAccountNameAvailable(deps, scope, testAccountName)
	deps.vault.On("DeriveAccount", scope, accountNumber).Return(
		derived, nil,
	).Once()

	// The Store runs the callback inside its write transaction.
	var (
		got       *db.DerivedAccountData
		deriveErr error
	)

	deps.store.On("CreateDerivedAccount", mock.Anything,
		db.CreateDerivedAccountParams{
			WalletID: w.id,
			Scope:    dbScope,
			Name:     testAccountName,
		}, mock.Anything).Return(&db.AccountInfo{
		AccountNumber: &accountNumber,
		AccountName:   testAccountName,
		KeyScope:      dbScope,
		PublicKey:     testRawXPub(t, w.cfg.ChainParams),
	}, nil).Once().Run(func(args mock.Arguments) {
		deriveFn, ok := args.Get(2).(db.AccountDerivationFunc)
		if !ok {
			return
		}

		got, deriveErr = deriveFn(t.Context(), dbScope, accountNumber, false)
	})

	// Act: Create the next account through the public request path.
	account, err := w.NewAccount(t.Context(), NewAccountParams{
		Scope: scope,
		Name:  testAccountName,
	})

	// Assert: The Store received the vault's material unchanged.
	require.NoError(t, err)
	require.Equal(t, AccountNumber(1), *account.AccountNumber)
	require.NoError(t, deriveErr)
	require.Same(t, derived, got)
}

// TestRenameAccount verifies RenameAccount routes through the Store and
// translates account-name validation failures.
func TestRenameAccount(t *testing.T) {
	t.Parallel()

	// Arrange: Require a free target and a rename with exact account names.
	w, deps := createStartedWalletWithMocks(t)

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScope{
		Purpose: scope.Purpose,
		Coin:    scope.Coin,
	}

	expectAccountNameAvailable(deps, scope, "renamed")
	deps.store.On("RenameAccount", mock.Anything, db.RenameAccountParams{
		WalletID: 0,
		Scope:    dbScope,
		OldName:  testAccountName,
		NewName:  "renamed",
	}).Return(nil).Once()

	// Act: Rename through the public method and its name preflight.
	err := w.RenameAccount(t.Context(), scope, testAccountName, "renamed")

	// Assert: Successful persistence completes the public rename.
	require.NoError(t, err)

	// Act: Submit an invalid target without permitting another Store call.
	err = w.RenameAccount(t.Context(), scope, testAccountName, "")

	// Assert: Name validation refuses the write with a public identity.
	require.ErrorIs(t, err, ErrInvalidParam)

	// Arrange: Cancel after the required Store calls have been consumed;
	// the existing Once expectations forbid any additional Store access.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Retry through this method's independent admission boundary.
	err = w.RenameAccount(ctx, scope, testAccountName, "renamed")

	// Assert: Admission preserves cancellation without another Store call.
	require.ErrorIs(t, err, context.Canceled)
}

// TestRenameAccountConflicts verifies occupied targets and self-renames share
// the same public conflict error.
func TestRenameAccountConflicts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		oldName string
		newName string
	}{
		{
			name:    "occupied target",
			oldName: "old",
			newName: "occupied",
		},
		{
			name:    "self rename",
			oldName: testAccountName,
			newName: testAccountName,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Occupy the target and allow no persistence call.
			w, deps := createStartedWalletWithMocks(t)
			scope := waddrmgr.KeyScopeBIP0084
			deps.store.On("GetAccount", mock.Anything,
				db.GetAccountQuery{
					WalletID:    0,
					Scope:       db.KeyScope(scope),
					Name:        &test.newName,
					SkipBalance: true,
				}).Return(&db.AccountInfo{}, nil).Once()

			// Act: Attempt the requested rename through public preflight.
			err := w.RenameAccount(
				t.Context(), scope, test.oldName, test.newName,
			)

			// Assert: Both conflicts refuse mutation and identify the target
			// name and scope so callers can diagnose the rejected rename.
			require.ErrorIs(t, err, ErrAccountAlreadyExists)
			require.EqualError(t, err, fmt.Sprintf(
				"account already exists: %q in scope %d/%d",
				test.newName, scope.Purpose, scope.Coin,
			))
		})
	}
}

// TestRenameAccountStoreErrors verifies backend rename outcomes use public
// wallet identities.
func TestRenameAccountStoreErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		storeErr error
		want     error
	}{
		{
			name:     "absent self rename",
			storeErr: db.ErrAccountNotFound,
			want:     ErrAccountNotFound,
		},
		{
			name: "legacy name conflict",
			storeErr: fmt.Errorf("rename: %w", waddrmgr.ManagerError{
				ErrorCode:   waddrmgr.ErrDuplicateAccount,
				Description: "duplicate account",
			}),
			want: ErrAccountAlreadyExists,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Leave the target free, then fail the Store write.
			w, deps := createStartedWalletWithMocks(t)
			scope := waddrmgr.KeyScopeBIP0084
			expectAccountNameAvailable(deps, scope, testAccountName)
			deps.store.On(
				"RenameAccount", mock.Anything, mock.Anything,
			).Return(test.storeErr).Once()

			// Act: Rename through preflight and persistence.
			err := w.RenameAccount(
				t.Context(), scope, testAccountName, testAccountName,
			)

			// Assert: Missing sources and racing conflicts remain distinct.
			require.ErrorIs(t, err, test.want)
			require.NotErrorIs(t, err, test.storeErr)

			var managerErr waddrmgr.ManagerError
			require.NotErrorAs(t, err, &managerErr)
		})
	}
}

// TestImportAccount verifies ordinary, dry-run, and BIP-49 imports preserve
// their distinct Store parameters through the same public request path.
func TestImportAccount(t *testing.T) {
	t.Parallel()

	// Independent DB defaults let the exact Store expectation check that
	// each public request resolves its schema before a scope can be reused.
	witnessSchema := db.ScopeAddrMap[db.KeyScopeBIP0084]
	hybridSchema := db.ScopeAddrMap[db.KeyScopeBIP0049Plus]
	taprootSchema := db.ScopeAddrMap[db.KeyScopeBIP0086]

	// Explicit public and Store values distinguish omission from valid zero
	// while keeping the existing schema rows as nonzero metadata controls.
	publicZero, publicSet := MasterFingerprint(0), MasterFingerprint(0x1234)
	storeZero, storeSet := uint32(0), uint32(0x1234)
	tests := []struct {
		name       string
		purpose    uint32
		version    waddrmgr.HDVersion
		scope      waddrmgr.KeyScope
		addrType   waddrmgr.AddressType
		addrSchema *db.ScopeAddrSchema
		dryRun     bool
		inputFP    *MasterFingerprint
		storeFP    *uint32
	}{
		{
			name:       "persist account without fingerprint",
			purpose:    84,
			version:    waddrmgr.HDVersionTestNetBIP0044,
			scope:      waddrmgr.KeyScopeBIP0084,
			addrType:   waddrmgr.WitnessPubKey,
			addrSchema: &witnessSchema,
		},
		{
			name:       "preview account with zero fingerprint",
			inputFP:    &publicZero,
			storeFP:    &storeZero,
			purpose:    84,
			version:    waddrmgr.HDVersionTestNetBIP0044,
			scope:      waddrmgr.KeyScopeBIP0084,
			addrType:   waddrmgr.WitnessPubKey,
			addrSchema: &witnessSchema,
			dryRun:     true,
		},
		{
			name:     "override address schema",
			inputFP:  &publicSet,
			storeFP:  &storeSet,
			purpose:  49,
			version:  waddrmgr.HDVersionTestNetBIP0049,
			scope:    waddrmgr.KeyScopeBIP0049Plus,
			addrType: waddrmgr.NestedWitnessPubKey,
			addrSchema: &db.ScopeAddrSchema{
				ExternalAddrType: db.NestedWitnessPubKey,
				InternalAddrType: db.NestedWitnessPubKey,
			},
		},
		{
			// A BIP49-version key selects the hybrid scope even though
			// the requested native witness type does not identify BIP49.
			name:       "preserve hybrid schema",
			inputFP:    &publicSet,
			storeFP:    &storeSet,
			purpose:    49,
			version:    waddrmgr.HDVersionTestNetBIP0049,
			scope:      waddrmgr.KeyScopeBIP0049Plus,
			addrType:   waddrmgr.WitnessPubKey,
			addrSchema: &hybridSchema,
			dryRun:     false,
		},
		{
			name:       "resolve taproot schema",
			inputFP:    &publicSet,
			storeFP:    &storeSet,
			purpose:    86,
			version:    waddrmgr.HDVersionTestNetBIP0044,
			scope:      waddrmgr.KeyScopeBIP0086,
			addrType:   waddrmgr.TaprootPubKey,
			addrSchema: &taprootSchema,
			dryRun:     false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Clone the fixture key to the row's HD version so
			// scope selection sees the caller's serialized identity. After
			// name preflight, require one exact Store call carrying the
			// schema and optional origin metadata unchanged.
			w, deps := createStartedWalletWithMocks(t)
			key, _ := importAccountTestKey(t, test.purpose)
			version := make([]byte, 4)
			binary.BigEndian.PutUint32(version, uint32(test.version))
			key, err := key.CloneWithVersion(version)
			require.NoError(t, err)

			expectAccountNameAvailable(deps, test.scope, testAccountName)
			deps.store.On("CreateImportedAccount", mock.Anything,
				db.CreateImportedAccountParams{
					Name:              testAccountName,
					Scope:             db.KeyScope(test.scope),
					MasterFingerprint: test.storeFP,
					PublicKey:         []byte(key.String()),
					AddrSchema:        test.addrSchema,
					DryRun:            test.dryRun,
				}).Return(&db.AccountInfo{
				AccountName: testAccountName,
			}, nil).Once()

			// Act: Import with the versioned XPub and requested address
			// type and optional metadata through public admission.
			info, err := w.ImportAccount(
				t.Context(), ImportAccountParams{
					Name:                 testAccountName,
					XPub:                 key,
					AddrType:             test.addrType,
					MasterKeyFingerprint: test.inputFP,
				}, test.dryRun,
			)

			// Assert: Check the returned identity; shared fixture cleanup
			// verifies the single insert expectation and its branch schema.
			require.NoError(t, err)
			require.False(t, info.NoChainSync)
			require.Equal(t, testAccountName, info.AccountName)
		})
	}
}

// TestImportAccountOccupiedName verifies import checks the derived scope for
// an existing account before mutation.
func TestImportAccountOccupiedName(t *testing.T) {
	t.Parallel()

	// Arrange: Occupy the name in the key-derived scope and allow no write.
	w, deps := createStartedWalletWithMocks(t)
	accountKey, masterFP := importAccountTestKey(t, 84)
	inputFingerprint := MasterFingerprint(masterFP)
	scope := waddrmgr.KeyScopeBIP0084
	name := testAccountName
	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID:    0,
		Scope:       db.KeyScope(scope),
		Name:        &name,
		SkipBalance: true,
	}).Return(&db.AccountInfo{}, nil).Once()

	// Act: Import the public key using the occupied account name.
	_, err := w.ImportAccount(
		t.Context(), ImportAccountParams{
			Name:                 name,
			XPub:                 accountKey,
			AddrType:             waddrmgr.WitnessPubKey,
			MasterKeyFingerprint: &inputFingerprint,
		}, false,
	)

	// Assert: The conflict identity proves preflight refused mutation.
	require.ErrorIs(t, err, ErrAccountAlreadyExists)
}

// TestImportAccountStoreErrors verifies backend import outcomes use public
// wallet identities.
func TestImportAccountStoreErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		storeErr error
		want     error
	}{
		// A Store collision must expose only the wallet-owned identity.
		{
			name:     "identity collision",
			storeErr: db.ErrAccountIdentityCollision,
			want:     ErrAccountIdentityCollision,
		},
		{
			name:     "name conflict",
			storeErr: db.ErrAccountNameConflict,
			want:     ErrAccountAlreadyExists,
		},
		// The shared commit marker must outrank its cancellation cause while
		// the caller remains active, regardless of which SQL backend wrote.
		{
			name: "indeterminate cancellation",
			storeErr: &dbruntime.AmbiguousTxCommitError{
				Err: context.Canceled,
			},
			want: ErrIndeterminateCommit,
		},
		{
			name:     "number conflict",
			storeErr: db.ErrAccountNumberConflict,
			want:     ErrAccountAlreadyExists,
		},
		{
			name:     "unsupported numbered import",
			storeErr: db.ErrAccountOperationUnsupported,
			want:     ErrAccountOperationUnsupported,
		},
		{
			name:     "account sequence exhausted",
			storeErr: db.ErrMaxAccountNumberReached,
			want:     ErrAccountDerivationExhausted,
		},
		{
			name:     "invalid declared branch types",
			storeErr: db.ErrInvalidParam,
			want:     ErrInvalidParam,
		},
		{
			name:     "absent legacy scope",
			storeErr: db.ErrKeyScopeNotFound,
			want:     ErrAccountNotFound,
		},
		{
			name: "locked legacy scope creation",
			storeErr: fmt.Errorf("scope: %w", waddrmgr.ManagerError{
				ErrorCode: waddrmgr.ErrLocked,
			}),
			want: ErrStateForbidden,
		},
		{
			name: "rootless legacy scope creation",
			storeErr: fmt.Errorf("scope: %w", waddrmgr.ManagerError{
				ErrorCode: waddrmgr.ErrWatchingOnly,
			}),
			want: ErrAccountOperationUnsupported,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Let a valid import reach a Store error with a candidate
			// account. Keep the caller active even when the error's cause
			// wraps cancellation, so this tests the delivered result mapping.
			w, deps := createStartedWalletWithMocks(t)
			accountKey, masterFP := importAccountTestKey(t, 84)
			inputFingerprint := MasterFingerprint(masterFP)
			scope := waddrmgr.KeyScopeBIP0084
			expectAccountNameAvailable(deps, scope, testAccountName)
			deps.store.On(
				"CreateImportedAccount", mock.Anything, mock.Anything,
			).Return(&db.AccountInfo{}, test.storeErr).Once()

			// Act: Import through public translation after name preflight.
			info, err := w.ImportAccount(
				t.Context(), ImportAccountParams{
					Name:                 testAccountName,
					XPub:                 accountKey,
					AddrType:             waddrmgr.WitnessPubKey,
					MasterKeyFingerprint: &inputFingerprint,
				}, false,
			)

			// Assert: Discard the candidate and expose the wallet identity;
			// a cancellation cause must not mask a delivered uncertain commit.
			require.Nil(t, info)
			require.ErrorIs(t, err, test.want)
			require.NotErrorIs(t, err, test.storeErr)
			require.NotErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
			require.NotErrorIs(t, err, context.Canceled)

			var managerErr waddrmgr.ManagerError
			require.NotErrorAs(t, err, &managerErr)
		})
	}
}

// TestImportAccountInvalidRequest verifies invalid names and address types use
// wallet-owned validation errors before Store access.
func TestImportAccountInvalidRequest(t *testing.T) {
	t.Parallel()

	// Arrange: Use a started wallet with no Store expectations so invalid
	// requests must fail before persistence.
	w, _ := createStartedWalletWithMocks(t)
	accountKey, masterFP := importAccountTestKey(t, 44)
	inputFingerprint := MasterFingerprint(masterFP)

	// Act: Try an empty account name with valid public key material.
	_, err := w.ImportAccount(
		t.Context(), ImportAccountParams{
			Name:                 "",
			XPub:                 accountKey,
			AddrType:             waddrmgr.WitnessPubKey,
			MasterKeyFingerprint: &inputFingerprint,
		}, false,
	)

	// Assert: Name validation returns the wallet-owned parameter identity.
	require.ErrorIs(t, err, ErrInvalidParam)

	// Act: A valid name allows the unsupported address type to be checked.
	_, err = w.ImportAccount(
		t.Context(), ImportAccountParams{
			Name:                 testAccountName,
			XPub:                 accountKey,
			AddrType:             waddrmgr.PubKeyHash,
			MasterKeyFingerprint: &inputFingerprint,
		}, false,
	)

	// Assert: Address validation also hides internal error identities.
	require.ErrorIs(t, err, ErrInvalidParam)

	// Arrange: Cancel before admission while retaining the same invalid name.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Retry with an already-canceled caller and valid key material.
	_, err = w.ImportAccount(
		ctx, ImportAccountParams{
			Name:                 "",
			XPub:                 accountKey,
			AddrType:             waddrmgr.WitnessPubKey,
			MasterKeyFingerprint: &inputFingerprint,
		}, false,
	)

	// Assert: Caller cancellation precedes name validation and Store work.
	require.ErrorIs(t, err, context.Canceled)
}

// TestImportAccountCanceledCallerKeepsKeySnapshot verifies an accepted import
// owns its extended key after caller cancellation permits the caller to zero
// the original key.
func TestImportAccountCanceledCallerKeepsKeySnapshot(t *testing.T) {
	t.Parallel()

	// Arrange: Mark a fixture Wallet started without launching mainLoop so the
	// test can receive the submitted request before any handler consumes it.
	w, _ := createTestWalletWithMocks(t)
	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	accountKey, masterFP := importAccountTestKey(t, 84)

	inputFingerprint := MasterFingerprint(masterFP)
	wantKey := accountKey.String()
	ctx, cancel := context.WithCancel(t.Context())

	result := make(chan error, 1)
	go func() {
		_, err := w.ImportAccount(
			ctx, ImportAccountParams{
				Name:                 testAccountName,
				XPub:                 accountKey,
				AddrType:             waddrmgr.WitnessPubKey,
				MasterKeyFingerprint: &inputFingerprint,
			}, false,
		)
		result <- err
	}()

	// Act: Accept the request, let the public call return on cancellation,
	// then zero the original key as its caller is now entitled to do.
	rawReq := <-w.requestChan

	cancel()

	callErr := <-result

	accountKey.Zero()

	// Assert: Cancellation reaches the caller while the accepted request owns
	// a key snapshot independently of the original key.
	require.ErrorIs(t, callErr, context.Canceled)

	req, ok := rawReq.(importAccountReq)
	require.True(t, ok)
	require.Equal(t, wantKey, req.account.XPub.String())
}

// TestImportAccountRejectsInvalidKeyBeforeAdmission verifies invalid key
// material is classified before request submission could retain it.
func TestImportAccountRejectsInvalidKeyBeforeAdmission(t *testing.T) {
	t.Parallel()

	// Arrange: Build private and malformed public key inputs that must share
	// the same pre-admission error contract without entering mainLoop.
	privateKey, err := hdkeychain.NewMaster(fixedTestSeed(), &chainParams)
	require.NoError(t, err)

	zeroedKey, err := privateKey.Neuter()
	require.NoError(t, err)
	zeroedKey.Zero()

	tests := []struct {
		name string
		key  *hdkeychain.ExtendedKey
	}{
		{
			name: "private key",
			key:  privateKey,
		},
		{
			name: "zeroed public key",
			key:  zeroedKey,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Mark a fixture Wallet started without a mainLoop
			// receiver, then cancel its caller context so any submission
			// attempt returns cancellation instead of the key sentinel.
			w, _ := createTestWalletWithMocks(t)
			require.NoError(t, w.state.toStarting())
			require.NoError(t, w.state.toStarted())

			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			// Act: Attempt to import the invalid key through the public API.
			_, err := w.ImportAccount(
				ctx, ImportAccountParams{
					Name:     testAccountName,
					XPub:     test.key,
					AddrType: waddrmgr.WitnessPubKey,
				}, false,
			)

			// Assert: The account-key sentinel, rather than caller
			// cancellation, proves rejection preceded request submission.
			require.ErrorIs(t, err, ErrInvalidAccountKey)
			require.NotErrorIs(t, err, context.Canceled)
		})
	}
}

// TestNewAccountRejectsStopped verifies account creation does not cross a
// terminal Wallet's request boundary.
func TestNewAccountRejectsStopped(t *testing.T) {
	t.Parallel()

	// Arrange: Stop a fresh Wallet before startup so no request handler or
	// Store expectation exists for the attempted account creation.
	w, _ := createTestWalletWithMocks(t)
	require.NoError(t, w.stop())

	// Act: Attempt to create an account through the terminal Wallet.
	_, err := w.NewAccount(t.Context(), NewAccountParams{
		Scope: waddrmgr.KeyScopeBIP0084,
		Name:  testAccountName,
	})

	// Assert: The terminal sentinel proves the request was rejected before
	// account derivation or Store access began.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestListAccountsRejectsStopped verifies an unfiltered account listing does
// not cross a terminal Wallet's request boundary.
func TestListAccountsRejectsStopped(t *testing.T) {
	t.Parallel()

	// Arrange: Stop a fresh Wallet with no Store expectations because the
	// list request must be rejected before reaching the cache.
	w, _ := createTestWalletWithMocks(t)
	require.NoError(t, w.stop())

	// Act: Attempt to list every account through the terminal Wallet.
	_, err := w.ListAccounts(t.Context())

	// Assert: The terminal sentinel confirms no list request was admitted.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestListAccountsByScopeRejectsStopped verifies a scope-filtered account
// listing does not cross a terminal Wallet's request boundary.
func TestListAccountsByScopeRejectsStopped(t *testing.T) {
	t.Parallel()

	// Arrange: Stop a fresh Wallet without Store expectations so any admitted
	// scope query would fail the fixture's mock verification.
	w, _ := createTestWalletWithMocks(t)
	require.NoError(t, w.stop())

	// Act: Attempt the filtered listing through the terminal Wallet.
	_, err := w.ListAccountsByScope(
		t.Context(), waddrmgr.KeyScopeBIP0084,
	)

	// Assert: The terminal sentinel confirms the scope query was not admitted.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestListAccountsByNameRejectsStopped verifies a name-filtered account
// listing does not cross a terminal Wallet's request boundary.
func TestListAccountsByNameRejectsStopped(t *testing.T) {
	t.Parallel()

	// Arrange: Stop a fresh Wallet without Store expectations so the name
	// filter cannot reach the account cache after shutdown.
	w, _ := createTestWalletWithMocks(t)
	require.NoError(t, w.stop())

	// Act: Attempt the name-filtered listing through the terminal Wallet.
	_, err := w.ListAccountsByName(t.Context(), testAccountName)

	// Assert: The terminal sentinel confirms the name query was not admitted.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestRenameAccountRejectsStopped verifies an account rename does not cross a
// terminal Wallet's request boundary.
func TestRenameAccountRejectsStopped(t *testing.T) {
	t.Parallel()

	// Arrange: Stop a fresh Wallet without Store expectations so validation
	// and persistence remain behind the terminal request boundary.
	w, _ := createTestWalletWithMocks(t)
	require.NoError(t, w.stop())

	// Act: Attempt to rename an account through the terminal Wallet.
	err := w.RenameAccount(
		t.Context(), waddrmgr.KeyScopeBIP0084, testAccountName, "renamed",
	)

	// Assert: The terminal sentinel confirms validation and Store mutation
	// were both bypassed.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestImportAccountRejectsStopped verifies an account import does not cross a
// terminal Wallet's request boundary.
func TestImportAccountRejectsStopped(t *testing.T) {
	t.Parallel()

	// Arrange: Stop a fresh Wallet and intentionally provide no key or Store
	// expectation so lifecycle rejection must precede argument validation.
	w, _ := createTestWalletWithMocks(t)
	require.NoError(t, w.stop())

	// Act: Attempt to import the invalid key through the terminal Wallet.
	_, err := w.ImportAccount(
		t.Context(), ImportAccountParams{
			Name:     testAccountName,
			XPub:     nil,
			AddrType: waddrmgr.WitnessPubKey,
		}, false,
	)

	// Assert: The terminal sentinel proves shutdown wins before key validation
	// or Store access.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestDBScopeAddrSchemaMapsTypes verifies dbScopeAddrSchema converts a
// per-account schema override through the explicit wallet->store address-type
// mapping rather than a raw enum cast. The two enums do not share ordinals
// (waddrmgr.PubKeyHash=0 vs db.RawPubKey=0, waddrmgr.Script=1 vs
// db.PubKeyHash=1, waddrmgr.TaprootScript=7 vs db.Anchor=7), so a raw cast
// silently stores the wrong script type. P2PKH is the headline case: a
// BIP-0044 imported xpub whose external schema is PubKeyHash must be stored as
// db.PubKeyHash so NewAddress later derives a P2PKH script, not a raw pubkey.
func TestDBScopeAddrSchemaMapsTypes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		external waddrmgr.AddressType
		internal waddrmgr.AddressType
		want     db.ScopeAddrSchema
	}{
		{
			name:     "pubkeyhash not raw pubkey",
			external: waddrmgr.PubKeyHash,
			internal: waddrmgr.PubKeyHash,
			want: db.ScopeAddrSchema{
				ExternalAddrType: db.PubKeyHash,
				InternalAddrType: db.PubKeyHash,
			},
		},
		{
			name:     "script not pubkeyhash",
			external: waddrmgr.Script,
			internal: waddrmgr.Script,
			want: db.ScopeAddrSchema{
				ExternalAddrType: db.ScriptHash,
				InternalAddrType: db.ScriptHash,
			},
		},
		{
			name:     "raw pubkey not script hash",
			external: waddrmgr.RawPubKey,
			internal: waddrmgr.RawPubKey,
			want: db.ScopeAddrSchema{
				ExternalAddrType: db.RawPubKey,
				InternalAddrType: db.RawPubKey,
			},
		},
		{
			name:     "taproot script not anchor",
			external: waddrmgr.TaprootScript,
			internal: waddrmgr.TaprootScript,
			want: db.ScopeAddrSchema{
				ExternalAddrType: db.TaprootPubKey,
				InternalAddrType: db.TaprootPubKey,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := dbScopeAddrSchema(&waddrmgr.ScopeAddrSchema{
				ExternalAddrType: tc.external,
				InternalAddrType: tc.internal,
			})
			require.NoError(t, err)
			require.NotNil(t, got)
			require.Equal(t, tc.want, *got)
		})
	}

	// A nil override stays nil so the store falls back to the scope default.
	got, err := dbScopeAddrSchema(nil)
	require.NoError(t, err)
	require.Nil(t, got)
}

// importAccountTestKey derives an account-level public key for import routing
// tests using the requested BIP purpose.
func importAccountTestKey(t *testing.T,
	purposeNum uint32) (*hdkeychain.ExtendedKey, uint32) {

	t.Helper()

	root, err := hdkeychain.NewMaster(
		[]byte{
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		},
		&chainParams,
	)
	require.NoError(t, err)

	purpose, err := root.DeriveNonStandard( //nolint:staticcheck
		hardenedKey(purposeNum),
	)
	require.NoError(t, err)
	cointype, err := purpose.DeriveNonStandard( //nolint:staticcheck
		hardenedKey(1),
	)
	require.NoError(t, err)
	acct, err := cointype.DeriveNonStandard( //nolint:staticcheck
		hardenedKey(0),
	)
	require.NoError(t, err)

	acctPubKey, err := acct.Neuter()
	require.NoError(t, err)

	return acctPubKey, root.ParentFingerprint()
}

// TestExtractAddrFromPKScript tests that the extractAddrFromPKScript
// helper function works as expected.
func TestExtractAddrFromPKScript(t *testing.T) {
	t.Parallel()

	w := testWallet(t)

	w.cfg.ChainParams = &chaincfg.MainNetParams

	p2pkhAddr, err := address.DecodeAddress(
		"17VZNX1SN5NtKa8UQFxwQbFeFc3iqRYhem", w.cfg.ChainParams,
	)
	require.NoError(t, err)

	p2shAddr, err := address.DecodeAddress(
		"347N1Thc213QqfYCz3PZkjoJpNv5b14kBd", w.cfg.ChainParams,
	)
	require.NoError(t, err)

	p2wpkhAddr, err := address.DecodeAddress(
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", w.cfg.ChainParams,
	)
	require.NoError(t, err)

	testCases := []struct {
		name   string
		script func() []byte
		addr   string
	}{
		{
			name: "p2pkh",
			script: func() []byte {
				pkScript, err := txscript.PayToAddrScript(
					p2pkhAddr,
				)
				require.NoError(t, err)

				return pkScript
			},
			addr: p2pkhAddr.String(),
		},
		{
			name: "p2sh",
			script: func() []byte {
				pkScript, err := txscript.PayToAddrScript(
					p2shAddr,
				)
				require.NoError(t, err)

				return pkScript
			},
			addr: p2shAddr.String(),
		},
		{
			name: "p2wpkh",
			script: func() []byte {
				pkScript, err := txscript.PayToAddrScript(
					p2wpkhAddr,
				)
				require.NoError(t, err)

				return pkScript
			},
			addr: p2wpkhAddr.String(),
		},
		{
			name: "op_return",
			script: func() []byte {
				pkScript, err := txscript.NewScriptBuilder().
					AddOp(txscript.OP_RETURN).
					AddData([]byte("test")).
					Script()
				require.NoError(t, err)

				return pkScript
			},
			addr: "",
		},
		{
			name:   "invalid script",
			script: func() []byte { return []byte("invalid") },
			addr:   "",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			addr := extractAddrFromPKScript(
				testCase.script(), w.cfg.ChainParams,
			)
			if addr == nil {
				require.Empty(t, testCase.addr)
			} else {
				require.Equal(t, testCase.addr, addr.String())
			}
		})
	}
}

// TestNewAccountInvalidPath verifies Wallet runs shared path validation before
// loading secrets or invoking Store operations.
func TestNewAccountInvalidPath(t *testing.T) {
	t.Parallel()

	// Arrange: use an invalid exact number and strict mocks with no expected
	// calls. The shared validator's tests own the complete path-input matrix.
	w, _ := createStartedSQLWalletWithMocks(t)
	number := AccountNumber(db.MaxAccountNumber + 1)

	// Act: enter creation through the public boundary with a malformed path.
	info, err := w.NewAccount(t.Context(), NewAccountParams{
		Scope:         waddrmgr.KeyScopeBIP0084,
		Name:          testAccountName,
		AccountNumber: &number,
		AddrSchema: &waddrmgr.ScopeAddrSchema{
			ExternalAddrType: waddrmgr.WitnessPubKey,
			InternalAddrType: waddrmgr.WitnessPubKey,
		},
	})

	// Assert: validation exposes only the public identity and no account,
	// without making a secret or Store call before refusing the request.
	require.ErrorIs(t, err, ErrInvalidParam)
	require.NotErrorIs(t, err, db.ErrInvalidParam)
	require.Nil(t, info)
}

// TestNewAccountExactKVDB verifies exact KVDB requests reach the existing
// Store transaction and return its false-only synchronization policy.
func TestNewAccountExactKVDB(t *testing.T) {
	t.Parallel()

	// Arrange: forward each requested flag through one admitted Store write.
	// Its false result models KVDB normalization; real Store tests own keys.
	tests := []struct {
		name        string
		noChainSync bool
	}{
		{
			name: "kvdb exact",
		},
		{
			name:        "kvdb no chain sync",
			noChainSync: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			w, deps := createUnlockedWalletWithMocks(t)
			scope := waddrmgr.KeyScope{
				Purpose: 1017,
			}
			schema := waddrmgr.ScopeAddrSchema{
				ExternalAddrType: waddrmgr.WitnessPubKey,
				InternalAddrType: waddrmgr.WitnessPubKey,
			}
			deps.store.On("GetKeyScopeSchema", mock.Anything, w.id,
				db.KeyScope(scope)).Return(
				db.ScopeAddrSchema{}, db.ErrKeyScopeNotFound,
			).Once()

			number := AccountNumber(7)

			expectAccountNameAvailable(deps, scope, testAccountName)
			expectAccountDeriveSetup(t, deps, newStubAccountDeriveFn(t))

			storedSchema := db.ScopeAddrSchema{
				ExternalAddrType: db.WitnessPubKey,
				InternalAddrType: db.WitnessPubKey,
			}
			deps.store.On("CreateDerivedAccount", t.Context(),
				db.CreateDerivedAccountParams{
					WalletID:      w.id,
					Scope:         db.KeyScope(scope),
					Name:          testAccountName,
					AccountNumber: (*uint32)(&number),
					AddrSchema:    &storedSchema,
					NoChainSync:   test.noChainSync,
				}, mock.Anything).Return(&db.AccountInfo{
				AccountNumber: (*uint32)(&number),
				AccountName:   testAccountName,
				KeyScope:      db.KeyScope(scope),
				AddrSchema:    storedSchema,
				NoChainSync:   false,
			}, nil).Once()

			// Act: submit the custom exact path through public admission and
			// wait for the Store's actual normalized result.
			info, err := w.NewAccount(t.Context(), NewAccountParams{
				Scope:         scope,
				Name:          testAccountName,
				AccountNumber: &number,
				AddrSchema:    &schema,
				NoChainSync:   test.noChainSync,
			})

			// Assert: check identity and the Store's false policy,
			// even when the request supplied SQL-only exclusion.
			// Fixture cleanup verifies each required call once.
			require.NoError(t, err)
			require.Equal(t, number, *info.AccountNumber)
			require.Equal(t, schema, info.AddrSchema)
			require.False(t, info.NoChainSync)
		})
	}
}

// TestNewAccountCancellationPreservesCommitError verifies cancellation cannot
// hide an uncertain commit after the exact-account request has been admitted.
func TestNewAccountCancellationPreservesCommitError(t *testing.T) {
	t.Parallel()

	// Arrange: hold an admitted Store write until explicitly released with
	// an ambiguous result. Cleanup releases it before the fixture drains Stop.
	w, deps := createUnlockedSQLWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084
	number := AccountNumber(7)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	resumeCtx, resume := context.WithCancel(t.Context())
	t.Cleanup(resume)

	entered := make(chan struct{})
	infos := make(chan *AccountInfo, 1)
	result := make(chan error, 1)

	expectAccountNameAvailable(deps, scope, testAccountName)
	deps.store.On("CreateDerivedAccount", ctx,
		db.CreateDerivedAccountParams{
			WalletID:      w.id,
			Scope:         db.KeyScope(scope),
			Name:          testAccountName,
			AccountNumber: (*uint32)(&number),
		}, mock.Anything).Run(func(mock.Arguments) {
		close(entered)
		<-resumeCtx.Done()
	}).Return(&db.AccountInfo{}, &dbruntime.AmbiguousTxCommitError{
		Err: context.Canceled,
	}).Once()

	// Act: cancel after admission, while the write's outcome is still held.
	go func() {
		info, err := w.NewAccount(ctx, NewAccountParams{
			Scope:         scope,
			Name:          testAccountName,
			AccountNumber: &number,
		})
		infos <- info

		result <- err
	}()

	<-entered
	cancel()

	// Assert: the bounded observation window detects premature cancellation;
	// only explicit Store release may supply the authoritative public result.
	select {
	case err := <-result:
		t.Fatalf("NewAccount returned before the Store outcome: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	resume()

	err := <-result
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.NotErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
	require.Nil(t, <-infos)
}

// TestNewAccountScopeReadDrains verifies shutdown waits for persisted scope
// validation before releasing the Wallet's Store and key material.
func TestNewAccountScopeReadDrains(t *testing.T) {
	t.Parallel()

	// Arrange: pause the scope read before it reports a missing custom scope.
	// Strict mocks forbid secrets or mutation; fixture cleanup checks calls.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)
	w.state.toUnlocked()

	scope := waddrmgr.KeyScope{
		Purpose: 1017,
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	deps.store.On("GetKeyScopeSchema", mock.Anything, w.id,
		db.KeyScope(scope)).Run(func(mock.Arguments) {
		close(entered)
		<-release
	}).Return(db.ScopeAddrSchema{}, db.ErrKeyScopeNotFound).Once()
	deps.vault.On("Lock").Return().Once()

	result := make(chan accountResp, 1)
	go func() {
		info, err := w.NewAccount(t.Context(), NewAccountParams{
			Scope: scope,
			Name:  testAccountName,
		})
		result <- accountResp{info: info, err: err}
	}()

	<-entered

	// Act: close admission while the scope read remains blocked. Stop must
	// retain this request even though it has not prepared secrets or written.
	stopped := make(chan error, 1)
	go func() { stopped <- w.stop() }()

	<-w.lifetimeCtx.Done()

	// Assert: observe that Stop cannot finish before the read returns, then
	// release it and check the admitted request's ordinary missing-input error.
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned before scope validation: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	resume()

	response := <-result
	require.ErrorIs(t, response.err, ErrInvalidParam)
	require.Nil(t, response.info)
	require.NoError(t, <-stopped)
}

// TestNewAccountCustomScopeMissingFields verifies an unknown scope cannot be
// established without both its branch schema and exact account selection.
func TestNewAccountCustomScopeMissingFields(t *testing.T) {
	t.Parallel()

	// Arrange: vary only the missing input; scope lookup is the sole expected
	// dependency call, so any secret preparation or mutation fails the mocks.
	number := AccountNumber(7)

	tests := []struct {
		name   string
		number *AccountNumber
		schema *waddrmgr.ScopeAddrSchema
	}{
		{
			name:   "missing schema",
			number: &number,
		},
		{
			name: "missing number",
			schema: &waddrmgr.ScopeAddrSchema{
				ExternalAddrType: waddrmgr.WitnessPubKey,
				InternalAddrType: waddrmgr.WitnessPubKey,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			w, deps := createUnlockedSQLWalletWithMocks(t)
			scope := waddrmgr.KeyScope{
				Purpose: 1017,
			}
			deps.store.On("GetKeyScopeSchema", mock.Anything, w.id,
				db.KeyScope(scope)).Return(
				db.ScopeAddrSchema{}, db.ErrKeyScopeNotFound,
			).Once()

			// Act: request an account in a scope with no persisted schema.
			info, err := w.NewAccount(t.Context(), NewAccountParams{
				Scope:         scope,
				Name:          testAccountName,
				AccountNumber: test.number,
				AddrSchema:    test.schema,
			})

			// Assert: the missing input is a public request error, and
			// neither a partial result nor any secret or write call occurs.
			require.ErrorIs(t, err, ErrInvalidParam)
			require.Nil(t, info)
		})
	}
}

// TestNewAccountInvalidSchema verifies non-account branch types are rejected
// before any scope read, secret preparation, or account mutation.
func TestNewAccountInvalidSchema(t *testing.T) {
	t.Parallel()

	// Arrange: zero branch values are valid P2PKH, so each row changes only
	// the invalid branch. Cover lossy taproot conversion on both branches.
	tests := []struct {
		name     string
		external waddrmgr.AddressType
		internal waddrmgr.AddressType
	}{
		{
			name:     "raw key",
			external: waddrmgr.RawPubKey,
		},
		{
			name:     "script hash",
			external: waddrmgr.Script,
		},
		{
			name:     "witness script",
			external: waddrmgr.WitnessScript,
		},
		{
			name:     "external taproot script",
			external: waddrmgr.TaprootScript,
		},
		{
			name:     "internal taproot script",
			internal: waddrmgr.TaprootScript,
		},
		{
			name:     "unknown external type",
			external: waddrmgr.AddressType(255),
		},
		{
			name:     "unknown internal type",
			internal: waddrmgr.AddressType(255),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			w, _ := createUnlockedSQLWalletWithMocks(t)
			number := AccountNumber(7)

			// Act: submit the malformed schema through the public request.
			info, err := w.NewAccount(t.Context(), NewAccountParams{
				Scope: waddrmgr.KeyScope{
					Purpose: 1017,
				},
				Name:          testAccountName,
				AccountNumber: &number,
				AddrSchema: &waddrmgr.ScopeAddrSchema{
					ExternalAddrType: test.external,
					InternalAddrType: test.internal,
				},
			})

			// Assert: no backend identity or partial account escapes, and
			// the strict mocks allow no secret, read, or mutation calls.
			require.ErrorIs(t, err, ErrInvalidParam)
			require.NotErrorIs(t, err, db.ErrInvalidParam)
			require.Nil(t, info)
		})
	}
}

// TestNewAccountScopeSchemaConflict verifies scope assertions fail before
// secrets, including a new canonical scope that would change receiving types.
func TestNewAccountScopeSchemaConflict(t *testing.T) {
	t.Parallel()

	// Arrange: each scope read yields a witness schema or reports an absent
	// BIP84 scope. The supplied P2PKH branch conflicts with either authority.
	tests := []struct {
		name     string
		purpose  uint32
		external waddrmgr.AddressType
		internal waddrmgr.AddressType
		readErr  error
	}{
		{
			name:     "external mismatch",
			purpose:  1017,
			external: waddrmgr.PubKeyHash,
			internal: waddrmgr.WitnessPubKey,
		},
		{
			name:     "internal mismatch",
			purpose:  1017,
			external: waddrmgr.WitnessPubKey,
			internal: waddrmgr.PubKeyHash,
		},
		{
			name:     "absent canonical mismatch",
			purpose:  84,
			external: waddrmgr.PubKeyHash,
			internal: waddrmgr.PubKeyHash,
			readErr:  db.ErrKeyScopeNotFound,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			w, deps := createUnlockedSQLWalletWithMocks(t)
			scope := waddrmgr.KeyScope{
				Purpose: test.purpose,
			}
			number := AccountNumber(7)

			deps.store.On("GetKeyScopeSchema", mock.Anything, w.id,
				db.KeyScope(scope)).Return(
				db.ScopeAddrMap[db.KeyScopeBIP0084], test.readErr,
			).Once()

			// Act: try to create an account with an incompatible schema.
			info, err := w.NewAccount(t.Context(), NewAccountParams{
				Scope:         scope,
				Name:          testAccountName,
				AccountNumber: &number,
				AddrSchema: &waddrmgr.ScopeAddrSchema{
					ExternalAddrType: test.external,
					InternalAddrType: test.internal,
				},
			})

			// Assert: only the scope read occurs; no root preparation or
			// mutation can establish the incompatible account.
			require.ErrorIs(t, err, ErrInvalidParam)
			require.Nil(t, info)
		})
	}
}

// TestNewAccountExistingScopeSchema verifies omission and equality reuse the
// persisted schema, even when a canonical scope differs from its default map.
func TestNewAccountExistingScopeSchema(t *testing.T) {
	t.Parallel()

	// Arrange: use all four supported key-derived branch forms across two
	// persisted schemas. Every row has the same read, derivation, and write.
	legacy := waddrmgr.ScopeAddrSchema{
		ExternalAddrType: waddrmgr.PubKeyHash,
		InternalAddrType: waddrmgr.NestedWitnessPubKey,
	}
	witness := waddrmgr.ScopeAddrSchema{
		ExternalAddrType: waddrmgr.WitnessPubKey,
		InternalAddrType: waddrmgr.TaprootPubKey,
	}

	tests := []struct {
		name      string
		purpose   uint32
		supplied  *waddrmgr.ScopeAddrSchema
		persisted waddrmgr.ScopeAddrSchema
	}{
		{
			name:      "custom matching schema",
			purpose:   1017,
			supplied:  &witness,
			persisted: witness,
		},
		{
			name:      "custom omitted schema",
			purpose:   1017,
			persisted: witness,
		},
		{
			name:      "canonical persisted override",
			purpose:   84,
			supplied:  &legacy,
			persisted: legacy,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			w, deps := createUnlockedSQLWalletWithMocks(t)
			scope := waddrmgr.KeyScope{
				Purpose: test.purpose,
			}
			number := AccountNumber(7)
			supplied, err := dbScopeAddrSchema(test.supplied)
			require.NoError(t, err)
			persisted, err := dbScopeAddrSchema(&test.persisted)
			require.NoError(t, err)
			deps.store.On("GetKeyScopeSchema", mock.Anything, w.id,
				db.KeyScope(scope)).Return(*persisted, nil).Once()
			expectAccountNameAvailable(deps, scope, testAccountName)
			deps.store.On("CreateDerivedAccount", mock.Anything,
				db.CreateDerivedAccountParams{
					WalletID:      w.id,
					Scope:         db.KeyScope(scope),
					Name:          testAccountName,
					AccountNumber: (*uint32)(&number),
					AddrSchema:    supplied,
				}, mock.Anything).Return(&db.AccountInfo{
				AccountNumber: (*uint32)(&number),
				AddrSchema:    *persisted,
			}, nil).Once()

			// Act: create through the same public operation regardless of
			// whether the request supplies or omits the persisted schema.
			info, err := w.NewAccount(t.Context(), NewAccountParams{
				Scope:         scope,
				Name:          testAccountName,
				AccountNumber: &number,
				AddrSchema:    test.supplied,
			})

			// Assert: the result reports persisted branch types, with one
			// creation and no additional source of scope metadata.
			require.NoError(t, err)
			require.Equal(t, test.persisted, info.AddrSchema)
		})
	}
}

// TestImportAccountDeclaredScope verifies the public API forwards the declared
// path, branch schema and fingerprint rather than inferring them from version.
func TestImportAccountDeclaredScope(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		childOffset uint32
		scope       waddrmgr.KeyScope
		schema      *waddrmgr.ScopeAddrSchema
		want        db.ScopeAddrSchema
		fp          uint32
		noChainSync bool
	}{
		{
			name:  "canonical default",
			scope: waddrmgr.KeyScopeBIP0049Plus,
			want:  db.ScopeAddrMap[db.KeyScopeBIP0049Plus],
		},
		{
			name:        "max 31-bit imported child",
			childOffset: hdkeychain.HardenedKeyStart - 1,
			scope:       waddrmgr.KeyScopeBIP0084,
			want:        db.ScopeAddrMap[db.KeyScopeBIP0084],
		},
		{
			name: "custom schema",
			scope: waddrmgr.KeyScope{
				Purpose: 1017,
				Coin:    0,
			},
			schema: &waddrmgr.ScopeAddrSchema{
				ExternalAddrType: waddrmgr.WitnessPubKey,
				InternalAddrType: waddrmgr.WitnessPubKey,
			},
			want:        db.ScopeAddrMap[db.KeyScopeBIP0084],
			fp:          0x11223344,
			noChainSync: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: build an account XPub at the requested child
			// index and require declared schema and chain policy.
			w, deps := createStartedSQLWalletWithMocks(t)

			key, _ := importAccountTestKey(t, 44)
			if tc.childOffset != 0 {
				pub, err := key.ECPubKey()
				require.NoError(t, err)

				key = hdkeychain.NewExtendedKey(
					key.Version(), pub.SerializeCompressed(),
					key.ChainCode(), []byte{1, 2, 3, 4}, 3,
					hdkeychain.HardenedKeyStart+tc.childOffset,
					false,
				)
			}

			inputFingerprint := MasterFingerprint(tc.fp)
			number := tc.childOffset

			expectAccountNameAvailable(deps, tc.scope, testAccountName)
			deps.store.On("CreateImportedAccount", mock.Anything,
				db.CreateImportedAccountParams{
					Name:              testAccountName,
					Scope:             db.KeyScope(tc.scope),
					AccountNumber:     &number,
					AddrSchema:        &tc.want,
					PublicKey:         []byte(key.String()),
					MasterFingerprint: &tc.fp,
					NoChainSync:       tc.noChainSync,
				}).Return(&db.AccountInfo{
				AccountName:          testAccountName,
				AccountNumber:        &number,
				KeyScope:             db.KeyScope(tc.scope),
				AddrSchema:           tc.want,
				IsImported:           true,
				NoChainSync:          tc.noChainSync,
				MasterKeyFingerprint: &tc.fp,
			}, nil).Once()

			// Act: import through admission with the common account record;
			// AddrType is omitted because declared scope selects the schema.
			info, err := w.ImportAccount(t.Context(), ImportAccountParams{
				Name:                 testAccountName,
				XPub:                 key,
				Scope:                &tc.scope,
				AddrSchema:           tc.schema,
				MasterKeyFingerprint: &inputFingerprint,
				NoChainSync:          tc.noChainSync,
			}, false)

			// Assert: the public result retains imported identity and both
			// fingerprints and requested chain policy. Cleanup verifies calls.
			require.NoError(t, err)
			require.True(t, info.IsImported)
			require.Equal(t, tc.noChainSync, info.NoChainSync)
			require.Equal(t, AccountNumber(number), *info.AccountNumber)
			require.Equal(t, tc.scope, info.KeyScope)
			require.Equal(
				t, MasterFingerprint(tc.fp), *info.MasterKeyFingerprint,
			)
		})
	}
}

// TestImportAccountDeclaredScopeValidation verifies the new scope/schema input
// restrictions fail before any Store access, including script-type conversion.
func TestImportAccountDeclaredScopeValidation(t *testing.T) {
	t.Parallel()

	// Arrange: valid public account material isolates scope/schema failures;
	// no Store expectations permit a rejected input to reach persistence.
	key, _ := importAccountTestKey(t, 44)
	fingerprint := MasterFingerprint(0)
	custom := waddrmgr.KeyScope{Purpose: 1017, Coin: 0}
	canonical := waddrmgr.KeyScopeBIP0084
	witness := waddrmgr.ScopeAddrMap[canonical]

	tests := []struct {
		name   string
		scope  *waddrmgr.KeyScope
		schema *waddrmgr.ScopeAddrSchema
	}{
		{
			name:  "custom requires schema",
			scope: &custom,
		},
		{
			name:   "schema requires scope",
			schema: &witness,
		},
		{
			name:  "script branch rejected before conversion",
			scope: &canonical,
			schema: &waddrmgr.ScopeAddrSchema{
				ExternalAddrType: waddrmgr.TaprootScript,
				InternalAddrType: waddrmgr.WitnessPubKey,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: start request admission with the existing mock fixture;
			// its cleanup owns the single expectation check for each mock.
			w, _ := createStartedWalletWithMocks(t)

			// Act: submit the selected invalid new-form input with a valid key.
			info, err := w.ImportAccount(t.Context(), ImportAccountParams{
				MasterKeyFingerprint: &fingerprint,
				Name:                 testAccountName,
				XPub:                 key,
				Scope:                tc.scope,
				AddrSchema:           tc.schema,
			}, false)

			// Assert: public parameter refusal returns no account before any
			// persistence call can consume a name, number or scope.
			require.ErrorIs(t, err, ErrInvalidParam)
			require.Nil(t, info)
		})
	}
}

// TestImportAccountNumberedKVDB verifies declared imports retain their known
// number and schema through the real kvdb Store and public account reads.
func TestImportAccountNumberedKVDB(t *testing.T) {
	t.Parallel()

	// Arrange: use a started watch-only kvdb Wallet and an account-zero XPub.
	// Declaring its scope must select the exact slot, including a zero number.
	m := testKVDBManager(t)
	w, err := m.Create(
		t.Context(), managerLifecycleCreateParams("numbered-kvdb"),
	)
	require.NoError(t, err)
	key, _ := importAccountTestKey(t, 84)
	fingerprint := MasterFingerprint(0)
	scope := waddrmgr.KeyScopeBIP0084
	number := AccountNumber(0)

	// Act: import through the same declared-scope API used by SQL Wallets.
	info, err := w.ImportAccount(t.Context(), ImportAccountParams{
		MasterKeyFingerprint: &fingerprint,
		Name:                 testAccountName,
		XPub:                 key,
		Scope:                &scope,
	}, false)

	// Assert: the imported key has a known number, default witness schema and
	// present-zero fingerprint; the persisted public read agrees with creation.
	require.NoError(t, err)
	require.True(t, info.IsImported)
	require.Equal(t, &number, info.AccountNumber)
	require.Equal(t, scope, info.KeyScope)
	require.Equal(t, waddrmgr.ScopeAddrMap[scope], info.AddrSchema)
	require.Equal(t, MasterFingerprint(0), *info.MasterKeyFingerprint)
	stored, err := w.GetAccount(
		t.Context(), NewAccountSelectorByName(scope, testAccountName),
	)
	require.NoError(t, err)
	require.Equal(t, info, stored)
}

// TestNewBatchAccountsSuccess verifies public batch creation converts
// extended public keys and fingerprints on canonical scopes, forwards custom
// scope policy, invokes batch persistence once without per-account writes, and
// preserves KVDB false-only NoChainSync reporting.
func TestNewBatchAccountsSuccess(t *testing.T) {
	t.Parallel()

	t.Run("canonical sql slip0132", func(t *testing.T) {
		t.Parallel()

		// Arrange: derive two distinct hardened BIP-84 account xpubs so
		// SLIP-0132 formatting and fingerprint normalization run on realistic
		// distinct batch results.
		w, deps := createUnlockedSQLWalletWithMocks(t)
		stub := newStubAccountDeriveFn(t)
		w.masterFingerprint = stub.masterKeyFingerprint
		scope := waddrmgr.KeyScopeBIP0084
		rawXPub0 := []byte(deriveAcctPubKey(
			t, stub.masterKey, scope, hardenedKey(0),
		).String())
		rawXPub1 := []byte(deriveAcctPubKey(
			t, stub.masterKey, scope, hardenedKey(1),
		).String())
		storedSchema := db.ScopeAddrMap[db.KeyScopeBIP0084]

		deps.store.On(
			"CreateDerivedAccounts",
			t.Context(),
			db.CreateDerivedAccountsParams{
				WalletID: w.id,
				Scope:    db.KeyScope(scope),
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
				NoChainSync: true,
			},
			mock.Anything,
		).Return([]db.AccountInfo{
			{
				AccountNumber: new(uint32(0)),
				AccountName:   "default",
				KeyScope:      db.KeyScope(scope),
				AddrSchema:    storedSchema,
				PublicKey:     rawXPub0,
				NoChainSync:   true,
			},
			{
				AccountNumber: new(uint32(1)),
				AccountName:   "act:1",
				KeyScope:      db.KeyScope(scope),
				AddrSchema:    storedSchema,
				PublicKey:     rawXPub1,
				NoChainSync:   true,
			},
		}, nil).Once()

		// Act: create a canonical BIP-84 batch with chain sync excluded.
		infos, err := w.NewBatchAccounts(
			t.Context(), NewBatchAccountsParams{
				Scope: scope,
				Accounts: []BatchAccount{
					{
						Name:          "default",
						AccountNumber: 0,
					},
					{
						Name:          "act:1",
						AccountNumber: 1,
					},
				},
				NoChainSync: true,
			},
		)

		// Assert: verify SLIP-0132 version bytes, distinct per-account keys,
		// fingerprint injection, and zero per-account fallback calls.
		require.NoError(t, err)
		require.Len(t, infos, 2)
		require.Equal(t, "default", infos[0].AccountName)
		require.Equal(t, AccountNumber(0), *infos[0].AccountNumber)
		require.Equal(t, "act:1", infos[1].AccountName)
		require.Equal(t, AccountNumber(1), *infos[1].AccountNumber)
		require.NotEqual(t, infos[0].PublicKey, infos[1].PublicKey)
		require.Regexp(t, "^[zv]pub", string(infos[0].PublicKey))
		require.Regexp(t, "^[zv]pub", string(infos[1].PublicKey))
		require.Equal(
			t, MasterFingerprint(stub.masterKeyFingerprint),
			*infos[0].MasterKeyFingerprint,
		)
		require.True(t, infos[0].NoChainSync)
		deps.store.AssertNotCalled(
			t, "CreateDerivedAccount", mock.Anything, mock.Anything,
			mock.Anything,
		)
	})

	t.Run("custom 1017 kvdb", func(t *testing.T) {
		t.Parallel()

		// Arrange: mock a KVDB wallet opening a new custom purpose-1017 scope
		// whose Store normalizes NoChainSync to false and preserves raw xpub.
		w, deps := createUnlockedWalletWithMocks(t)
		key, masterFP := importAccountTestKey(t, 1017)
		w.masterFingerprint = masterFP
		scope := waddrmgr.KeyScope{Purpose: 1017}
		schema := waddrmgr.ScopeAddrSchema{
			ExternalAddrType: waddrmgr.WitnessPubKey,
			InternalAddrType: waddrmgr.WitnessPubKey,
		}
		storedSchema := db.ScopeAddrSchema{
			ExternalAddrType: db.WitnessPubKey,
			InternalAddrType: db.WitnessPubKey,
		}
		rawXPub := []byte(key.String())

		deps.store.On(
			"GetKeyScopeSchema",
			mock.Anything,
			w.id,
			db.KeyScope(scope),
		).Return(db.ScopeAddrSchema{}, db.ErrKeyScopeNotFound).Once()
		expectAccountDeriveSetup(t, deps, newStubAccountDeriveFn(t))
		deps.store.On(
			"CreateDerivedAccounts",
			t.Context(),
			db.CreateDerivedAccountsParams{
				WalletID:   w.id,
				Scope:      db.KeyScope(scope),
				AddrSchema: &storedSchema,
				Accounts: []db.BatchDerivedAccount{
					{
						Name:          "default",
						AccountNumber: 0,
					},
				},
				NoChainSync: true,
			},
			mock.Anything,
		).Return([]db.AccountInfo{
			{
				AccountNumber: new(uint32(0)),
				AccountName:   "default",
				KeyScope:      db.KeyScope(scope),
				AddrSchema:    storedSchema,
				PublicKey:     rawXPub,
				NoChainSync:   false,
			},
		}, nil).Once()

		// Act: submit a custom batch with NoChainSync requested.
		infos, err := w.NewBatchAccounts(
			t.Context(), NewBatchAccountsParams{
				Scope:      scope,
				AddrSchema: &schema,
				Accounts: []BatchAccount{
					{
						Name:          "default",
						AccountNumber: 0,
					},
				},
				NoChainSync: true,
			},
		)

		// Assert: custom scope preserves raw xpub and Store false policy.
		require.NoError(t, err)
		require.Len(t, infos, 1)
		require.Equal(t, schema, infos[0].AddrSchema)
		require.Equal(t, rawXPub, infos[0].PublicKey)
		require.False(t, infos[0].NoChainSync)
	})
}

// TestNewBatchAccountsInvalidParams verifies pre-admission batch validation
// and persisted scope schema checks.
func TestNewBatchAccountsInvalidParams(t *testing.T) {
	t.Parallel()

	defaultAcct := []BatchAccount{
		{
			Name:          "a",
			AccountNumber: 0,
		},
	}

	t.Run("script-path taproot schema pre-admission", func(t *testing.T) {
		t.Parallel()

		// Arrange: locked started wallet with zero Store mocks configured.
		w, _ := createStartedWalletWithMocks(t)

		// Act: submit an unsupported script-path Taproot schema.
		infos, err := w.NewBatchAccounts(
			t.Context(), NewBatchAccountsParams{
				Scope: waddrmgr.KeyScopeBIP0086,
				AddrSchema: &waddrmgr.ScopeAddrSchema{
					ExternalAddrType: waddrmgr.TaprootScript,
					InternalAddrType: waddrmgr.TaprootPubKey,
				},
				Accounts: defaultAcct,
			},
		)

		// Assert: invalid input rejects pre-admission with ErrInvalidParam.
		require.ErrorIs(t, err, ErrInvalidParam)
		require.Nil(t, infos)
	})

	t.Run("missing custom scope schema", func(t *testing.T) {
		t.Parallel()

		// Arrange: absent custom scope without caller AddrSchema.
		w, deps := createUnlockedSQLWalletWithMocks(t)
		scope := waddrmgr.KeyScope{Purpose: 1017}
		deps.store.On(
			"GetKeyScopeSchema", mock.Anything, w.id,
			db.KeyScope(scope),
		).Return(db.ScopeAddrSchema{}, db.ErrKeyScopeNotFound).Once()

		// Act: request custom scope creation without AddrSchema.
		infos, err := w.NewBatchAccounts(
			t.Context(), NewBatchAccountsParams{
				Scope:    scope,
				Accounts: defaultAcct,
			},
		)

		// Assert: Store is never asked to create an underspecified scope.
		require.ErrorIs(t, err, ErrInvalidParam)
		require.Nil(t, infos)
	})

	t.Run("conflicting scope schema", func(t *testing.T) {
		t.Parallel()

		// Arrange: persisted BIP-84 scope rejects NestedWitnessPubKey.
		w, deps := createUnlockedSQLWalletWithMocks(t)
		scope := waddrmgr.KeyScopeBIP0084
		deps.store.On(
			"GetKeyScopeSchema", mock.Anything, w.id,
			db.KeyScope(scope),
		).Return(db.ScopeAddrMap[db.KeyScopeBIP0084], nil).Once()

		// Act: submit a schema conflicting with persisted metadata.
		infos, err := w.NewBatchAccounts(
			t.Context(), NewBatchAccountsParams{
				Scope: scope,
				AddrSchema: &waddrmgr.ScopeAddrSchema{
					ExternalAddrType: waddrmgr.NestedWitnessPubKey,
					InternalAddrType: waddrmgr.NestedWitnessPubKey,
				},
				Accounts: defaultAcct,
			},
		)

		// Assert: schema conflict returns ErrInvalidParam without writes.
		require.ErrorIs(t, err, ErrInvalidParam)
		require.Nil(t, infos)
	})
}

// TestNewBatchAccountsStateErrors verifies lifecycle, context, lock-state, and
// watch-only guards on NewBatchAccounts.
func TestNewBatchAccountsStateErrors(t *testing.T) {
	t.Parallel()

	sampleParams := NewBatchAccountsParams{
		Scope: waddrmgr.KeyScopeBIP0084,
		Accounts: []BatchAccount{
			{
				Name:          "default",
				AccountNumber: 0,
			},
		},
	}

	t.Run("stopped wallet", func(t *testing.T) {
		t.Parallel()

		// Arrange: stop wallet before NewBatchAccounts executes.
		w, _ := createTestWalletWithMocks(t)
		require.NoError(t, w.stop())

		// Act: attempt batch creation while stopped.
		infos, err := w.NewBatchAccounts(t.Context(), sampleParams)

		// Assert: wallet lifecycle gate refuses the call immediately.
		require.ErrorIs(t, err, ErrWalletStopped)
		require.Nil(t, infos)
	})

	t.Run("canceled context", func(t *testing.T) {
		t.Parallel()

		// Arrange: unlocked wallet with an already-canceled context.
		w, _ := createUnlockedSQLWalletWithMocks(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		// Act: invoke NewBatchAccounts with canceled ctx.
		infos, err := w.NewBatchAccounts(ctx, sampleParams)

		// Assert: admission rejects pre-canceled callers upfront.
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, infos)
	})

	t.Run("locked spendable wallet", func(t *testing.T) {
		t.Parallel()

		// Arrange: keep spendable wallet locked.
		w, _ := createStartedWalletWithMocks(t)

		// Act: request batch derivation without unlocking.
		infos, err := w.NewBatchAccounts(t.Context(), sampleParams)

		// Assert: signing guard rejects before Store admission.
		require.ErrorIs(t, err, ErrStateForbidden)
		require.Nil(t, infos)
	})

	t.Run("watch-only wallet", func(t *testing.T) {
		t.Parallel()

		// Arrange: mark started wallet watch-only.
		w, _ := createStartedWalletWithMocks(t)
		w.isWatchOnly = true

		// Act: request derived batch creation on watch-only wallet.
		infos, err := w.NewBatchAccounts(t.Context(), sampleParams)

		// Assert: public unsupported sentinel hides internal reason.
		require.ErrorIs(t, err, ErrAccountOperationUnsupported)
		require.NotErrorIs(t, err, errWatchOnlyAccountDerivation)
		require.Nil(t, infos)
	})
}

// TestNewBatchAccountsCancellationPreservesCommitError verifies cancellation
// cannot hide an ambiguous commit outcome once NewBatchAccounts is admitted.
func TestNewBatchAccountsCancellationPreservesCommitError(t *testing.T) {
	t.Parallel()

	// Arrange: hold an admitted batch write until released with an
	// ambiguous commit outcome; cleanup unblocks it before fixture Stop.
	w, deps := createUnlockedSQLWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	resumeCtx, resume := context.WithCancel(t.Context())
	t.Cleanup(resume)

	entered := make(chan struct{})
	infosCh := make(chan []AccountInfo, 1)
	resultCh := make(chan error, 1)

	deps.store.On(
		"CreateDerivedAccounts",
		ctx,
		db.CreateDerivedAccountsParams{
			WalletID: w.id,
			Scope:    db.KeyScope(scope),
			Accounts: []db.BatchDerivedAccount{
				{
					Name:          "default",
					AccountNumber: 0,
				},
			},
		},
		mock.Anything,
	).Run(func(mock.Arguments) {
		close(entered)
		<-resumeCtx.Done()
	}).Return(nil, &dbruntime.AmbiguousTxCommitError{
		Err: context.Canceled,
	}).Once()

	// Act: cancel caller ctx after Store admission while write is blocked.
	go func() {
		infos, err := w.NewBatchAccounts(
			ctx, NewBatchAccountsParams{
				Scope: scope,
				Accounts: []BatchAccount{
					{
						Name:          "default",
						AccountNumber: 0,
					},
				},
			},
		)
		infosCh <- infos

		resultCh <- err
	}()

	<-entered
	cancel()

	// Assert: verify NewBatchAccounts waits past cancellation and exposes
	// only ErrIndeterminateCommit after the Store resolves ambiguity.
	select {
	case err := <-resultCh:
		require.Fail(
			t, "NewBatchAccounts returned early", "err=%v", err,
		)
	case <-time.After(20 * time.Millisecond):
	}

	resume()

	err := <-resultCh
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.NotErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
	require.Nil(t, <-infosCh)
}

// TestImportAccountInferredSQLRetainsNumber verifies SQL wallets retain the
// depth-3 XPub account number even when Scope is omitted and inferred from
// version bytes.
func TestImportAccountInferredSQLRetainsNumber(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a SQL-backed mock wallet with a BIP84-versioned child-0
	// XPub imported without an explicit Scope.
	w, deps := createStartedSQLWalletWithMocks(t)
	key, _ := importAccountTestKey(t, 84)
	schema := db.ScopeAddrMap[db.KeyScopeBIP0084]
	accountZero := uint32(0)

	expectAccountNameAvailable(deps, waddrmgr.KeyScopeBIP0084, testAccountName)
	deps.store.On("CreateImportedAccount", mock.Anything,
		db.CreateImportedAccountParams{
			Name:          testAccountName,
			Scope:         db.KeyScopeBIP0084,
			AccountNumber: &accountZero,
			PublicKey:     []byte(key.String()),
			AddrSchema:    &schema,
		}).Return(&db.AccountInfo{
		AccountName:   testAccountName,
		AccountNumber: &accountZero,
		IsImported:    true,
		KeyScope:      db.KeyScopeBIP0084,
		AddrSchema:    schema,
	}, nil).Once()

	// Act: Import using inferred scope resolution.
	info, err := w.ImportAccount(t.Context(), ImportAccountParams{
		Name:     testAccountName,
		XPub:     key,
		AddrType: waddrmgr.WitnessPubKey,
	}, false)

	// Assert: SQL persistence receives and returns AccountNumber 0.
	require.NoError(t, err)
	require.NotNil(t, info.AccountNumber)
	require.Equal(t, AccountNumber(0), *info.AccountNumber)
}
