package kvdb

import (
	"bytes"
	"context"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/stretchr/testify/require"
)

// fingerprintDeriveFnFixture returns an AccountDerivationFunc local to the
// fingerprint-test file. It derives a real account-level extended key
// from a deterministic seed so PutDerivedAccountWithKeys' public-key
// decryption succeeds, and stamps a fixed MasterKeyFingerprint so the
// round-trip assertions are observable.
//
// This file keeps its derivation fixture local so these fingerprint tests
// do not depend on broader account-store test helpers.
func fingerprintDeriveFnFixture(t *testing.T,
	mgr *waddrmgr.Manager) db.AccountDerivationFunc {

	t.Helper()

	seed := bytes.Repeat([]byte{0xFA}, hdkeychain.RecommendedSeedLen)
	masterKey, err := hdkeychain.NewMaster(seed, &chaincfg.SimNetParams)
	require.NoError(t, err)

	return func(_ context.Context, scope db.KeyScope, accountNumber uint32,
		_ bool) (*db.DerivedAccountData, error) {

		purposeKey, err := masterKey.DeriveNonStandard(
			scope.Purpose + hdkeychain.HardenedKeyStart,
		)
		if err != nil {
			return nil, err
		}

		coinKey, err := purposeKey.DeriveNonStandard(
			scope.Coin + hdkeychain.HardenedKeyStart,
		)
		if err != nil {
			return nil, err
		}

		acctPriv, err := coinKey.DeriveNonStandard(
			accountNumber + hdkeychain.HardenedKeyStart,
		)
		if err != nil {
			return nil, err
		}

		acctPub, err := acctPriv.Neuter()
		if err != nil {
			return nil, err
		}

		encPriv, err := mgr.Encrypt(
			waddrmgr.CKTPrivate, []byte(acctPriv.String()),
		)
		if err != nil {
			return nil, err
		}

		return &db.DerivedAccountData{
			PublicKey:            []byte(acctPub.String()),
			EncryptedPrivateKey:  encPriv,
			MasterKeyFingerprint: testFingerprintValue,
		}, nil
	}
}

// testFingerprintValue is the deterministic MasterKeyFingerprint that
// fingerprintDeriveFnFixture stamps on every derived account.
const testFingerprintValue uint32 = 0xC0DEC0DE

// fpDerivedAccountName is the derived-account name the fingerprint tests share.
const fpDerivedAccountName = "fp-derived"

// TestCreateDerivedAccountPersistsMasterKeyFingerprint verifies a
// derived account's master fingerprint round-trips through the
// kvdb side bucket independently of waddrmgr's default-account row
// (which has no fingerprint column).
func TestCreateDerivedAccountPersistsMasterKeyFingerprint(t *testing.T) {
	t.Parallel()

	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	scope := db.KeyScope{
		Purpose: waddrmgr.KeyScopeBIP0084.Purpose,
		Coin:    waddrmgr.KeyScopeBIP0084.Coin,
	}

	deriveFn := fingerprintDeriveFnFixture(t, mgr)
	info, err := store.CreateDerivedAccount(t.Context(),
		db.CreateDerivedAccountParams{
			Scope: scope,
			Name:  fpDerivedAccountName,
		},
		deriveFn,
	)
	require.NoError(t, err)
	require.NotNil(t, info.AccountNumber)
	require.NotNil(t, info.MasterKeyFingerprint)
	require.Equal(t, testFingerprintValue, *info.MasterKeyFingerprint)

	// Round-trip via Store.GetAccount — the value must come back
	// from the side bucket, not from waddrmgr's row.
	name := fpDerivedAccountName
	got, err := store.GetAccount(t.Context(), db.GetAccountQuery{
		Scope: scope,
		Name:  &name,
	})
	require.NoError(t, err)
	require.NotNil(t, got.MasterKeyFingerprint)
	require.Equal(t, testFingerprintValue, *got.MasterKeyFingerprint)
}

// TestLoadAccountInfoFallsBackOnMissingFingerprintRow verifies the
// legacy-compatibility path: a derived account whose side-bucket entry is
// missing reports an absent fingerprint. The wallet-layer override is the
// canonical compatibility fallback at the public boundary.
func TestLoadAccountInfoFallsBackOnMissingFingerprintRow(t *testing.T) {
	t.Parallel()

	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	scope := db.KeyScope{
		Purpose: waddrmgr.KeyScopeBIP0084.Purpose,
		Coin:    waddrmgr.KeyScopeBIP0084.Coin,
	}
	mgrScope := waddrmgr.KeyScope{
		Purpose: scope.Purpose, Coin: scope.Coin,
	}

	deriveFn := fingerprintDeriveFnFixture(t, mgr)
	info, err := store.CreateDerivedAccount(
		t.Context(),
		db.CreateDerivedAccountParams{
			Scope: scope,
			Name:  "fp-derived-fallback",
		},
		deriveFn,
	)
	require.NoError(t, err)
	require.NotNil(t, info.MasterKeyFingerprint)
	require.Equal(t, testFingerprintValue, *info.MasterKeyFingerprint)

	// Manually delete the side-bucket entry to simulate a legacy
	// derived account that pre-dates the side bucket.
	err = walletdb.Update(store.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		bucket := ns.NestedReadWriteBucket(
			accountMasterFingerprintBucketKey,
		)
		require.NotNil(t, bucket)

		key := newAccountCreatedAtKey(
			mgrScope, *info.AccountNumber,
		)

		return bucket.Delete(key[:])
	})
	require.NoError(t, err)

	// Read back. The Store preserves the missing side-bucket entry as an
	// absent value so the Wallet boundary can apply its cached fallback
	// without confusing absence with a present-zero fingerprint.
	name := "fp-derived-fallback"
	got, err := store.GetAccount(t.Context(), db.GetAccountQuery{
		Scope: scope,
		Name:  &name,
	})
	require.NoError(t, err)
	require.Nil(t, got.MasterKeyFingerprint)
}

// TestLegacyWatchOnlyZeroFingerprintIsKnown verifies that an account imported
// through legacy waddrmgr with a zero master fingerprint, and therefore no
// side-bucket entry, reads back with a known zero fingerprint on both the
// account and its child addresses.
//
// lnd before the SQL port created every remote-signer wallet this way: it
// imported each account xpub with fingerprint zero and built PSBT origins
// from it. If that zero read back as absent, GetDerivationInfo would fail for
// every coin such an upgraded wallet holds, and the node could no longer sign
// a single on-chain input through its remote signer.
func TestLegacyWatchOnlyZeroFingerprintIsKnown(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)

	const name = "legacy-remote-signer"
	importWatchOnlyXpubAccount(
		t, dbConn, addrStore, waddrmgr.KeyScopeBIP0084, name,
	)

	child, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			AccountName: name,
			Scope:       db.KeyScopeBIP0084,
		},
	)
	require.NoError(t, err)

	acctName := name
	acct, err := store.GetAccount(t.Context(), db.GetAccountQuery{
		Scope:       db.KeyScopeBIP0084,
		Name:        &acctName,
		SkipBalance: true,
	})
	require.NoError(t, err)

	read, err := store.GetAddress(t.Context(), db.GetAddressQuery{
		ScriptPubKey: child.ScriptPubKey,
	})
	require.NoError(t, err)

	var zero uint32
	require.Equal(t, &zero, acct.MasterKeyFingerprint)
	require.Equal(t, &zero, child.MasterKeyFingerprint)
	require.Equal(t, &zero, read.MasterKeyFingerprint)
}

// TestOmittedFingerprintKeepsSideBucketReadable verifies that an import
// without a master fingerprint leaves every value in the fingerprint side
// bucket four bytes wide. Older releases reject any other width, so a marker
// stored there would stop a downgraded wallet from loading the account.
func TestOmittedFingerprintKeepsSideBucketReadable(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)

	var zero uint32

	_, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			Name:      "omitted",
			Scope:     db.KeyScopeBIP0084,
			PublicKey: deriveExternalDepth3PubKey(t, 0xDE, zero),
		},
	)
	require.NoError(t, err)

	err = walletdb.View(store.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		omitted := ns.NestedReadBucket(
			accountFingerprintOmittedBucketKey,
		)
		require.NotNil(t, omitted)

		bucket := ns.NestedReadBucket(
			accountMasterFingerprintBucketKey,
		)
		if bucket == nil {
			return nil
		}

		return bucket.ForEach(func(_, v []byte) error {
			require.Len(t, v, masterFingerprintValueLen)

			return nil
		})
	})
	require.NoError(t, err)
}
