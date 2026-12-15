//go:build itest

package itest

//nolint:staticcheck // This test intentionally covers the legacy kvdb backend.
import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/kvdb"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	"github.com/btcsuite/btcwallet/walletdb"
	_ "github.com/btcsuite/btcwallet/walletdb/bdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/require"
)

// scanBatchChainParams is the network the conformance backends share so the
// kvdb address manager and the SQL derivation callback build identical
// scripts.
var scanBatchChainParams = &chaincfg.RegressionNetParams

// scanBatchSeed is a fixed BIP32 seed used to build a deterministic kvdb
// address manager, so the derived account public key (and therefore every
// derived address) is reproducible across runs and backends.
var scanBatchSeed = []byte{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
}

// realAddressDeriveFunc returns an AddressDerivationFunc that derives BIP32
// child addresses from the account-level extended public key, building the
// script exactly like the production wallet (and therefore the kvdb address
// manager) does. This is what lets the SQL backends reproduce kvdb's stored
// scripts byte-for-byte.
func realAddressDeriveFunc() db.AddressDerivationFunc {
	return func(_ context.Context,
		params db.AddressDerivationParams) (*db.DerivedAddressData, error) {

		accountKey, err := hdkeychain.NewKeyFromString(
			string(params.AccountPubKey),
		)
		if err != nil {
			return nil, err
		}

		branchKey, err := accountKey.Derive(params.Branch)
		if err != nil {
			return nil, err
		}

		addrKey, err := branchKey.Derive(params.Index)
		if err != nil {
			return nil, err
		}

		pubKey, err := addrKey.ECPubKey()
		if err != nil {
			return nil, err
		}

		pubKeyBytes := pubKey.SerializeCompressed()

		walletAddrType, err := addresstype.ToWallet(params.AddrType, false)
		if err != nil {
			return nil, err
		}

		addr, err := walletAddrType.AddrFromPubKeyBytes(
			pubKeyBytes, scanBatchChainParams,
		)
		if err != nil {
			return nil, err
		}

		scriptPubKey, err := txscript.PayToAddrScript(addr)
		if err != nil {
			return nil, err
		}

		return &db.DerivedAddressData{
			ScriptPubKey: scriptPubKey,
			PubKey:       pubKeyBytes,
		}, nil
	}
}

// kvdbScanFixture bundles a real kvdb store together with the account material
// a parallel SQL store needs to derive identical addresses.
type kvdbScanFixture struct {
	store       db.Store
	scope       db.KeyScope
	accountName string
	accountXPub string
}

// newKVDBScanFixture builds a kvdb store backed by a real waddrmgr address
// manager and wtxmgr transaction store seeded from scanBatchSeed. It returns
// the store and the BIP0084 default account's name and extended public key so
// the SQL backends can mirror the same derivation.
func newKVDBScanFixture(t *testing.T) kvdbScanFixture {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "kvdb-scan.db")
	dbConn, err := walletdb.Create(
		"bdb", dbPath, true, 10*time.Second, false,
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = dbConn.Close()
	})

	rootKey, err := hdkeychain.NewMaster(scanBatchSeed, scanBatchChainParams)
	require.NoError(t, err)

	pubPass := []byte("public")
	privPass := []byte("private")

	addrmgrKey := []byte("waddrmgr")
	txmgrKey := []byte("wtxmgr")

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		addrmgrNs, err := tx.CreateTopLevelBucket(addrmgrKey)
		if err != nil {
			return err
		}

		txmgrNs, err := tx.CreateTopLevelBucket(txmgrKey)
		if err != nil {
			return err
		}

		err = waddrmgr.Create(
			addrmgrNs, rootKey, pubPass, privPass,
			scanBatchChainParams, &waddrmgr.FastScryptOptions,
			time.Time{},
		)
		if err != nil {
			return err
		}

		return wtxmgr.Create(txmgrNs)
	})
	require.NoError(t, err)

	var (
		addrMgr *waddrmgr.Manager
		txStore *wtxmgr.Store
	)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		addrmgrNs := tx.ReadWriteBucket(addrmgrKey)
		txmgrNs := tx.ReadWriteBucket(txmgrKey)

		addrMgr, err = waddrmgr.Open(
			addrmgrNs, pubPass, scanBatchChainParams,
		)
		if err != nil {
			return err
		}

		txStore, err = wtxmgr.Open(txmgrNs, scanBatchChainParams)

		return err
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		addrMgr.Close()
	})

	scope := waddrmgr.KeyScopeBIP0084

	scopedMgr, err := addrMgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	var props *waddrmgr.AccountProperties

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(addrmgrKey)
		props, err = scopedMgr.AccountProperties(
			ns, waddrmgr.DefaultAccountNum,
		)

		return err
	})
	require.NoError(t, err)
	require.NotNil(t, props.AccountPubKey)

	return kvdbScanFixture{
		store:       kvdb.NewStore(dbConn, txStore, addrMgr),
		scope:       db.KeyScope(scope),
		accountName: props.AccountName,
		accountXPub: props.AccountPubKey.String(),
	}
}

// derivedAddressKey identifies a derived address by its branch and index, the
// stable coordinates both backends agree on.
type derivedAddressKey struct {
	branch uint32
	index  uint32
}

// collectDerivedScripts returns the branch/index -> script_pub_key map for
// every derived address the store has recorded for the account.
func collectDerivedScripts(t *testing.T, store db.Store, walletID uint32,
	scope db.KeyScope, accountName string) map[derivedAddressKey][]byte {

	t.Helper()

	req, err := page.NewRequest[uint32](64)
	require.NoError(t, err)

	query := db.ListAddressesQuery{
		WalletID: walletID,
		Scope:    &scope,
		Page:     req,
	}
	if accountName != db.DefaultImportedAccountName {
		query.AccountName = &accountName
	} else {
		query.Scope = nil
	}

	scripts := make(map[derivedAddressKey][]byte)
	for addr, err := range store.IterAddresses(t.Context(), query) {
		require.NoError(t, err)

		if !addr.HasDerivationPath {
			continue
		}

		key := derivedAddressKey{
			branch: addr.Branch,
			index:  addr.Index,
		}
		scripts[key] = addr.ScriptPubKey
	}

	return scripts
}

// listedAddress captures the listed coordinates of an address plus the
// HasDerivationPath signal, so a test can assert both the path and whether the
// row is HD-derived (a real path) versus a raw single import (no path).
type listedAddress struct {
	branch            uint32
	index             uint32
	hasDerivationPath bool
}

// collectAddressPaths returns the listed coordinates of every address the store
// lists for the account, in IterAddresses order. Unlike collectDerivedScripts
// it does not filter by origin, so it surfaces an imported-xpub account's
// HD-derived rows whose origin is ImportedAccount yet carry a real path, and it
// reports HasDerivationPath so the caller can tell those apart from raw single
// imports.
func collectAddressPaths(t *testing.T, store db.Store, walletID uint32,
	scope db.KeyScope, accountName string) []listedAddress {

	t.Helper()

	req, err := page.NewRequest[uint32](64)
	require.NoError(t, err)

	query := db.ListAddressesQuery{
		WalletID: walletID,
		Scope:    &scope,
		Page:     req,
	}
	if accountName != db.DefaultImportedAccountName {
		query.AccountName = &accountName
	} else {
		query.Scope = nil
	}

	//nolint:prealloc // Iterator yields an unknown count.
	var paths []listedAddress
	for addr, err := range store.IterAddresses(t.Context(), query) {
		require.NoError(t, err)

		paths = append(paths, listedAddress{
			branch:            addr.Branch,
			index:             addr.Index,
			hasDerivationPath: addr.HasDerivationPath,
		})
	}

	return paths
}

// TestApplyScanBatchHorizonsConformance proves that a non-empty Horizons batch
// derives an identical set of addresses on kvdb and the SQL backend under
// test. Each SQL backend (sqlite or postgres, selected by build tag) is
// compared against an in-process kvdb store seeded from the same account key,
// so green runs on both tags establish kvdb == sqlite == postgres parity.
func TestApplyScanBatchHorizonsConformance(t *testing.T) {
	t.Parallel()

	fixture := newKVDBScanFixture(t)

	// Build the SQL store with the same real BIP32 derivation kvdb uses.
	sqlStore := NewTestStoreWithDerive(t, realAddressDeriveFunc())

	walletID := newWallet(t, sqlStore, "wallet-scan-conformance")

	// Recreate the kvdb default account inside the SQL store with the exact
	// same account extended public key so both derive identical scripts.
	deriveAccount := func(_ context.Context, _ db.KeyScope, _ uint32,
		watchOnly bool) (*db.DerivedAccountData, error) {

		data := &db.DerivedAccountData{
			PublicKey:            []byte(fixture.accountXPub),
			MasterKeyFingerprint: 0x01020304,
		}
		if !watchOnly {
			data.EncryptedPrivateKey = RandomBytes(48)
		}

		return data, nil
	}

	sqlAccount, err := sqlStore.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    fixture.scope,
			Name:     fixture.accountName,
		}, deriveAccount,
	)
	require.NoError(t, err)
	require.NotNil(t, sqlAccount.AccountID)

	// A batch that extends both branches well past index 0 forces real
	// multi-address derivation on each backend.
	kvdbHorizons := []db.ScanHorizon{
		{
			Scope:       fixture.scope,
			Account:     waddrmgr.DefaultAccountNum,
			AccountName: fixture.accountName,
			Branch:      0,
			Index:       8,
		},
		{
			Scope:       fixture.scope,
			Account:     waddrmgr.DefaultAccountNum,
			AccountName: fixture.accountName,
			Branch:      1,
			Index:       3,
		},
	}
	sqlHorizons := make([]db.ScanHorizon, len(kvdbHorizons))
	copy(sqlHorizons, kvdbHorizons)

	for i := range sqlHorizons {
		sqlHorizons[i].AccountID = sqlAccount.AccountID
	}

	kvdbParams := db.ScanBatchParams{
		WalletID: 0,
		Horizons: kvdbHorizons,
	}
	sqlParams := db.ScanBatchParams{
		WalletID: walletID,
		Horizons: sqlHorizons,
	}

	require.NoError(t, fixture.store.ApplyScanBatch(t.Context(), kvdbParams))
	require.NoError(t, sqlStore.ApplyScanBatch(t.Context(), sqlParams))

	kvdbScripts := collectDerivedScripts(
		t, fixture.store, 0, fixture.scope, fixture.accountName,
	)
	sqlScripts := collectDerivedScripts(
		t, sqlStore, walletID, fixture.scope, fixture.accountName,
	)

	// Branch 0 derives indices 0..8 (9 addresses) and branch 1 derives
	// indices 0..3 (4 addresses) for a total of 13 derived addresses.
	require.Len(t, kvdbScripts, 13)
	require.Equal(t, kvdbScripts, sqlScripts,
		"kvdb and SQL must derive identical address scripts")

	// Replaying the same batch must be a no-op on both backends: the
	// horizon early-returns once the discovered index is below the next
	// index, so no duplicate rows are inserted.
	require.NoError(t, fixture.store.ApplyScanBatch(t.Context(), kvdbParams))
	require.NoError(t, sqlStore.ApplyScanBatch(t.Context(), sqlParams))

	kvdbReplay := collectDerivedScripts(
		t, fixture.store, 0, fixture.scope, fixture.accountName,
	)
	sqlReplay := collectDerivedScripts(
		t, sqlStore, walletID, fixture.scope, fixture.accountName,
	)
	require.Equal(t, kvdbScripts, kvdbReplay)
	require.Equal(t, sqlScripts, sqlReplay)
}

// TestApplyScanBatchResolvesHorizonByAccountID proves the SQL backend resolves
// a scan horizon's owning account by its durable account row ID, not by mutable
// account name or masked account number. An imported-xpub account stores a NULL
// account_number that the AccountInfo contract masks to 0, the same number the
// default derived account uses, so a by-number resolution would extend the
// wrong account. The test creates both accounts in one scope and asserts the
// imported account ID is the one extended even when the horizon carries stale
// name metadata, a derived account still resolves by ID, and a missing ID fails
// the batch instead of silently extending the default account 0.
//
// Extension is verified two ways. The advanced next-index counters are the
// direct evidence of which account the extension targeted, the same signal the
// sibling invalid-child tests assert. The listing assertions then prove the
// imported-xpub account's HD-derived rows are listable: an imported-xpub
// account is HD, so its derived rows carry a real branch/index that
// IterAddresses must surface (origin ImportedAccount with a populated path),
// not reject as it once did.
func TestApplyScanBatchResolvesHorizonByAccountID(t *testing.T) {
	t.Parallel()

	// A watch-only wallet is required because an imported-xpub account is
	// public-only and the ADR 0012 spendable-wallet invariant rejects it on
	// a spendable wallet.
	const (
		derivedAccount  = "derived-account"
		importedAccount = "imported-xpub-account"
	)

	scope := db.KeyScopeBIP0084

	store := NewTestStoreWithDerive(t, realAddressDeriveFunc())
	walletID := newWatchOnlyWallet(t, store, "wallet-scan-by-name")

	// A real account extended public key so the horizon extension can derive
	// valid child addresses from the imported account's xpub. The mock derive
	// callback ignores the key, but CreateDerivedAccount stores it verbatim
	// and the imported xpub below must parse, so a real key keeps both paths
	// consistent.
	fixture := newKVDBScanFixture(t)

	importedKey, err := hdkeychain.NewKeyFromString(fixture.accountXPub)
	require.NoError(t, err)

	importedKey, err = importedKey.Derive(0)
	require.NoError(t, err)

	importedXPub := importedKey.String()

	// The default derived account allocates account number 0; an
	// imported-xpub account stores a NULL number that masks to 0 too, so
	// both share the by-number fast-path identity and only AccountName can
	// disambiguate them.
	deriveAccount := func(_ context.Context, _ db.KeyScope, _ uint32,
		_ bool) (*db.DerivedAccountData, error) {

		return &db.DerivedAccountData{
			PublicKey:            []byte(fixture.accountXPub),
			MasterKeyFingerprint: 0x01020304,
		}, nil
	}

	derivedInfo, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     derivedAccount,
		}, deriveAccount,
	)
	require.NoError(t, err)
	require.Equal(t, uint32Ptr(0), derivedInfo.AccountNumber)
	require.NotNil(t, derivedInfo.AccountID)

	importedInfo, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			WalletID:  walletID,
			Name:      importedAccount,
			Scope:     scope,
			PublicKey: []byte(importedXPub),
		},
	)
	require.NoError(t, err)
	require.NotNil(t, importedInfo.AccountID)

	// Emit a horizon for the imported account: Account is masked to 0 (the
	// default derived account's number) and AccountName is stale metadata, so
	// only AccountID resolves the intended target.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Horizons: []db.ScanHorizon{{
			AccountID:   importedInfo.AccountID,
			Scope:       scope,
			Account:     0,
			AccountName: "stale-imported-name",
			Branch:      0,
			Index:       3,
		}},
	})
	require.NoError(t, err)

	// The imported account's external next index must advance to 4 (indices
	// 0..3 derived); the default derived account (also number 0) must stay at
	// 0, proving the horizon resolved by ID and not by mutable name metadata or
	// the masked number.
	imported := getAccountByName(t, store, walletID, scope, importedAccount)
	require.Equal(t, uint32(4), imported.ExternalKeyCount,
		"imported account ID must be the one extended")

	derived := getAccountByName(t, store, walletID, scope, derivedAccount)
	require.Equal(t, uint32(0), derived.ExternalKeyCount,
		"default derived account must not be extended by an imported "+
			"account ID horizon")

	// The extended imported-xpub account is HD, so its derived rows must be
	// listable with their branch/index, not rejected as a branch/index path on
	// an imported account. IterAddresses surfaces them with the account's
	// ImportedAccount origin and the external branch the horizon extended.
	// Each row is HD-derived, so HasDerivationPath must be true: this is what
	// lets the wallet-layer mapper tell an imported-xpub child at (0, 0) apart
	// from a raw single import at the same zero coordinates.
	paths := collectAddressPaths(
		t, store, walletID, scope, importedAccount,
	)
	require.Equal(t, []listedAddress{
		{branch: 0, index: 0, hasDerivationPath: true},
		{branch: 0, index: 1, hasDerivationPath: true},
		{branch: 0, index: 2, hasDerivationPath: true},
		{branch: 0, index: 3, hasDerivationPath: true},
	}, paths, "imported-xpub HD addresses must list with their path")

	// A raw single import is the contrasting shape: it lands in the keyless
	// "imported" bucket with no chain position, so it must read back with no
	// path and HasDerivationPath false, the inverse of the imported-xpub HD
	// children above. This is the signal's whole reason to exist, since both
	// shapes share the ImportedAccount origin.
	rawImport, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:     walletID,
			AddressType:  db.WitnessPubKey,
			PubKey:       RandomBytes(33),
			ScriptPubKey: RandomBytes(32),
		},
	)
	require.NoError(t, err)
	require.True(t, rawImport.IsImported)
	require.False(t, rawImport.HasDerivationPath,
		"a raw single import must not carry a derivation path")

	rawPaths := collectAddressPaths(
		t, store, walletID, scope, db.DefaultImportedAccountName,
	)
	require.Equal(t, []listedAddress{
		{branch: 0, index: 0, hasDerivationPath: false},
	}, rawPaths, "raw import must list with no path and "+
		"HasDerivationPath false")

	// A horizon carrying the derived account ID still resolves and extends only
	// the derived account, regardless of its AccountName metadata.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Horizons: []db.ScanHorizon{{
			AccountID:   derivedInfo.AccountID,
			Scope:       scope,
			Account:     0,
			AccountName: "stale-derived-name",
			Branch:      0,
			Index:       1,
		}},
	})
	require.NoError(t, err)

	derived = getAccountByName(t, store, walletID, scope, derivedAccount)
	require.Equal(t, uint32(2), derived.ExternalKeyCount,
		"derived account ID must resolve and extend")

	// A horizon without an account ID must fail the batch outright. The
	// fail-safe forbids falling back to mutable names or the default account 0.
	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Horizons: []db.ScanHorizon{{
			Scope:       scope,
			Account:     0,
			AccountName: importedAccount,
			Branch:      0,
			Index:       5,
		}},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)

	// The failed batch must not have extended either account.
	imported = getAccountByName(t, store, walletID, scope, importedAccount)
	require.Equal(t, uint32(4), imported.ExternalKeyCount,
		"failed batch must not extend the imported account")

	derived = getAccountByName(t, store, walletID, scope, derivedAccount)
	require.Equal(t, uint32(2), derived.ExternalKeyCount,
		"failed batch must not extend the derived account")
}

// TestApplyScanBatchRejectsWrongWalletHorizonAccountID verifies that a SQL scan
// horizon cannot target an account row owned by a different wallet. The foreign
// account is first advanced so the old unscoped lookup would have accepted the
// wallet-A batch as a no-op before any wallet ownership check on inserted
// addresses could run.
func TestApplyScanBatchRejectsWrongWalletHorizonAccountID(t *testing.T) {
	t.Parallel()

	scope := db.KeyScopeBIP0084
	fixture := newKVDBScanFixture(t)
	store := NewTestStoreWithDerive(t, realAddressDeriveFunc())

	deriveAccount := func(_ context.Context, _ db.KeyScope, _ uint32,
		watchOnly bool) (*db.DerivedAccountData, error) {

		data := &db.DerivedAccountData{
			PublicKey:            []byte(fixture.accountXPub),
			MasterKeyFingerprint: 0x01020304,
		}
		if !watchOnly {
			data.EncryptedPrivateKey = RandomBytes(48)
		}

		return data, nil
	}

	walletA := newWallet(t, store, "wallet-scan-wrong-owner-a")
	walletB := newWallet(t, store, "wallet-scan-wrong-owner-b")

	accountA, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletA,
			Scope:    scope,
			Name:     "wallet-a-account",
		}, deriveAccount,
	)
	require.NoError(t, err)
	require.NotNil(t, accountA.AccountID)

	accountB, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletB,
			Scope:    scope,
			Name:     "wallet-b-account",
		}, deriveAccount,
	)
	require.NoError(t, err)
	require.NotNil(t, accountB.AccountID)

	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletB,
		Horizons: []db.ScanHorizon{{
			AccountID:   accountB.AccountID,
			Scope:       scope,
			Account:     0,
			AccountName: "wallet-b-account",
			Branch:      0,
			Index:       3,
		}},
	})
	require.NoError(t, err)

	account := getAccountByName(t, store, walletB, scope, "wallet-b-account")
	require.Equal(t, uint32(4), account.ExternalKeyCount)

	err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletA,
		Horizons: []db.ScanHorizon{{
			AccountID:   accountB.AccountID,
			Scope:       scope,
			Account:     0,
			AccountName: "wallet-b-account",
			Branch:      0,
			Index:       1,
		}},
	})
	require.ErrorIs(t, err, db.ErrAccountNotFound)

	account = getAccountByName(t, store, walletA, scope, "wallet-a-account")
	require.Equal(t, uint32(0), account.ExternalKeyCount,
		"wallet A must not accept wallet B's account ID")

	account = getAccountByName(t, store, walletB, scope, "wallet-b-account")
	require.Equal(t, uint32(4), account.ExternalKeyCount,
		"failed wallet A batch must not mutate wallet B")
}

// TestApplyScanBatchSkipsInvalidChild verifies that the SQL horizon extension
// skips an HD-invalid child index instead of failing, matching the kvdb
// ScopedKeyManager.ExtendAddresses behaviour. kvdb cannot be coerced into an
// invalid child at a chosen low index, so the skip is exercised directly
// against the SQL backend with a derivation callback that reports
// hdkeychain.ErrInvalidChild for one index.
func TestApplyScanBatchSkipsInvalidChild(t *testing.T) {
	t.Parallel()

	const invalidIndex = 2

	scope := db.KeyScopeBIP0084
	accountName := "skip-account"

	// The callback errors with ErrInvalidChild only for the chosen index and
	// otherwise returns a deterministic script derived from the coordinates.
	derive := func(_ context.Context,
		params db.AddressDerivationParams) (*db.DerivedAddressData, error) {

		if params.Branch == 0 && params.Index == invalidIndex {
			return nil, hdkeychain.ErrInvalidChild
		}

		script := make([]byte, 22)
		script[0] = 0x00
		script[1] = 0x14
		script[2] = byte(params.Branch)
		script[3] = byte(params.Index)

		return &db.DerivedAddressData{ScriptPubKey: script}, nil
	}

	store := NewTestStoreWithDerive(t, derive)
	walletID := newWallet(t, store, "wallet-scan-skip")
	createDerivedAccount(t, store, walletID, scope, accountName)
	accountInfo := getAccountByName(t, store, walletID, scope, accountName)
	require.NotNil(t, accountInfo.AccountID)

	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Horizons: []db.ScanHorizon{{
			AccountID:   accountInfo.AccountID,
			Scope:       scope,
			Account:     0,
			AccountName: accountName,
			Branch:      0,
			Index:       4,
		}},
	})
	require.NoError(t, err)

	scripts := collectDerivedScripts(t, store, walletID, scope, accountName)

	// Indices 0,1,3,4 must be derived; index 2 is skipped as invalid.
	require.Len(t, scripts, 4)

	for _, idx := range []uint32{0, 1, 3, 4} {
		_, ok := scripts[derivedAddressKey{branch: 0, index: idx}]
		require.Truef(t, ok, "expected derived index %d", idx)
	}

	_, skipped := scripts[derivedAddressKey{branch: 0, index: invalidIndex}]
	require.False(t, skipped, "invalid child index must be skipped")

	// The next external index must advance past the discovered horizon so a
	// subsequent allocation does not collide with the derived range.
	account := getAccountByName(t, store, walletID, scope, accountName)
	require.Equal(t, uint32(5), account.ExternalKeyCount)
}

// deriveScanAddress derives the BIP0084 P2WPKH address and its script for the
// given external index from the account extended public key, matching both
// the kvdb address manager and the SQL derivation callback.
func deriveScanAddress(t *testing.T, accountXPub string,
	index uint32) (address.Address, []byte) {

	t.Helper()

	accountKey, err := hdkeychain.NewKeyFromString(accountXPub)
	require.NoError(t, err)

	branchKey, err := accountKey.Derive(0)
	require.NoError(t, err)

	addrKey, err := branchKey.Derive(index)
	require.NoError(t, err)

	pubKey, err := addrKey.ECPubKey()
	require.NoError(t, err)

	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), scanBatchChainParams,
	)
	require.NoError(t, err)

	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return addr, script
}

// watchOutPoints returns the set of outpoints a store reports as needing to be
// watched during recovery.
func watchOutPoints(t *testing.T, store db.Store,
	walletID uint32) map[wire.OutPoint]struct{} {

	t.Helper()

	utxos, err := store.ListOutputsToWatch(t.Context(), walletID)
	require.NoError(t, err)

	out := make(map[wire.OutPoint]struct{}, len(utxos))
	for _, utxo := range utxos {
		out[utxo.OutPoint] = struct{}{}
	}

	return out
}

// newWatchConformanceStores returns a kvdb fixture and a SQL wallet that share
// one account and its first external addresses, so the same history recorded
// in both can be compared through the watch reads.
func newWatchConformanceStores(t *testing.T, walletName string) (
	kvdbScanFixture, db.Store, uint32) {

	t.Helper()

	fixture := newKVDBScanFixture(t)

	sqlStore := NewTestStoreWithDerive(t, realAddressDeriveFunc())
	walletID := newWallet(t, sqlStore, walletName)

	deriveAccount := func(_ context.Context, _ db.KeyScope, _ uint32,
		watchOnly bool) (*db.DerivedAccountData, error) {

		data := &db.DerivedAccountData{
			PublicKey:            []byte(fixture.accountXPub),
			MasterKeyFingerprint: 0x01020304,
		}
		if !watchOnly {
			data.EncryptedPrivateKey = RandomBytes(48)
		}

		return data, nil
	}

	sqlAccount, err := sqlStore.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    fixture.scope,
			Name:     fixture.accountName,
		}, deriveAccount,
	)
	require.NoError(t, err)
	require.NotNil(t, sqlAccount.AccountID)

	// Extend the external branch on both backends so the credited addresses
	// derived by the caller are owned by each store.
	kvdbHorizon := []db.ScanHorizon{{
		Scope:       fixture.scope,
		Account:     waddrmgr.DefaultAccountNum,
		AccountName: fixture.accountName,
		Branch:      0,
		Index:       5,
	}}
	sqlHorizon := []db.ScanHorizon{{
		AccountID:   sqlAccount.AccountID,
		Scope:       fixture.scope,
		Account:     waddrmgr.DefaultAccountNum,
		AccountName: fixture.accountName,
		Branch:      0,
		Index:       5,
	}}
	require.NoError(t, fixture.store.ApplyScanBatch(t.Context(),
		db.ScanBatchParams{WalletID: 0, Horizons: kvdbHorizon}))
	require.NoError(t, sqlStore.ApplyScanBatch(t.Context(),
		db.ScanBatchParams{WalletID: walletID, Horizons: sqlHorizon}))

	return fixture, sqlStore, walletID
}

// TestListOutputsToWatchConformance proves that kvdb and the SQL backend under
// test report the same recovery watch set for an identical transaction history
// covering an unspent credit, a credit spent by an unmined transaction, and a
// leased credit. Comparing each SQL backend against an in-process kvdb store
// (and exercising both build tags) establishes kvdb == sqlite == postgres.
// LoadWatchSet must also return matching persisted address scripts and
// outpoints across the same backends.
func TestListOutputsToWatchConformance(t *testing.T) {
	t.Parallel()

	// Arrange: Mirror native derivation, funding, unmined spends and leases
	// in SQL so both read APIs observe the same committed history.
	fixture, sqlStore, walletID := newWatchConformanceStores(
		t, "wallet-watch-conformance",
	)

	// addrKept funds an output that stays unspent; addrSpent funds an output
	// that a later unmined transaction spends.
	addrKept, scriptKept := deriveScanAddress(t, fixture.accountXPub, 0)
	addrSpent, scriptSpent := deriveScanAddress(t, fixture.accountXPub, 1)

	foreignIn, foreignScript := newForeignP2WKHInput(t)
	fundingTx := wire.NewMsgTx(2)
	fundingTx.AddTxIn(foreignIn)
	fundingTx.AddTxOut(wire.NewTxOut(6000, scriptKept))
	fundingTx.AddTxOut(wire.NewTxOut(7000, scriptSpent))
	fundingHash := fundingTx.TxHash()

	// An unmined transaction that spends the second funding output. The
	// spent-by-unmined output must still be watched on both backends.
	spendTx := newRegularTx(
		[]wire.OutPoint{{Hash: fundingHash, Index: 1}},
		[]*wire.TxOut{{Value: 6500, PkScript: scriptKept}},
	)

	apply := func(store db.Store, id uint32) {
		err := store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: id,
			Tx:       fundingTx,
			Received: time.Unix(1710000200, 0),
			Status:   db.TxStatusPublished,
			Credits: map[uint32]address.Address{
				0: addrKept,
				1: addrSpent,
			},
		})
		require.NoError(t, err)

		err = store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: id,
			Tx:       spendTx,
			Received: time.Unix(1710000300, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: addrKept},
		})
		require.NoError(t, err)
	}

	apply(fixture.store, 0)
	apply(sqlStore, walletID)

	// Lease the still-unspent funding output on both backends; leased outputs
	// must remain in the watch set.
	leaseID := db.LockID{0x07}

	keptOutPoint := wire.OutPoint{Hash: fundingHash, Index: 0}
	for _, lease := range []struct {
		store db.Store
		id    uint32
	}{{fixture.store, 0}, {sqlStore, walletID}} {
		_, err := lease.store.LeaseOutput(t.Context(), db.LeaseOutputParams{
			WalletID: lease.id,
			ID:       leaseID,
			OutPoint: keptOutPoint,
			Duration: time.Hour,
		})
		require.NoError(t, err)
	}

	// Both operations must keep the leased unspent output (funding:0),
	// the spent-by-unmined output (funding:1), and the spend's own credit
	// (spend:0) in the committed history. The unmined funding transaction's
	// foreign input is watched as well (with its witness-derived script on
	// ListOutputsToWatch), while the spend's input stays a single credit watch.
	expectedScriptsByOutPoint := map[wire.OutPoint][]byte{
		{Hash: fundingHash, Index: 0}:      scriptKept,
		{Hash: fundingHash, Index: 1}:      scriptSpent,
		{Hash: spendTx.TxHash(), Index: 0}: scriptKept,
		foreignIn.PreviousOutPoint:         foreignScript,
	}

	t.Run("ListOutputsToWatch", func(t *testing.T) {
		// Act: Read the recovery output-only operation from the same history
		// in each backend.
		for _, s := range []watchStore{
			{fixture.store, 0}, {sqlStore, walletID},
		} {
			utxos, err := s.store.ListOutputsToWatch(t.Context(), s.id)
			require.NoError(t, err)

			got := make(map[wire.OutPoint][]byte, len(utxos))
			for _, utxo := range utxos {
				got[utxo.OutPoint] = utxo.PkScript
			}

			// Assert: Both stores report the credits with their own
			// scripts and the foreign input with its derived script.
			require.Len(t, utxos, len(expectedScriptsByOutPoint))
			require.Equal(t, expectedScriptsByOutPoint, got)
		}
	})

	t.Run("LoadWatchSet", func(t *testing.T) {
		// Arrange: Use the fixture's persisted children as the address oracle
		// and retain the expected multiplicity of each outpoint.
		derived := collectDerivedScripts(
			t, fixture.store, 0, fixture.scope, fixture.accountName,
		)

		expectedScripts := make([][]byte, 0, len(derived))
		for _, script := range derived {
			expectedScripts = append(expectedScripts, script)
		}

		expectedOutputs := []db.WatchedOutput{
			{
				OutPoint: wire.OutPoint{
					Hash: fundingHash, Index: 0,
				},
				PkScript: scriptKept,
			},
			{
				OutPoint: wire.OutPoint{
					Hash: fundingHash, Index: 1,
				},
				PkScript: scriptSpent,
			},
			{
				OutPoint: wire.OutPoint{
					Hash: spendTx.TxHash(), Index: 0,
				},
				PkScript: scriptKept,
			},
			{
				OutPoint: fundingTx.TxIn[0].PreviousOutPoint,
			},
		}

		// Act: Load both collections from each backend's combined read.
		kvdbSet, err := fixture.store.LoadWatchSet(t.Context(), 0)
		require.NoError(t, err)
		sqlSet, err := sqlStore.LoadWatchSet(t.Context(), walletID)
		require.NoError(t, err)

		// Assert: Exact unordered equality catches a duplicate watch
		// in place of a missing leased or spent-by-unmined outpoint.
		// Credits carry their output script for Neutrino, while the
		// foreign input leaves PkScript nil on both backends.
		require.ElementsMatch(t, expectedScripts, kvdbSet.AddressScripts)
		require.ElementsMatch(t, expectedScripts, sqlSet.AddressScripts)
		require.ElementsMatch(t, expectedOutputs, kvdbSet.Outputs)
		require.ElementsMatch(t, expectedOutputs, sqlSet.Outputs)
	})
}

// watchedOutPoints returns the outpoints of a watch set's outputs.
func watchedOutPoints(outputs []db.WatchedOutput) []wire.OutPoint {
	points := make([]wire.OutPoint, 0, len(outputs))
	for _, output := range outputs {
		points = append(points, output.OutPoint)
	}

	return points
}

// newForeignP2WKHInput returns an input that spends a P2WPKH coin the wallet
// does not own, together with that coin's output script. The witness carries a
// valid DER signature and compressed secp256k1 public key so WatchInput derives
// the spent P2WPKH script.
func newForeignP2WKHInput(t *testing.T) (*wire.TxIn, []byte) {
	t.Helper()

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey().SerializeCompressed()
	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey), scanBatchChainParams,
	)
	require.NoError(t, err)

	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	sig := ecdsa.Sign(privKey, script).Serialize()
	sig = append(sig, byte(txscript.SigHashAll))
	outPoint := &wire.OutPoint{Hash: RandomHash(), Index: 1}
	txIn := wire.NewTxIn(outPoint, nil, wire.TxWitness{sig, pubKey})

	return txIn, script
}

// TestApplyScanBatchSkipsInvalidLastChild verifies that when the discovered
// horizon index itself is HD-invalid, the SQL extension keeps deriving past it
// to the next valid child and stores that address, matching the legacy
// extendAddresses nested loop (which derives one index beyond an invalid
// terminal index).
func TestApplyScanBatchSkipsInvalidLastChild(t *testing.T) {
	t.Parallel()

	const invalidIndex = 3

	scope := db.KeyScopeBIP0084
	accountName := "skip-last-account"

	derive := func(_ context.Context,
		params db.AddressDerivationParams) (*db.DerivedAddressData, error) {

		if params.Branch == 0 && params.Index == invalidIndex {
			return nil, hdkeychain.ErrInvalidChild
		}

		script := make([]byte, 22)
		script[0] = 0x00
		script[1] = 0x14
		script[2] = byte(params.Branch)
		script[3] = byte(params.Index)

		return &db.DerivedAddressData{ScriptPubKey: script}, nil
	}

	store := NewTestStoreWithDerive(t, derive)
	walletID := newWallet(t, store, "wallet-scan-skip-last")
	createDerivedAccount(t, store, walletID, scope, accountName)
	accountInfo := getAccountByName(t, store, walletID, scope, accountName)
	require.NotNil(t, accountInfo.AccountID)

	// The discovered horizon index (3) is itself invalid.
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Horizons: []db.ScanHorizon{{
			AccountID:   accountInfo.AccountID,
			Scope:       scope,
			Account:     0,
			AccountName: accountName,
			Branch:      0,
			Index:       invalidIndex,
		}},
	})
	require.NoError(t, err)

	scripts := collectDerivedScripts(t, store, walletID, scope, accountName)

	// Indices 0,1,2 derive normally; index 3 is invalid so derivation
	// continues to index 4 and stores it, matching the legacy nested loop.
	require.Len(t, scripts, 4)

	for _, idx := range []uint32{0, 1, 2, 4} {
		_, ok := scripts[derivedAddressKey{branch: 0, index: idx}]
		require.Truef(t, ok, "expected derived index %d", idx)
	}

	_, skipped := scripts[derivedAddressKey{branch: 0, index: invalidIndex}]
	require.False(t, skipped, "invalid terminal index must be skipped")

	// The next external index advances to one past the address derived
	// beyond the invalid terminal index (index 4 -> next index 5).
	account := getAccountByName(t, store, walletID, scope, accountName)
	require.Equal(t, uint32(5), account.ExternalKeyCount)
}

// watchStore pairs a store with the wallet ID its watch reads use.
type watchStore struct {
	store db.Store
	id    uint32
}

// TestWatchSetOwnedBranchConformance verifies that kvdb and the SQL backend
// under test watch the foreign inputs of the owned branch and nothing else.
// The branch holds the unmined transactions that create or spend a credit,
// plus the recorded unmined transactions they descend from.
func TestWatchSetOwnedBranchConformance(t *testing.T) {
	t.Parallel()

	payerScript := []byte{txscript.OP_TRUE}

	// coin returns a distinct foreign outpoint for the given index.
	coin := func(i uint32) wire.OutPoint {
		return wire.OutPoint{Hash: chainhash.Hash{0xaa}, Index: i}
	}

	// record writes the same unmined txs to both stores. A tx is credited
	// at output 0 when addr is non-nil.
	type recorded struct {
		tx   *wire.MsgTx
		addr address.Address
	}

	record := func(t *testing.T, stores []watchStore, txs ...recorded) {
		t.Helper()

		for _, s := range stores {
			for _, rec := range txs {
				params := db.CreateTxParams{
					WalletID: s.id,
					Tx:       rec.tx,
					Received: time.Unix(1710000200, 0),
					Status:   db.TxStatusPublished,
				}
				if rec.addr != nil {
					params.Credits = map[uint32]address.Address{
						0: rec.addr,
					}
				}

				err := s.store.CreateTx(t.Context(), params)
				require.NoError(t, err)
			}
		}
	}

	// assertWatched checks that both watch reads of every store return
	// exactly want.
	assertWatched := func(t *testing.T, stores []watchStore,
		want []wire.OutPoint) {

		t.Helper()

		wantSet := make(map[wire.OutPoint]struct{}, len(want))
		for _, op := range want {
			wantSet[op] = struct{}{}
		}

		for _, s := range stores {
			watches, err := s.store.LoadWatchSet(t.Context(), s.id)
			require.NoError(t, err)
			require.ElementsMatch(
				t, want, watchedOutPoints(watches.Outputs),
			)
			require.Equal(t, wantSet, watchOutPoints(t, s.store, s.id))
		}
	}

	t.Run("replacement chain", func(t *testing.T) {
		t.Parallel()

		// Arrange: A payment to the wallet spends coin 0. Each of 20
		// replacement hops spends the previous hop's coin plus a fresh
		// one and pays the payer, so it has no wallet-adjacent input
		// and is recorded only because it spends a watched one.
		const hops = 20

		fixture, sqlStore, walletID := newWatchConformanceStores(
			t, "wallet-watch-replacement-chain",
		)
		stores := []watchStore{{fixture.store, 0}, {sqlStore, walletID}}
		addr, script := deriveScanAddress(t, fixture.accountXPub, 0)

		payment := newRegularTx(
			[]wire.OutPoint{coin(0)},
			[]*wire.TxOut{{Value: 6_000, PkScript: script}},
		)
		txs := []recorded{{tx: payment, addr: addr}}

		for i := uint32(1); i <= hops; i++ {
			hop := newRegularTx(
				[]wire.OutPoint{coin(i - 1), coin(i)},
				[]*wire.TxOut{{Value: 5_000, PkScript: payerScript}},
			)
			txs = append(txs, recorded{tx: hop})
		}

		// Act: Record the payment and every hop.
		record(t, stores, txs...)

		// Assert: Only the payment's credit and its one foreign input
		// are watched, so no hop's inputs pull in the next hop.
		assertWatched(t, stores, []wire.OutPoint{
			{Hash: payment.TxHash()}, coin(0),
		})
	})

	t.Run("owned descendant", func(t *testing.T) {
		t.Parallel()

		// Arrange: The payer pays the wallet with t0 {A, B2}, replaces
		// it with d1 {A, B1}, and pays the wallet again from d1's
		// change with t3. A confirmed spend of B1 kills d1 and t3, so
		// B1 must be watched although d1 alone is not owned.
		fixture, sqlStore, walletID := newWatchConformanceStores(
			t, "wallet-watch-owned-descendant",
		)
		stores := []watchStore{{fixture.store, 0}, {sqlStore, walletID}}
		addr0, script0 := deriveScanAddress(t, fixture.accountXPub, 0)
		addr1, script1 := deriveScanAddress(t, fixture.accountXPub, 1)

		coinA, coinB1, coinB2 := coin(0), coin(1), coin(2)
		t0 := newRegularTx(
			[]wire.OutPoint{coinA, coinB2},
			[]*wire.TxOut{{Value: 6_000, PkScript: script0}},
		)
		d1 := newRegularTx(
			[]wire.OutPoint{coinA, coinB1},
			[]*wire.TxOut{{Value: 5_000, PkScript: payerScript}},
		)
		d1Change := wire.OutPoint{Hash: d1.TxHash()}
		t3 := newRegularTx(
			[]wire.OutPoint{d1Change},
			[]*wire.TxOut{{Value: 4_000, PkScript: script1}},
		)

		// Act: Record all three.
		record(t, stores,
			recorded{tx: t0, addr: addr0},
			recorded{tx: d1},
			recorded{tx: t3, addr: addr1},
		)

		// Assert: Both payments' credits and foreign inputs are watched,
		// and so are the inputs of d1, which t3 descends from.
		assertWatched(t, stores, []wire.OutPoint{
			{Hash: t0.TxHash()}, {Hash: t3.TxHash()},
			coinA, coinB2, coinB1, d1Change,
		})
	})
}

// TestWatchSetEndsForeignInputWatchConformance verifies on both kvdb and SQL
// that a foreign input leaves both watch reads once its claimant is confirmed,
// replaced by a confirmed competitor, or invalidated.
func TestWatchSetEndsForeignInputWatchConformance(t *testing.T) {
	t.Parallel()

	// newPayment sets up paired kvdb and SQL stores with one unmined
	// payment spending a foreign coin.
	newPayment := func(t *testing.T, name string) (
		[]watchStore, *wire.MsgTx) {

		t.Helper()

		fixture, sqlStore, walletID := newWatchConformanceStores(t, name)
		stores := []watchStore{{fixture.store, 0}, {sqlStore, walletID}}
		addr, script := deriveScanAddress(t, fixture.accountXPub, 0)

		foreignIn, _ := newForeignP2WKHInput(t)
		payment := wire.NewMsgTx(2)
		payment.AddTxIn(foreignIn)
		payment.AddTxOut(wire.NewTxOut(6_000, script))

		for _, s := range stores {
			err := s.store.CreateTx(t.Context(), db.CreateTxParams{
				WalletID: s.id,
				Tx:       payment,
				Received: time.Unix(1710004500, 0),
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: addr},
			})
			require.NoError(t, err)
		}

		return stores, payment
	}

	assertUnwatched := func(t *testing.T, stores []watchStore,
		op wire.OutPoint) {

		t.Helper()

		for _, s := range stores {
			watches, err := s.store.LoadWatchSet(t.Context(), s.id)
			require.NoError(t, err)
			require.NotContains(t, watchedOutPoints(watches.Outputs), op)
			require.NotContains(t, watchOutPoints(t, s.store, s.id), op)
		}
	}

	t.Run("confirmed claimant", func(t *testing.T) {
		t.Parallel()

		// Arrange: Record one unmined payment on both stores.
		stores, payment := newPayment(t, "wallet-foreign-confirmed")
		block := db.Block{
			Height:    300,
			Hash:      RandomHash(),
			Timestamp: time.Unix(1710004600, 0).UTC(),
		}

		// Act: Confirm the claimant on both stores.
		for _, s := range stores {
			err := s.store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
				WalletID:     s.id,
				SyncedBlocks: []db.Block{block},
				Transactions: []db.CreateTxParams{{
					WalletID: s.id,
					Tx:       payment,
					Received: block.Timestamp,
					Block:    &block,
					Status:   db.TxStatusPublished,
				}},
			})
			require.NoError(t, err)
		}

		// Assert: Neither watch read tracks the settled foreign input.
		assertUnwatched(t, stores, payment.TxIn[0].PreviousOutPoint)
	})

	t.Run("replaced claimant", func(t *testing.T) {
		t.Parallel()

		// Arrange: Record an unmined payment and a confirmed competitor
		// spending the same foreign coin to an external script.
		stores, payment := newPayment(t, "wallet-foreign-replaced")
		foreign := payment.TxIn[0].PreviousOutPoint
		competitor := newRegularTx(
			[]wire.OutPoint{foreign},
			[]*wire.TxOut{wire.NewTxOut(5_000, []byte{txscript.OP_TRUE})},
		)
		block := db.Block{
			Height:    301,
			Hash:      RandomHash(),
			Timestamp: time.Unix(1710004600, 0).UTC(),
		}

		// Act: Deliver the confirmed competitor on both stores.
		for _, s := range stores {
			err := s.store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
				WalletID:     s.id,
				SyncedBlocks: []db.Block{block},
				Transactions: []db.CreateTxParams{{
					WalletID: s.id,
					Tx:       competitor,
					Received: block.Timestamp,
					Block:    &block,
					Status:   db.TxStatusPublished,
				}},
			})
			require.NoError(t, err)
		}

		// Assert: Neither the foreign input nor the replaced credit is
		// watched on either store.
		assertUnwatched(t, stores, foreign)
		assertUnwatched(t, stores, wire.OutPoint{Hash: payment.TxHash()})
	})

	t.Run("failed claimant", func(t *testing.T) {
		t.Parallel()

		// Arrange: Record one unmined payment on both stores.
		stores, payment := newPayment(t, "wallet-foreign-failed")

		// Act: Invalidate the payment on both stores.
		for _, s := range stores {
			err := s.store.InvalidateUnminedTx(
				t.Context(), db.InvalidateUnminedTxParams{
					WalletID: s.id,
					Txid:     payment.TxHash(),
				},
			)
			require.NoError(t, err)
		}

		// Assert: Neither watch read tracks the failed claimant's input.
		assertUnwatched(t, stores, payment.TxIn[0].PreviousOutPoint)
	})
}

// requireUnminedWatched asserts that the store's watch set covers every live
// unmined transaction it lists: each pays a watched script or spends a watched
// outpoint. The syncer only learns that such a transaction confirmed if the
// backend delivers it, so a live unmined row outside the watch set stays
// unmined after it confirms and is rebroadcast at every entry into live mode.
func requireUnminedWatched(t *testing.T, s watchStore) {
	t.Helper()

	watches, err := s.store.LoadWatchSet(t.Context(), s.id)
	require.NoError(t, err)

	scripts := make(map[string]struct{}, len(watches.AddressScripts))
	for _, script := range watches.AddressScripts {
		scripts[string(script)] = struct{}{}
	}

	outpoints := make(map[wire.OutPoint]struct{}, len(watches.Outputs))
	for _, output := range watches.Outputs {
		outpoints[output.OutPoint] = struct{}{}
	}

	recovery := watchOutPoints(t, s.store, s.id)

	txns, err := s.store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    s.id,
		UnminedOnly: true,
	})
	require.NoError(t, err)

	for _, info := range txns {
		if !db.IsUnminedStatus(info.Status) {
			continue
		}

		tx := wire.NewMsgTx(2)
		require.NoError(t, tx.Deserialize(
			bytes.NewReader(info.SerializedTx),
		))

		var live, caughtUp bool
		for _, out := range tx.TxOut {
			if _, ok := scripts[string(out.PkScript)]; ok {
				live, caughtUp = true, true
			}
		}

		for _, in := range tx.TxIn {
			if _, ok := outpoints[in.PreviousOutPoint]; ok {
				live = true
			}

			if _, ok := recovery[in.PreviousOutPoint]; ok {
				caughtUp = true
			}
		}

		require.Truef(t, live, "unmined tx %v is not watched live",
			info.Hash)
		require.Truef(t, caughtUp, "unmined tx %v is not watched in "+
			"catch-up", info.Hash)
	}
}

// foreignAnchorFixture holds the transactions and blocks
// TestForeignAnchorConformance shares across its cases.
type foreignAnchorFixture struct {
	fork, tip db.Block

	// competitor spends coin A and pays the payer. spendC spends coin C
	// and pays the payer, which replaces the payment when it confirms.
	competitor, spendC *wire.MsgTx

	// parent spends coin B and pays the payer. The wallet's second
	// payment, the child, spends the parent's output.
	parent *wire.MsgTx
}

// unmined returns the params that record tx as unmined.
func (f *foreignAnchorFixture) unmined(s watchStore,
	tx *wire.MsgTx) db.CreateTxParams {

	return db.CreateTxParams{
		WalletID: s.id,
		Tx:       tx,
		Received: time.Unix(1710000300, 0),
		Status:   db.TxStatusPublished,
	}
}

// mined returns the params that record tx in the tip block.
func (f *foreignAnchorFixture) mined(s watchStore,
	tx *wire.MsgTx) db.CreateTxParams {

	return db.CreateTxParams{
		WalletID: s.id,
		Tx:       tx,
		Received: time.Unix(1710000600, 0),
		Block:    &f.tip,
		Status:   db.TxStatusPublished,
	}
}

// applyBatch records txns in one batch and moves the sync tip to synced.
func (f *foreignAnchorFixture) applyBatch(t *testing.T, s watchStore,
	synced *db.Block, txns ...db.CreateTxParams) {

	t.Helper()

	err := s.store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID:     s.id,
		Transactions: txns,
		SyncedTo:     synced,
	})
	require.NoError(t, err)
}

// recordCompetitor records the competitor as unmined while the payment
// anchors it, and checks that the store keeps it.
func (f *foreignAnchorFixture) recordCompetitor(t *testing.T, s watchStore) {
	t.Helper()

	f.applyBatch(t, s, nil, f.unmined(s, f.competitor))

	_, err := s.store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: s.id, Txid: f.competitor.TxHash(),
	})
	require.NoError(t, err)
	requireUnminedWatched(t, s)
}

// confirmCompetitor confirms the competitor and the parent in the tip block,
// which replaces the payment, and records an unmined wallet child tx spending
// the parent so the owned branch retains the parent across a rewind.
func (f *foreignAnchorFixture) confirmCompetitor(t *testing.T, s watchStore,
	accountXPub string) {

	t.Helper()

	f.applyBatch(
		t, s, &f.tip, f.mined(s, f.competitor), f.mined(s, f.parent),
	)

	// Derive an owned script at index 1 and record a child tx spending
	// f.parent so f.parent stays anchored on the wallet's owned branch.
	addr1, script1 := deriveScanAddress(t, accountXPub, 1)
	child := newRegularTx(
		[]wire.OutPoint{{Hash: f.parent.TxHash()}},
		[]*wire.TxOut{{Value: 4_000, PkScript: script1}},
	)

	err := s.store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: s.id,
		Tx:       child,
		Received: time.Unix(1710000700, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: addr1},
	})
	require.NoError(t, err)
}

// setupStores initializes paired kvdb and SQL conformance stores for an
// anchor-ending subtest, syncs both to the fork block, and records the unmined
// wallet payment that spends f.competitor's input (coin A) and f.spendC's
// input (coin C). It returns the paired stores, the anchoring payment, and the
// shared account xpub so rewind subtests can derive an owned child output on
// demand.
func (f *foreignAnchorFixture) setupStores(t *testing.T,
	name string) ([]watchStore, *wire.MsgTx, string) {

	t.Helper()

	// Create paired kvdb and SQL stores backed by the same account xpub so
	// both backends derive identical wallet scripts and ownership rules.
	fixture, sqlStore, walletID := newWatchConformanceStores(
		t, "wallet-foreign-anchor-"+name,
	)
	stores := []watchStore{
		{fixture.store, 0}, {sqlStore, walletID},
	}

	// Derive an owned script at index 0 for the anchoring payment that
	// spends the same foreign coins A and C as competitor and spendC.
	addr0, script0 := deriveScanAddress(t, fixture.accountXPub, 0)

	payment := newRegularTx(
		[]wire.OutPoint{
			f.competitor.TxIn[0].PreviousOutPoint,
			f.spendC.TxIn[0].PreviousOutPoint,
		},
		[]*wire.TxOut{{Value: 6_000, PkScript: script0}},
	)

	// Record the fork block before inserting the unmined anchoring payment
	// so every store starts from a valid synced height above genesis.
	for _, s := range stores {
		f.applyBatch(t, s, &f.fork)

		err := s.store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: s.id,
			Tx:       payment,
			Received: time.Unix(1710000100, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: addr0},
		})
		require.NoError(t, err)
	}

	return stores, payment, fixture.accountXPub
}

// TestForeignAnchorConformance verifies that every write that ends a foreign
// transaction's anchor leaves no live unmined transaction the watch set
// cannot see confirm, on kvdb and on the SQL backend under test.
//
// A payment to the wallet spends two foreign coins, A and C, so both are
// watched. A competitor that spends coin A pays nothing to the wallet and
// spends no credit; the store keeps it only while the payment anchors it.
// Each subtest ends that anchor in a different write: a disconnect or a manual
// rewind of the competitor's block, the rebroadcast verdict, a delete, a
// confirmed spend of coin C that replaces the payment, and a late mempool
// notice of the competitor after that replacement. Once the anchor is gone
// nothing watches coin A, so a competitor still listed as unmined would stay
// unmined after it confirms. A foreign transaction that an unmined wallet
// payment spends from is different: the payment's owned branch watches its
// inputs, so a rewind must keep it.
func TestForeignAnchorConformance(t *testing.T) {
	t.Parallel()

	payerScript := []byte{txscript.OP_TRUE}
	coinA := wire.OutPoint{Hash: chainhash.Hash{0xbb}, Index: 0}
	coinB := wire.OutPoint{Hash: chainhash.Hash{0xbb}, Index: 1}
	coinC := wire.OutPoint{Hash: chainhash.Hash{0xbb}, Index: 2}
	payTo := func(op wire.OutPoint) *wire.MsgTx {
		return newRegularTx(
			[]wire.OutPoint{op},
			[]*wire.TxOut{{Value: 5_000, PkScript: payerScript}},
		)
	}

	f := &foreignAnchorFixture{
		fork: db.Block{
			Hash: chainhash.Hash{0x01}, Height: 1,
			Timestamp: time.Unix(1710000000, 0),
		},
		tip: db.Block{
			Hash: chainhash.Hash{0x02}, Height: 2,
			Timestamp: time.Unix(1710000600, 0),
		},
		competitor: payTo(coinA),
		spendC:     payTo(coinC),
		parent:     payTo(coinB),
	}

	t.Run("disconnect", func(t *testing.T) {
		t.Parallel()

		// Arrange: Sync kvdb and SQL stores, record the anchoring
		// payment, and confirm both competitor and parent in tip
		// alongside an unmined wallet child spending f.parent so the
		// owned branch retains f.parent across disconnect.
		stores, _, accountXPub := f.setupStores(t, "disconnect")

		for _, s := range stores {
			f.confirmCompetitor(t, s, accountXPub)

			// Act: Disconnect the tip block to return the confirmed
			// competitor and parent to unmined evaluation after
			// the payment was replaced.
			err := s.store.DisconnectBlock(
				t.Context(), s.id, f.tip, &f.fork,
				map[uint32]*chainhash.Hash{f.tip.Height: nil},
			)
			require.NoError(t, err)

			// Assert: Every live unmined tx remains watched, the
			// owned-branch parent stays unmined, and the
			// unanchored competitor is removed from history.
			requireUnminedWatched(t, s)
			requireUnminedParent(t, s, f.parent)

			_, err = s.store.GetTx(t.Context(), db.GetTxQuery{
				WalletID: s.id,
				Txid:     f.competitor.TxHash(),
			})
			require.ErrorIs(t, err, db.ErrTxNotFound)
		}
	})

	t.Run("manual rewind", func(t *testing.T) {
		t.Parallel()

		// Arrange: Sync kvdb and SQL stores, record the anchoring
		// payment, and confirm both competitor and parent in tip
		// alongside an unmined wallet child spending f.parent so the
		// owned branch retains f.parent across manual rewind.
		stores, _, accountXPub := f.setupStores(t, "manual-rewind")

		for _, s := range stores {
			f.confirmCompetitor(t, s, accountXPub)

			// Act: Rewind the wallet manually back to the fork
			// block, detaching the tip block's txns so unmined
			// foreign anchors are re-evaluated.
			err := s.store.RewindWallet(
				t.Context(), db.RewindWalletParams{
					WalletID: s.id,
					Block:    f.fork,
				},
			)
			require.NoError(t, err)

			// Assert: Every live unmined tx remains watched, the
			// owned-branch parent stays unmined, and the
			// unanchored competitor is removed from history.
			requireUnminedWatched(t, s)
			requireUnminedParent(t, s, f.parent)

			_, err = s.store.GetTx(t.Context(), db.GetTxQuery{
				WalletID: s.id,
				Txid:     f.competitor.TxHash(),
			})
			require.ErrorIs(t, err, db.ErrTxNotFound)
		}
	})

	t.Run("verdict", func(t *testing.T) {
		t.Parallel()

		// Arrange: Sync kvdb and SQL stores, record the anchoring
		// payment, and record the unmined competitor while anchored.
		stores, payment, _ := f.setupStores(t, "verdict")

		for _, s := range stores {
			f.recordCompetitor(t, s)

			// Act: Invalidate the unmined anchoring payment via
			// the rebroadcast verdict path, ending the watch on
			// coin A that anchored the competitor.
			err := s.store.InvalidateUnminedTx(
				t.Context(), db.InvalidateUnminedTxParams{
					WalletID: s.id,
					Txid:     payment.TxHash(),
				},
			)
			require.NoError(t, err)

			// Assert: No unanchored live unmined tx remains
			// outside the watch set.
			requireUnminedWatched(t, s)
		}
	})

	t.Run("delete unmined", func(t *testing.T) {
		t.Parallel()

		// Arrange: Sync kvdb and SQL stores, record the anchoring
		// payment, and record the unmined competitor while anchored.
		stores, payment, _ := f.setupStores(t, "delete-unmined")

		for _, s := range stores {
			f.recordCompetitor(t, s)

			// Act: Delete the unmined payment branch to remove the
			// claimant watching coin A that anchors the unmined
			// competitor.
			err := s.store.DeleteUnminedTx(
				t.Context(), db.DeleteUnminedTxParams{
					WalletID: s.id,
					Txid:     payment.TxHash(),
				},
			)
			require.NoError(t, err)

			// Assert: No unanchored live unmined tx remains
			// outside the watch set.
			requireUnminedWatched(t, s)
		}
	})

	t.Run("delete leaf", func(t *testing.T) {
		t.Parallel()

		// Arrange: Sync only the SQL store (kvdb does not implement
		// DeleteTx) to the fork, record the anchoring payment, and
		// record the unmined competitor.
		fixture, sqlStore, walletID := newWatchConformanceStores(
			t, "wallet-foreign-anchor-delete-leaf",
		)
		s := watchStore{sqlStore, walletID}

		addr0, script0 := deriveScanAddress(t, fixture.accountXPub, 0)
		payment := newRegularTx(
			[]wire.OutPoint{coinA, coinC},
			[]*wire.TxOut{{Value: 6_000, PkScript: script0}},
		)

		f.applyBatch(t, s, &f.fork)

		err := s.store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: s.id,
			Tx:       payment,
			Received: time.Unix(1710000100, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: addr0},
		})
		require.NoError(t, err)

		f.recordCompetitor(t, s)

		// Act: Delete the payment as a leaf to exercise the SQL
		// leaf contract because the competitor shares input
		// coin A with the payment without spending its output.
		err = s.store.DeleteTx(t.Context(), db.DeleteTxParams{
			WalletID: s.id,
			Txid:     payment.TxHash(),
		})
		require.NoError(t, err)

		// Assert: No unanchored live unmined tx remains outside the
		// watch set.
		requireUnminedWatched(t, s)
	})

	t.Run("replacement", func(t *testing.T) {
		t.Parallel()

		// Arrange: Sync kvdb and SQL stores, record the anchoring
		// payment, and record the unmined competitor while anchored.
		stores, _, _ := f.setupStores(t, "replacement")

		for _, s := range stores {
			f.recordCompetitor(t, s)

			// Act: Confirm spendC in the tip block, replacing the
			// payment through coin C and ending the competitor's
			// anchor.
			err := s.store.ApplyTxBatch(
				t.Context(), db.TxBatchParams{
					WalletID: s.id,
					Transactions: []db.CreateTxParams{
						f.mined(s, f.spendC),
					},
					SyncedTo: &f.tip,
				},
			)
			require.NoError(t, err)

			// Assert: No unanchored live unmined tx remains
			// outside the watch set.
			requireUnminedWatched(t, s)
		}
	})

	t.Run("late notice", func(t *testing.T) {
		t.Parallel()

		// Arrange: Sync kvdb and SQL stores, record the unmined
		// payment, and confirm spendC in the tip block so coin C
		// replaces the payment and ends the anchor before the late
		// competitor notification arrives.
		stores, _, _ := f.setupStores(t, "late-notice")

		for _, s := range stores {
			f.applyBatch(t, s, &f.tip, f.mined(s, f.spendC))

			// Act: Apply the late unmined notice for the
			// competitor after its anchor has ended.
			err := s.store.ApplyTxBatch(
				t.Context(), db.TxBatchParams{
					WalletID: s.id,
					Transactions: []db.CreateTxParams{
						f.unmined(s, f.competitor),
					},
				},
			)
			require.NoError(t, err)

			// Assert: The late notice does not leave an
			// unanchored unmined competitor outside the watch set.
			requireUnminedWatched(t, s)
		}
	})
}

// requireUnminedParent asserts that parent stays recorded as unmined, because
// the child's owned branch needs it.
func requireUnminedParent(t *testing.T, s watchStore, parent *wire.MsgTx) {
	t.Helper()

	detail, err := s.store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: s.id,
		Txid:     parent.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, detail.Block)
	require.True(t, db.IsUnminedStatus(detail.Status))
}
