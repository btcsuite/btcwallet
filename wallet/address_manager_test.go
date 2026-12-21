// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"iter"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestAddressManagerFallbackDuringStop keeps the Store's reuse-or-allocate
// request and registration inside the accepted request during shutdown.
func TestAddressManagerFallbackDuringStop(t *testing.T) {
	t.Parallel()

	// Arrange: Pause the Store request until shutdown closes admission, then
	// let it return a child that must still be registered.
	w, deps := createSQLWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	enteredChan := make(chan struct{})
	releaseChan := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(releaseChan) })
	t.Cleanup(unblock)

	name := "fallback"
	selector := NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, name)
	expectReceivingAccount(t, w, deps, selector, &db.AccountInfo{
		AccountName: name,
	})
	addr, stored := storeChild(
		t, storeDerivationAccountPubKey(t), db.WitnessPubKey, false, 0,
	)
	expectOldestUnusedOrNew(t, w, deps, selector, false, stored).
		Run(func(mock.Arguments) {
			close(enteredChan)

			<-releaseChan
		})
	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once()
	deps.vault.On("Lock").Return().Once()

	resultChan := make(chan addressInfoResp, 1)
	go func() {
		info, err := w.NewAddress(t.Context(), selector, false)
		resultChan <- addressInfoResp{info: info, err: err}
	}()

	<-enteredChan

	// Act: Begin shutdown while the accepted request is paused. It must still
	// register its address without another admission.
	stoppedChan := make(chan error, 1)
	go func() { stoppedChan <- w.stop() }()

	<-w.lifetimeCtx.Done()

	// Assert: Stop waits for accepted work, and release permits the request
	// to return its address. Fixture cleanup verifies chain registration.
	select {
	case err := <-stoppedChan:
		t.Fatalf("Stop returned before address work: %v", err)
	default:
	}

	unblock()

	result := <-resultChan
	require.NoError(t, result.err)
	require.Equal(t, addr, result.info.Addr)
	require.NoError(t, <-stoppedChan)
}

// storeDerivationAccountPubKey returns a deterministic account-level public key
// for store-native address derivation tests.
func storeDerivationAccountPubKey(t *testing.T) *hdkeychain.ExtendedKey {
	t.Helper()

	seed := bytes.Repeat([]byte{0x42}, hdkeychain.RecommendedSeedLen)
	masterKey, err := hdkeychain.NewMaster(seed, &chainParams)
	require.NoError(t, err)

	purposeKey, err := masterKey.Derive(
		hdkeychain.HardenedKeyStart + waddrmgr.KeyScopeBIP0084.Purpose,
	)
	require.NoError(t, err)

	coinKey, err := purposeKey.Derive(
		hdkeychain.HardenedKeyStart + waddrmgr.KeyScopeBIP0084.Coin,
	)
	require.NoError(t, err)

	accountKey, err := coinKey.Derive(hdkeychain.HardenedKeyStart)
	require.NoError(t, err)

	accountPubKey, err := accountKey.Neuter()
	require.NoError(t, err)

	return accountPubKey
}

// expectedStoreAddress derives the expected address fields without calling the
// store-native derivation helper under test.
func expectedStoreAddress(t *testing.T,
	accountPubKey *hdkeychain.ExtendedKey, addrType db.AddressType,
	branch uint32, index uint32) (address.Address, []byte, []byte) {

	t.Helper()

	branchKey, err := accountPubKey.Derive(branch)
	require.NoError(t, err)

	defer branchKey.Zero()

	addrKey, err := branchKey.Derive(index)
	require.NoError(t, err)

	defer addrKey.Zero()

	pubKey, err := addrKey.ECPubKey()
	require.NoError(t, err)

	pubKeyBytes := pubKey.SerializeCompressed()
	addr := expectedStoreAddressFromPubKey(t, addrType, pubKey, pubKeyBytes)

	scriptPubKey, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return addr, scriptPubKey, pubKeyBytes
}

// expectedStoreAddressFromPubKey encodes an expected address for one store
// address type.
func expectedStoreAddressFromPubKey(t *testing.T, addrType db.AddressType,
	pubKey *btcec.PublicKey, pubKeyBytes []byte) address.Address {

	t.Helper()

	switch addrType {
	case db.PubKeyHash:
		addr, err := address.NewAddressPubKeyHash(
			address.Hash160(pubKeyBytes), &chainParams,
		)
		require.NoError(t, err)

		return addr

	case db.WitnessPubKey:
		addr, err := address.NewAddressWitnessPubKeyHash(
			address.Hash160(pubKeyBytes), &chainParams,
		)
		require.NoError(t, err)

		return addr

	case db.NestedWitnessPubKey:
		witnessAddr, err := address.NewAddressWitnessPubKeyHash(
			address.Hash160(pubKeyBytes), &chainParams,
		)
		require.NoError(t, err)

		witnessProgram, err := txscript.PayToAddrScript(witnessAddr)
		require.NoError(t, err)

		addr, err := address.NewAddressScriptHash(
			witnessProgram, &chainParams,
		)
		require.NoError(t, err)

		return addr

	case db.TaprootPubKey:
		outputKey := schnorr.SerializePubKey(
			txscript.ComputeTaprootKeyNoScript(pubKey),
		)

		addr, err := address.NewAddressTaproot(outputKey, &chainParams)
		require.NoError(t, err)

		return addr

	case db.RawPubKey, db.ScriptHash, db.WitnessScript, db.Anchor:
		require.FailNow(t, "unsupported address type")

		return nil

	default:
		require.FailNow(t, "unsupported address type")

		return nil
	}
}

// TestDeriveStoreAddressEncodesTypes verifies store-native derivation encodes
// the same child pubkey into the expected script family for each supported
// single-key address type.
func TestDeriveStoreAddressEncodesTypes(t *testing.T) {
	t.Parallel()

	accountPubKey := storeDerivationAccountPubKey(t)
	accountNumber := uint32(0)

	testCases := []struct {
		name     string
		addrType db.AddressType
		branch   uint32
		index    uint32
	}{
		{
			name:     "p2pkh",
			addrType: db.PubKeyHash,
			branch:   waddrmgr.ExternalBranch,
			index:    7,
		},
		{
			name:     "p2wkh",
			addrType: db.WitnessPubKey,
			branch:   waddrmgr.ExternalBranch,
			index:    8,
		},
		{
			name:     "np2wkh",
			addrType: db.NestedWitnessPubKey,
			branch:   waddrmgr.InternalBranch,
			index:    9,
		},
		{
			name:     "p2tr",
			addrType: db.TaprootPubKey,
			branch:   waddrmgr.InternalBranch,
			index:    10,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			params := db.AddressDerivationParams{
				Scope:                db.KeyScope(waddrmgr.KeyScopeBIP0084),
				DerivedAccountNumber: &accountNumber,
				Branch:               tc.branch,
				Index:                tc.index,
				AddrType:             tc.addrType,
				AccountPubKey:        []byte(accountPubKey.String()),
			}

			addr, scriptPubKey, pubKey, err := deriveStoreAddress(
				params, &chainParams,
			)
			require.NoError(t, err)

			wantAddr, wantScript, wantPubKey := expectedStoreAddress(
				t, accountPubKey, tc.addrType, tc.branch, tc.index,
			)

			require.Equal(t, wantAddr.EncodeAddress(), addr.EncodeAddress())
			require.Equal(t, wantScript, scriptPubKey)
			require.Equal(t, wantPubKey, pubKey)
		})
	}
}

// addressInfoFromAddr builds a store address record for a test address.
func addressInfoFromAddr(t *testing.T, addr address.Address) *db.AddressInfo {
	t.Helper()

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return &db.AddressInfo{ScriptPubKey: pkScript}
}

// derivedAddressInfoFromAddr builds derived store address metadata for tests.
func derivedAddressInfoFromAddr(t *testing.T, addr address.Address,
	addrType db.AddressType, scope waddrmgr.KeyScope,
	change bool, index uint32, fingerprint uint32,
	pubKey *btcec.PublicKey) *db.AddressInfo {

	t.Helper()

	info := addressInfoFromAddr(t, addr)
	accountNumber := uint32(0)
	info.AddrType = addrType
	info.AccountName = waddrmgr.DefaultAccountName
	info.AccountNumber = &accountNumber
	info.KeyScope = db.KeyScope(scope)
	info.MasterKeyFingerprint = &fingerprint
	info.HasDerivationPath = true
	info.Index = index

	if change {
		info.Branch = 1
	}

	if pubKey != nil {
		info.PubKey = pubKey.SerializeCompressed()
	}

	return info
}

// importedPubKeyAddressInfoFromAddr builds imported public-key store metadata
// for tests.
func importedPubKeyAddressInfoFromAddr(t *testing.T, addr address.Address,
	scope waddrmgr.KeyScope, pubKey *btcec.PublicKey) *db.AddressInfo {

	t.Helper()

	info := addressInfoFromAddr(t, addr)
	info.AddrType = db.WitnessPubKey
	info.IsImported = true
	info.AccountName = db.DefaultImportedAccountName
	info.KeyScope = db.KeyScope(scope)
	info.IsWatchOnly = true

	if pubKey != nil {
		info.PubKey = pubKey.SerializeCompressed()
	}

	return info
}

// expectReceivingAccount configures the account lookup NewAddress performs
// before any address is read, allocated, or registered.
func expectReceivingAccount(t *testing.T, w *Wallet, deps *mockWalletDeps,
	selector AccountSelector, account *db.AccountInfo) *mock.Call {

	t.Helper()

	return deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID:      w.id,
		Scope:         db.KeyScope(selector.keyScope),
		Name:          selector.accountName,
		AccountNumber: (*uint32)(selector.accountNumber),
		SkipBalance:   true,
	}).Return(account, nil).Once()
}

// expectOldestUnusedOrNew configures one reuse-or-allocate Store request for
// the selector's branch, returning stored as the child the Store chose.
func expectOldestUnusedOrNew(t *testing.T, w *Wallet, deps *mockWalletDeps,
	selector AccountSelector, internal bool,
	stored db.AddressInfo) *mock.Call {

	t.Helper()

	return deps.store.On("OldestUnusedOrNewAddress", mock.Anything,
		w.newDerivedAddressParams(selector, internal),
	).Return(&stored, nil).Once()
}

// storeChild derives one real BIP0084 account child and returns its address
// with the matching store row, so metadata conversion sees real key material.
func storeChild(t *testing.T, key *hdkeychain.ExtendedKey,
	addrType db.AddressType, internal bool,
	index uint32) (address.Address, db.AddressInfo) {

	t.Helper()

	var branch uint32
	if internal {
		branch = 1
	}

	addr, script, pubKey := expectedStoreAddress(
		t, key, addrType, branch, index,
	)
	// Receiving fixtures need a known origin; supply zero explicitly.
	number := uint32(0)
	fingerprint := uint32(0)

	return addr, db.AddressInfo{
		AddrType:             addrType,
		AccountNumber:        &number,
		MasterKeyFingerprint: &fingerprint,
		KeyScope:             db.KeyScope(waddrmgr.KeyScopeBIP0084),
		HasDerivationPath:    true,
		Branch:               branch,
		Index:                index,
		ScriptPubKey:         script,
		PubKey:               pubKey,
	}
}

// expectSignerAddressInfo mocks Store.GetAddress to return a minimal
// AddressInfo for tests that exercise the wallet's address-info read
// path. No call-count constraint — the same address may be looked up
// multiple times (input decoration + change output info).
func expectSignerAddressInfo(t *testing.T, w *Wallet, deps *mockWalletDeps,
	addr address.Address, addrType db.AddressType,
	internal, imported bool, pubKey *btcec.PublicKey) {

	t.Helper()
	expectSignerAddressInfoWithKeyScope(
		t, w, deps, addr, addrType, internal, imported, pubKey,
		waddrmgr.KeyScope{},
	)
}

// expectSignerDerivedAddressInfo mocks Store.GetAddress to return address
// metadata with a usable derivation scope for PSBT derivation tests. The
// helper hard-codes internal=false because every PSBT derivation test
// asserts against an external-branch address.
func expectSignerDerivedAddressInfo(t *testing.T, w *Wallet,
	deps *mockWalletDeps, addr address.Address, addrType db.AddressType,
	pubKey *btcec.PublicKey) {

	t.Helper()

	walletAddrType, err := addresstype.ToWallet(addrType, false)
	require.NoError(t, err)

	keyScope, err := walletAddrType.KeyScope()
	require.NoError(t, err)

	expectSignerAddressInfoWithKeyScope(
		t, w, deps, addr, addrType, false, false, pubKey, keyScope,
	)
}

// expectSignerAddressInfoWithKeyScope mocks Store.GetAddress with the provided
// derivation scope. A zero key scope represents missing derivation metadata.
func expectSignerAddressInfoWithKeyScope(t *testing.T, w *Wallet,
	deps *mockWalletDeps, addr address.Address, addrType db.AddressType,
	internal, imported bool, pubKey *btcec.PublicKey,
	keyScope waddrmgr.KeyScope) {

	t.Helper()

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	var branch uint32
	if internal {
		branch = 1
	}

	var pubKeyBytes []byte
	if pubKey != nil {
		pubKeyBytes = pubKey.SerializeCompressed()
	}

	storeInfo := &db.AddressInfo{
		ScriptPubKey:      pkScript,
		AddrType:          addrType,
		IsImported:        imported,
		HasDerivationPath: !imported,
		Branch:            branch,
		PubKey:            pubKeyBytes,
	}
	if !imported {
		accountNumber := uint32(0)
		storeInfo.AccountNumber = &accountNumber
	}

	if keyScope != (waddrmgr.KeyScope{}) {
		fingerprint := uint32(1)
		storeInfo.KeyScope = db.KeyScope(keyScope)
		storeInfo.MasterKeyFingerprint = &fingerprint
	}

	deps.store.On(
		"GetAddress", mock.Anything,
		db.GetAddressQuery{
			WalletID:     w.id,
			ScriptPubKey: pkScript,
		},
	).Return(storeInfo, nil)
}

// addressIter returns an address iterator over static test records.
func addressIter(items ...db.AddressInfo) iter.Seq2[db.AddressInfo, error] {
	return func(yield func(db.AddressInfo, error) bool) {
		for i := range items {
			if !yield(items[i], nil) {
				return
			}
		}
	}
}

// expectStoreAddressInfo configures mock expectations for address lookup.
func expectStoreAddressInfo(t *testing.T, w *Wallet, deps *mockWalletDeps,
	addr address.Address, info *db.AddressInfo) {

	t.Helper()

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	deps.store.On(
		"GetAddress", mock.Anything,
		db.GetAddressQuery{
			WalletID:     w.id,
			ScriptPubKey: pkScript,
		},
	).Return(info, nil).Once()
}

// TestNewAddress verifies name and number selectors reach the Store's
// reuse-or-allocate request unchanged, and that the returned metadata is
// truthful for the account's stored address schema and the requested branch.
func TestNewAddress(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		scope        waddrmgr.KeyScope
		accountName  string
		numbered     bool
		internal     bool
		storeType    db.AddressType
		wantType     waddrmgr.AddressType
		wantAddrType address.Address
	}{
		{
			name:         "external p2wkh by name",
			scope:        waddrmgr.KeyScopeBIP0084,
			accountName:  waddrmgr.DefaultAccountName,
			storeType:    db.WitnessPubKey,
			wantType:     waddrmgr.WitnessPubKey,
			wantAddrType: &address.AddressWitnessPubKeyHash{},
		},
		{
			name:         "internal p2wkh by number",
			scope:        waddrmgr.KeyScopeBIP0084,
			accountName:  waddrmgr.DefaultAccountName,
			numbered:     true,
			internal:     true,
			storeType:    db.WitnessPubKey,
			wantType:     waddrmgr.WitnessPubKey,
			wantAddrType: &address.AddressWitnessPubKeyHash{},
		},
		{
			name:         "renamed account zero by number",
			scope:        waddrmgr.KeyScopeBIP0084,
			accountName:  "renamed",
			numbered:     true,
			storeType:    db.WitnessPubKey,
			wantType:     waddrmgr.WitnessPubKey,
			wantAddrType: &address.AddressWitnessPubKeyHash{},
		},
		{
			name:         "external np2wkh",
			scope:        waddrmgr.KeyScopeBIP0049Plus,
			accountName:  waddrmgr.DefaultAccountName,
			storeType:    db.NestedWitnessPubKey,
			wantType:     waddrmgr.NestedWitnessPubKey,
			wantAddrType: &address.AddressScriptHash{},
		},
		{
			name:         "external p2tr",
			scope:        waddrmgr.KeyScopeBIP0086,
			accountName:  waddrmgr.DefaultAccountName,
			storeType:    db.TaprootPubKey,
			wantType:     waddrmgr.TaprootPubKey,
			wantAddrType: &address.AddressTaproot{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: resolve the selected account, let the Store return
			// one child for its branch, and register it on the lifetime.
			w, deps := createStartedSQLWalletWithMocks(t)

			selector := NewAccountSelectorByName(tc.scope, tc.accountName)
			if tc.numbered {
				selector = NewAccountSelectorByNumber(tc.scope, 0)
			}

			number := uint32(0)
			expectReceivingAccount(t, w, deps, selector, &db.AccountInfo{
				AccountName:   tc.accountName,
				AccountNumber: &number,
			})

			addr, stored := storeChild(
				t, storeDerivationAccountPubKey(t), tc.storeType,
				tc.internal, 1,
			)
			stored.KeyScope = db.KeyScope(tc.scope)
			expectOldestUnusedOrNew(
				t, w, deps, selector, tc.internal, stored,
			)
			deps.syncer.On(
				"watchAddrs", w.lifetimeCtx,
				[]address.Address{addr},
			).Return(nil).Once()

			// Act: request a receiving address on the branch.
			info, err := w.NewAddress(t.Context(), selector, tc.internal)

			// Assert: the Store's child is returned with metadata taken
			// from its stored schema and branch. Strict mocks prove one
			// account lookup, one Store request, and one registration.
			require.NoError(t, err)
			require.Equal(t, addr, info.Addr)
			require.IsType(t, tc.wantAddrType, info.Addr)
			require.Equal(t, tc.wantType, info.AddrType)
			require.Equal(t, tc.internal, info.Internal)
			require.False(t, info.Imported)
			require.NotNil(t, info.Derivation)
			require.Equal(t, tc.scope, info.Derivation.KeyScope)
			require.Equal(t, stored.Branch, info.Derivation.Branch)
			require.Equal(t, uint32(1), info.Derivation.Index)
			deps.store.AssertExpectations(t)
			deps.chain.AssertExpectations(t)
		})
	}
}

// TestNewAddressRejectsBeforeDependencies verifies malformed selectors and the
// reserved raw-import bucket are refused before admission or any lookup.
func TestNewAddressRejectsBeforeDependencies(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		selector AccountSelector
		wantErr  error
	}{
		{
			name:     "missing selector",
			selector: AccountSelector{},
			wantErr:  ErrInvalidParam,
		},
		{
			name: "reserved imported account",
			selector: NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0084,
				waddrmgr.ImportedAddrAccountName,
			),
			wantErr: ErrImportedAccountNoAddrGen,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: leave strict Store and chain mocks without
			// expectations so any dependency access fails the test.
			w, _ := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)

			// Act: submit the invalid selector.
			info, err := w.NewAddress(t.Context(), tc.selector, false)

			// Assert: the call is refused with a zero result.
			require.ErrorIs(t, err, tc.wantErr)
			require.Zero(t, info)
		})
	}
}

// TestNewAddressMapsAccountLookup verifies account resolution failures use the
// public account errors and that a numbered selector resolving to the
// raw-import bucket is refused before any Store request.
func TestNewAddressMapsAccountLookup(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		lookupErr error
		account   *db.AccountInfo
		wantErr   error
	}{
		{
			name:      "missing account",
			lookupErr: db.ErrAccountNotFound,
			wantErr:   ErrAccountNotFound,
		},
		{
			name:      "missing scope",
			lookupErr: db.ErrKeyScopeNotFound,
			wantErr:   ErrAccountNotFound,
		},
		{
			name: "raw import bucket",
			account: &db.AccountInfo{
				AccountName: waddrmgr.ImportedAddrAccountName,
			},
			wantErr: ErrImportedAccountNoAddrGen,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: fail or redirect only the account lookup; strict
			// mocks forbid Store requests and registration.
			w, deps := createStartedWalletWithMocks(t)
			selector := NewAccountSelectorByNumber(
				waddrmgr.KeyScopeBIP0084, 7,
			)
			expectReceivingAccount(t, w, deps, selector, tc.account).
				Return(tc.account, tc.lookupErr)

			// Act: request a receiving address for the selector.
			info, err := w.NewAddress(t.Context(), selector, false)

			// Assert: expose only the wallet-owned error identity.
			require.ErrorIs(t, err, tc.wantErr)
			require.NotErrorIs(t, err, db.ErrAccountNotFound)
			require.Zero(t, info)
			deps.store.AssertExpectations(t)
		})
	}
}

// TestNewAddressReusesOldestUnused verifies SQL NewAddress returns the child
// the Store selects on the exact branch for every call. The Store's database
// integration tests own selection order, filtering, and allocation.
func TestNewAddressReusesOldestUnused(t *testing.T) {
	t.Parallel()

	key := storeDerivationAccountPubKey(t)

	testCases := []struct {
		name     string
		internal bool
	}{
		{name: "external branch", internal: false},
		{name: "internal branch", internal: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: the Store reports the same unused child for two
			// calls, each registered once.
			w, deps := createStartedSQLWalletWithMocks(t)
			name := waddrmgr.DefaultAccountName
			selector := NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0084, name,
			)

			const wantIndex = 3

			wantAddr, stored := storeChild(
				t, key, db.WitnessPubKey, tc.internal, wantIndex,
			)
			for range 2 {
				expectReceivingAccount(
					t, w, deps, selector,
					&db.AccountInfo{AccountName: name},
				)
				expectOldestUnusedOrNew(
					t, w, deps, selector, tc.internal, stored,
				)
			}

			deps.syncer.On(
				"watchAddrs", w.lifetimeCtx,
				[]address.Address{wantAddr},
			).Return(nil).Twice()

			// Act: request the same branch twice.
			first, err := w.NewAddress(t.Context(), selector, tc.internal)
			require.NoError(t, err)
			second, err := w.NewAddress(t.Context(), selector, tc.internal)
			require.NoError(t, err)

			// Assert: both calls reuse the selected unused child.
			require.Equal(t, wantAddr, first.Addr)
			require.Equal(t, first, second)
			require.Equal(t, tc.internal, first.Internal)
			require.Equal(t, uint32(wantIndex), first.Derivation.Index)
			deps.store.AssertExpectations(t)
			deps.chain.AssertExpectations(t)
		})
	}
}

// TestNewAddressImportedXpubChild verifies an imported-xpub account child is
// reusable and keeps the public imported-xpub metadata semantics.
func TestNewAddressImportedXpubChild(t *testing.T) {
	t.Parallel()

	// Arrange: an imported xpub child has a derivation path but no wallet
	// account number.
	w, deps := createStartedSQLWalletWithMocks(t)
	name := accountIdentityTestName
	selector := NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, name)
	expectReceivingAccount(t, w, deps, selector, &db.AccountInfo{
		AccountName: name,
		IsImported:  true,
	})

	addr, stored := storeChild(
		t, storeDerivationAccountPubKey(t), db.WitnessPubKey, false, 0,
	)
	stored.IsImported = true
	stored.AccountNumber = nil
	expectOldestUnusedOrNew(t, w, deps, selector, false, stored)
	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once()

	// Act: request a receiving address from the imported xpub account.
	info, err := w.NewAddress(t.Context(), selector, false)

	// Assert: the child is returned without a wallet BIP44 derivation.
	require.NoError(t, err)
	require.Equal(t, addr, info.Addr)
	require.False(t, info.Imported)
	require.Nil(t, info.Derivation)
	deps.store.AssertExpectations(t)
	deps.chain.AssertExpectations(t)
}

// TestNewAddressNoChainSync verifies receiving rejection for populated and
// empty NoChainSync accounts on both branches before any Store request or
// registration.
func TestNewAddressNoChainSync(t *testing.T) {
	t.Parallel()

	accountName := "key-only"

	testCases := []struct {
		name     string
		internal bool
		keys     uint32
	}{
		{name: "external populated", keys: 3},
		{name: "external empty"},
		{name: "internal populated", internal: true, keys: 3},
		{name: "internal empty", internal: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: only the account lookup is permitted.
			w, deps := createStartedWalletWithMocks(t)
			selector := NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0084, accountName,
			)
			expectReceivingAccount(t, w, deps, selector, &db.AccountInfo{
				AccountName:      accountName,
				NoChainSync:      true,
				ExternalKeyCount: tc.keys,
				InternalKeyCount: tc.keys,
			})

			// Act: request receiving from the excluded account.
			info, err := w.NewAddress(t.Context(), selector, tc.internal)

			// Assert: reject with the public diagnostic and no address;
			// strict mocks forbid Store requests and watching.
			require.ErrorIs(t, err, ErrAccountOperationUnsupported)
			require.NotErrorIs(t, err, db.ErrAccountOperationUnsupported)
			require.ErrorContains(t, err, accountName)
			require.ErrorContains(t, err, "chain synchronization disabled")
			require.Zero(t, info)
			deps.store.AssertExpectations(t)
			deps.chain.AssertExpectations(t)
		})
	}
}

// TestNewAddressMapsStoreFailure verifies a failed reuse-or-allocate request
// keeps the batch path's error identities, never leaks Store identities, and
// never registers a watch.
func TestNewAddressMapsStoreFailure(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		storeErr error
		wantErr  error
	}{
		{
			name:     "excluded account",
			storeErr: db.ErrAccountOperationUnsupported,
			wantErr:  ErrAccountOperationUnsupported,
		},
		{
			name:     "terminal exhaustion",
			storeErr: db.ErrMaxAddressIndexReached,
			wantErr:  ErrAddressDerivationExhausted,
		},
		{
			name: "ambiguous canceled commit",
			storeErr: errors.Join(
				dbruntime.ErrAmbiguousTxCommit, context.Canceled,
			),
			wantErr: ErrIndeterminateCommit,
		},
		{
			name:     "lookup failure",
			storeErr: errDBMock,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: the Store request fails; no chain expectation is
			// registered.
			w, deps := createStartedSQLWalletWithMocks(t)
			name := "batch"
			selector := NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0084, name,
			)
			expectReceivingAccount(t, w, deps, selector,
				&db.AccountInfo{AccountName: name})
			deps.store.On("OldestUnusedOrNewAddress", mock.Anything,
				w.newDerivedAddressParams(selector, false),
			).Return(nil, tc.storeErr).Once()

			// Act: request a receiving address.
			info, err := w.NewAddress(t.Context(), selector, false)

			// Assert: only the wallet-owned failure escapes, and an
			// unmapped failure keeps its message without its identity.
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.ErrorContains(t, err, tc.storeErr.Error())
			}

			require.NotErrorIs(t, err, tc.storeErr)
			require.NotErrorIs(t, err, context.Canceled)
			require.NotErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
			require.Zero(t, info)
			deps.store.AssertExpectations(t)
			deps.chain.AssertExpectations(t)
		})
	}
}

// TestNewAddressWatchFailureReusesChild verifies failed registration returns
// no address and that a retry asks the Store again and registers the child it
// returns. The Store's integration tests prove the retry reuses the committed
// child rather than allocating a replacement.
func TestNewAddressWatchFailureReusesChild(t *testing.T) {
	t.Parallel()

	// Arrange: both calls receive the same committed child; only the first
	// registration fails.
	w, deps := createStartedSQLWalletWithMocks(t)
	name := waddrmgr.DefaultAccountName
	selector := NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, name)
	addr, stored := storeChild(
		t, storeDerivationAccountPubKey(t), db.WitnessPubKey, false, 0,
	)

	for range 2 {
		expectReceivingAccount(t, w, deps, selector,
			&db.AccountInfo{AccountName: name})
		expectOldestUnusedOrNew(t, w, deps, selector, false, stored)
	}

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(errDBMock).Once()
	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once()

	// Act: fail the first registration, then retry.
	failed, failErr := w.NewAddress(t.Context(), selector, false)
	retried, retryErr := w.NewAddress(t.Context(), selector, false)

	// Assert: the failure exposes no address, and the retry returns the
	// same child.
	require.ErrorIs(t, failErr, errDBMock)
	require.Zero(t, failed)
	require.NoError(t, retryErr)
	require.Equal(t, addr, retried.Addr)
	deps.store.AssertExpectations(t)
	deps.chain.AssertExpectations(t)
}

// TestNewAddressCancellation verifies a canceled caller causes no dependency
// work, and that cancellation after commit still finishes registration while
// leaving the committed child for the next call.
func TestNewAddressCancellation(t *testing.T) {
	t.Parallel()

	t.Run("before work", func(t *testing.T) {
		t.Parallel()

		// Arrange: strict mocks without expectations forbid any lookup.
		w, deps := createStartedWalletWithMocks(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		// Act: request an address with an already-canceled context.
		info, err := w.NewAddress(
			ctx, NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0084, waddrmgr.DefaultAccountName,
			), false,
		)

		// Assert: cancellation is returned before dependency access.
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, info)
		deps.store.AssertExpectations(t)
	})

	t.Run("after commit", func(t *testing.T) {
		t.Parallel()

		// Arrange: cancel the caller when the Store request commits. The
		// joined registration still runs on the live wallet lifetime.
		w, deps := createStartedSQLWalletWithMocks(t)
		name := waddrmgr.DefaultAccountName
		selector := NewAccountSelectorByName(
			waddrmgr.KeyScopeBIP0084, name,
		)
		addr, stored := storeChild(
			t, storeDerivationAccountPubKey(t), db.WitnessPubKey,
			false, 0,
		)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		for range 2 {
			expectReceivingAccount(t, w, deps, selector,
				&db.AccountInfo{AccountName: name})
		}

		expectOldestUnusedOrNew(t, w, deps, selector, false, stored).
			Run(func(mock.Arguments) { cancel() })
		expectOldestUnusedOrNew(t, w, deps, selector, false, stored)
		deps.syncer.On(
			"watchAddrs", w.lifetimeCtx, []address.Address{addr},
		).Run(func(mock.Arguments) {
			require.NoError(t, w.lifetimeCtx.Err())
		}).Return(nil).Twice()

		// Act: cancel during the first call, then retry.
		canceled, cancelErr := w.NewAddress(ctx, selector, false)
		retried, retryErr := w.NewAddress(t.Context(), selector, false)

		// Assert: the canceled call exposes nothing, yet the retry
		// returns the same committed child.
		require.ErrorIs(t, cancelErr, context.Canceled)
		require.Zero(t, canceled)
		require.NoError(t, retryErr)
		require.Equal(t, addr, retried.Addr)
		deps.store.AssertExpectations(t)
		deps.chain.AssertExpectations(t)
	})
}

// TestNewAddressBlockedWatch verifies a pending registration withholds the
// address from the caller and that shutdown unblocks the joined watch.
func TestNewAddressBlockedWatch(t *testing.T) {
	t.Parallel()

	// Arrange: select an unused child whose registration waits for the
	// wallet lifetime to end.
	w, deps := createSQLWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	name := waddrmgr.DefaultAccountName
	selector := NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, name)
	addr, stored := storeChild(
		t, storeDerivationAccountPubKey(t), db.WitnessPubKey, false, 0,
	)
	expectReceivingAccount(t, w, deps, selector,
		&db.AccountInfo{AccountName: name})
	expectOldestUnusedOrNew(t, w, deps, selector, false, stored)

	enteredChan := make(chan struct{})
	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Run(func(args mock.Arguments) {
		ctx, _ := args.Get(0).(context.Context)
		close(enteredChan)

		<-ctx.Done()
	}).Return(context.Canceled).Once()
	deps.vault.On("Lock").Return().Once()

	resultChan := make(chan addressInfoResp, 1)
	go func() {
		info, err := w.NewAddress(t.Context(), selector, false)
		resultChan <- addressInfoResp{info: info, err: err}
	}()

	<-enteredChan

	// Assert: the handler is inside registration, so no result exists.
	select {
	case result := <-resultChan:
		t.Fatalf("address delivered before registration: %v", result)
	default:
	}

	// Act: stop the wallet, canceling the lifetime the watch waits on.
	require.NoError(t, w.stop())

	// Assert: the unblocked watch fails the call without an address.
	result := <-resultChan
	require.ErrorIs(t, result.err, context.Canceled)
	require.Zero(t, result.info)
}

// TestGetAddressInfo verifies metadata for both branches and whether
// GetAddressInfo asks the Store to calculate balance.
func TestGetAddressInfo(t *testing.T) {
	t.Parallel()

	// Arrange: A metadata-only external read and a funded internal read
	// expect different balance flags on their Store requests.
	w, deps := createStartedWalletWithMocks(t)
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	extAddr, _ := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)
	expectStoreAddressInfo(t, w, deps, extAddr, derivedAddressInfoFromAddr(
		t, extAddr, db.WitnessPubKey, waddrmgr.KeyScopeBIP0084,
		false, 0, 0, pubKey,
	))

	intAddr, _ := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)
	intStoreAddr := derivedAddressInfoFromAddr(
		t, intAddr, db.WitnessPubKey, waddrmgr.KeyScopeBIP0084,
		true, 0, 0, pubKey,
	)
	intStoreAddr.IsUsed = true
	intStoreAddr.Balance = 1234
	deps.store.On(
		"GetAddress", mock.Anything, db.GetAddressQuery{
			WalletID:       w.id,
			ScriptPubKey:   intStoreAddr.ScriptPubKey,
			IncludeBalance: true,
		},
	).Return(intStoreAddr, nil).Once()

	// Act: Omit balance for the external address and rely on the default
	// balance calculation for the internal address.
	extInfo, err := w.GetAddressInfo(
		t.Context(), GetAddressInfoQuery{Addr: extAddr, SkipBalance: true},
	)
	require.NoError(t, err)

	intInfo, err := w.GetAddressInfo(
		t.Context(), GetAddressInfoQuery{Addr: intAddr},
	)
	require.NoError(t, err)

	// Assert: Both lookups preserve branch metadata. Only the internal
	// lookup returns the credit sum provided by the Store.
	require.Equal(t, extAddr.String(), extInfo.Addr.String())
	require.False(t, extInfo.Internal)
	require.True(t, extInfo.Compressed)
	require.False(t, extInfo.Imported)
	require.False(t, extInfo.Used)
	require.Equal(t, waddrmgr.WitnessPubKey, extInfo.AddrType)
	require.Zero(t, extInfo.Balance)

	require.Equal(t, intAddr.String(), intInfo.Addr.String())
	require.True(t, intInfo.Internal)
	require.True(t, intInfo.Compressed)
	require.False(t, intInfo.Imported)
	require.True(t, intInfo.Used)
	require.Equal(t, waddrmgr.WitnessPubKey, intInfo.AddrType)
	require.Equal(t, intStoreAddr.Balance, intInfo.Balance)
}

// TestGetAddressInfoMapsNotFound verifies that a Store address miss exposes
// only the wallet-owned public sentinel with address context.
func TestGetAddressInfoMapsNotFound(t *testing.T) {
	t.Parallel()

	// Arrange: configure the existing Store mock to return its normalized
	// not-found sentinel for a valid address lookup.
	w, deps := createStartedWalletWithMocks(t)
	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	scriptPubKey, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	deps.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
		WalletID:     w.id,
		ScriptPubKey: scriptPubKey,
	}).Return((*db.AddressInfo)(nil), db.ErrAddressNotFound).Once()

	// Act: look up the unknown address through the wallet-owned API
	// boundary.
	_, err = w.GetAddressInfo(
		t.Context(), GetAddressInfoQuery{Addr: addr, SkipBalance: true},
	)

	// Assert: callers see the wallet sentinel and address context without
	// inheriting the Store sentinel.
	require.ErrorIs(t, err, ErrAddressNotFound)
	require.ErrorContains(t, err, addr.String())
	require.NotErrorIs(t, err, db.ErrAddressNotFound)
}

// TestGetAddressInfoPreservesStoreError verifies that an unexpected Store
// failure retains its identity and is not promoted to the public not-found
// contract.
func TestGetAddressInfoPreservesStoreError(t *testing.T) {
	t.Parallel()

	// Arrange: configure the existing Store mock to return an unexpected
	// error for an otherwise valid address query.
	w, deps := createStartedWalletWithMocks(t)
	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	scriptPubKey, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	deps.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
		WalletID:     w.id,
		ScriptPubKey: scriptPubKey,
	}).Return((*db.AddressInfo)(nil), errDBMock).Once()

	// Act: pass the Store failure through the address lookup boundary.
	_, err = w.GetAddressInfo(
		t.Context(), GetAddressInfoQuery{Addr: addr, SkipBalance: true},
	)

	// Assert: the original error remains discoverable and is not
	// reclassified as an address miss.
	require.ErrorIs(t, err, errDBMock)
	require.NotErrorIs(t, err, ErrAddressNotFound)
}

// TestGetAddressInfoRejectsInvalidAddress verifies that address-to-script
// failures remain distinct from a wallet ownership miss and never reach the
// Store.
func TestGetAddressInfoRejectsInvalidAddress(t *testing.T) {
	t.Parallel()

	// Arrange: use a typed nil address that cannot be converted to a
	// script, together with the existing Store mock.
	w, deps := createStartedWalletWithMocks(t)

	var addr *address.AddressPubKeyHash

	// Act: attempt the lookup before any Store query can be built.
	_, err := w.GetAddressInfo(
		t.Context(), GetAddressInfoQuery{Addr: addr, SkipBalance: true},
	)

	// Assert: the script-conversion error remains distinct from a wallet
	// miss, and the Store was never queried.
	require.Error(t, err)
	require.ErrorContains(t, err, "pay to addr script")
	require.NotErrorIs(t, err, ErrAddressNotFound)
	deps.store.AssertNotCalled(t, "GetAddress", mock.Anything, mock.Anything)
}

// TestGetDerivationInfoExternalAddressSuccess tests that we can successfully
// get the derivation info for an external address.
func TestGetDerivationInfoExternalAddressSuccess(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)
	addr, _ := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)

	privKey, _ := btcec.NewPrivateKey()
	pubKey := privKey.PubKey()

	scope := waddrmgr.KeyScopeBIP0084
	path := waddrmgr.DerivationPath{
		Account:              0,
		Branch:               0,
		Index:                0,
		MasterKeyFingerprint: 123,
	}
	expectStoreAddressInfo(t, w, deps, addr, derivedAddressInfoFromAddr(
		t, addr, db.WitnessPubKey, scope, false,
		path.Index, path.MasterKeyFingerprint, pubKey,
	))

	derivationInfo, err := w.GetDerivationInfo(t.Context(), addr)

	require.NoError(t, err)
	require.NotNil(t, derivationInfo)

	expectedPath := []uint32{
		scope.Purpose + hdkeychain.HardenedKeyStart,
		scope.Coin + hdkeychain.HardenedKeyStart,
		path.Account + hdkeychain.HardenedKeyStart,
		path.Branch,
		path.Index,
	}

	require.Equal(t, pubKey.SerializeCompressed(), derivationInfo.PubKey)

	// The PSBT record holds the codec's little-endian reading of the
	// fingerprint bytes 0000007b, the wallet's big-endian 123.
	require.Equal(t, uint32(0x7b000000), derivationInfo.MasterKeyFingerprint)
	require.Equal(t, expectedPath, derivationInfo.Bip32Path)
}

// TestGetDerivationInfoInternalAddressSuccess tests that we can successfully
// get the derivation info for an internal address.
func TestGetDerivationInfoInternalAddressSuccess(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)
	addr, _ := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)

	privKey, _ := btcec.NewPrivateKey()
	pubKey := privKey.PubKey()

	scope := waddrmgr.KeyScopeBIP0084
	path := waddrmgr.DerivationPath{
		Account:              0,
		Branch:               1,
		Index:                0,
		MasterKeyFingerprint: 123,
	}
	expectStoreAddressInfo(t, w, deps, addr, derivedAddressInfoFromAddr(
		t, addr, db.WitnessPubKey, scope, true,
		path.Index, path.MasterKeyFingerprint, pubKey,
	))

	derivationInfo, err := w.GetDerivationInfo(t.Context(), addr)

	require.NoError(t, err)
	require.NotNil(t, derivationInfo)

	expectedPath := []uint32{
		scope.Purpose + hdkeychain.HardenedKeyStart,
		scope.Coin + hdkeychain.HardenedKeyStart,
		path.Account + hdkeychain.HardenedKeyStart,
		path.Branch,
		path.Index,
	}
	require.Equal(t, expectedPath, derivationInfo.Bip32Path)
	require.Equal(t, uint32(1), path.Branch)
}

// TestGetDerivationInfoNoDerivationInfo tests that we get an error when trying
// to get the derivation info for an address that is not in the wallet or is
// imported.
func TestGetDerivationInfoNoDerivationInfo(t *testing.T) {
	t.Parallel()

	// Arrange: Create a new test wallet and a key and address that is not
	// in the wallet.
	w, deps := createStartedWalletWithMocks(t)
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()),
		w.cfg.ChainParams,
	)
	require.NoError(t, err)

	// Act & Assert: Check that we get an error for an address not in the
	// wallet.
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	deps.store.On(
		"GetAddress", mock.Anything,
		db.GetAddressQuery{
			WalletID:     w.id,
			ScriptPubKey: pkScript,
		},
	).Return(nil, errDBMock).Once()

	_, err = w.GetDerivationInfo(t.Context(), addr)
	require.Error(t, err)

	// Arrange: Import the key as a watch-only address.
	deps.store.On(
		"NewImportedAddress", mock.Anything,
		db.NewImportedAddressParams{
			WalletID:     w.id,
			AddressType:  db.WitnessPubKey,
			ScriptPubKey: pkScript,
			PubKey:       pubKey.SerializeCompressed(),
		},
	).Return(importedPubKeyAddressInfoFromAddr(
		t, addr, waddrmgr.KeyScopeBIP0084, pubKey,
	), nil).Once()

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once()

	err = w.ImportPublicKey(t.Context(), pubKey, waddrmgr.WitnessPubKey)
	require.NoError(t, err)

	// Act & Assert: Check that we still get an error because it's an
	// imported key.
	expectStoreAddressInfo(t, w, deps, addr, importedPubKeyAddressInfoFromAddr(
		t, addr, waddrmgr.KeyScopeBIP0084, pubKey,
	))

	_, err = w.GetDerivationInfo(t.Context(), addr)
	require.ErrorIs(t, err, ErrDerivationPathNotFound)
}

// TestGetDerivationInfoImportedXpubNoAccountNumber verifies that an
// imported-xpub HD child (a store address that is HD-shaped and carries a
// durable AccountID but no wallet-derived BIP44 account number) exposes no
// public derivation path: GetDerivationInfo must refuse rather than fabricate a
// public account 0. Such a child is not signable either — the signer refuses it
// for lack of a wallet-derived account number, before any secret lookup.
func TestGetDerivationInfoImportedXpubNoAccountNumber(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()),
		w.cfg.ChainParams,
	)
	require.NoError(t, err)

	// Build a store record for an imported-xpub external child: HD path
	// present, a durable AccountID, but no wallet-derived account number.
	info := addressInfoFromAddr(t, addr)
	accountID := uint32(7)
	info.AddrType = db.WitnessPubKey
	info.IsImported = true
	info.HasDerivationPath = true
	info.AccountName = watchOnlyAccount
	info.AccountID = &accountID
	info.KeyScope = db.KeyScope(waddrmgr.KeyScopeBIP0084)
	info.Index = 3
	info.PubKey = pubKey.SerializeCompressed()

	expectStoreAddressInfo(t, w, deps, addr, info)

	// Act & Assert: the public derivation path must be refused because no
	// real account number exists.
	_, err = w.GetDerivationInfo(t.Context(), addr)
	require.ErrorIs(t, err, ErrDerivationPathNotFound)
}

// TestListAddresses tests the ListAddresses method to ensure it returns the
// correct addresses and balances for a given account.
func TestListAddresses(t *testing.T) {
	t.Parallel()

	// Arrange: Return one owned address and the Store's account-scoped
	// balance for its script, using the existing Store mock.
	w, deps := createStartedWalletWithMocks(t)

	mockAddr, _ := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)

	addr := mockAddr

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)
	req, err := addressPageRequest()
	require.NoError(t, err)

	accountName := waddrmgr.DefaultAccountName
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0084)

	deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID:    w.id,
		Scope:       scope,
		Name:        &accountName,
		SkipBalance: true,
	}).Return(&db.AccountInfo{}, nil).Once()
	deps.store.On(
		"IterAddresses", mock.Anything,
		db.ListAddressesQuery{
			WalletID:    w.id,
			AccountName: &accountName,
			Scope:       &scope,
			Page:        req,
		},
	).Return(addressIter(db.AddressInfo{
		ScriptPubKey: pkScript,
		AddrType:     db.WitnessPubKey,
	})).Once()
	deps.store.On(
		"ListAddressBalances", mock.Anything, db.ListAddressBalancesQuery{
			WalletID:    w.id,
			Scope:       scope,
			AccountName: accountName,
		},
	).Return(
		map[string]btcutil.Amount{string(pkScript): 1000}, nil,
	).Once()

	// Act: Request the named account's addresses with their credit sums.
	witnessType := waddrmgr.WitnessPubKey
	addrs, err := w.ListAddresses(t.Context(), AddressQuery{
		AccountName:    waddrmgr.DefaultAccountName,
		AddrType:       &witnessType,
		IncludeDetails: true,
	})
	require.NoError(t, err)

	// Assert: The listed address carries its type and the credit sum
	// for its script.
	require.Len(t, addrs, 1)
	require.Equal(t, addr.String(), addrs[0].Addr.String())
	require.Equal(t, waddrmgr.WitnessPubKey, addrs[0].AddrType)
	require.Equal(t, btcutil.Amount(1000), addrs[0].Balance)
}

// TestListAddressesUnknownAccount verifies an account missing from the
// addrType's scope fails with ErrAccountNotFound before any listing work, for
// both the SQL miss and the legacy kvdb miss, instead of listing it as empty.
func TestListAddressesUnknownAccount(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		storeErr error
	}{
		{
			name:     "sql account miss",
			storeErr: db.ErrAccountNotFound,
		},
		{
			name:     "sql scope miss",
			storeErr: db.ErrKeyScopeNotFound,
		},
		{
			name: "kvdb account miss",
			storeErr: fmt.Errorf("get account: %w", waddrmgr.ManagerError{
				ErrorCode: waddrmgr.ErrAccountNotFound,
			}),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: only the account lookup is expected, so any
			// balance or address read fails the mock assertions.
			w, deps := createStartedWalletWithMocks(t)
			accountName := "missing account"
			deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
				WalletID:    w.id,
				Scope:       db.KeyScope(waddrmgr.KeyScopeBIP0084),
				Name:        &accountName,
				SkipBalance: true,
			}).Return(nil, tc.storeErr).Once()

			// Act: list the unknown account.
			witnessType := waddrmgr.WitnessPubKey
			addrs, err := w.ListAddresses(t.Context(), AddressQuery{
				AccountName: accountName,
				AddrType:    &witnessType,
			})

			// Assert: the public miss identity and no listing.
			require.ErrorIs(t, err, ErrAccountNotFound)
			require.Nil(t, addrs)
		})
	}
}

// TestListAddressesImportedAlias tests that raw imported addresses are listed
// through the public imported alias without a scoped account selector. The
// alias has no account row, so its balances come from the wallet-wide UTXO
// listing, where flagged competing change contributes no funds.
func TestListAddressesImportedAlias(t *testing.T) {
	t.Parallel()

	// Arrange: Mock both imported types and a competing witness credit.
	w, deps := createStartedWalletWithMocks(t)

	witnessAddr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	scriptAddr, err := address.NewAddressWitnessScriptHash(
		make([]byte, 32), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	witnessScript, err := txscript.PayToAddrScript(witnessAddr)
	require.NoError(t, err)

	scriptScript, err := txscript.PayToAddrScript(scriptAddr)
	require.NoError(t, err)

	req, err := addressPageRequest()
	require.NoError(t, err)

	deps.store.On(
		"ListUTXOs", mock.Anything, db.ListUtxosQuery{
			WalletID: w.id,
		},
	).Return([]db.UtxoInfo{{
		Amount:   1000,
		PkScript: witnessScript,
	}, {
		Amount:           9000,
		PkScript:         witnessScript,
		Height:           db.UnminedHeight,
		HasConflictingTx: true,
	}, {
		Amount:   2000,
		PkScript: scriptScript,
	}}, nil).Once()

	deps.store.On(
		"IterAddresses", mock.Anything,
		db.ListAddressesQuery{
			WalletID: w.id,
			Page:     req,
		},
	).Return(addressIter(db.AddressInfo{
		ScriptPubKey: witnessScript,
		AddrType:     db.WitnessPubKey,
	}, db.AddressInfo{
		ScriptPubKey: scriptScript,
		AddrType:     db.WitnessScript,
		HasScript:    true,
	})).Once()

	// Act: Request details for the imported witness addresses.
	witnessType := waddrmgr.WitnessPubKey
	addrs, err := w.ListAddresses(t.Context(), AddressQuery{
		AccountName:    db.DefaultImportedAccountName,
		AddrType:       &witnessType,
		IncludeDetails: true,
	})

	// Assert: The witness row sums its eligible credit alone.
	require.NoError(t, err)
	require.Len(t, addrs, 1)
	require.Equal(t, witnessAddr.String(), addrs[0].Addr.String())
	require.Equal(t, btcutil.Amount(1000), addrs[0].Balance)
}

// listAddrQueryFixture holds deterministic keys, scripts, and store rows
// shared by the AddressQuery unit tests.
type listAddrQueryFixture struct {
	pub1          *btcec.PublicKey
	witnessAddr   address.Address
	witnessScript []byte
	tapAddr       address.Address
	tapScript     []byte
	req           page.Request[uint32]
	acctNum       uint32
	fp            uint32
	customScope   waddrmgr.KeyScope
	customDBScope db.KeyScope
	customName    string
	customRow     db.AddressInfo
	rawRow        db.AddressInfo
}

// newListAddrQueryFixture constructs a deterministic AddressQuery test fixture.
func newListAddrQueryFixture(t *testing.T) listAddrQueryFixture {
	t.Helper()

	privKey1, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pub1 := privKey1.PubKey()

	privKey2, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pub2 := privKey2.PubKey()

	witnessAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pub1.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)

	witnessScript, err := txscript.PayToAddrScript(witnessAddr)
	require.NoError(t, err)

	tapAddr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(
			txscript.ComputeTaprootKeyNoScript(pub2),
		), &chainParams,
	)
	require.NoError(t, err)

	tapScript, err := txscript.PayToAddrScript(tapAddr)
	require.NoError(t, err)

	req, err := addressPageRequest()
	require.NoError(t, err)

	acctNum, fp := uint32(0), uint32(0x11223344)
	customScope := waddrmgr.KeyScope{Purpose: 1017, Coin: 1}
	customDBScope := db.KeyScope(customScope)
	customName := "lnd-custom"

	return listAddrQueryFixture{
		pub1:          pub1,
		witnessAddr:   witnessAddr,
		witnessScript: witnessScript,
		tapAddr:       tapAddr,
		tapScript:     tapScript,
		req:           req,
		acctNum:       acctNum,
		fp:            fp,
		customScope:   customScope,
		customDBScope: customDBScope,
		customName:    customName,
		customRow: db.AddressInfo{
			AccountNumber:        &acctNum,
			AccountName:          customName,
			KeyScope:             customDBScope,
			MasterKeyFingerprint: &fp,
			AddrType:             db.WitnessPubKey,
			HasDerivationPath:    true,
			Branch:               1,
			Index:                3,
			ScriptPubKey:         witnessScript,
			PubKey:               pub1.SerializeCompressed(),
			IsUsed:               true,
			NoChainSync:          true,
		},
		rawRow: db.AddressInfo{
			AddrType:     db.TaprootPubKey,
			IsImported:   true,
			ScriptPubKey: tapScript,
			PubKey:       pub2.SerializeCompressed(),
		},
	}
}

// TestListAddressesQueryFiltersSuccess verifies scoped AddressQuery routing
// and AddressInfo metadata assembly for custom NoChainSync scopes,
// explicit Scope + AddrType filtering, scoped cross-account queries, and
// address-only output.
func TestListAddressesQueryFiltersSuccess(t *testing.T) {
	t.Parallel()

	f := newListAddrQueryFixture(t)

	t.Run("custom scope without AddrType", func(t *testing.T) {
		t.Parallel()

		// Arrange: Mock a custom purpose-1017 NoChainSync account with
		// one internal used address carrying a 750-sat UTXO.
		w, deps := createStartedWalletWithMocks(t)
		deps.store.On(
			"GetAccount", mock.Anything, db.GetAccountQuery{
				WalletID:    w.id,
				Scope:       f.customDBScope,
				Name:        &f.customName,
				SkipBalance: true,
			},
		).Return(&db.AccountInfo{
			AccountName: f.customName, KeyScope: f.customDBScope,
			NoChainSync: true,
		}, nil).Once()
		deps.store.On(
			"ListAddressBalances", mock.Anything,
			db.ListAddressBalancesQuery{
				WalletID:    w.id,
				Scope:       f.customDBScope,
				AccountName: f.customName,
			},
		).Return(map[string]btcutil.Amount{
			string(f.witnessScript): 750,
		}, nil).Once()
		deps.store.On(
			"IterAddresses", mock.Anything, db.ListAddressesQuery{
				WalletID: w.id, AccountName: &f.customName,
				Scope: &f.customDBScope, Page: f.req,
			},
		).Return(addressIter(f.customRow)).Once()

		// Act: Request details for the named account in the custom scope.
		got, listErr := w.ListAddresses(t.Context(), AddressQuery{
			Scope:          &f.customScope,
			AccountName:    f.customName,
			IncludeDetails: true,
		})

		wantFP := MasterFingerprint(f.fp)
		// Assert: Full AddressInfo metadata and balance match.
		require.NoError(t, listErr)
		require.Equal(t, []AddressInfo{
			{
				Addr:       f.witnessAddr,
				AddrType:   waddrmgr.WitnessPubKey,
				Internal:   true,
				Compressed: true,
				Used:       true,
				PubKey:     f.pub1,
				Derivation: &AddressDerivation{
					KeyScope:             f.customScope,
					Account:              f.acctNum,
					Branch:               1,
					Index:                3,
					MasterKeyFingerprint: &wantFP,
				},
				Balance: 750,
			},
		}, got)
	})

	t.Run("explicit scope with AddrType filter", func(t *testing.T) {
		t.Parallel()

		// Arrange: Mock a mixed-schema scoped account returning two
		// derived children: an internal WitnessPubKey row and an
		// external TaprootPubKey row in the same account.
		w, deps := createStartedWalletWithMocks(t)
		otherChild := f.customRow
		otherChild.AddrType = db.TaprootPubKey
		otherChild.Branch = 0
		otherChild.Index = 0
		otherChild.ScriptPubKey = f.tapScript
		otherChild.PubKey = f.rawRow.PubKey

		deps.store.On(
			"GetAccount", mock.Anything, db.GetAccountQuery{
				WalletID:    w.id,
				Scope:       f.customDBScope,
				Name:        &f.customName,
				SkipBalance: true,
			},
		).Return(&db.AccountInfo{
			AccountName: f.customName, KeyScope: f.customDBScope,
		}, nil).Once()
		deps.store.On(
			"IterAddresses", mock.Anything, db.ListAddressesQuery{
				WalletID:    w.id,
				AccountName: &f.customName,
				Scope:       &f.customDBScope,
				Page:        f.req,
				ScriptsOnly: true,
			},
		).Return(addressIter(f.customRow, otherChild)).Once()

		// Act: Filter the named scoped account to WitnessPubKey only.
		witnessType := waddrmgr.WitnessPubKey
		got, listErr := w.ListAddresses(t.Context(), AddressQuery{
			Scope:       &f.customScope,
			AccountName: f.customName,
			AddrType:    &witnessType,
		})

		// Assert: Only the WitnessPubKey derived child survives.
		require.NoError(t, listErr)
		require.Len(t, got, 1)
		require.Equal(t, f.witnessAddr, got[0].Addr)
	})

	t.Run("address only", func(t *testing.T) {
		t.Parallel()

		// Arrange: Supply an imported row with public-key metadata.
		// Leave credit reads unconfigured so the mock rejects them.
		w, deps := createStartedWalletWithMocks(t)
		deps.store.On(
			"IterAddresses", mock.Anything,
			db.ListAddressesQuery{
				WalletID:    w.id,
				Page:        f.req,
				ScriptsOnly: true,
			},
		).Return(addressIter(f.rawRow)).Once()

		// Act: List imports using the default address-only projection.
		got, err := w.ListAddresses(t.Context(), AddressQuery{
			AccountName: db.DefaultImportedAccountName,
		})

		// Assert: The complete result contains the address alone.
		require.NoError(t, err)
		require.Equal(t, []AddressInfo{
			{
				Addr: f.tapAddr,
			},
		}, got)
	})

	t.Run("scoped cross-account listing", func(t *testing.T) {
		t.Parallel()

		// Arrange: Mock ListAccounts scoped to customDBScope without
		// querying raw imports.
		w, deps := createStartedWalletWithMocks(t)
		deps.store.On(
			"ListAccounts", mock.Anything, db.ListAccountsQuery{
				WalletID: w.id, Scope: &f.customDBScope,
				SkipBalance: true,
			},
		).Return([]db.AccountInfo{{
			AccountName: f.customName, KeyScope: f.customDBScope,
		}}, nil).Once()
		deps.store.On(
			"IterAddresses", mock.Anything, db.ListAddressesQuery{
				WalletID:    w.id,
				AccountName: &f.customName,
				Scope:       &f.customDBScope,
				Page:        f.req,
				ScriptsOnly: true,
			},
		).Return(addressIter(f.customRow)).Once()

		// Act: Query all accounts within customScope.
		got, listErr := w.ListAddresses(t.Context(), AddressQuery{
			Scope: &f.customScope,
		})

		// Assert: Only the scoped account's address is returned.
		require.NoError(t, listErr)
		require.Len(t, got, 1)
		require.Equal(t, f.witnessAddr, got[0].Addr)
	})
}

// TestListAddressesCrossAccountQuerySuccess verifies unscoped cross-account
// AddrType filtering, unfiltered raw imports, and named cross-scope queries.
func TestListAddressesCrossAccountQuerySuccess(t *testing.T) {
	t.Parallel()

	f := newListAddrQueryFixture(t)

	t.Run("unscoped cross-account with AddrType filter", func(t *testing.T) {
		t.Parallel()

		// Arrange: Mock ListAccounts returning one account plus both
		// account and raw-import IterAddresses with distinct types.
		w, deps := createStartedWalletWithMocks(t)
		deps.store.On(
			"ListAccounts", mock.Anything, db.ListAccountsQuery{
				WalletID: w.id, SkipBalance: true,
			},
		).Return([]db.AccountInfo{{
			AccountName: f.customName, KeyScope: f.customDBScope,
		}}, nil).Once()
		deps.store.On(
			"ListUTXOs", mock.Anything,
			db.ListUtxosQuery{WalletID: w.id},
		).Return([]db.UtxoInfo{{
			Amount: 1200, PkScript: f.tapScript,
		}}, nil).Once()
		deps.store.On(
			"IterAddresses", mock.Anything, db.ListAddressesQuery{
				WalletID: w.id, AccountName: &f.customName,
				Scope: &f.customDBScope, Page: f.req,
			},
		).Return(addressIter(f.customRow)).Once()
		deps.store.On(
			"IterAddresses", mock.Anything,
			db.ListAddressesQuery{WalletID: w.id, Page: f.req},
		).Return(addressIter(f.rawRow)).Once()

		// Act: Request details for TaprootPubKey across all accounts
		// and raw imports.
		tapType := waddrmgr.TaprootPubKey
		got, listErr := w.ListAddresses(t.Context(), AddressQuery{
			AddrType:       &tapType,
			IncludeDetails: true,
		})

		// Assert: Only the TaprootPubKey raw import passes the filter.
		require.NoError(t, listErr)
		require.Len(t, got, 1)
		require.Equal(t, f.tapAddr, got[0].Addr)
		require.True(t, got[0].Imported)
		require.Equal(t, btcutil.Amount(1200), got[0].Balance)
	})

	t.Run("unfiltered imported alias", func(t *testing.T) {
		t.Parallel()

		// Arrange: Mock raw-import iteration returning two types.
		w, deps := createStartedWalletWithMocks(t)
		deps.store.On(
			"IterAddresses", mock.Anything,
			db.ListAddressesQuery{
				WalletID:    w.id,
				Page:        f.req,
				ScriptsOnly: true,
			},
		).Return(addressIter(
			db.AddressInfo{
				ScriptPubKey: f.witnessScript,
				AddrType:     db.WitnessPubKey,
			},
			f.rawRow,
		)).Once()

		// Act: List all imported addresses without an AddrType filter.
		got, listErr := w.ListAddresses(t.Context(), AddressQuery{
			AccountName: db.DefaultImportedAccountName,
		})

		// Assert: Both raw imported address types are returned.
		require.NoError(t, listErr)
		require.Len(t, got, 2)
	})

	t.Run("named account across all scopes", func(t *testing.T) {
		t.Parallel()

		// Arrange: Mock ListAccounts filtered by AccountName.
		w, deps := createStartedWalletWithMocks(t)
		deps.store.On(
			"ListAccounts", mock.Anything, db.ListAccountsQuery{
				WalletID: w.id, Name: &f.customName,
				SkipBalance: true,
			},
		).Return([]db.AccountInfo{{
			AccountName: f.customName, KeyScope: f.customDBScope,
		}}, nil).Once()
		deps.store.On(
			"IterAddresses", mock.Anything, db.ListAddressesQuery{
				WalletID:    w.id,
				AccountName: &f.customName,
				Scope:       &f.customDBScope,
				Page:        f.req,
				ScriptsOnly: true,
			},
		).Return(addressIter(f.customRow)).Once()

		// Act: List by AccountName alone without Scope or AddrType.
		got, listErr := w.ListAddresses(t.Context(), AddressQuery{
			AccountName: f.customName,
		})

		// Assert: The named account's address is returned.
		require.NoError(t, listErr)
		require.Len(t, got, 1)
		require.Equal(t, f.witnessAddr, got[0].Addr)
	})
}

// TestListAddressesUnknownAddrTypeError verifies that ListAddresses rejects
// invalid AddrType values with ErrUnknownAddrType before querying the store.
func TestListAddressesUnknownAddrTypeError(t *testing.T) {
	t.Parallel()

	// Arrange: No store calls expected before AddrType validation.
	w, _ := createStartedWalletWithMocks(t)
	badType := waddrmgr.AddressType(255)

	// Act: Submit an AddressQuery carrying an invalid AddrType.
	got, err := w.ListAddresses(t.Context(), AddressQuery{
		AddrType: &badType,
	})

	// Assert: ErrUnknownAddrType is returned without listing.
	require.ErrorIs(t, err, ErrUnknownAddrType)
	require.Nil(t, got)
}

// TestListAddressesUnscopedUnknownAccountError verifies that an unscoped
// AddressQuery targeting a nonexistent account name returns ErrAccountNotFound.
func TestListAddressesUnscopedUnknownAccountError(t *testing.T) {
	t.Parallel()

	// Arrange: Mock ListAccounts returning empty for missing name.
	w, deps := createStartedWalletWithMocks(t)
	missing := "nonexistent"
	deps.store.On(
		"ListAccounts", mock.Anything, db.ListAccountsQuery{
			WalletID: w.id, Name: &missing,
			SkipBalance: true,
		},
	).Return(nil, nil).Once()

	// Act: Query the missing account name without Scope or AddrType.
	got, err := w.ListAddresses(t.Context(), AddressQuery{
		AccountName: missing,
	})

	// Assert: ErrAccountNotFound is returned without listing.
	require.ErrorIs(t, err, ErrAccountNotFound)
	require.Nil(t, got)
}

// TestImportPublicKey tests the ImportPublicKey method to ensure it can
// import a public key as a watch-only address.
func TestImportPublicKey(t *testing.T) {
	t.Parallel()

	// Arrange: return the canonical imported record from storage and demand
	// chain registration before the public call may report success.
	w, deps := createStartedWalletWithMocks(t)

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	addr, _ := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()),
		w.cfg.ChainParams,
	)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	deps.store.On(
		"NewImportedAddress", mock.Anything,
		db.NewImportedAddressParams{
			WalletID:     w.id,
			AddressType:  db.WitnessPubKey,
			ScriptPubKey: pkScript,
			PubKey:       pubKey.SerializeCompressed(),
		},
	).Return(importedPubKeyAddressInfoFromAddr(
		t, addr, waddrmgr.KeyScopeBIP0084, pubKey,
	), nil).Once()

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once()

	// Act: import the public key through the admitted Wallet request.
	err = w.ImportPublicKey(t.Context(), pubKey, waddrmgr.WitnessPubKey)

	// Assert: success permits querying the persisted watch-only metadata;
	// fixture cleanup verifies the required Store and chain calls.
	require.NoError(t, err)

	expectStoreAddressInfo(t, w, deps, addr, importedPubKeyAddressInfoFromAddr(
		t, addr, waddrmgr.KeyScopeBIP0084, pubKey,
	))

	info, err := w.GetAddressInfo(
		t.Context(), GetAddressInfoQuery{Addr: addr, SkipBalance: true},
	)
	require.NoError(t, err)
	require.NotNil(t, info)
}

// TestImportTaprootScript tests the ImportTaprootScript method to ensure it can
// import a taproot script as a watch-only address.
func TestImportTaprootScript(t *testing.T) {
	t.Parallel()

	// Arrange: create a started Wallet and seal the script outside storage,
	// then return its canonical record and require lifetime registration.
	w, deps := createStartedWalletWithMocks(t)

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	script, err := txscript.NewScriptBuilder().
		AddData(pubKey.SerializeCompressed()).
		AddOp(txscript.OP_CHECKSIG).
		Script()
	require.NoError(t, err)

	leaf := txscript.NewTapLeaf(txscript.BaseLeafVersion, script)
	tree := txscript.AssembleTaprootScriptTree(leaf)
	rootHash := tree.RootNode.TapHash()
	tapscript := waddrmgr.Tapscript{
		Type: waddrmgr.TapscriptTypeFullTree,
		ControlBlock: &txscript.ControlBlock{
			InternalKey: pubKey,
		},
		Leaves: []txscript.TapLeaf{leaf},
	}

	addr, _ := address.NewAddressTaproot(
		schnorr.SerializePubKey(txscript.ComputeTaprootOutputKey(
			pubKey, rootHash[:],
		)), w.cfg.ChainParams,
	)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	encodedScript, err := waddrmgr.EncodeTaprootScript(&tapscript)
	require.NoError(t, err)

	encryptedScript := []byte("encrypted tapscript")
	deps.vault.On(
		"Encrypt", waddrmgr.CKTPublic, encodedScript,
	).Return(encryptedScript, nil).Once()
	deps.store.On("NewImportedAddress", mock.Anything,
		db.NewImportedAddressParams{
			WalletID:        w.id,
			AddressType:     db.TaprootPubKey,
			ScriptPubKey:    pkScript,
			EncryptedScript: encryptedScript,
		}).Return(&db.AddressInfo{
		AddrType:     db.TaprootPubKey,
		IsImported:   true,
		ScriptPubKey: pkScript,
		HasScript:    true,
		IsWatchOnly:  true,
	}, nil).Once()

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once()

	// Act: import the script through the public Wallet request boundary.
	info, err := w.ImportTaprootScript(t.Context(), tapscript)

	// Assert: only registered canonical script metadata reaches the caller;
	// fixture cleanup verifies encryption, persistence and registration.
	require.NoError(t, err)
	require.Equal(t, addr, info.Addr)
	require.Equal(t, waddrmgr.TaprootScript, info.AddrType)
	require.True(t, info.Imported)
}

// TestImportPublicKeyRejectsNilKey verifies that a nil public key returns an
// error instead of crashing the request handler.
func TestImportPublicKeyRejectsNilKey(t *testing.T) {
	t.Parallel()

	// The strict mocks have no expectations, so reaching the Store fails.
	w, _ := createStartedWalletWithMocks(t)

	err := w.ImportPublicKey(t.Context(), nil, waddrmgr.WitnessPubKey)

	require.ErrorIs(t, err, ErrNilArguments)
}

// TestImportTaprootScriptRejectsNilOutputKey verifies that a key-only import
// without its output key returns an error instead of crashing the request
// handler.
func TestImportTaprootScriptRejectsNilOutputKey(t *testing.T) {
	t.Parallel()

	// The strict mocks have no expectations, so reaching the vault or the
	// Store fails.
	w, _ := createStartedWalletWithMocks(t)

	info, err := w.ImportTaprootScript(t.Context(), waddrmgr.Tapscript{
		Type: waddrmgr.TaprootFullKeyOnly,
	})

	require.ErrorContains(t, err, "full output key is missing")
	require.Zero(t, info)
}

// TestImportPublicKeySQLWatchFailureRetries checks that an unsuccessful watch
// preserves the committed import and a repeated public call registers it while
// retaining the Wallet's signing root.
func TestImportPublicKeySQLWatchFailureRetries(t *testing.T) {
	t.Parallel()

	// Arrange: a signing Wallet receives the canonical Store record twice;
	// each mutation must finish before its watch can authorize success.
	w, deps := createStartedSQLWalletWithMocks(t)

	key, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := key.PubKey()
	addr, err := waddrmgr.WitnessPubKey.AddrFromPubKeyBytes(
		pubKey.SerializeCompressed(), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	stored := importedPubKeyAddressInfoFromAddr(
		t, addr, waddrmgr.KeyScopeBIP0084, pubKey,
	)
	stored.AccountName = ""
	stored.KeyScope = db.KeyScope{}
	params := db.NewImportedAddressParams{
		WalletID:     w.id,
		AddressType:  db.WitnessPubKey,
		ScriptPubKey: stored.ScriptPubKey,
		PubKey:       pubKey.SerializeCompressed(),
	}

	firstImport := deps.store.On(
		"NewImportedAddress", t.Context(), params,
	).Return(stored, nil).Once()

	repeatedImport := deps.store.On(
		"NewImportedAddress", t.Context(), params,
	).Return(stored, nil).Once().NotBefore(firstImport)

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(errDBMock).Once().NotBefore(firstImport)

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once().NotBefore(repeatedImport)

	// Act: repeat the same import after registration reports failure, using
	// the public API while the Wallet remains available to accept requests.
	firstErr := w.ImportPublicKey(
		t.Context(), pubKey, waddrmgr.WitnessPubKey,
	)
	retryErr := w.ImportPublicKey(
		t.Context(), pubKey, waddrmgr.WitnessPubKey,
	)

	// Assert: the first caller sees failure and the repeat succeeds only
	// after another watch while the root remains signing. Store regressions
	// cover canonical storage reuse.
	// Fixture cleanup verifies both mutations and their ordered watches.
	require.ErrorIs(t, firstErr, errDBMock)

	require.NoError(t, retryErr)
	require.False(t, w.IsWatchOnly())
}

// TestImportTaprootScriptSQLWatchFailureRetries checks that a script import
// returns no success on watch failure and reuses its stored metadata on retry.
func TestImportTaprootScriptSQLWatchFailureRetries(t *testing.T) {
	t.Parallel()

	// Arrange: seal a signing Wallet import outside storage. Both Store
	// calls return its canonical script before their respective watches.
	w, deps := createStartedSQLWalletWithMocks(t)

	tapscript := newTestTapscript(t)
	outputKey, err := tapscript.TaprootKey()
	require.NoError(t, err)

	addr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(outputKey), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	encoded, err := waddrmgr.EncodeTaprootScript(&tapscript)
	require.NoError(t, err)

	encrypted := []byte("original sealed script")

	deps.vault.On("Encrypt", waddrmgr.CKTPublic, encoded).
		Return(encrypted, nil).Times(2)

	stored := &db.AddressInfo{
		AddrType:     db.TaprootPubKey,
		IsImported:   true,
		IsWatchOnly:  true,
		HasScript:    true,
		ScriptPubKey: pkScript,
	}

	params := db.NewImportedAddressParams{
		WalletID:        w.id,
		AddressType:     db.TaprootPubKey,
		ScriptPubKey:    pkScript,
		EncryptedScript: encrypted,
	}

	firstImport := deps.store.On(
		"NewImportedAddress", t.Context(), params,
	).Return(stored, nil).Once()

	repeatedImport := deps.store.On(
		"NewImportedAddress", t.Context(), params,
	).Return(stored, nil).Once().NotBefore(firstImport)

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(errDBMock).Once().NotBefore(firstImport)

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once().NotBefore(repeatedImport)

	// Act: import once with a failed registration and then repeat the
	// public call so its committed record supplies the watch and returned
	// metadata.
	failed, firstErr := w.ImportTaprootScript(t.Context(), tapscript)
	info, retryErr := w.ImportTaprootScript(t.Context(), tapscript)

	// Assert: failure exposes no address and the repeat returns stored
	// script metadata only after its required registration succeeds.
	// Cleanup verifies encryption, storage, and both watch attempts.
	require.ErrorIs(t, firstErr, errDBMock)
	require.Zero(t, failed)

	require.NoError(t, retryErr)
	require.Equal(t, addr, info.Addr)
	require.Equal(t, waddrmgr.TaprootScript, info.AddrType)
}

// TestImportTaprootScriptSQLReturnsStoredMetadata checks that a repeated script
// request cannot turn an existing key-only address into a script-owned row.
func TestImportTaprootScriptSQLReturnsStoredMetadata(t *testing.T) {
	t.Parallel()

	// Arrange: the output already belongs to a key-only import. A script
	// representation with the same output key must leave its metadata
	// intact.
	w, deps := createStartedSQLWalletWithMocks(t)
	w.isWatchOnly = true

	key, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	tapscript := waddrmgr.Tapscript{
		Type:          waddrmgr.TaprootFullKeyOnly,
		FullOutputKey: key.PubKey(),
	}

	addr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(key.PubKey()), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	encoded, err := waddrmgr.EncodeTaprootScript(&tapscript)
	require.NoError(t, err)

	encrypted := []byte("unused repeat ciphertext")

	deps.vault.On("Encrypt", waddrmgr.CKTPublic, encoded).
		Return(encrypted, nil).Once()

	stored := &db.AddressInfo{
		AddrType:     db.TaprootPubKey,
		ScriptPubKey: pkScript,
		PubKey:       key.PubKey().SerializeCompressed(),
		IsImported:   true,
		IsWatchOnly:  true,
	}

	deps.store.On(
		"NewImportedAddress", t.Context(), db.NewImportedAddressParams{
			WalletID:        w.id,
			AddressType:     db.TaprootPubKey,
			ScriptPubKey:    pkScript,
			EncryptedScript: encrypted,
		},
	).Return(stored, nil).Once()

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Return(nil).Once()

	// Act: repeat the import with a script representation of the owned key.
	info, err := w.ImportTaprootScript(t.Context(), tapscript)

	// Assert: delivery uses the canonical key-only metadata returned by
	// storage instead of inferring script ownership from the repeat input.
	// Fixture cleanup verifies the required Store, vault, and chain calls.
	require.NoError(t, err)
	require.Equal(t, waddrmgr.TaprootPubKey, info.AddrType)
	require.Equal(t, key.PubKey(), info.PubKey)
}

// TestImportTaprootScriptSQLCommitUncertainty checks that an uncertain SQL
// commit returns no address through the public script import API.
func TestImportTaprootScriptSQLCommitUncertainty(t *testing.T) {
	t.Parallel()

	// Arrange: seal the script outside persistence and make its one Store
	// insertion ambiguous, without arranging readback or watch side
	// effects.
	w, deps := createStartedSQLWalletWithMocks(t)
	w.isWatchOnly = true

	tapscript := newTestTapscript(t)
	outputKey, err := tapscript.TaprootKey()
	require.NoError(t, err)

	addr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(outputKey), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	encoded, err := waddrmgr.EncodeTaprootScript(&tapscript)
	require.NoError(t, err)

	encrypted := []byte("sealed uncertain script")

	deps.vault.On("Encrypt", waddrmgr.CKTPublic, encoded).
		Return(encrypted, nil).Once()

	deps.store.On(
		"NewImportedAddress", t.Context(), db.NewImportedAddressParams{
			WalletID:        w.id,
			AddressType:     db.TaprootPubKey,
			ScriptPubKey:    pkScript,
			EncryptedScript: encrypted,
		},
	).Return(nil, db.ErrIndeterminateCommit).Once()

	// Act: perform the public import once with that uncertain commit
	// result.
	info, err := w.ImportTaprootScript(t.Context(), tapscript)

	// Assert: no successful address escapes and no Store retry or watch
	// call can occur beyond the single mutation authorized by this
	// invocation; fixture cleanup verifies the one mutation expectation.
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.Zero(t, info)
}

// TestImportPublicKeySQLFinishesCommittedWatch checks that caller cancellation
// after commit neither cancels registration nor lets the caller abandon it.
func TestImportPublicKeySQLFinishesCommittedWatch(t *testing.T) {
	t.Parallel()

	// Arrange: cancel the caller as insertion finishes, then pause the live
	// watch. The Wallet lifetime remains the sole cancellation authority.
	w, deps := createStartedSQLWalletWithMocks(t)
	w.isWatchOnly = true

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	key, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := key.PubKey()
	addr, err := waddrmgr.WitnessPubKey.AddrFromPubKeyBytes(
		pubKey.SerializeCompressed(), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	stored := importedPubKeyAddressInfoFromAddr(
		t, addr, waddrmgr.KeyScopeBIP0084, pubKey,
	)

	deps.store.On(
		"NewImportedAddress", ctx, db.NewImportedAddressParams{
			WalletID:     w.id,
			AddressType:  db.WitnessPubKey,
			ScriptPubKey: stored.ScriptPubKey,
			PubKey:       pubKey.SerializeCompressed(),
		},
	).Run(func(mock.Arguments) {
		cancel()
	}).Return(stored, nil).Once()

	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Run(func(mock.Arguments) {
		close(entered)
		<-release
	}).Return(nil).Once()

	result := make(chan error, 1)

	// Act: import asynchronously so the owning test can inspect the public
	// completion boundary while registration is paused after caller cancel.
	go func() {
		result <- w.ImportPublicKey(ctx, pubKey, waddrmgr.WitnessPubKey)
	}()

	<-entered

	// Assert: the caller is canceled, but the live Wallet context and
	// joined call remain active until registration is released by the
	// owning test. Fixture cleanup verifies the Store and chain calls.
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.NoError(t, w.lifetimeCtx.Err())

	select {
	case err := <-result:
		t.Fatalf("import returned before registration: %v", err)

	default:
	}

	unblock()
	require.ErrorIs(t, <-result, context.Canceled)
}

// TestImportTaprootScriptSQLStopJoinsRegistration checks that shutdown cancels
// a blocked committed watch and waits until the admitted handler returns.
func TestImportTaprootScriptSQLStopJoinsRegistration(t *testing.T) {
	t.Parallel()

	// Arrange: reuse an existing script address, then block its
	// registration until both Wallet cancellation and an explicit handler
	// release occur.
	w, deps := createSQLWalletWithMocks(t)
	w.isWatchOnly = true

	startLoadedWalletForTest(t, w)

	tapscript := newTestTapscript(t)
	outputKey, err := tapscript.TaprootKey()
	require.NoError(t, err)

	addr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(outputKey), w.cfg.ChainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	encoded, err := waddrmgr.EncodeTaprootScript(&tapscript)
	require.NoError(t, err)

	encrypted := []byte("unused repeated ciphertext")

	deps.vault.On("Encrypt", waddrmgr.CKTPublic, encoded).
		Return(encrypted, nil).Once()

	deps.vault.On("Lock").Return().Once()

	deps.store.On(
		"NewImportedAddress", t.Context(), db.NewImportedAddressParams{
			WalletID:        w.id,
			AddressType:     db.TaprootPubKey,
			ScriptPubKey:    pkScript,
			EncryptedScript: encrypted,
		},
	).Return(&db.AddressInfo{
		AddrType:     db.TaprootPubKey,
		ScriptPubKey: pkScript,
		HasScript:    true,
		IsImported:   true,
		IsWatchOnly:  true,
	}, nil).Once()

	entered := make(chan struct{})
	canceled := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)

	deps.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{addr},
	).Run(func(args mock.Arguments) {
		ctx, _ := args.Get(0).(context.Context)

		close(entered)
		<-ctx.Done()
		close(canceled)
		<-release
	}).Return(context.Canceled).Once()

	result := make(chan addressInfoResp, 1)
	stopped := make(chan error, 1)

	// Act: reach the blocked registration before starting shutdown, so Stop
	// must cancel that watch and drain its already-admitted request.
	go func() {
		info, err := w.ImportTaprootScript(t.Context(), tapscript)
		result <- addressInfoResp{info: info, err: err}
	}()

	<-entered

	go func() {
		stopped <- w.stop()
	}()

	<-canceled

	// Assert: neither public result nor Stop can complete while the handler
	// is paused, and releasing it yields cancellation without an address.
	// Fixture cleanup verifies the admitted Store, vault, and chain calls.
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned before registration joined: %v", err)

	default:
	}

	select {
	case got := <-result:
		t.Fatalf("import returned before registration joined: %v", got)

	default:
	}

	unblock()

	got := <-result
	require.ErrorIs(t, got.err, context.Canceled)
	require.Zero(t, got.info)
	require.NoError(t, <-stopped)
}

// newTestTapscript builds a single-leaf taproot script for import tests.
func newTestTapscript(t *testing.T) waddrmgr.Tapscript {
	t.Helper()

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	script, err := txscript.NewScriptBuilder().
		AddData(pubKey.SerializeCompressed()).
		AddOp(txscript.OP_CHECKSIG).
		Script()
	require.NoError(t, err)

	leaf := txscript.NewTapLeaf(txscript.BaseLeafVersion, script)

	return waddrmgr.Tapscript{
		Type: waddrmgr.TapscriptTypeFullTree,
		ControlBlock: &txscript.ControlBlock{
			InternalKey: pubKey,
		},
		Leaves: []txscript.TapLeaf{leaf},
	}
}

// TestScriptForOutput tests the ScriptForOutput method to ensure it returns the
// correct script for a given output.
func TestScriptForOutput(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)

	addr, _ := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), w.cfg.ChainParams,
	)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	output := wire.TxOut{
		Value:    1000,
		PkScript: pkScript,
	}

	_, pubKey := deterministicPrivKey(t)
	expectStoreAddressInfo(t, w, deps, addr, derivedAddressInfoFromAddr(
		t, addr, db.WitnessPubKey, waddrmgr.KeyScopeBIP0084,
		false, 0, 0, pubKey,
	))

	script, err := w.ScriptForOutput(t.Context(), output)
	require.NoError(t, err)

	// Check that the script is correct.
	require.Equal(t, addr, script.Addr)
	require.Equal(t, waddrmgr.WitnessPubKey, script.AddrType)
	require.Equal(t, pkScript, script.WitnessProgram)
	require.Nil(t, script.RedeemScript)
}

// TestScriptForOutputNestedWitness tests that ScriptForOutput carries the
// redeem script needed for nested witness outputs.
func TestScriptForOutputNestedWitness(t *testing.T) {
	t.Parallel()

	w, deps := createStartedWalletWithMocks(t)
	_, pubKey := deterministicPrivKey(t)
	witnessProgram, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_0).
		AddData(address.Hash160(pubKey.SerializeCompressed())).
		Script()
	require.NoError(t, err)

	addr, err := address.NewAddressScriptHash(witnessProgram, w.cfg.ChainParams)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)
	expectedSigScript, err := txscript.NewScriptBuilder().
		AddData(witnessProgram).
		Script()
	require.NoError(t, err)

	expectStoreAddressInfo(t, w, deps, addr, derivedAddressInfoFromAddr(
		t, addr, db.NestedWitnessPubKey, waddrmgr.KeyScopeBIP0049Plus,
		false, 0, 0, pubKey,
	))

	scriptInfo, err := w.ScriptForOutput(t.Context(), wire.TxOut{
		Value:    1000,
		PkScript: pkScript,
	})
	require.NoError(t, err)
	require.Equal(t, addr, scriptInfo.Addr)
	require.Equal(t, waddrmgr.NestedWitnessPubKey,
		scriptInfo.AddrType)
	require.Equal(t, witnessProgram, scriptInfo.WitnessProgram)
	require.Equal(t, witnessProgram, scriptInfo.RedeemScript)
	require.Equal(t, expectedSigScript, scriptInfo.SigScript)
}

// TestNewBulkAddressesReturnsWatchedBatch checks the minimum and maximum batch
// sizes, preserving order for both semantic selectors and address branches.
func TestNewBulkAddressesReturnsWatchedBatch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		count    uint32
		internal bool
		numbered bool
		xpub     bool
	}{
		{
			name:  "single external by name",
			count: 1,
		},
		{
			name:     "maximum internal by number",
			count:    MaxBulkAddressCount,
			internal: true,
			numbered: true,
		},
		{
			name:  "imported xpub child",
			count: 1,
			xpub:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Start a wallet with one complete Store batch
			// and one ordered registration expectation on its lifetime context.
			w, deps := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)

			scope := waddrmgr.KeyScopeBIP0084
			selector := NewAccountSelectorByName(scope, "batch")

			params := db.NewDerivedAddressParams{
				WalletID:         w.id,
				AccountName:      "batch",
				Scope:            db.KeyScope(scope),
				Change:           tc.internal,
				RequireChainSync: true,
			}
			if tc.numbered {
				selector = NewAccountSelectorByNumber(scope, 0)
				params.AccountName = ""
				params.AccountNumber = new(uint32)
			}

			key := storeDerivationAccountPubKey(t)

			var branch uint32
			if tc.internal {
				branch = 1
			}

			// Imported account keys still produce HD children, but have no
			// wallet-seed account number for public derivation metadata.
			var number *uint32
			if !tc.xpub {
				number = new(uint32)
			}

			// A known receiving origin includes its supplied zero fingerprint.
			fingerprint := uint32(0)
			stored := make([]db.AddressInfo, 0, tc.count)

			watched := make([]address.Address, 0, tc.count)
			for index := range tc.count {
				addr, script, pubKey := expectedStoreAddress(
					t, key, db.WitnessPubKey, branch, index,
				)
				stored = append(stored, db.AddressInfo{
					AddrType:             db.WitnessPubKey,
					IsImported:           tc.xpub,
					AccountNumber:        number,
					MasterKeyFingerprint: &fingerprint,
					HasDerivationPath:    true,
					Branch:               branch,
					Index:                index,
					ScriptPubKey:         script,
					PubKey:               pubKey,
				})
				watched = append(watched, addr)
			}

			deps.store.On(
				"NewDerivedAddresses", t.Context(), params, tc.count,
			).Return(stored, nil).Once()
			deps.syncer.On("watchAddrs", w.lifetimeCtx, watched).
				Return(nil).Once()

			// Act: Allocate through public admission, letting the handler
			// finish persistence and watching before the result is published.
			batch, err := w.NewBulkAddresses(
				t.Context(), selector, tc.internal, tc.count,
			)

			// Assert: Every result retains its ordered destination and branch.
			// Shared cleanup checks the single allocation and registration.
			require.NoError(t, err)
			require.Len(t, batch, int(tc.count))

			for i := range batch {
				require.Equal(t, watched[i], batch[i].Addr)
				require.Equal(t, tc.internal, batch[i].Internal)
				// Public Imported distinguishes raw imports from HD children,
				// while only wallet-seed children expose a BIP44 derivation.
				require.False(t, batch[i].Imported)

				if tc.xpub {
					require.Nil(t, batch[i].Derivation)
				} else {
					require.NotNil(t, batch[i].Derivation)
				}
			}
		})
	}
}

// TestNewBulkAddressesRejectsAdmission checks invalid requests
// without registering any expected Store or chain mutation.
func TestNewBulkAddressesRejectsAdmission(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		count    uint32
		invalid  bool
		imported bool
		wantErr  error
	}{
		{
			name:    "zero count",
			count:   0,
			wantErr: ErrInvalidParam,
		},
		{
			name:    "over maximum",
			count:   MaxBulkAddressCount + 1,
			wantErr: ErrInvalidParam,
		},
		{
			name:    "missing selector",
			count:   1,
			invalid: true,
			wantErr: ErrInvalidParam,
		},
		{
			name:     "reserved imported account",
			count:    1,
			imported: true,
			wantErr:  ErrImportedAccountNoAddrGen,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Leave strict Store/chain mocks without expectations;
			// any dependency call would fail this pre-mutation guard test.
			w, _ := createTestWalletWithMocks(t)

			startLoadedWalletForTest(t, w)

			selector := NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0084, "batch",
			)
			if tc.invalid {
				selector = AccountSelector{}
			}

			// Select the raw-import bucket to verify its existing receiving
			// restriction also applies before bulk allocation.
			if tc.imported {
				selector = NewAccountSelectorByName(
					waddrmgr.KeyScopeBIP0084,
					waddrmgr.ImportedAddrAccountName,
				)
			}

			// Act: Submit the invalid count or selector
			// through the same public method used for successful allocation.
			batch, err := w.NewBulkAddresses(
				t.Context(), selector, false, tc.count,
			)

			// Assert: Admission refuses the call with no result. Strict mocks
			// and shared cleanup prove no allocation or registration occurred.
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, batch)
		})
	}
}

// TestNewBulkAddressesMapsStoreFailure keeps durable-outcome errors distinct
// from cancellation and prevents any result or watch after a failed allocation.
func TestNewBulkAddressesMapsStoreFailure(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		storeErr error
		wantErr  error
	}{
		{
			name:     "excluded account",
			storeErr: db.ErrAccountOperationUnsupported,
			wantErr:  ErrAccountOperationUnsupported,
		},
		{
			name:     "missing account",
			storeErr: db.ErrAccountNotFound,
			wantErr:  ErrAccountNotFound,
		},
		{
			name:     "terminal exhaustion",
			storeErr: db.ErrMaxAddressIndexReached,
			wantErr:  ErrAddressDerivationExhausted,
		},
		{
			name: "ambiguous canceled commit",
			storeErr: errors.Join(
				dbruntime.ErrAmbiguousTxCommit, context.Canceled,
			),
			wantErr: ErrIndeterminateCommit,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Return exactly one Store failure, with no chain
			// expectation, to prove the public method never retries it.
			w, deps := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)
			deps.store.On(
				"NewDerivedAddresses", t.Context(), mock.Anything,
				uint32(1),
			).Return(nil, tc.storeErr).Once()

			// Act: Use normal admission so error mapping is exercised at the
			// public boundary rather than by directly calling the mapper.
			batch, err := w.NewBulkAddresses(
				t.Context(),
				NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, "batch"),
				false, 1,
			)

			// Assert: Only the wallet-owned failure escapes, even when a
			// possibly committed allocation also reports cancellation.
			// Cleanup verifies the single Store call without any chain call.
			require.ErrorIs(t, err, tc.wantErr)
			require.NotErrorIs(t, err, context.Canceled)
			require.NotErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
			require.Nil(t, batch)
		})
	}
}

// TestNewBulkAddressesFinishesCommittedWatch checks that failure and caller
// cancellation discard delivery without abandoning committed address watches.
func TestNewBulkAddressesFinishesCommittedWatch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		cancel bool
	}{
		{
			name: "watch failure",
		},
		{
			name:   "caller cancellation after commit",
			cancel: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Simulate a committed child and optionally cancel its
			// caller at Store return. Watching uses the wallet context.
			w, deps := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			addr, script, _ := expectedStoreAddress(
				t, storeDerivationAccountPubKey(t), db.WitnessPubKey, 0, 0,
			)
			stored := db.AddressInfo{
				AddrType:          db.WitnessPubKey,
				ScriptPubKey:      script,
				HasDerivationPath: true,
			}
			deps.store.On(
				"NewDerivedAddresses", ctx, mock.Anything, uint32(1),
			).Run(func(mock.Arguments) {
				if tc.cancel {
					cancel()
				}
			}).Return([]db.AddressInfo{stored}, nil).Once()

			watchErr := errors.New("watch unavailable")

			wantErr := watchErr
			if tc.cancel {
				watchErr = nil
				wantErr = context.Canceled
			}

			deps.syncer.On(
				"watchAddrs", w.lifetimeCtx, []address.Address{addr},
			).Run(func(mock.Arguments) {
				require.NoError(t, w.lifetimeCtx.Err())
			}).Return(watchErr).Once()

			// Act: Finish the admitted call after the committed Store result.
			batch, err := w.NewBulkAddresses(
				ctx,
				NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, "batch"),
				false, 1,
			)

			// Assert: Failed delivery never exposes the committed child.
			// Cleanup verifies allocation and the admitted watch attempt.
			require.ErrorIs(t, err, wantErr)
			require.Nil(t, batch)
		})
	}
}

// TestNewBulkAddressesReplaysCommittedBatch verifies fresh startup watches
// destinations committed before failed delivery, using a reopened SQLite Store.
func TestNewBulkAddressesReplaysCommittedBatch(t *testing.T) {
	t.Parallel()

	// Arrange: Sync the first wallet to genesis so its live subscription
	// is active before failing the public batch registration and capturing
	// the committed destinations.
	path := filepath.Join(t.TempDir(), "reopen.sqlite")
	chainMock := bwmock.NewGenesisChain(t, true)

	openManager := func(chainSource chain.Interface) *Manager {
		m, err := NewManager(t.Context(), ManagerConfig{
			Backend:     DBBackendSQLite,
			DataSource:  path,
			ChainParams: chainParams,
			ChainSource: chainSource,
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = m.Stop() })

		return m
	}
	m := openManager(chainMock)
	_, err := m.Start(t.Context())
	require.NoError(t, err)

	params := sqliteCreateParams(t)
	w, err := m.Create(t.Context(), params)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		info, err := w.SyncInfo(t.Context())
		return err == nil && info.Synced
	}, 5*time.Second, time.Millisecond)

	require.NoError(t, w.keyVault.Unlock(
		t.Context(), params.PrivatePassphrase,
	))
	w.state.toUnlocked()
	_, err = w.NewAccount(t.Context(), NewAccountParams{
		Scope: waddrmgr.KeyScopeBIP0084,
		Name:  "batch",
	})
	require.NoError(t, err)
	require.NoError(t, w.store.UpdateWallet(
		t.Context(), db.UpdateWalletParams{
			WalletID: w.id,
			BirthdayBlock: &db.Block{
				Hash:      *chainParams.GenesisHash,
				Timestamp: chainParams.GenesisBlock.Header.Timestamp,
			},
		},
	))

	chainMock.On("WatchAddrsFromTip", mock.Anything, mock.Anything).Unset()

	var committed []address.Address
	chainMock.On("WatchAddrsFromTip", w.lifetimeCtx, mock.Anything).
		Run(func(args mock.Arguments) {
			addrs, _ := args.Get(1).([]address.Address)

			committed = addrs
		}).Return(errDBMock).Once()
	// The fresh worker owns this capture. Publish it after registration
	// finishes so the test can join replay without racing its writes.
	var restored []address.Address

	replayed := make(chan []address.Address, 1)

	freshChain := createTestChain(t)
	freshChain.On("IsCurrent").Unset()
	freshChain.On("IsCurrent").Return(true).Maybe()
	freshChain.On("WatchAddrsFromTip", mock.Anything, mock.Anything).Unset()
	freshChain.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			restored, _ = args.Get(1).([]address.Address)
		}).Return(nil).Once()
	freshChain.On("NotifyBlocks").Run(func(mock.Arguments) {
		replayed <- restored
	}).Return(nil).Once()

	// Act: Fail public delivery, stop the owning Manager to drain the
	// request loop and close storage, then reopen all durable Wallets.
	batch, deliveryErr := w.NewBulkAddresses(
		t.Context(),
		NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, "batch"),
		false, 2,
	)

	require.NoError(t, m.Stop())

	fresh, err := openManager(freshChain).Start(t.Context())
	require.NoError(t, err)

	// Assert: Delivery exposed no batch but both committed addresses
	// survived closing the database and were replayed by sync initialization.
	// Start itself need not join replay; bound the wait for the fresh worker.
	require.ErrorIs(t, deliveryErr, errDBMock)
	require.Nil(t, batch)
	require.Len(t, committed, 2)
	require.Len(t, fresh, 1)

	select {
	case got := <-replayed:
		require.Equal(t, committed, got)

	case <-time.After(5 * time.Second):
		t.Fatal("committed batch was not replayed after reopening")
	}
}

// TestAllocateNextKeyReturnsLocator verifies selector and branch handling,
// while preserving the Store's metadata through one allocation request.
func TestAllocateNextKeyReturnsLocator(t *testing.T) {
	t.Parallel()

	scope := waddrmgr.KeyScope{Purpose: 1017, Coin: 1}
	account := uint32(7)
	zeroFingerprint := uint32(0)
	fingerprint := uint32(0x12345678)

	name := "key-family"
	for _, tc := range []struct {
		name        string
		selector    AccountSelector
		queryName   string
		queryNumber *uint32
		branch      uint32
		fingerprint *uint32
		imported    bool
		numbered    bool
	}{
		{
			name:        "external by name",
			selector:    NewAccountSelectorByName(scope, name),
			queryName:   name,
			fingerprint: &fingerprint,
		},
		{
			name:        "internal by name",
			selector:    NewAccountSelectorByName(scope, name),
			queryName:   name,
			branch:      1,
			fingerprint: &fingerprint,
		},
		{
			name: "internal by number",
			selector: NewAccountSelectorByNumber(
				scope, AccountNumber(account),
			),
			queryNumber: &account,
			branch:      1,
			fingerprint: &zeroFingerprint,
		},
		{
			name: "external by number",
			selector: NewAccountSelectorByNumber(
				scope, AccountNumber(account),
			),
			queryNumber: &account,
			fingerprint: &zeroFingerprint,
		},
		{
			name:        "imported external by name",
			selector:    NewAccountSelectorByName(scope, name),
			queryName:   name,
			fingerprint: &zeroFingerprint,
			imported:    true,
		},
		{
			name:        "imported internal by name",
			selector:    NewAccountSelectorByName(scope, name),
			queryName:   name,
			branch:      1,
			fingerprint: &zeroFingerprint,
			imported:    true,
		},
		{
			name: "supplied account path",
			selector: NewAccountSelectorByNumber(
				scope, AccountNumber(account),
			),
			queryNumber: &account,
			fingerprint: &zeroFingerprint,
			imported:    true,
			numbered:    true,
		},
		{
			name: "supplied path without fingerprint",
			selector: NewAccountSelectorByNumber(
				scope, AccountNumber(account),
			),
			queryNumber: &account,
			imported:    true,
			numbered:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Expect one allocation with the caller's exact selector.
			// A different cached fingerprint must not replace Store metadata.
			w, deps := createSQLWalletWithMocks(t)
			w.masterFingerprint = 0x87654321
			startLoadedWalletForTest(t, w)
			_, script, pubKey := expectedStoreAddress(
				t, storeDerivationAccountPubKey(t), db.WitnessPubKey,
				tc.branch, 19,
			)
			stored := db.AddressInfo{
				AccountNumber:        &account,
				KeyScope:             db.KeyScope(scope),
				MasterKeyFingerprint: tc.fingerprint,
				AddrType:             db.WitnessPubKey,
				HasDerivationPath:    true,
				Branch:               tc.branch,
				Index:                19,
				ScriptPubKey:         script,
				PubKey:               pubKey,
			}
			// Keep declared account numbers separate from fingerprint presence:
			// either can be unknown without discarding the child coordinates.
			stored.IsImported = tc.imported
			if tc.imported && !tc.numbered {
				stored.AccountNumber = nil
			}

			deps.store.On("NewDerivedAddress", t.Context(),
				db.NewDerivedAddressParams{
					WalletID:      w.id,
					Scope:         db.KeyScope(scope),
					AccountName:   tc.queryName,
					AccountNumber: tc.queryNumber,
					Change:        tc.branch == 1,
				},
			).Return(&stored, nil).Once()

			// Act: Allocate through the public request loop in the selected
			// custom scope without entering receiving-address registration.
			key, err := w.AllocateNextKey(
				t.Context(), tc.selector, tc.branch == 1,
			)

			// Assert: Every locator field matches the committed row, including
			// zero fingerprints. Missing expectations reject watch calls and
			// extra reads; one Store call proves one child was allocated.
			require.NoError(t, err)
			require.Equal(t, pubKey, key.PubKey.SerializeCompressed())
			require.Equal(t, tc.branch, key.Branch)
			require.Equal(t, stored.Index, key.Index)

			if stored.AccountNumber == nil || tc.fingerprint == nil {
				require.Nil(t, key.Origin)
			} else {
				require.Equal(t, &KeyOrigin{
					KeyScope:             scope,
					Account:              account,
					MasterKeyFingerprint: *tc.fingerprint,
				}, key.Origin)
			}
		})
	}
}

// TestAllocateNextKeyRejectsAdmission verifies a malformed selector is rejected
// before any account lookup or allocation dependency is touched.
func TestAllocateNextKeyRejectsAdmission(t *testing.T) {
	t.Parallel()

	// Arrange: Leave strict dependencies without expectations, so even a
	// read fails this test if selector validation is bypassed.
	w, _ := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	// Act: Submit an empty selector to an otherwise started Wallet.
	key, err := w.AllocateNextKey(t.Context(), AccountSelector{}, false)

	// Assert: No usable key or locator escapes. Shared cleanup checks mocks.
	require.ErrorIs(t, err, ErrInvalidParam)
	require.Nil(t, key)
}

// TestAllocateNextKeyMapsStoreFailure preserves public failure identities and
// never retries or returns a key after an uncertain durable allocation.
func TestAllocateNextKeyMapsStoreFailure(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		storeErr error
		wantErr  error
	}{
		{
			name:     "exhausted branch",
			storeErr: db.ErrMaxAddressIndexReached,
			wantErr:  ErrAddressDerivationExhausted,
		},
		{
			name: "ambiguous canceled commit",
			storeErr: errors.Join(
				dbruntime.ErrAmbiguousTxCommit, context.Canceled,
			),
			wantErr: ErrIndeterminateCommit,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Allow one failed native allocation. Once rejects a retry
			// after an uncertain commit; no separate account read is allowed.
			w, deps := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)

			deps.store.On("NewDerivedAddress", t.Context(),
				mock.Anything).Return(nil, tc.storeErr).Once()

			// Act: Exercise mapping through admitted public work so a joined
			// cancellation cannot replace the indeterminate-commit identity.
			key, err := w.AllocateNextKey(t.Context(),
				NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, 7), false,
			)

			// Assert: Only the wallet-owned identity is exposed, and no key or
			// path escapes. Shared cleanup verifies the single allocation.
			require.ErrorIs(t, err, tc.wantErr)
			require.NotErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
			require.Nil(t, key)
		})
	}

	t.Run("missing account", func(t *testing.T) {
		t.Parallel()

		// Arrange: Let the allocator report its failed account lookup.
		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)
		deps.store.On("NewDerivedAddress", t.Context(), mock.Anything).
			Return(nil, db.ErrAccountNotFound).Once()

		// Act: Request a nonexistent account through the public API.
		key, err := w.AllocateNextKey(t.Context(),
			NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, 7), false,
		)

		// Assert: The missing account has a public error and consumes no key.
		require.ErrorIs(t, err, ErrAccountNotFound)
		require.Nil(t, key)
	})
}

// TestAllocateNextKeyKvdbDurability verifies unused children remain consumed
// across concurrent public calls and a database reopen on both legacy branches.
func TestAllocateNextKeyKvdbDurability(t *testing.T) {
	t.Parallel()

	// Keep wallet goroutines and cleanup in one bubble so quiescence covers
	// the allocation requests as well as their callers.
	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Create a real legacy wallet whose default account has no
		// side-bucket fingerprint entry; key allocation must report the
		// wallet's root fingerprint, matching the account level.
		dbPath := testKVDBPath(t)
		manager := testKVDBManagerAt(t, dbPath)
		params := sqliteCreateParams(t)
		w, err := manager.Create(t.Context(), params)
		require.NoError(t, err)
		require.NotZero(t, w.masterFingerprint)

		scope := waddrmgr.KeyScopeBIP0084
		selectors := []AccountSelector{
			NewAccountSelectorByName(scope, waddrmgr.DefaultAccountName),
			NewAccountSelectorByNumber(scope, 0),
		}

		type allocation struct {
			key *AllocatedKey
			err error
		}

		const perBranch = 3

		results := make([]allocation, 2*perBranch)

		// Act: Allocate unused children concurrently, with one result slot
		// per caller. Wait for quiescence before reading the results; normal
		// completion leaves only the idle wallet request loop blocked.
		for i := range results {
			go func() {
				key, err := w.AllocateNextKey(
					t.Context(), selectors[i%2], i >= perBranch,
				)
				results[i] = allocation{
					key: key,
					err: err,
				}
			}()
		}

		synctest.Wait()

		// Assert: Every call has a distinct root locator and key, even
		// though none of the earlier children has been used on chain.
		seenPaths := make(map[[2]uint32]bool)

		seenKeys := make(map[string]bool)
		for i, result := range results {
			require.NoError(t, result.err)
			require.NotNil(t, result.key.Origin)
			require.Equal(t, scope, result.key.Origin.KeyScope)
			require.Zero(t, result.key.Origin.Account)
			require.Equal(t, uint32(i/perBranch), result.key.Branch)
			require.Equal(
				t, w.masterFingerprint,
				result.key.Origin.MasterKeyFingerprint,
			)
			require.Less(t, result.key.Index, uint32(perBranch))
			locator := [2]uint32{result.key.Branch, result.key.Index}
			require.False(t, seenPaths[locator])
			seenPaths[locator] = true
			key := string(result.key.PubKey.SerializeCompressed())
			require.False(t, seenKeys[key])
			seenKeys[key] = true
		}

		// Act: Stop the owning Manager to drain its Wallet and close storage,
		// then reopen so cached counters cannot hide lost writes.
		require.NoError(t, manager.Stop())
		reopened, err := NewManager(t.Context(), ManagerConfig{
			Backend:           DBBackendKVDB,
			DataSource:        dbPath,
			ChainParams:       chainParams,
			ChainSource:       createTestChain(t),
			KVDBPubPassphrase: params.PubPassphrase,
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = reopened.Stop()
		})
		wallets, err := reopened.Start(t.Context())
		require.NoError(t, err)
		require.Len(t, wallets, 1)
		w = wallets[0]

		// Assert: Persisted keys remain available through public lookup.
		// The next allocation follows every previously consumed child.
		for _, result := range results {
			addr, err := address.NewAddressWitnessPubKeyHash(
				address.Hash160(result.key.PubKey.SerializeCompressed()),
				&chainParams,
			)
			require.NoError(t, err)
			info, err := w.GetAddressInfo(
				t.Context(), GetAddressInfoQuery{Addr: addr, SkipBalance: true},
			)
			require.NoError(t, err)
			require.True(t, result.key.PubKey.IsEqual(info.PubKey))
			wantFP := MasterFingerprint(result.key.Origin.MasterKeyFingerprint)
			require.Equal(t, &AddressDerivation{
				KeyScope:             result.key.Origin.KeyScope,
				Account:              result.key.Origin.Account,
				Branch:               result.key.Branch,
				Index:                result.key.Index,
				MasterKeyFingerprint: &wantFP,
			}, info.Derivation)
		}

		for branch, selector := range selectors {
			key, err := w.AllocateNextKey(
				t.Context(), selector, branch == 1,
			)
			require.NoError(t, err)
			require.Equal(t, uint32(perBranch), key.Index)
			require.Equal(t, uint32(branch), key.Branch)
			require.Equal(
				t, w.masterFingerprint,
				key.Origin.MasterKeyFingerprint,
			)
			require.False(t, seenKeys[string(key.PubKey.SerializeCompressed())])
		}
	})
}

// newReceivingSQLiteWallet creates a durable SQLite Wallet at path with one
// empty BIP0084 account, using chainSource for registration.
func newReceivingSQLiteWallet(t *testing.T, path string,
	chainSource chain.Interface) (*Manager, *Wallet) {

	t.Helper()

	m, err := NewManager(t.Context(), ManagerConfig{
		Backend:     DBBackendSQLite,
		DataSource:  path,
		ChainParams: chainParams,
		ChainSource: chainSource,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Stop() })

	_, err = m.Start(t.Context())
	require.NoError(t, err)

	params := sqliteCreateParams(t)
	w, err := m.Create(t.Context(), params)
	require.NoError(t, err)
	require.NoError(t, w.keyVault.Unlock(
		t.Context(), params.PrivatePassphrase,
	))
	w.state.toUnlocked()
	_, err = w.NewAccount(t.Context(), NewAccountParams{
		Scope: waddrmgr.KeyScopeBIP0084,
		Name:  "recv",
	})
	require.NoError(t, err)
	require.NoError(t, w.store.UpdateWallet(
		t.Context(), db.UpdateWalletParams{
			WalletID: w.id,
			BirthdayBlock: &db.Block{
				Hash:      *chainParams.GenesisHash,
				Timestamp: chainParams.GenesisBlock.Header.Timestamp,
			},
		},
	))

	return m, w
}

// receivingKeyCount returns the durable derivation counter of one branch of
// the "recv" account.
func receivingKeyCount(t *testing.T, w *Wallet, internal bool) uint32 {
	t.Helper()

	name := "recv"
	account, err := w.store.GetAccount(t.Context(), db.GetAccountQuery{
		WalletID:    w.id,
		Scope:       db.KeyScope(waddrmgr.KeyScopeBIP0084),
		Name:        &name,
		SkipBalance: true,
	})
	require.NoError(t, err)

	if internal {
		return account.InternalKeyCount
	}

	return account.ExternalKeyCount
}

// TestNewAddressSQLiteReusesDurableChild verifies against a real SQLite Store
// that receiving reuses one child without advancing derivation, keeps branches
// apart, prefers it over later bulk children, and survives a reopen.
func TestNewAddressSQLiteReusesDurableChild(t *testing.T) {
	t.Parallel()

	// Arrange: create an empty receiving account on a durable database.
	path := filepath.Join(t.TempDir(), "reuse.sqlite")
	m, w := newReceivingSQLiteWallet(t, path, createTestChain(t))
	byName := NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, "recv")

	// Act: request external addresses by name repeatedly, then an internal
	// one, then force-allocate later external children.
	first, err := w.NewAddress(t.Context(), byName, false)
	require.NoError(t, err)
	second, err := w.NewAddress(t.Context(), byName, false)
	require.NoError(t, err)
	change, err := w.NewAddress(t.Context(), byName, true)
	require.NoError(t, err)
	bulk, err := w.NewBulkAddresses(t.Context(), byName, false, 2)
	require.NoError(t, err)
	afterBulk, err := w.NewAddress(t.Context(), byName, false)
	require.NoError(t, err)

	// Assert: one external child is reused and derivation advanced once
	// per branch until the explicit batch.
	require.Equal(t, first, second)
	require.Equal(t, first, afterBulk)
	require.Equal(t, uint32(0), first.Derivation.Index)
	require.False(t, first.Internal)
	require.True(t, change.Internal)
	require.Equal(t, uint32(0), change.Derivation.Index)
	require.NotEqual(t, first.Addr, change.Addr)
	require.Len(t, bulk, 2)
	require.Equal(t, uint32(1), bulk[0].Derivation.Index)
	require.Equal(t, uint32(3), receivingKeyCount(t, w, false))
	require.Equal(t, uint32(1), receivingKeyCount(t, w, true))

	// Act: reopen the database and request the same branch by number.
	require.NoError(t, m.Stop())

	reopened, err := NewManager(t.Context(), ManagerConfig{
		Backend:     DBBackendSQLite,
		DataSource:  path,
		ChainParams: chainParams,
		ChainSource: createTestChain(t),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Stop() })

	wallets, err := reopened.Start(t.Context())
	require.NoError(t, err)
	require.Len(t, wallets, 1)

	number := AccountNumber(first.Derivation.Account)
	byNumber := NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, number)
	reused, err := wallets[0].NewAddress(t.Context(), byNumber, false)

	// Assert: the durable unused child is returned without allocation.
	require.NoError(t, err)
	require.Equal(t, first, reused)
	require.Equal(t, uint32(3), receivingKeyCount(t, wallets[0], false))
}

// TestNewAddressSQLiteConcurrentEmptyBranch verifies concurrent callers on an
// empty SQLite branch return the same child and advance derivation once, even
// while the first caller's registration is still pending.
func TestNewAddressSQLiteConcurrentEmptyBranch(t *testing.T) {
	t.Parallel()

	const callers = 8

	// Arrange: Sync the wallet so its live subscription is active, then
	// hold the first registration until every later caller has returned;
	// later registrations succeed immediately.
	chainMock := bwmock.NewGenesisChain(t, true)

	path := filepath.Join(t.TempDir(), "concurrent.sqlite")
	_, w := newReceivingSQLiteWallet(t, path, chainMock)
	require.Eventually(t, func() bool {
		info, err := w.SyncInfo(t.Context())
		return err == nil && info.Synced
	}, 5*time.Second, time.Millisecond)

	chainMock.On("WatchAddrsFromTip", mock.Anything, mock.Anything).Unset()

	selector := NewAccountSelectorByName(waddrmgr.KeyScopeBIP0084, "recv")

	enteredChan := make(chan struct{})
	releaseChan := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseChan) })
	t.Cleanup(release)

	chainMock.On("WatchAddrsFromTip", w.lifetimeCtx, mock.Anything).
		Run(func(mock.Arguments) {
			close(enteredChan)

			<-releaseChan
		}).Return(nil).Once()
	chainMock.On("WatchAddrsFromTip", w.lifetimeCtx, mock.Anything).
		Return(nil).Times(callers)

	firstChan := make(chan addressInfoResp, 1)
	go func() {
		info, err := w.NewAddress(t.Context(), selector, false)
		firstChan <- addressInfoResp{info: info, err: err}
	}()

	<-enteredChan

	// Act: race the remaining callers while the first watch is pending.
	results := make(chan addressInfoResp, callers)

	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			info, err := w.NewAddress(t.Context(), selector, false)
			results <- addressInfoResp{info: info, err: err}
		}()
	}

	wg.Wait()
	close(results)

	release()

	first := <-firstChan

	// Assert: every caller received the single allocated child.
	require.NoError(t, first.err)

	for result := range results {
		require.NoError(t, result.err)
		require.Equal(t, first.info, result.info)
	}

	require.Equal(t, uint32(1), receivingKeyCount(t, w, false))
}

// TestNewAddressKVDBAllocatesSuccessive verifies modern kvdb keeps force-next
// behavior: each call, by name or number, returns the next distinct child.
func TestNewAddressKVDBAllocatesSuccessive(t *testing.T) {
	t.Parallel()

	// Arrange: create a kvdb Wallet whose syncer is not yet synced.
	m := testKVDBManager(t)

	params := sqliteCreateParams(t)
	params.PubPassphrase = []byte("public")
	w, err := m.Create(t.Context(), params)
	require.NoError(t, err)
	require.NotNil(t, w.addrStore)

	scope := waddrmgr.KeyScopeBIP0084

	// Act: request three external addresses, the last by number.
	first, err := w.NewAddress(
		t.Context(), NewAccountSelectorByName(
			scope, waddrmgr.DefaultAccountName,
		), false,
	)
	require.NoError(t, err)
	second, err := w.NewAddress(
		t.Context(), NewAccountSelectorByName(
			scope, waddrmgr.DefaultAccountName,
		), false,
	)
	require.NoError(t, err)
	third, err := w.NewAddress(
		t.Context(), NewAccountSelectorByNumber(scope, 0), false,
	)
	require.NoError(t, err)

	// Assert: each call allocated the next child on the external branch.
	for i, info := range []AddressInfo{first, second, third} {
		require.NotNil(t, info.Derivation)
		require.Equal(t, uint32(i), info.Derivation.Index)
		require.False(t, info.Internal)
		require.Equal(t, waddrmgr.WitnessPubKey, info.AddrType)
	}

	require.NotEqual(t, first.Addr, second.Addr)
	require.NotEqual(t, second.Addr, third.Addr)
}

// TestNewAddressKVDBWatchesOnActiveSubscription verifies kvdb NewAddress
// registers the newly derived address on the active EventSubscription before
// returning to its caller.
func TestNewAddressKVDBWatchesOnActiveSubscription(t *testing.T) {
	t.Parallel()

	// Arrange: Start a real kvdb Manager over a synced mock chain so the
	// syncer opens an active EventSubscription before NewAddress runs.
	client := bwmock.NewGenesisChain(t, true)

	m, err := NewManager(t.Context(), ManagerConfig{
		Backend:           DBBackendKVDB,
		DataSource:        testKVDBPath(t),
		ChainParams:       chainParams,
		ChainSource:       client,
		KVDBPubPassphrase: []byte(InsecurePubPassphrase),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stopManagerForTest(t, m) })

	_, err = m.Start(t.Context())
	require.NoError(t, err)

	params := sqliteCreateParams(t)
	params.PubPassphrase = []byte("public")
	w, err := m.Create(t.Context(), params)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		info, err := w.SyncInfo(t.Context())
		return err == nil && info.Synced
	}, 5*time.Second, time.Millisecond)

	client.On("WatchAddrsFromTip", mock.Anything, mock.Anything).Unset()

	var watchedAddr address.Address
	client.On("WatchAddrsFromTip", w.lifetimeCtx, mock.MatchedBy(
		func(addrs []address.Address) bool { return len(addrs) == 1 },
	)).Run(func(args mock.Arguments) {
		addrs, _ := args.Get(1).([]address.Address)
		watchedAddr = addrs[0]
	}).Return(nil).Once()

	// Act: Allocate through the public single-address API.
	info, err := w.NewAddress(
		t.Context(), NewAccountSelectorByNumber(
			waddrmgr.KeyScopeBIP0084, 0,
		), false,
	)

	// Assert: The derived address is registered on the active subscription
	// before NewAddress returns.
	require.NoError(t, err)
	require.Equal(t, info.Addr, watchedAddr)
}

// TestDerivationForAddressInfoBIP174Vector checks the fingerprint the wallet
// hands the PSBT codec against the BIP 174 updater test vector, so the
// expected wire bytes come from the specification and not from this code.
func TestDerivationForAddressInfoBIP174Vector(t *testing.T) {
	t.Parallel()

	// Arrange: BIP 174 derives its test keys from this master key. Its
	// updater vector records the key at m/0'/0'/0' with the value below:
	// the master fingerprint followed by three little-endian path elements.
	const (
		vectorMasterKey = "tprv8ZgxMBicQKsPd9TeAdPADNnSyH9SSUUbTVeFszDE2" +
			"3Ki6TBB5nCefAdHkK8Fm3qMQR6sHwA56zqRmKmxnHk37JkiFzvncDqoKmPW" +
			"ubu7hDF"
		vectorRecord = "d90c6a4f000000800000008000000080"
	)

	masterKey, err := hdkeychain.NewKeyFromString(vectorMasterKey)
	require.NoError(t, err)
	masterPub, err := masterKey.ECPubKey()
	require.NoError(t, err)

	// The wallet stores this root's fingerprint as its own integer.
	fp := MasterFingerprint(db.MasterKeyFingerprint(masterPub))
	info := AddressInfo{
		PubKey: masterPub,
		Derivation: &AddressDerivation{
			KeyScope:             waddrmgr.KeyScopeBIP0084,
			MasterKeyFingerprint: &fp,
		},
	}

	// Act: Build the PSBT record and serialize its fingerprint with the
	// vector's path, as the codec does for input and output records.
	derivation, err := derivationForAddressInfo(info)
	require.NoError(t, err)

	record := psbt.SerializeBIP32Derivation(
		derivation.MasterKeyFingerprint, []uint32{
			hdkeychain.HardenedKeyStart,
			hdkeychain.HardenedKeyStart,
			hdkeychain.HardenedKeyStart,
		},
	)

	// Assert: The serialized record equals the vector's bytes.
	require.Equal(t, vectorRecord, hex.EncodeToString(record))
}

// TestDerivationForAddressInfoMaxImportedAccount verifies
// derivationForAddressInfo encodes full 31-bit imported account indices.
func TestDerivationForAddressInfoMaxImportedAccount(t *testing.T) {
	t.Parallel()

	// Arrange: Build an AddressInfo with BIP84 scope and 31-bit max account.
	childPub, err := storeDerivationAccountPubKey(t).ECPubKey()
	require.NoError(t, err)

	fp := MasterFingerprint(0x01020304)
	info := AddressInfo{
		PubKey: childPub,
		Derivation: &AddressDerivation{
			KeyScope:             waddrmgr.KeyScopeBIP0084,
			Account:              math.MaxInt32,
			MasterKeyFingerprint: &fp,
		},
	}

	// Act: Encode the BIP32 origin via derivationForAddressInfo.
	derivation, err := derivationForAddressInfo(info)

	// Assert: The scope components and 31-bit account index retain their
	// hardened offsets cleanly. The PSBT record holds the codec's
	// little-endian reading of the fingerprint bytes 01020304.
	require.NoError(t, err)
	require.Equal(t, uint32(0x04030201), derivation.MasterKeyFingerprint)
	require.Equal(t, []uint32{
		84 + hdkeychain.HardenedKeyStart,
		hdkeychain.HardenedKeyStart,
		0xffffffff,
		0,
		0,
	}, derivation.Bip32Path)
}
