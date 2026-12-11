// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package kvdb

import (
	"context"
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestForEachWatchAddressCancellation verifies that cancellation interrupts
// the scan between address rows in an already-open Bolt view.
func TestForEachWatchAddressCancellation(t *testing.T) {
	t.Parallel()

	// Arrange: Derive two eligible addresses in the same default scope so
	// the iterator has another row to visit after the request is canceled.
	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	scope, err := mgr.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
	require.NoError(t, err)

	err = walletdb.Update(store.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		_, err := scope.NextExternalAddresses(
			ns, waddrmgr.DefaultAccountNum, 2,
		)

		return err
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	visits := 0

	// Act: Cancel in the first address callback while the view is open.
	err = walletdb.View(store.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return mgr.ForEachWatchAddress(
			ctx, ns, func(_ address.Address) error {
				visits++

				cancel()

				return nil
			},
		)
	})

	// Assert: The next callback is skipped and the error preserves the
	// cancellation cause across the storage iterator's error wrapping.
	require.Equal(t, 1, visits)
	require.ErrorIs(t, err, context.Canceled)
}

// TestForEachWatchAddressCallbackDecrypt verifies that a watch callback can
// read public metadata from the same manager during the Bolt view.
func TestForEachWatchAddressCallbackDecrypt(t *testing.T) {
	t.Parallel()

	// Arrange: Persist one eligible child and encrypt public metadata
	// with the manager the callback will re-enter.
	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	scope, err := mgr.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
	require.NoError(t, err)

	err = walletdb.Update(store.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		_, err := scope.NextExternalAddresses(
			ns, waddrmgr.DefaultAccountNum, 1,
		)

		return err
	})
	require.NoError(t, err)

	want := []byte("public metadata")
	ciphertext, err := mgr.Encrypt(waddrmgr.CKTPublic, want)
	require.NoError(t, err)

	var plaintext []byte

	// Act: Read the address snapshot and decrypt inside the callback.
	err = walletdb.View(store.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return mgr.ForEachWatchAddress(
			t.Context(), ns, func(_ address.Address) error {
				decoded, err := mgr.Decrypt(
					waddrmgr.CKTPublic, ciphertext,
				)
				plaintext = decoded

				return err
			},
		)
	})

	// Assert: The callback completes re-entry and returns the metadata.
	require.NoError(t, err)
	require.Equal(t, want, plaintext)
}

// TestLoadWatchSetCustomScopeImport verifies that a persisted custom scope
// contributes its raw imports and change addresses.
func TestLoadWatchSetCustomScopeImport(t *testing.T) {
	t.Parallel()

	// Arrange: Persist one raw key and two derived children in a custom
	// scope. The external child belongs to that scope but is ineligible.
	baseStore, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)
	store := NewStore(baseStore.db, newTxStore(t, baseStore.db), mgr)

	key, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	wif, err := btcutil.NewWIF(key, mgr.ChainParams(), true)
	require.NoError(t, err)

	var expected [][]byte

	err = walletdb.Update(baseStore.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		schema := waddrmgr.ScopeAddrMap[waddrmgr.KeyScopeBIP0084]

		scope, err := mgr.NewScopedKeyManager(
			ns, waddrmgr.KeyScope{Purpose: 1017}, schema,
		)
		if err != nil {
			return err
		}

		// Use the same scope for both derivation branches so the watch
		// selection must distinguish change from external children.
		_, err = scope.NextExternalAddresses(
			ns, waddrmgr.DefaultAccountNum, 1,
		)
		if err != nil {
			return err
		}

		change, err := scope.NextInternalAddresses(
			ns, waddrmgr.DefaultAccountNum, 1,
		)
		if err != nil {
			return err
		}

		// A raw import in this scope is eligible despite having no
		// derivation branch.
		stamp := mgr.SyncedTo()

		imported, err := scope.ImportPrivateKey(ns, wif, &stamp)
		if err != nil {
			return err
		}

		for _, addr := range []waddrmgr.ManagedAddress{imported, change[0]} {
			script, err := txscript.PayToAddrScript(addr.Address())
			if err != nil {
				return err
			}

			expected = append(expected, script)
		}

		return nil
	})
	require.NoError(t, err)

	// Act: Read the watch set after the scope and all addresses commit.
	watches, err := store.LoadWatchSet(t.Context(), 0)

	// Assert: Both eligible scripts survive and the external one is absent.
	require.NoError(t, err)
	require.ElementsMatch(t, expected, watches.AddressScripts)
}

// TestAddressStoreNewDerivedAddress verifies that kvdb.Store creates derived
// addresses through the legacy address manager.
func TestAddressStoreNewDerivedAddress(t *testing.T) {
	t.Parallel()

	// Arrange a real root-derived account in a signing wallet so its child
	// provides the local-custody control for imported XPub addresses.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)
	props := createLegacyAccount(
		t, dbConn, addrStore, waddrmgr.KeyScopeBIP0084, "addr",
	)

	// Act by allocating through the normal named Store account selector.
	info, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			WalletID:    0,
			AccountName: "addr",
			Scope:       db.KeyScope(waddrmgr.KeyScopeBIP0084),
		},
	)

	// Assert the child retains local signing custody and its real account
	// identity, including through point and account-scoped ownership reads.
	require.NoError(t, err)
	require.Zero(t, info.ID)
	require.False(t, info.IsImported)
	require.False(t, info.IsWatchOnly)
	require.Equal(t, db.WitnessPubKey, info.AddrType)
	require.Equal(t, "addr", info.AccountName)
	require.Nil(t, info.AccountID)
	require.NotNil(t, info.AccountNumber)
	require.Equal(t, props.AccountNumber, *info.AccountNumber)
	require.NotEmpty(t, info.ScriptPubKey)
	require.NotEmpty(t, info.PubKey)

	got, err := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			WalletID:     0,
			ScriptPubKey: info.ScriptPubKey,
		},
	)
	require.NoError(t, err)
	require.Equal(t, info, got)

	pageReq, err := page.NewRequest[uint32](10)
	require.NoError(t, err)

	accountName := "addr"
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0084)
	result, err := store.ListAddresses(
		t.Context(), db.ListAddressesQuery{
			WalletID:    0,
			AccountName: &accountName,
			Scope:       &scope,
			Page:        pageReq,
		},
	)
	require.NoError(t, err)
	require.Len(t, result.Items, 1)
	// Pagination alone retains the synthetic ordinal; all point metadata
	// stays identical when that page-local cursor is removed.
	require.Equal(t, uint32(1), result.Items[0].ID)
	result.Items[0].ID = 0
	require.Equal(t, *info, result.Items[0])
}

// TestAddressStoreNewDerivedAddressesSuccess verifies that kvdb.Store allocates
// multi-address batches atomically on both external and internal branches,
// persists ordered child metadata, and advances the cursor for follow-up calls.
func TestAddressStoreNewDerivedAddressesSuccess(t *testing.T) {
	t.Parallel()

	// Define identical multi-address checks for external and internal
	// branches without conditional test logic.
	tests := []struct {
		name       string
		change     bool
		wantBranch uint32
	}{
		{
			name:       "external batch",
			change:     false,
			wantBranch: 0,
		},
		{
			name:       "internal batch",
			change:     true,
			wantBranch: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Create an isolated BoltDB store with a
			// spendable BIP84 account and target the selected branch.
			dbConn, cleanup := newTestDB(t)
			t.Cleanup(cleanup)

			addrStore := newSpendableAddrMgr(t, dbConn)
			store := NewStore(dbConn, nil, addrStore)
			props := createLegacyAccount(
				t, dbConn, addrStore, waddrmgr.KeyScopeBIP0084,
				"batch",
			)

			scope := db.KeyScope(waddrmgr.KeyScopeBIP0084)
			params := db.NewDerivedAddressParams{
				WalletID:    0,
				AccountName: "batch",
				Scope:       scope,
				Change:      tc.change,
			}

			// Act: Allocate a batch of three fresh children in a
			// single store transaction.
			batch, err := store.NewDerivedAddresses(
				t.Context(), params, 3,
			)

			// Assert: Every returned item matches the expected
			// ordered branch/index metadata and resolves via GetAddress.
			require.NoError(t, err)
			require.Len(t, batch, 3)

			for i := range batch {
				got := &batch[i]
				require.Zero(t, got.ID)
				require.False(t, got.IsImported)
				require.False(t, got.IsWatchOnly)
				require.True(t, got.HasDerivationPath)
				require.Equal(t, db.WitnessPubKey, got.AddrType)
				require.Equal(t, "batch", got.AccountName)
				require.Nil(t, got.AccountID)
				require.NotNil(t, got.AccountNumber)
				require.Equal(
					t, props.AccountNumber,
					*got.AccountNumber,
				)
				require.Equal(t, tc.wantBranch, got.Branch)
				require.Equal(t, uint32(i), got.Index)
				require.NotEmpty(t, got.ScriptPubKey)
				require.NotEmpty(t, got.PubKey)

				read, err := store.GetAddress(
					t.Context(), db.GetAddressQuery{
						WalletID:     0,
						ScriptPubKey: got.ScriptPubKey,
					},
				)
				require.NoError(t, err)
				require.Equal(t, got, read)
			}

			// Act: Allocate a second batch of two children to confirm
			// the branch cursor persisted past the initial batch.
			followUp, err := store.NewDerivedAddresses(
				t.Context(), params, 2,
			)

			// Assert: Follow-up addresses continue sequentially from
			// index 3 and ListAddresses exposes all five in order.
			require.NoError(t, err)
			require.Len(t, followUp, 2)
			require.Equal(t, tc.wantBranch, followUp[0].Branch)
			require.Equal(t, uint32(3), followUp[0].Index)
			require.Equal(t, tc.wantBranch, followUp[1].Branch)
			require.Equal(t, uint32(4), followUp[1].Index)

			pageReq, err := page.NewRequest[uint32](10)
			require.NoError(t, err)

			accountName := "batch"
			listed, err := store.ListAddresses(
				t.Context(), db.ListAddressesQuery{
					WalletID:    0,
					AccountName: &accountName,
					Scope:       &scope,
					Page:        pageReq,
				},
			)
			require.NoError(t, err)
			require.Len(t, listed.Items, 5)

			wantAll := make(
				[]db.AddressInfo, 0, len(batch)+len(followUp),
			)
			wantAll = append(wantAll, batch...)
			wantAll = append(wantAll, followUp...)

			for i := range listed.Items {
				listed.Items[i].ID = 0
				require.Equal(t, wantAll[i], listed.Items[i])
			}
		})
	}
}

// TestNextAddressesExhaustionError verifies that nextAddresses translates
// legacy waddrmgr index exhaustion into db.ErrMaxAddressIndexReached while
// keeping the original waddrmgr error wrapped.
func TestNextAddressesExhaustionError(t *testing.T) {
	t.Parallel()

	// Arrange: Configure the scoped account store mock to fail derivation
	// with legacy child-index exhaustion.
	acctStore := &bwmock.AccountStore{}
	acctStore.On("NextExternalAddresses",
		mock.Anything, uint32(0), uint32(2),
	).Return(
		([]waddrmgr.ManagedAddress)(nil),
		waddrmgr.ManagerError{
			ErrorCode: waddrmgr.ErrTooManyAddresses,
		},
	).Once()

	// Act: Request a two-address batch to exercise nextAddresses error
	// translation.
	addrs, err := nextAddresses(nil, acctStore, 0, false, 2)

	// Assert: Both the shared store exhaustion sentinel and the underlying
	// waddrmgr error remain inspectable.
	require.ErrorIs(t, err, db.ErrMaxAddressIndexReached)

	var managerErr waddrmgr.ManagerError
	require.ErrorAs(t, err, &managerErr)
	require.Equal(t, waddrmgr.ErrTooManyAddresses, managerErr.ErrorCode)
	require.Nil(t, addrs)
	acctStore.AssertExpectations(t)
}

// TestAddressStoreNewDerivedAddressByNumber verifies that resolved numeric
// selectors allocate on both branches without needing a mutable account name.
func TestAddressStoreNewDerivedAddressByNumber(t *testing.T) {
	t.Parallel()

	for _, internal := range []bool{false, true} {
		t.Run(fmt.Sprintf("internal %v", internal), func(t *testing.T) {
			t.Parallel()

			// Arrange: Create a real legacy account, then address it only by
			// number so the test cannot succeed through a name lookup.
			dbConn, cleanup := newTestDB(t)
			t.Cleanup(cleanup)
			addrStore := newSpendableAddrMgr(t, dbConn)
			store := NewStore(dbConn, nil, addrStore)
			scope := waddrmgr.KeyScopeBIP0084
			props := createLegacyAccount(t, dbConn, addrStore, scope, "keys")
			params := db.NewDerivedAddressParams{
				Scope:         db.KeyScope(scope),
				AccountNumber: &props.AccountNumber,
				Change:        internal,
			}

			// Act: Allocate a fresh child using the same transaction as
			// ordinary named allocation, then read the persisted row.
			info, err := store.NewDerivedAddress(t.Context(), params)
			require.NoError(t, err)
			got, err := store.GetAddress(t.Context(), db.GetAddressQuery{
				ScriptPubKey: info.ScriptPubKey,
			})

			// Assert: Ownership and branch survive persistence; the missing
			// numeric account below must not silently select the default.
			require.NoError(t, err)
			require.Equal(t, info, got)
			require.Equal(t, props.AccountNumber, *got.AccountNumber)
			require.Equal(t, db.KeyScope(scope), got.KeyScope)
			require.Equal(t, internal, got.Branch == 1)
			require.Zero(t, got.Index)

			// Act: Retry with a number that has no legacy account row.
			missing := props.AccountNumber + 1
			params.AccountNumber = &missing
			info, err = store.NewDerivedAddress(t.Context(), params)

			// Assert: Missing numeric accounts expose the same Store sentinel
			// as named misses, without returning an unrelated key.
			require.ErrorIs(t, err, db.ErrAccountNotFound)
			require.Nil(t, info)
		})
	}
}

// TestAddressStoreImportedXpubChildHasNoAccountNumber verifies that kvdb
// matches SQL's imported-xpub contract: the address is imported key material,
// but its account number is not exposed as a wallet-derived BIP44 account
// number, and allocation and ownership reads retain external custody.
func TestAddressStoreImportedXpubChildHasNoAccountNumber(t *testing.T) {
	t.Parallel()

	// Arrange: Import an independent XPub into a signing wallet. Its children
	// must remain external even though the wallet root has signing material.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)
	accountName := "imported-xpub-address"
	accountNumber := createImportedXpubAccount(
		t, store, waddrmgr.KeyScopeBIP0084, accountName, 0xA5,
	)

	params := db.NewDerivedAddressParams{
		WalletID:      0,
		AccountName:   accountName,
		Scope:         db.KeyScope(waddrmgr.KeyScopeBIP0084),
		AccountNumber: &accountNumber,
	}

	// Act: Try the internal kvdb number as a wallet-derived account selector.
	info, err := store.NewDerivedAddress(t.Context(), params)

	// Assert: Refusal returns no child; ordinary allocation below must still
	// receive index zero, proving the legacy manager consumed nothing.
	require.ErrorIs(t, err, db.ErrAccountNotFound)
	require.Nil(t, info)

	// Act: Select the imported account by name to derive its first child.
	params.AccountNumber = nil
	info, err = store.NewDerivedAddress(t.Context(), params)

	// Assert: The child retains external custody and has no public wallet-root
	// account number, even while the wallet root can sign.
	require.NoError(t, err)
	require.Zero(t, info.Index)
	require.True(t, info.IsImported)
	require.True(t, info.IsWatchOnly)
	require.Nil(t, info.AccountNumber)
	require.Equal(t, accountName, info.AccountName)

	// Act: Resolve the persisted child by its script instead of the legacy
	// account number to exercise the public ownership read.
	got, err := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			WalletID:     0,
			ScriptPubKey: info.ScriptPubKey,
		},
	)

	// Assert: Re-reading retains imported ownership and external custody;
	// the signing root must not make this child locally signable.
	require.NoError(t, err)
	require.True(t, got.IsImported)
	require.True(t, got.IsWatchOnly)
	require.Nil(t, got.AccountNumber)
	require.Equal(t, accountName, got.AccountName)

	// Arrange an account-scoped page so the list observes only this imported
	// account's allocated child, using the existing ownership selector.
	pageReq, err := page.NewRequest[uint32](10)
	require.NoError(t, err)

	// Act: Read the same persisted child through the paged ownership API.
	listed, err := store.ListAddresses(
		t.Context(), db.ListAddressesQuery{
			WalletID:    0,
			AccountName: &accountName,
			Scope:       &params.Scope,
			Page:        pageReq,
		},
	)

	// Assert: Listing the tracked child reports the same external custody
	// as allocation and the point read, without a separate wallet.
	require.NoError(t, err)
	require.Len(t, listed.Items, 1)
	require.True(t, listed.Items[0].IsWatchOnly)
}

// TestAddressStoreImportedOriginAndFingerprint verifies that KVDB account and
// child address reads recover depth-3 hardened BIP44 account numbers alongside
// nil omitted fingerprints and explicit zero fingerprints without changing slot
// storage.
func TestAddressStoreImportedOriginAndFingerprint(t *testing.T) {
	t.Parallel()

	// Arrange: Import an omitted-fingerprint depth-3 account-0 XPub alongside
	// derived account 0 and an explicit-zero-fingerprint depth-3 account-1
	// XPub, then allocate one child address under each account.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)
	omittedName := "imported-fp-omitted"
	explicitName := "imported-fp-explicit-zero"

	var zero, one uint32 = 0, 1

	omittedCreated, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			Name:      omittedName,
			Scope:     db.KeyScopeBIP0084,
			PublicKey: deriveExternalDepth3PubKey(t, 0xDD, zero),
		},
	)
	require.NoError(t, err)

	omittedChild, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			AccountName: omittedName,
			Scope:       db.KeyScopeBIP0084,
		},
	)
	require.NoError(t, err)

	explicitCreated, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			Name:              explicitName,
			Scope:             db.KeyScopeBIP0084,
			PublicKey:         deriveExternalDepth3PubKey(t, 0xDD, one),
			MasterFingerprint: &zero,
		},
	)
	require.NoError(t, err)

	explicitChild, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			AccountName: explicitName,
			Scope:       db.KeyScopeBIP0084,
		},
	)
	require.NoError(t, err)

	// Act: Read both persisted imported accounts and their child addresses.
	omittedAcct, omittedAcctErr := store.GetAccount(
		t.Context(), db.GetAccountQuery{
			Scope:       db.KeyScopeBIP0084,
			Name:        &omittedName,
			SkipBalance: true,
		},
	)
	readOmittedChild, omittedChildErr := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			ScriptPubKey: omittedChild.ScriptPubKey,
		},
	)
	explicitAcct, explicitAcctErr := store.GetAccount(
		t.Context(), db.GetAccountQuery{
			Scope:       db.KeyScopeBIP0084,
			Name:        &explicitName,
			SkipBalance: true,
		},
	)
	readExplicitChild, explicitChildErr := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			ScriptPubKey: explicitChild.ScriptPubKey,
		},
	)

	// Assert: Both accounts and child paths recover their depth-3 account
	// indices while keeping omitted fingerprints nil and explicit zero as &0.
	require.NoError(t, omittedAcctErr)
	require.NoError(t, omittedChildErr)
	require.NoError(t, explicitAcctErr)
	require.NoError(t, explicitChildErr)
	require.Equal(t, &zero, omittedCreated.AccountNumber)
	require.Equal(t, &zero, omittedAcct.AccountNumber)
	require.Equal(t, &zero, omittedChild.AccountNumber)
	require.Equal(t, &zero, readOmittedChild.AccountNumber)
	require.Equal(t, &one, explicitCreated.AccountNumber)
	require.Equal(t, &one, explicitAcct.AccountNumber)
	require.Equal(t, &one, explicitChild.AccountNumber)
	require.Equal(t, &one, readExplicitChild.AccountNumber)
	require.Nil(t, omittedAcct.MasterKeyFingerprint)
	require.Nil(t, omittedChild.MasterKeyFingerprint)
	require.Nil(t, readOmittedChild.MasterKeyFingerprint)
	require.Equal(t, &zero, explicitAcct.MasterKeyFingerprint)
	require.Equal(t, &zero, explicitChild.MasterKeyFingerprint)
	require.Equal(t, &zero, readExplicitChild.MasterKeyFingerprint)
}

// TestAddressStoreNewDerivedAddressWatchOnlyWallet verifies that derived
// address metadata inherits wallet-level watch-only mode.
func TestAddressStoreNewDerivedAddressWatchOnlyWallet(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)
	createLegacyAccount(
		t, dbConn, addrStore, waddrmgr.KeyScopeBIP0084, "watch",
	)
	convertAddrStoreToWatchOnly(t, dbConn, addrStore)

	info, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			WalletID:    0,
			AccountName: "watch",
			Scope:       db.KeyScope(waddrmgr.KeyScopeBIP0084),
		},
	)
	require.NoError(t, err)
	require.True(t, info.IsWatchOnly)

	got, err := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			WalletID:     0,
			ScriptPubKey: info.ScriptPubKey,
		},
	)
	require.NoError(t, err)
	require.True(t, got.IsWatchOnly)

	pageReq, err := page.NewRequest[uint32](10)
	require.NoError(t, err)

	accountName := "watch"
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0084)
	result, err := store.ListAddresses(
		t.Context(), db.ListAddressesQuery{
			WalletID:    0,
			AccountName: &accountName,
			Scope:       &scope,
			Page:        pageReq,
		},
	)
	require.NoError(t, err)
	require.Len(t, result.Items, 1)
	require.True(t, result.Items[0].IsWatchOnly)
}

// TestAddressStoreListAddressesPagination verifies that kvdb pagination uses
// collision-free synthetic IDs and does not skip or repeat addresses.
func TestAddressStoreListAddressesPagination(t *testing.T) {
	t.Parallel()

	// Arrange: Five derived addresses fill two pages and a partial page
	// when listing the account with a two-item limit.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)
	createLegacyAccount(
		t, dbConn, addrStore, waddrmgr.KeyScopeBIP0084, "page",
	)

	for range 5 {
		_, err := store.NewDerivedAddress(
			t.Context(), db.NewDerivedAddressParams{
				WalletID:    0,
				AccountName: "page",
				Scope:       db.KeyScope(waddrmgr.KeyScopeBIP0084),
			},
		)
		require.NoError(t, err)
	}

	pageReq, err := page.NewRequest[uint32](2)
	require.NoError(t, err)

	accountName := "page"
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0084)
	query := db.ListAddressesQuery{
		WalletID:    0,
		AccountName: &accountName,
		Scope:       &scope,
		Page:        pageReq,
	}

	// Act: Follow the next cursors from the first page to exhaustion.
	var addresses []db.AddressInfo
	for {
		result, err := store.ListAddresses(t.Context(), query)
		require.NoError(t, err)

		addresses = append(addresses, result.Items...)
		if result.Next == nil {
			break
		}

		query.Page.After = result.Next
	}

	// Assert: Direct paging returns every address with its ordered ID.
	require.Len(t, addresses, 5)

	for i := range addresses {
		require.Equal(t, uint32(i+1), addresses[i].ID)
	}

	// Act: Resume the iterator after the first page, with three addresses
	// remaining across the next two pages.
	query = db.NextListAddressesQuery(query, addresses[1].ID)

	remaining := make([]db.AddressInfo, 0, len(addresses)-2)
	for addr, err := range store.IterAddresses(t.Context(), query) {
		require.NoError(t, err)

		remaining = append(remaining, addr)
	}

	// Assert: The iterator starts after the cursor and yields the same
	// ordered suffix as direct paging.
	require.Equal(t, addresses[2:], remaining)
}

// TestAddressStoreImportedPublicKeyIsWatchOnly verifies that imported public
// keys are marked watch-only instead of relying only on imported origin.
func TestAddressStoreImportedPublicKeyIsWatchOnly(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	pubKeyBytes := pubKey.SerializeCompressed()
	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKeyBytes), addrStore.ChainParams(),
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	info, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:     0,
			AddressType:  db.WitnessPubKey,
			ScriptPubKey: pkScript,
			PubKey:       pubKeyBytes,
		},
	)
	require.NoError(t, err)
	require.True(t, info.IsImported)
	require.Equal(t, db.WitnessPubKey, info.AddrType)
	require.Equal(t, pkScript, info.ScriptPubKey)
	require.Equal(t, pubKeyBytes, info.PubKey)
	require.True(t, info.IsWatchOnly)

	got, err := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			WalletID:     0,
			ScriptPubKey: pkScript,
		},
	)
	require.NoError(t, err)
	require.True(t, got.IsWatchOnly)
}

// TestGetAddressBareMultisigReturnsNotFound verifies that GetAddress rejects
// scripts that cannot be uniquely identified by their extracted address.
func TestGetAddressBareMultisigReturnsNotFound(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)

	privKey1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	privKey2, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKeyBytes := privKey1.PubKey().SerializeCompressed()
	addr, err := address.NewAddressPubKeyHash(
		address.Hash160(pubKeyBytes), addrStore.ChainParams(),
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	pubKeyAddr, err := address.NewAddressPubKey(
		pubKeyBytes, addrStore.ChainParams(),
	)
	require.NoError(t, err)

	_, err = store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:     0,
			AddressType:  db.PubKeyHash,
			ScriptPubKey: pkScript,
			PubKey:       pubKeyBytes,
		},
	)
	require.NoError(t, err)

	otherPubKeyAddr, err := address.NewAddressPubKey(
		privKey2.PubKey().SerializeCompressed(), addrStore.ChainParams(),
	)
	require.NoError(t, err)

	multisigScript, err := txscript.MultiSigScript(
		[]*address.AddressPubKey{pubKeyAddr, otherPubKeyAddr}, 1,
	)
	require.NoError(t, err)

	_, err = store.GetAddress(t.Context(), db.GetAddressQuery{
		WalletID:     0,
		ScriptPubKey: multisigScript,
	})
	require.ErrorIs(t, err, db.ErrAddressNotFound)
}

// TestGetAddressUnknownStandardAddressReturnsNotFound verifies that a valid
// standard script for an unowned address reaches the legacy manager lookup and
// returns only the Store-owned address-miss sentinel.
func TestGetAddressUnknownStandardAddressReturnsNotFound(t *testing.T) {
	t.Parallel()

	// Arrange: build a real legacy-backed Store, then encode a standard
	// witness address from a fresh key that was never imported into it. This
	// keeps script extraction successful so the lookup reaches waddrmgr.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)

	foreignKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	foreignAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(foreignKey.PubKey().SerializeCompressed()),
		addrStore.ChainParams(),
	)
	require.NoError(t, err)

	foreignScript, err := txscript.PayToAddrScript(foreignAddr)
	require.NoError(t, err)

	// Act: resolve the valid but unowned script through the modern kvdb Store
	// boundary, which must normalize the legacy manager miss.
	_, err = store.GetAddress(t.Context(), db.GetAddressQuery{
		WalletID:     0,
		ScriptPubKey: foreignScript,
	})

	// Assert: callers can classify the Store sentinel without inheriting the
	// backend-specific waddrmgr.ManagerError in the error chain.
	require.ErrorIs(t, err, db.ErrAddressNotFound)

	var managerErr waddrmgr.ManagerError
	require.NotErrorAs(t, err, &managerErr)
}

// TestAddressStoreResolveOwnedAddresses verifies that the batched resolver
// returns only the wallet-owned subset of a mixed script set in a single
// transaction, omits scripts that are not owned, and treats an empty input as
// an empty result without error.
func TestAddressStoreResolveOwnedAddresses(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	// Arrange: Forward only the declared address-store interface so the
	// real imports also guard constructor compatibility for wrapped stores.
	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, struct {
		waddrmgr.AddrStore
	}{
		AddrStore: addrStore,
	})

	// importP2WKH imports a fresh P2WKH address and returns its script.
	importP2WKH := func(t *testing.T) []byte {
		t.Helper()

		privKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		addr, err := address.NewAddressWitnessPubKeyHash(
			address.Hash160(privKey.PubKey().SerializeCompressed()),
			addrStore.ChainParams(),
		)
		require.NoError(t, err)

		script, err := txscript.PayToAddrScript(addr)
		require.NoError(t, err)

		_, err = store.NewImportedAddress(
			t.Context(), db.NewImportedAddressParams{
				WalletID:     0,
				AddressType:  db.WitnessPubKey,
				ScriptPubKey: script,
				PubKey: privKey.PubKey().
					SerializeCompressed(),
			},
		)
		require.NoError(t, err)

		return script
	}

	owned1 := importP2WKH(t)
	owned2 := importP2WKH(t)

	// A valid P2WKH script for a key the wallet never imported.
	foreignKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	foreignAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(foreignKey.PubKey().SerializeCompressed()),
		addrStore.ChainParams(),
	)
	require.NoError(t, err)
	foreignScript, err := txscript.PayToAddrScript(foreignAddr)
	require.NoError(t, err)

	t.Run("mixed owned and foreign", func(t *testing.T) {
		t.Parallel()

		// Act: Resolve the mixed scripts through the declared store interface.
		owned, err := store.ResolveOwnedAddresses(
			t.Context(), db.ResolveOwnedAddressesQuery{
				WalletID: 0,
				ScriptPubKeys: [][]byte{
					owned1, foreignScript, owned2,
				},
			},
		)

		// Assert: Only both imported scripts are owned; the foreign key
		// stays absent instead of producing a capability error.
		require.NoError(t, err)

		require.Len(t, owned, 2)
		require.Contains(t, owned, string(owned1))
		require.Contains(t, owned, string(owned2))
		require.NotContains(t, owned, string(foreignScript))
	})

	t.Run("duplicate scripts resolve once", func(t *testing.T) {
		t.Parallel()

		// Act: Resolve repeated scripts through the same public resolver.
		owned, err := store.ResolveOwnedAddresses(
			t.Context(), db.ResolveOwnedAddressesQuery{
				WalletID:      0,
				ScriptPubKeys: [][]byte{owned1, owned1},
			},
		)

		// Assert: Repeated input has one owned result, preserving subset
		// deduplication through an ordinary interface forwarder.
		require.NoError(t, err)
		require.Len(t, owned, 1)
		require.Contains(t, owned, string(owned1))
	})

	t.Run("empty input", func(t *testing.T) {
		t.Parallel()

		// Act: Resolve no scripts through the same declared store interface.
		owned, err := store.ResolveOwnedAddresses(
			t.Context(), db.ResolveOwnedAddressesQuery{WalletID: 0},
		)

		// Assert: The public empty-query result remains a usable empty
		// map rather than a nil result or an unsupported-operation error.
		require.NoError(t, err)
		require.NotNil(t, owned)
		require.Empty(t, owned)
	})
}

// TestAddressStoreResolveOwnedAddressesUnlock protects cold ownership reads
// while the native manager derives and clears private keys during unlock.
func TestAddressStoreResolveOwnedAddressesUnlock(t *testing.T) {
	t.Parallel()

	// Arrange: Persist default children, then reopen locked so ownership
	// must populate cold scoped caches while the vault changes lock state.
	store, old, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	params := old.ChainParams()

	var scripts [][]byte

	err := walletdb.Update(store.db, func(tx walletdb.ReadWriteTx) error {
		scoped, err := old.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
		if err != nil {
			return err
		}

		addrs, err := scoped.NextExternalAddresses(
			tx.ReadWriteBucket(waddrmgr.NamespaceKey), 0, 64,
		)
		if err != nil {
			return err
		}

		for _, managed := range addrs {
			script, err := txscript.PayToAddrScript(managed.Address())
			if err != nil {
				return err
			}

			scripts = append(scripts, script)
		}

		return nil
	})
	require.NoError(t, err)
	old.Close()

	var mgr *waddrmgr.Manager

	err = walletdb.View(store.db, func(tx walletdb.ReadTx) error {
		var err error

		mgr, err = waddrmgr.Open(
			tx.ReadBucket(waddrmgr.NamespaceKey), []byte("pub"), params,
		)

		return err
	})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	store = NewStore(store.db, nil, mgr)

	// Act: Start both public operations together. Each bounded goroutine
	// returns one result so the owner joins both before assertions/cleanup.
	start := make(chan struct{})
	errs := make(chan error, 2)

	var owned map[string]*db.AddressInfo

	go func() {
		<-start

		var err error

		owned, err = store.ResolveOwnedAddresses(
			t.Context(), db.ResolveOwnedAddressesQuery{
				ScriptPubKeys: scripts,
			},
		)
		errs <- err
	}()
	go func() {
		<-start

		for range 16 {
			err := walletdb.View(store.db, func(tx walletdb.ReadTx) error {
				return mgr.Unlock(
					tx.ReadBucket(waddrmgr.NamespaceKey), []byte("priv"),
				)
			})
			if err != nil {
				errs <- err
				return
			}

			err = mgr.Lock()
			if err != nil {
				errs <- err
				return
			}
		}

		errs <- nil
	}()

	close(start)

	first, second := <-errs, <-errs

	// Assert: Every persisted script remains owned across vault changes;
	// the race detector also verifies synchronized native derivation state.
	require.NoError(t, first)
	require.NoError(t, second)
	require.Len(t, owned, len(scripts))
}

// TestAddressStoreResolveScriptAliases prefers exact owners for shared key
// hashes and keeps the legacy lookup when only an alias matches.
func TestAddressStoreResolveScriptAliases(t *testing.T) {
	t.Parallel()

	// Arrange: Give one custom child a second owner in a legacy scope.
	// Keep the other child's hash unshared to exercise alias fallback.
	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	custom := db.KeyScope{
		Purpose: 1017,
		Coin:    1,
	}
	schema := db.ScopeAddrMap[db.KeyScopeBIP0084]
	number := uint32(0)

	const name = "overlapping-keys"

	_, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			Scope:         custom,
			Name:          name,
			AddrSchema:    &schema,
			AccountNumber: &number,
		}, kvdbDeriveFnFixture(t, mgr),
	)
	require.NoError(t, err)

	params := db.NewDerivedAddressParams{
		Scope:       custom,
		AccountName: name,
	}
	aliasOwner, err := store.NewDerivedAddress(t.Context(), params)
	require.NoError(t, err)
	overlap, err := store.NewDerivedAddress(t.Context(), params)
	require.NoError(t, err)
	legacyKey, err := address.NewAddressPubKeyHash(
		address.Hash160(overlap.PubKey), mgr.ChainParams(),
	)
	require.NoError(t, err)
	legacyScript, err := txscript.PayToAddrScript(legacyKey)
	require.NoError(t, err)
	_, err = store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			AddressType:  db.PubKeyHash,
			ScriptPubKey: legacyScript,
			PubKey:       overlap.PubKey,
		},
	)
	require.NoError(t, err)

	// No legacy row exists for the first key, so its legacy alias must keep
	// the native hash-only fallback when there is no exact-script owner.
	alias, err := address.NewAddressPubKeyHash(
		address.Hash160(aliasOwner.PubKey), mgr.ChainParams(),
	)
	require.NoError(t, err)
	aliasScript, err := txscript.PayToAddrScript(alias)
	require.NoError(t, err)

	// Fix scope order at the root reader boundary while the real native
	// iterator still loads and verifies every owner in the Bolt read view.
	resolver := &bwmock.AddrStore{}
	resolver.On("ChainParams").Return(mgr.ChainParams())
	resolver.On("ForEachAddressOwner", mock.Anything, mock.Anything,
		mock.Anything).Run(func(args mock.Arguments) {
		ns, ok := args.Get(0).(walletdb.ReadBucket)
		require.True(t, ok)

		addr, ok := args.Get(1).(address.Address)
		require.True(t, ok)

		visit, ok := args.Get(2).(func(waddrmgr.AccountStore, uint32,
			waddrmgr.ManagedAddress) error)
		require.True(t, ok)

		for _, scope := range []waddrmgr.KeyScope{
			waddrmgr.KeyScope(custom), waddrmgr.KeyScopeBIP0044,
		} {
			err := mgr.ForEachAddressOwner(ns, addr, func(
				owner waddrmgr.AccountStore, account uint32,
				managed waddrmgr.ManagedAddress) error {

				if owner.Scope() != scope {
					return nil
				}

				return visit(owner, account, managed)
			})
			require.NoError(t, err)
		}
	}).Return(nil)
	resolver.On("WatchOnly").Return(false)
	t.Cleanup(func() {
		resolver.AssertExpectations(t)
	})

	store = NewStore(store.db, nil, resolver)

	// Act: Resolve both formats of the shared key and the legacy alias of
	// the first child. The custom scope is visited before the import.
	owned, err := store.ResolveOwnedAddresses(
		t.Context(), db.ResolveOwnedAddressesQuery{
			ScriptPubKeys: [][]byte{
				overlap.ScriptPubKey,
				legacyScript,
				aliasScript,
			},
		},
	)

	// Assert: Each exact script resolves to its own scope. In the absence
	// of an exact match, the first child remains visible through its alias.
	require.NoError(t, err)
	require.Len(t, owned, 3)

	key := owned[string(overlap.ScriptPubKey)]
	require.NotNil(t, key)
	require.True(t, key.HasDerivationPath)
	require.Equal(t, custom, key.KeyScope)
	require.Equal(t, name, key.AccountName)
	require.Equal(t, overlap.ScriptPubKey, key.ScriptPubKey)

	legacy := owned[string(legacyScript)]
	require.NotNil(t, legacy)
	require.True(t, legacy.IsImported)
	require.Equal(t, legacyScript, legacy.ScriptPubKey)

	fallback := owned[string(aliasScript)]
	require.NotNil(t, fallback)
	require.Equal(t, custom, fallback.KeyScope)
	require.Equal(t, aliasOwner.ScriptPubKey, fallback.ScriptPubKey)
}

// TestAddressStoreImportedPrivateKeyIsSpendable verifies that legacy imported
// private keys are not marked watch-only.
func TestAddressStoreImportedPrivateKeyIsSpendable(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)

	unlockAddrStore(t, dbConn, addrStore)

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	wif, err := btcutil.NewWIF(privKey, addrStore.ChainParams(), false)
	require.NoError(t, err)

	manager, err := addrStore.FetchScopedKeyManager(waddrmgr.KeyScopeBIP0084)
	require.NoError(t, err)

	var pkScript []byte

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

		managedAddr, err := manager.ImportPrivateKey(ns, wif, nil)
		if err != nil {
			return err
		}

		pkScript, err = txscript.PayToAddrScript(managedAddr.Address())

		return err
	})
	require.NoError(t, err)

	got, err := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			WalletID:     0,
			ScriptPubKey: pkScript,
		},
	)
	require.NoError(t, err)
	require.False(t, got.IsWatchOnly)
	require.Len(t, got.PubKey, len(privKey.PubKey().SerializeUncompressed()))
}

// TestAddressStoreImportedPublicKeyRejectsMismatch verifies that kvdb rejects
// imported public-key requests when legacy import output does not match the
// requested type or script.
func TestAddressStoreImportedPublicKeyRejectsMismatch(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		addrType   db.AddressType
		scriptFunc func(*testing.T, []byte, *waddrmgr.Manager) []byte
	}{
		{
			name:     "type mismatch",
			addrType: db.PubKeyHash,
			scriptFunc: func(t *testing.T, script []byte,
				_ *waddrmgr.Manager) []byte {

				t.Helper()

				return script
			},
		},
		{
			name:     "script mismatch",
			addrType: db.WitnessPubKey,
			scriptFunc: func(t *testing.T, _ []byte,
				addrStore *waddrmgr.Manager) []byte {

				t.Helper()

				otherPrivKey, err := btcec.NewPrivateKey()
				require.NoError(t, err)

				otherPubKey := otherPrivKey.PubKey().SerializeCompressed()
				otherAddr, err := address.NewAddressWitnessPubKeyHash(
					address.Hash160(otherPubKey),
					addrStore.ChainParams(),
				)
				require.NoError(t, err)

				otherScript, err := txscript.PayToAddrScript(
					otherAddr,
				)
				require.NoError(t, err)

				return otherScript
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dbConn, cleanup := newTestDB(t)
			t.Cleanup(cleanup)

			addrStore := newSpendableAddrMgr(t, dbConn)
			store := NewStore(dbConn, nil, addrStore)

			privKey, err := btcec.NewPrivateKey()
			require.NoError(t, err)

			pubKeyBytes := privKey.PubKey().SerializeCompressed()
			addr, err := address.NewAddressWitnessPubKeyHash(
				address.Hash160(pubKeyBytes), addrStore.ChainParams(),
			)
			require.NoError(t, err)

			actualScript, err := txscript.PayToAddrScript(addr)
			require.NoError(t, err)

			_, err = store.NewImportedAddress(
				t.Context(), db.NewImportedAddressParams{
					WalletID:    0,
					AddressType: tc.addrType,
					ScriptPubKey: tc.scriptFunc(
						t, actualScript, addrStore,
					),
					PubKey: pubKeyBytes,
				},
			)
			require.ErrorIs(t, err, errImportedAddressMismatch)
		})
	}
}

// TestAddressStoreImportTaprootScript verifies that kvdb.Store imports taproot
// script metadata through the legacy address manager while preserving the store
// level script marker.
func TestAddressStoreImportTaprootScript(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, addrStore)

	// Deriving the taproot key needs an unlocked manager; the transport blob
	// travels under the public crypto key, as the wallet seals it.
	unlockAddrStore(t, dbConn, addrStore)

	tapscript, pkScript := testTaprootScript(t, addrStore)
	encodedScript, err := waddrmgr.EncodeTaprootScript(&tapscript)
	require.NoError(t, err)
	encryptedScript, err := addrStore.Encrypt(
		waddrmgr.CKTPublic, encodedScript,
	)
	require.NoError(t, err)

	info, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:        0,
			AddressType:     db.TaprootPubKey,
			ScriptPubKey:    pkScript,
			EncryptedScript: encryptedScript,
		},
	)
	require.NoError(t, err)
	require.True(t, info.IsImported)
	require.Equal(t, db.TaprootPubKey, info.AddrType)
	require.True(t, info.HasScript)
	require.Equal(t, pkScript, info.ScriptPubKey)

	got, err := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			WalletID:     0,
			ScriptPubKey: pkScript,
		},
	)
	require.NoError(t, err)
	require.True(t, got.HasScript)
	require.Equal(t, db.TaprootPubKey, got.AddrType)
}

// TestManagedAddressIsWatchOnlyUnsupportedPubKey verifies that unsupported
// managed public-key address implementations are reported explicitly.
func TestManagedAddressIsWatchOnlyUnsupportedPubKey(t *testing.T) {
	t.Parallel()

	m := &bwmock.UnsupportedManagedPubKeyAddr{}
	m.On("Imported").Return(true).Once()

	isWatchOnly, err := managedAddressIsWatchOnly(false, m)
	require.ErrorContains(t, err, "unsupported managed pubkey address")
	require.False(t, isWatchOnly)
	m.AssertExpectations(t)
}

// unlockAddrStore unlocks the legacy address manager for private-key imports.
func unlockAddrStore(t *testing.T, dbConn walletdb.DB,
	addrStore *waddrmgr.Manager) {

	t.Helper()

	err := walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		return addrStore.Unlock(ns, testPrivPass)
	})
	require.NoError(t, err)
}

// convertAddrStoreToWatchOnly converts the legacy address manager to
// wallet-level watch-only mode for metadata adapter tests.
func convertAddrStoreToWatchOnly(t *testing.T, dbConn walletdb.DB,
	addrStore *waddrmgr.Manager) {

	t.Helper()

	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

		return addrStore.ConvertToWatchingOnly(ns)
	})
	require.NoError(t, err)
}

// testTaprootScript returns a tapscript and its P2TR output script.
func testTaprootScript(t *testing.T,
	addrStore *waddrmgr.Manager) (waddrmgr.Tapscript, []byte) {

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
	tree := txscript.AssembleTaprootScriptTree(leaf)
	rootHash := tree.RootNode.TapHash()
	taprootKey := txscript.ComputeTaprootOutputKey(pubKey, rootHash[:])
	addr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(taprootKey), addrStore.ChainParams(),
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return waddrmgr.Tapscript{
		Type: waddrmgr.TapscriptTypeFullTree,
		ControlBlock: &txscript.ControlBlock{
			InternalKey: pubKey,
		},
		Leaves: []txscript.TapLeaf{leaf},
	}, pkScript
}

// ownerHookAddrStore delegates all waddrmgr.AddrStore calls to the embedded
// real manager except ForEachAddressOwner, which runs the configured hook
// around native read-locked owner enumeration.
type ownerHookAddrStore struct {
	waddrmgr.AddrStore

	// hook intercepts ForEachAddressOwner so tests can deterministically
	// run ConvertToWatchingOnly immediately before or after native
	// read-locked owner enumeration.
	hook func(ns walletdb.ReadBucket, addr address.Address,
		fn func(waddrmgr.AccountStore, uint32,
			waddrmgr.ManagedAddress) error) error
}

// ForEachAddressOwner delegates owner enumeration to the configured hook.
func (s *ownerHookAddrStore) ForEachAddressOwner(ns walletdb.ReadBucket,
	addr address.Address, fn func(waddrmgr.AccountStore, uint32,
		waddrmgr.ManagedAddress) error) error {

	return s.hook(ns, addr, fn)
}

// newPostEnumWatchOnlyAddrStore opens a Bolt write transaction with cleanup
// rollback and returns an ownerHookAddrStore that runs native read-locked
// owner enumeration first and then converts mgr to watch-only before
// ForEachAddressOwner returns. Callers commit the returned transaction after
// the outer Bolt view closes so any post-lock custody re-read observes cleared
// privKeyEncrypted.
func newPostEnumWatchOnlyAddrStore(t *testing.T, dbConn walletdb.DB,
	mgr *waddrmgr.Manager) (waddrmgr.AddrStore, walletdb.ReadWriteTx) {

	t.Helper()

	rwTx, err := dbConn.BeginReadWriteTx()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = rwTx.Rollback()
	})

	resolver := &ownerHookAddrStore{
		AddrStore: mgr,
		hook: func(ns walletdb.ReadBucket, addr address.Address,
			fn func(waddrmgr.AccountStore, uint32,
				waddrmgr.ManagedAddress) error) error {

			err := mgr.ForEachAddressOwner(ns, addr, fn)
			if err != nil {
				return err
			}

			wns := rwTx.ReadWriteBucket(waddrmgr.NamespaceKey)

			return mgr.ConvertToWatchingOnly(wns)
		},
	}

	return resolver, rwTx
}

// TestGetAddressCustodyCapturedUnderReadLock verifies that GetAddress routes
// through ForEachAddressOwner and reuses address custody captured under its
// read lock even when ConvertToWatchingOnly clears privKeyEncrypted
// immediately after enumeration releases the read lock.
func TestGetAddressCustodyCapturedUnderReadLock(t *testing.T) {
	t.Parallel()

	// Arrange: Import a real BIP44 private key and hook
	// ForEachAddressOwner to convert the manager to watch-only right after
	// read-locked owner enumeration finishes.
	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	pkScript := importTestPrivKey(
		t, store.db, mgr, waddrmgr.KeyScopeBIP0044,
	)
	resolver, rwTx := newPostEnumWatchOnlyAddrStore(t, store.db, mgr)
	ws := NewStore(store.db, nil, resolver)

	// Act: Look up the imported script through GetAddress, then commit the
	// conversion write transaction once the Bolt view has closed.
	got, err := ws.GetAddress(
		t.Context(), db.GetAddressQuery{
			ScriptPubKey: pkScript,
		},
	)
	commitErr := rwTx.Commit()

	// Assert: GetAddress ran through ForEachAddressOwner (so conversion
	// completed) and preserved local custody captured under the read lock
	// rather than re-reading cleared key state.
	require.NoError(t, err)
	require.NoError(t, commitErr)
	require.True(t, mgr.WatchOnly())
	require.NotNil(t, got)
	require.Equal(t, pkScript, got.ScriptPubKey)
	require.False(t, got.IsWatchOnly)
}

// TestResolveOwnedAddressesWatchOnlyCapturedUnderReadLock verifies that
// ResolveOwnedAddresses reads live wallet-level WatchOnly inside
// ForEachAddressOwner's read lock so a derived owner observes a real
// ConvertToWatchingOnly transition that completes just before enumeration.
func TestResolveOwnedAddressesWatchOnlyCapturedUnderReadLock(t *testing.T) {
	t.Parallel()

	// Arrange: Derive a local BIP84 address, open a Bolt write transaction
	// with cleanup rollback, and hook ForEachAddressOwner to convert the
	// real manager to watch-only right before native enumeration while
	// delegating WatchOnly directly to live manager state.
	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	derived, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			Scope:       db.KeyScopeBIP0084,
			AccountName: waddrmgr.DefaultAccountName,
		},
	)
	require.NoError(t, err)

	rwTx, err := store.db.BeginReadWriteTx()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = rwTx.Rollback()
	})

	resolver := &ownerHookAddrStore{
		AddrStore: mgr,
		hook: func(ns walletdb.ReadBucket, addr address.Address,
			fn func(waddrmgr.AccountStore, uint32,
				waddrmgr.ManagedAddress) error) error {

			wns := rwTx.ReadWriteBucket(waddrmgr.NamespaceKey)

			err := mgr.ConvertToWatchingOnly(wns)
			if err != nil {
				return err
			}

			return mgr.ForEachAddressOwner(ns, addr, fn)
		},
	}
	ws := NewStore(store.db, nil, resolver)

	// Act: Resolve the derived script through ResolveOwnedAddresses, then
	// commit the conversion write transaction once the Bolt view closes.
	owned, err := ws.ResolveOwnedAddresses(
		t.Context(), db.ResolveOwnedAddressesQuery{
			ScriptPubKeys: [][]byte{derived.ScriptPubKey},
		},
	)
	commitErr := rwTx.Commit()

	// Assert: Live mgr.WatchOnly() was read after ConvertToWatchingOnly
	// ran inside the read-locked enumeration path, reporting the derived
	// owner as watch-only.
	require.NoError(t, err)
	require.NoError(t, commitErr)
	require.True(t, mgr.WatchOnly())
	require.Len(t, owned, 1)
	require.True(t, owned[string(derived.ScriptPubKey)].IsWatchOnly)
}

// TestAddressStoreResolveOwnedAddressScopeTieBreak verifies that equally exact,
// equally spendable owners deterministically select the lowest (Purpose, Coin)
// scope regardless of ForEachAddressOwner visit order.
func TestAddressStoreResolveOwnedAddressScopeTieBreak(t *testing.T) {
	t.Parallel()

	// Arrange: Register two custom P2WPKH scopes (1017/0 and 1017/1), then
	// persist two distinct keys—one owned solely by (BIP84 84/0, 1017/1)
	// for purpose tie-breaking and one owned solely by (1017/0, 1017/1)
	// for coin tie-breaking—so every persisted owner of each script is
	// visited without suppressing any stored scope.
	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	scope1017Coin0 := waddrmgr.KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	scope1017Coin1 := waddrmgr.KeyScope{
		Purpose: 1017,
		Coin:    1,
	}
	schema := waddrmgr.ScopeAddrMap[waddrmgr.KeyScopeBIP0084]

	require.NoError(t, walletdb.Update(
		store.db, func(tx walletdb.ReadWriteTx) error {
			ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

			for _, customScope := range []waddrmgr.KeyScope{
				scope1017Coin0,
				scope1017Coin1,
			} {
				_, err := mgr.NewScopedKeyManager(
					ns, customScope, schema,
				)
				if err != nil {
					return err
				}
			}

			return nil
		},
	))

	purposeScript := importTestPrivKey(
		t, store.db, mgr, waddrmgr.KeyScopeBIP0084, scope1017Coin1,
	)
	coinScript := importTestPrivKey(
		t, store.db, mgr, scope1017Coin0, scope1017Coin1,
	)

	testCases := []struct {
		name      string
		script    []byte
		order     []waddrmgr.KeyScope
		wantScope db.KeyScope
	}{
		{
			name:   "higher purpose visited first",
			script: purposeScript,
			order: []waddrmgr.KeyScope{
				scope1017Coin1,
				waddrmgr.KeyScopeBIP0084,
			},
			wantScope: db.KeyScopeBIP0084,
		},
		{
			name:   "lower purpose visited first",
			script: purposeScript,
			order: []waddrmgr.KeyScope{
				waddrmgr.KeyScopeBIP0084,
				scope1017Coin1,
			},
			wantScope: db.KeyScopeBIP0084,
		},
		{
			name:   "higher coin visited first",
			script: coinScript,
			order: []waddrmgr.KeyScope{
				scope1017Coin1,
				scope1017Coin0,
			},
			wantScope: db.KeyScope(scope1017Coin0),
		},
		{
			name:   "lower coin visited first",
			script: coinScript,
			order: []waddrmgr.KeyScope{
				scope1017Coin0,
				scope1017Coin1,
			},
			wantScope: db.KeyScope(scope1017Coin0),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Control ForEachAddressOwner visit order
			// across the script's two persisted scopes while
			// delegating actual owner reads to the real manager.
			resolver := newOrderedOwnerResolver(t, mgr, tc.order)
			wrappedStore := NewStore(store.db, nil, resolver)

			// Act: Resolve the shared P2WPKH script under the fixed
			// scope visit order.
			owned, err := wrappedStore.ResolveOwnedAddresses(
				t.Context(), db.ResolveOwnedAddressesQuery{
					ScriptPubKeys: [][]byte{tc.script},
				},
			)

			// Assert: The lowest (Purpose, Coin) scope wins
			// regardless of visit order, and custody stays local.
			require.NoError(t, err)
			require.Len(t, owned, 1)

			info := owned[string(tc.script)]
			require.NotNil(t, info)
			require.Equal(t, tc.wantScope, info.KeyScope)
			require.False(t, info.IsWatchOnly)
			resolver.AssertExpectations(t)
		})
	}
}

// importTestPrivKey generates one compressed private key, imports it into each
// listed scope inside one Bolt write transaction, and returns the resulting
// script pubkey.
func importTestPrivKey(t *testing.T, dbConn walletdb.DB,
	mgr *waddrmgr.Manager, scopes ...waddrmgr.KeyScope) []byte {

	t.Helper()

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	wif, err := btcutil.NewWIF(privKey, mgr.ChainParams(), true)
	require.NoError(t, err)

	var pkScript []byte

	require.NoError(t, walletdb.Update(
		dbConn, func(tx walletdb.ReadWriteTx) error {
			ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

			for _, scope := range scopes {
				scopedMgr, err := mgr.FetchScopedKeyManager(
					scope,
				)
				if err != nil {
					return err
				}

				imported, err := scopedMgr.ImportPrivateKey(
					ns, wif, nil,
				)
				if err != nil {
					return err
				}

				pkScript, err = txscript.PayToAddrScript(
					imported.Address(),
				)
				if err != nil {
					return err
				}
			}

			return nil
		},
	))

	return pkScript
}

// newOrderedOwnerResolver wraps mgr in a mock AddrStore whose
// ForEachAddressOwner visits only the requested scopes in exact slice order.
func newOrderedOwnerResolver(t *testing.T, mgr *waddrmgr.Manager,
	order []waddrmgr.KeyScope) *bwmock.AddrStore {

	t.Helper()

	resolver := &bwmock.AddrStore{}
	resolver.On("ChainParams").Return(mgr.ChainParams()).Once()
	resolver.On("WatchOnly").Return(false).Times(len(order))
	resolver.On(
		"ForEachAddressOwner", mock.Anything, mock.Anything,
		mock.Anything,
	).Run(func(args mock.Arguments) {
		ns, ok := args.Get(0).(walletdb.ReadBucket)
		require.True(t, ok)

		addr, ok := args.Get(1).(address.Address)
		require.True(t, ok)

		visit, ok := args.Get(2).(func(waddrmgr.AccountStore, uint32,
			waddrmgr.ManagedAddress) error)
		require.True(t, ok)

		for _, scope := range order {
			err := mgr.ForEachAddressOwner(ns, addr, func(
				owner waddrmgr.AccountStore, account uint32,
				managed waddrmgr.ManagedAddress) error {

				if owner.Scope() != scope {
					return nil
				}

				return visit(owner, account, managed)
			})
			require.NoError(t, err)
		}
	}).Return(nil).Once()

	return resolver
}

// TestSameEncodedAddress verifies that sameEncodedAddress matches
// EncodeAddress equality across SegWit, Base58, P2PK/P2PKH, P2A, and
// cross-network address pairs.
func TestSameEncodedAddress(t *testing.T) {
	t.Parallel()

	// Arrange: Construct SegWit, Base58, P2PK, and P2A addresses across
	// mainnet and regtest networks plus distinct hash payloads.
	mainNet := &chaincfg.MainNetParams
	regNet := &chaincfg.RegressionNetParams
	hash20 := make([]byte, 20)
	hash20[0] = 0x11
	other20 := make([]byte, 20)
	other20[0] = 0x22
	hash32 := make([]byte, 32)
	hash32[0] = 0x33

	keyA, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	keyB, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	wpkhMain, err := address.NewAddressWitnessPubKeyHash(hash20, mainNet)
	require.NoError(t, err)
	wpkhMainDup, err := address.NewAddressWitnessPubKeyHash(hash20, mainNet)
	require.NoError(t, err)
	wpkhReg, err := address.NewAddressWitnessPubKeyHash(hash20, regNet)
	require.NoError(t, err)
	wpkhOther, err := address.NewAddressWitnessPubKeyHash(other20, mainNet)
	require.NoError(t, err)
	wshMain, err := address.NewAddressWitnessScriptHash(hash32, mainNet)
	require.NoError(t, err)
	trMain, err := address.NewAddressTaproot(hash32, mainNet)
	require.NoError(t, err)
	pkhMain, err := address.NewAddressPubKeyHash(hash20, mainNet)
	require.NoError(t, err)
	p2shMain, err := address.NewAddressScriptHashFromHash(hash20, mainNet)
	require.NoError(t, err)
	pkA, err := address.NewAddressPubKey(
		keyA.PubKey().SerializeCompressed(), mainNet,
	)
	require.NoError(t, err)
	pkB, err := address.NewAddressPubKey(
		keyB.PubKey().SerializeCompressed(), mainNet,
	)
	require.NoError(t, err)
	p2aMain, err := address.NewAddressPayToAnchor(mainNet)
	require.NoError(t, err)
	p2aReg, err := address.NewAddressPayToAnchor(regNet)
	require.NoError(t, err)

	tests := []struct {
		name string
		a    address.Address
		b    address.Address
		want bool
	}{
		{
			name: "identical wpkh",
			a:    wpkhMain,
			b:    wpkhMainDup,
			want: true,
		},
		{
			name: "different hrp",
			a:    wpkhMain,
			b:    wpkhReg,
			want: false,
		},
		{
			name: "different witness version",
			a:    wshMain,
			b:    trMain,
			want: false,
		},
		{
			name: "different witness program",
			a:    wpkhMain,
			b:    wpkhOther,
			want: false,
		},
		{
			name: "segwit vs base58",
			a:    wpkhMain,
			b:    pkhMain,
			want: false,
		},
		{
			name: "p2pkh vs p2sh same hash",
			a:    pkhMain,
			b:    p2shMain,
			want: false,
		},
		{
			name: "p2pk vs matching p2pkh",
			a:    pkA,
			b:    pkA.AddressPubKeyHash(),
			want: true,
		},
		{
			name: "p2pk vs different p2pkh",
			a:    pkA,
			b:    pkB.AddressPubKeyHash(),
			want: false,
		},
		{
			name: "p2a same vs different network",
			a:    p2aMain,
			b:    p2aReg,
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Compare both addresses via sameEncodedAddress
			// and EncodeAddress.
			got := sameEncodedAddress(tc.a, tc.b)

			// Assert: Match both expected boolean and EncodeAddress.
			require.Equal(t, tc.want, got)
			require.Equal(
				t, tc.a.EncodeAddress() == tc.b.EncodeAddress(),
				got,
			)
		})
	}
}

// noMasterPubKeyAddrStore wraps a real AddrStore to simulate a legacy
// pre-master-key wallet that has no persisted master HD public key.
type noMasterPubKeyAddrStore struct {
	waddrmgr.AddrStore
}

// MasterHDPubKey returns ErrNoExist to emulate a pre-master-key wallet.
func (s *noMasterPubKeyAddrStore) MasterHDPubKey(
	_ walletdb.ReadBucket) ([]byte, error) {

	return nil, waddrmgr.ManagerError{
		ErrorCode: waddrmgr.ErrNoExist,
	}
}

// TestAddressStoreDerivedChildMasterFingerprint verifies that kvdb child
// addresses of a default seed-derived account (which has no side-bucket entry)
// report the wallet's real BIP32 root fingerprint across allocation, point
// lookup, batch ownership resolution, and account listing, while a derived
// account with a side-bucket entry preserves its stored fingerprint.
func TestAddressStoreDerivedChildMasterFingerprint(t *testing.T) {
	t.Parallel()

	// Arrange: Create a spendable kvdb store and derive the expected BIP32
	// root fingerprint from its persisted master HD public key.
	store, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	walletInfo, err := store.GetWallet(t.Context(), "default")
	require.NoError(t, err)
	require.NotEmpty(t, walletInfo.MasterPubKey)

	rootKey, err := hdkeychain.NewKeyFromString(
		string(walletInfo.MasterPubKey),
	)
	require.NoError(t, err)

	rootPubKey, err := rootKey.ECPubKey()
	require.NoError(t, err)

	wantRootFP := db.MasterKeyFingerprint(rootPubKey)
	require.NotZero(t, wantRootFP)

	// Create a second derived account with a distinct side-bucket
	// fingerprint to verify side-bucket precedence over the wallet fallback.
	_, err = store.CreateDerivedAccount(
		t.Context(),
		db.CreateDerivedAccountParams{
			Scope: db.KeyScopeBIP0084,
			Name:  fpDerivedAccountName,
		},
		fingerprintDeriveFnFixture(t, mgr),
	)
	require.NoError(t, err)

	// Act: Allocate a child on the default account and on the side-bucket
	// derived account, then read the default child back through GetAddress,
	// ResolveOwnedAddresses, and ListAddresses.
	defaultChild, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			AccountName: waddrmgr.DefaultAccountName,
			Scope:       db.KeyScopeBIP0084,
		},
	)
	require.NoError(t, err)

	readDefaultChild, err := store.GetAddress(
		t.Context(), db.GetAddressQuery{
			ScriptPubKey: defaultChild.ScriptPubKey,
		},
	)
	require.NoError(t, err)

	resolved, err := store.ResolveOwnedAddresses(
		t.Context(), db.ResolveOwnedAddressesQuery{
			ScriptPubKeys: [][]byte{defaultChild.ScriptPubKey},
		},
	)
	require.NoError(t, err)

	scope := db.KeyScopeBIP0084
	defaultName := waddrmgr.DefaultAccountName
	pageReq, err := page.NewRequest[uint32](10)
	require.NoError(t, err)

	listed, err := store.ListAddresses(t.Context(), db.ListAddressesQuery{
		Scope:       &scope,
		AccountName: &defaultName,
		Page:        pageReq,
	})
	require.NoError(t, err)

	customChild, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			AccountName: fpDerivedAccountName,
			Scope:       db.KeyScopeBIP0084,
		},
	)
	require.NoError(t, err)

	// Assert: Default derived children report the wallet's real root
	// fingerprint on every read path, while the side-bucket account keeps
	// its explicit side-bucket fingerprint.
	require.Equal(t, &wantRootFP, defaultChild.MasterKeyFingerprint)
	require.Equal(t, &wantRootFP, readDefaultChild.MasterKeyFingerprint)
	require.Contains(t, resolved, string(defaultChild.ScriptPubKey))
	require.Equal(
		t, &wantRootFP,
		resolved[string(defaultChild.ScriptPubKey)].MasterKeyFingerprint,
	)
	require.Len(t, listed.Items, 1)
	require.Equal(t, &wantRootFP, listed.Items[0].MasterKeyFingerprint)

	wantSideBucketFP := testFingerprintValue
	require.Equal(t, &wantSideBucketFP, customChild.MasterKeyFingerprint)
}

// TestAddressStoreDerivedChildNoMasterPubKeyFallback verifies that a legacy
// pre-master-key wallet without a persisted master HD public key falls back
// to the native zero fingerprint without failing child address reads.
func TestAddressStoreDerivedChildNoMasterPubKeyFallback(t *testing.T) {
	t.Parallel()

	// Arrange: Wrap a spendable kvdb address store so MasterHDPubKey
	// reports ErrNoExist as a legacy pre-master-key wallet would.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	addrStore := newSpendableAddrMgr(t, dbConn)
	store := NewStore(dbConn, nil, &noMasterPubKeyAddrStore{
		AddrStore: addrStore,
	})

	// Act: Allocate and read back a child address under the default account.
	child, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			AccountName: waddrmgr.DefaultAccountName,
			Scope:       db.KeyScopeBIP0084,
		},
	)
	require.NoError(t, err)

	readChild, err := store.GetAddress(t.Context(), db.GetAddressQuery{
		ScriptPubKey: child.ScriptPubKey,
	})
	require.NoError(t, err)

	// Assert: Both allocation and lookup fall back cleanly to zero.
	var zero uint32
	require.Equal(t, &zero, child.MasterKeyFingerprint)
	require.Equal(t, &zero, readChild.MasterKeyFingerprint)
}
