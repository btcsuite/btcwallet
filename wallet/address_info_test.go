// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// watchOnlyAccount is the placeholder account name used across the address
// metadata tests for records that carry no signable account identity.
const watchOnlyAccount = "watch-only"

// TestAddressInfoFromManagedAddressPubKey verifies conversion of a managed
// pubkey address into wallet-owned metadata.
func TestAddressInfoFromManagedAddressPubKey(t *testing.T) {
	t.Parallel()

	// Arrange: Create one managed pubkey address mock with derivation data.
	_, mocks := createStartedWalletWithMocks(t)
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(privKey.PubKey().SerializeCompressed()),
		&chainParams,
	)
	require.NoError(t, err)

	mocks.pubKeyAddr.On("Address").Return(addr).Once()
	mocks.pubKeyAddr.On("AddrType").Return(waddrmgr.WitnessPubKey).Once()
	mocks.pubKeyAddr.On("Imported").Return(false).Once()
	mocks.pubKeyAddr.On("Internal").Return(true).Once()
	mocks.pubKeyAddr.On("Compressed").Return(true).Once()
	mocks.pubKeyAddr.On("PubKey").Return(privKey.PubKey()).Once()
	mocks.pubKeyAddr.On("DerivationInfo").Return(
		waddrmgr.KeyScopeBIP0084,
		waddrmgr.DerivationPath{
			Account:              1,
			Branch:               1,
			Index:                7,
			MasterKeyFingerprint: 99,
		},
		true,
	).Once()

	// Act: Convert the managed address into wallet-owned metadata.
	info, err := addressInfoFromManagedAddress(mocks.pubKeyAddr)
	require.NoError(t, err)

	// Assert: The converted metadata retains the managed address fields and
	// derivation information.
	require.Equal(t, addr, info.Addr)
	require.Equal(t, waddrmgr.WitnessPubKey, info.AddrType)
	require.False(t, info.Imported)
	require.True(t, info.Internal)
	require.True(t, info.Compressed)
	require.Equal(t, privKey.PubKey(), info.PubKey)
	require.NotNil(t, info.Derivation)
	require.Equal(t, waddrmgr.KeyScopeBIP0084, info.Derivation.KeyScope)
	require.Equal(t, uint32(1), info.Derivation.Account)
	require.Equal(t, uint32(1), info.Derivation.Branch)
	require.Equal(t, uint32(7), info.Derivation.Index)
	require.Equal(t, uint32(99), info.Derivation.MasterKeyFingerprint)
}

// TestAddressInfoFromStoreAddress verifies the mapper's distinct path shapes
// for incomplete XPub origins, complete origins, and raw imports.
func TestAddressInfoFromStoreAddress(t *testing.T) {
	t.Parallel()

	// storeAddr builds a store address record whose pkscript and pubkey
	// belong to a freshly generated key, then applies the test-case
	// overrides.
	storeAddr := func(t *testing.T,
		mutate func(*db.AddressInfo)) *db.AddressInfo {

		t.Helper()

		privKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		pubKey := privKey.PubKey()

		addr, err := address.NewAddressWitnessPubKeyHash(
			address.Hash160(pubKey.SerializeCompressed()),
			&chainParams,
		)
		require.NoError(t, err)

		pkScript, err := txscript.PayToAddrScript(addr)
		require.NoError(t, err)

		info := &db.AddressInfo{
			ScriptPubKey: pkScript,
			AddrType:     db.WitnessPubKey,
			PubKey:       pubKey.SerializeCompressed(),
			KeyScope:     db.KeyScope(waddrmgr.KeyScopeBIP0084),
		}
		mutate(info)

		return info
	}

	accountID := uint32(42)

	tests := []struct {
		name         string
		mutate       func(*db.AddressInfo)
		wantImported bool
		wantInternal bool
		wantDeriv    bool
		wantChild    bool
		wantBranch   uint32
		wantIndex    uint32
		wantAccount  uint32
	}{
		{
			name: "imported-xpub HD external by name",
			mutate: func(info *db.AddressInfo) {
				info.IsImported = true
				info.HasDerivationPath = true
				info.AccountName = watchOnlyAccount
				info.Branch = waddrmgr.ExternalBranch
				info.Index = 5
			},
			wantImported: false,
			wantInternal: false,
			wantDeriv:    false,
			wantChild:    true,
			wantBranch:   waddrmgr.ExternalBranch,
			wantIndex:    5,
		},
		{
			name: "imported-xpub HD external with row ID",
			mutate: func(info *db.AddressInfo) {
				info.IsImported = true
				info.HasDerivationPath = true
				info.AccountName = watchOnlyAccount
				info.AccountID = &accountID
				info.Branch = waddrmgr.ExternalBranch
				info.Index = 5
			},
			wantImported: false,
			wantInternal: false,
			wantDeriv:    false,
			wantChild:    true,
			wantBranch:   waddrmgr.ExternalBranch,
			wantIndex:    5,
		},
		{
			name: "imported-xpub HD internal",
			mutate: func(info *db.AddressInfo) {
				info.IsImported = true
				info.HasDerivationPath = true
				info.AccountName = watchOnlyAccount
				info.AccountID = &accountID
				info.Branch = waddrmgr.InternalBranch
				info.Index = 8
			},
			wantImported: false,
			wantInternal: true,
			wantDeriv:    false,
			wantChild:    true,
			wantBranch:   waddrmgr.InternalBranch,
			wantIndex:    8,
		},
		{
			// A raw single import has no chain position, so it carries no
			// derivation info.
			name: "raw import",
			mutate: func(info *db.AddressInfo) {
				info.IsImported = true
				info.AccountName = db.DefaultImportedAccountName
			},
			wantImported: true,
			wantInternal: false,
			wantDeriv:    false,
		},
		{
			// A normal derived child has wallet-derived account
			// metadata, so it exposes a public derivation path with
			// a real account number.
			name: "derived internal",
			mutate: func(info *db.AddressInfo) {
				accountNumber := uint32(3)
				fingerprint := uint32(0)

				info.AccountName = defaultAccountName
				info.MasterKeyFingerprint = &fingerprint
				info.AccountNumber = &accountNumber
				info.HasDerivationPath = true
				info.Branch = waddrmgr.InternalBranch
				info.Index = 2
			},
			wantImported: false,
			wantInternal: true,
			wantDeriv:    true,
			wantBranch:   waddrmgr.InternalBranch,
			wantIndex:    2,
			wantAccount:  3,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build a valid key/script pair and attach the
			// Store metadata for this account or raw import.
			addr := storeAddr(t, tc.mutate)

			// Act: Map the Store row through the shared address
			// converter used by both point and detailed list reads.
			info, err := addressInfoFromStoreAddress(
				addr, &chainParams, btcec.ParsePubKey,
			)
			require.NoError(t, err)

			// Assert: Check the expected address classification
			// and that each path shape appears only when the
			// Store has the information it represents.
			require.Equal(t, tc.wantImported, info.Imported)
			require.Equal(t, tc.wantInternal, info.Internal)

			if tc.wantChild {
				require.Equal(t, &AddressChildPath{
					KeyScope:    waddrmgr.KeyScopeBIP0084,
					AccountName: watchOnlyAccount,
					Branch:      tc.wantBranch,
					Index:       tc.wantIndex,
				}, info.ChildPath)
			} else {
				require.Nil(t, info.ChildPath)
			}

			if !tc.wantDeriv {
				require.Nil(t, info.Derivation)

				return
			}

			require.NotNil(t, info.Derivation)
			require.Equal(t, tc.wantBranch, info.Derivation.Branch)
			require.Equal(t, tc.wantIndex, info.Derivation.Index)
			require.Equal(
				t, tc.wantAccount, info.Derivation.Account,
			)
		})
	}
}
