// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// mockUtxoSnapshotSource supplies proofs without changing the Wallet fixture's
// mock Store or its normal query expectations.
type mockUtxoSnapshotSource struct {
	mock.Mock
}

// UtxoCacheVersion returns the revision arranged by the caller's test.
func (m *mockUtxoSnapshotSource) UtxoCacheVersion(ctx context.Context) (
	string, error) {

	args := m.Called(ctx)

	return args.String(0), args.Error(1)
}

// ListUTXOSnapshot supplies the wallet's initial published listing and proof.
func (m *mockUtxoSnapshotSource) ListUTXOSnapshot(ctx context.Context,
	query db.ListUtxosQuery) ([]db.UtxoInfo, string, error) {

	args := m.Called(ctx, query)
	rows, _ := args.Get(0).([]db.UtxoInfo)

	return rows, args.String(1), args.Error(2)
}

// newSnapshotTestWallet arranges a started SQL Wallet and one cacheable credit.
func newSnapshotTestWallet(t *testing.T) (*Wallet, *mockWalletDeps,
	*mockUtxoSnapshotSource, UtxoQuery, db.UtxoInfo) {

	t.Helper()
	w, deps := createStartedSQLWalletWithMocks(t)
	source := &mockUtxoSnapshotSource{}
	t.Cleanup(func() { source.AssertExpectations(t) })

	cache, ok := w.cache.(*storeRuntimeCache)
	require.True(t, ok)

	cache.utxoSource = source

	// Use an owned script shape accepted by the real public result mapper.
	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	row := db.UtxoInfo{
		OutPoint:     wire.OutPoint{Hash: [32]byte{1}},
		PkScript:     script,
		Height:       1,
		SyncedHeight: 1,
	}
	query := UtxoQuery{MaxConfs: math.MaxInt32}
	source.On("ListUTXOSnapshot", mock.Anything, db.ListUtxosQuery{
		WalletID: w.id,
		MinConfs: &query.MinConfs,
		MaxConfs: &query.MaxConfs,
	}).Return([]db.UtxoInfo{row}, "confirmed", nil).Once()

	return w, deps, source, query, row
}

// TestUtxoCacheDetachesScripts verifies that changing a public result cannot
// change what the other read API returns from the same snapshot.
func TestUtxoCacheDetachesScripts(t *testing.T) {
	t.Parallel()

	// Arrange: Supply one confirmed credit and keep its revision stable for
	// both ways of reading the script back after it has been modified.
	w, _, source, query, row := newSnapshotTestWallet(t)
	source.On("UtxoCacheVersion", mock.Anything).Return("confirmed", nil).
		Twice()

	want := slices.Clone(row.PkScript)
	list, err := w.ListUnspent(t.Context(), query)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// Act: Change the initial listing's script and then the point result.
	list[0].PkScript[0] ^= 1
	credit, err := w.GetUtxo(t.Context(), row.OutPoint)
	require.NoError(t, err)

	pointScript := slices.Clone(credit.PkScript)
	credit.PkScript[0] ^= 1
	list, err = w.ListUnspent(t.Context(), query)

	// Assert: Both subsequent reads preserve the originally stored bytes.
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, want, pointScript)
	require.Equal(t, want, list[0].PkScript)
}

// TestUtxoCachePreservesPendingLookup verifies that a published listing leaves
// an eligible pending credit visible to its point lookup.
func TestUtxoCachePreservesPendingLookup(t *testing.T) {
	t.Parallel()

	// Arrange: Warm the published listing while the Store knows a separate
	// pending credit available only through an exact outpoint lookup.
	w, deps, _, query, pending := newSnapshotTestWallet(t)
	pending.OutPoint.Hash[0] = 2
	pending.Height = db.UnminedHeight
	deps.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: pending.OutPoint,
	}).Return(&pending, nil).Once()
	list, err := w.ListUnspent(t.Context(), query)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NotEqual(t, pending.OutPoint, list[0].OutPoint)

	// Act: Look up the pending credit with the published snapshot present.
	credit, err := w.GetUtxo(t.Context(), pending.OutPoint)

	// Assert: The exact pending output remains visible at zero confirmations.
	require.NoError(t, err)
	require.Equal(t, pending.OutPoint, credit.OutPoint)
	require.Zero(t, credit.Confirmations)
}

// TestListUnspent tests that ListUnspent composes store UTXO, lease, and
// address reads into sorted wallet-facing results.
func TestListUnspent(t *testing.T) {
	t.Parallel()

	// Arrange: Return ordinary funds and contingent change through the existing
	// store mock, retaining independent custody, lease and sorting metadata.
	w, mocks := createStartedWalletWithMocks(t)

	privKeyDefault, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addrDefault, err := address.NewAddressPubKey(
		privKeyDefault.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	privKeyTest, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addrTest, err := address.NewAddressPubKey(
		privKeyTest.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	pkScriptDefault, err := txscript.PayToAddrScript(addrDefault)
	require.NoError(t, err)
	pkScriptTest, err := txscript.PayToAddrScript(addrTest)
	require.NoError(t, err)

	utxoDefault := db.UtxoInfo{
		OutPoint:     wire.OutPoint{Hash: [32]byte{1}, Index: 0},
		Amount:       200000,
		PkScript:     pkScriptDefault,
		Height:       1,
		FromCoinBase: true,
		AccountName:  defaultAccountName,
		AddrType:     db.WitnessPubKey,
	}
	utxoTest := db.UtxoInfo{
		OutPoint:         wire.OutPoint{Hash: [32]byte{2}, Index: 0},
		Amount:           100000,
		PkScript:         pkScriptTest,
		Height:           db.UnminedHeight,
		AccountName:      "test",
		AddrType:         db.NestedWitnessPubKey,
		IsLocked:         true,
		HasConflictingTx: true,
	}

	query := UtxoQuery{MinConfs: 0, MaxConfs: 999999}
	minConfs := query.MinConfs
	maxConfs := query.MaxConfs

	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID: w.id,
		MinConfs: &minConfs,
		MaxConfs: &maxConfs,
	}).Return([]db.UtxoInfo{utxoDefault, utxoTest}, nil).Once()

	// Act: List both outputs through Wallet so its public conversion and
	// amount ordering run inside the normal admitted request.
	utxos, err := w.ListUnspent(t.Context(), query)
	require.NoError(t, err)

	// Assert: Discovery preserves contingent change, its conflict bit,
	// lease states, and coinbase origin for both outputs.
	require.Len(t, utxos, 2)
	require.Equal(t, addrTest.String(), utxos[0].Address.String())
	require.Equal(t, btcutil.Amount(100000), utxos[0].Amount)
	require.True(t, utxos[0].Locked)
	require.True(t, utxos[0].HasConflictingTx)
	require.False(t, utxos[0].IsCoinbase)
	require.Equal(t, addrDefault.String(), utxos[1].Address.String())
	require.False(t, utxos[1].Locked)
	require.False(t, utxos[1].HasConflictingTx)
	require.True(t, utxos[1].IsCoinbase)
}

// TestListUnspentFiltersByAccount tests that ListUnspent applies the
// wallet-facing account-name filter after reading store UTXO rows.
func TestListUnspentFiltersByAccount(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedWalletWithMocks(t)

	privKeyDefault, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addrDefault, err := address.NewAddressPubKey(
		privKeyDefault.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	privKeyTest, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addrTest, err := address.NewAddressPubKey(
		privKeyTest.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	pkScriptDefault, err := txscript.PayToAddrScript(addrDefault)
	require.NoError(t, err)
	pkScriptTest, err := txscript.PayToAddrScript(addrTest)
	require.NoError(t, err)

	utxoDefault := db.UtxoInfo{
		OutPoint:    wire.OutPoint{Hash: [32]byte{1}, Index: 0},
		Amount:      100000,
		PkScript:    pkScriptDefault,
		Height:      1,
		AccountName: defaultAccountName,
		AddrType:    db.WitnessPubKey,
	}
	utxoTest := db.UtxoInfo{
		OutPoint:    wire.OutPoint{Hash: [32]byte{2}, Index: 0},
		Amount:      200000,
		PkScript:    pkScriptTest,
		Height:      1,
		AccountName: "test",
		AddrType:    db.NestedWitnessPubKey,
	}

	query := UtxoQuery{
		Account:  "test",
		MinConfs: 0,
		MaxConfs: 999999,
	}
	minConfs := query.MinConfs
	maxConfs := query.MaxConfs

	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID: w.id,
		MinConfs: &minConfs,
		MaxConfs: &maxConfs,
	}).Return([]db.UtxoInfo{utxoDefault, utxoTest}, nil).Once()

	utxos, err := w.ListUnspent(t.Context(), query)
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, addrTest.String(), utxos[0].Address.String())
	require.Equal(t, btcutil.Amount(200000), utxos[0].Amount)
}

// TestListUnspentFiltersRawImportsByAlias tests that accountless raw imported
// UTXOs match the public imported account alias.
func TestListUnspentFiltersRawImportsByAlias(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedWalletWithMocks(t)

	privKeyDefault, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addrDefault, err := address.NewAddressPubKey(
		privKeyDefault.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	privKeyImported, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addrImported, err := address.NewAddressPubKey(
		privKeyImported.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	pkScriptDefault, err := txscript.PayToAddrScript(addrDefault)
	require.NoError(t, err)
	pkScriptImported, err := txscript.PayToAddrScript(addrImported)
	require.NoError(t, err)

	utxoDefault := db.UtxoInfo{
		OutPoint:    wire.OutPoint{Hash: [32]byte{1}, Index: 0},
		Amount:      100000,
		PkScript:    pkScriptDefault,
		Height:      1,
		AccountName: defaultAccountName,
		AddrType:    db.WitnessPubKey,
	}
	utxoImported := db.UtxoInfo{
		OutPoint: wire.OutPoint{Hash: [32]byte{2}, Index: 0},
		Amount:   200000,
		PkScript: pkScriptImported,
		Height:   1,
		AddrType: db.WitnessPubKey,
	}

	query := UtxoQuery{
		Account:  db.DefaultImportedAccountName,
		MinConfs: 0,
		MaxConfs: 999999,
	}
	minConfs := query.MinConfs
	maxConfs := query.MaxConfs

	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID: w.id,
		MinConfs: &minConfs,
		MaxConfs: &maxConfs,
	}).Return([]db.UtxoInfo{utxoDefault, utxoImported}, nil).Once()

	utxos, err := w.ListUnspent(t.Context(), query)
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, addrImported.String(), utxos[0].Address.String())
	require.Equal(t, db.DefaultImportedAccountName, utxos[0].Account)
	require.Equal(t, btcutil.Amount(200000), utxos[0].Amount)
}

// TestListUnspentUsesStoreSyncedHeight verifies that SQL-mode ListUnspent
// computes confirmations from the store rows' inline SyncedHeight without
// calling GetWallet.
func TestListUnspentUsesStoreSyncedHeight(t *testing.T) {
	t.Parallel()

	// Arrange: Start a SQL-mode mock wallet (addrStore == nil) with one
	// mined credit carrying inline SyncedHeight and only a ListUTXOs
	// expectation so any GetWallet fallback fails the test.
	w, mocks := createStartedSQLWalletWithMocks(t)
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addr, err := address.NewAddressPubKey(
		privKey.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	query := UtxoQuery{MinConfs: 0, MaxConfs: 999999}
	minConfs := query.MinConfs
	maxConfs := query.MaxConfs
	utxoInfo := db.UtxoInfo{
		OutPoint:     wire.OutPoint{Hash: [32]byte{8}, Index: 0},
		Amount:       75000,
		PkScript:     pkScript,
		Height:       91,
		AccountName:  defaultAccountName,
		AddrType:     db.WitnessPubKey,
		SyncedHeight: 100,
	}

	mocks.store.On(
		"ListUTXOs", mock.Anything, db.ListUtxosQuery{
			WalletID: w.id,
			MinConfs: &minConfs,
			MaxConfs: &maxConfs,
		},
	).Return([]db.UtxoInfo{utxoInfo}, nil).Once()

	// Act: List unspent outputs through the SQL-mode wallet.
	utxos, err := w.ListUnspent(t.Context(), query)

	// Assert: Confirmations reflect the row's inline SyncedHeight and no
	// GetWallet fallback occurred.
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, int32(10), utxos[0].Confirmations)
}

// TestListUnspentEmptySkipsSyncedTo verifies that SQL-mode ListUnspent returns
// an empty non-nil slice without calling GetWallet when the store has no UTXOs.
func TestListUnspentEmptySkipsSyncedTo(t *testing.T) {
	t.Parallel()

	// Arrange: Start a SQL-mode mock wallet returning no UTXOs and register
	// no GetWallet expectation so an extra SyncedTo lookup fails the test.
	w, mocks := createStartedSQLWalletWithMocks(t)
	query := UtxoQuery{MinConfs: 1, MaxConfs: 999999}
	minConfs := query.MinConfs
	maxConfs := query.MaxConfs

	mocks.store.On(
		"ListUTXOs", mock.Anything, db.ListUtxosQuery{
			WalletID: w.id,
			MinConfs: &minConfs,
			MaxConfs: &maxConfs,
		},
	).Return([]db.UtxoInfo{}, nil).Once()

	// Act: Call ListUnspent against the empty store result.
	utxos, err := w.ListUnspent(t.Context(), query)

	// Assert: The call succeeds with a non-nil empty slice and skips SyncedTo.
	require.NoError(t, err)
	require.NotNil(t, utxos)
	require.Empty(t, utxos)
}

// TestGetUtxo tests that the GetUtxo method can successfully retrieve a UTXO.
func TestGetUtxo(t *testing.T) {
	t.Parallel()

	// Arrange: Seed the mocked store with an immature coinbase UTXO at
	// height 1 (matching the synced tip height 1) under the default account.
	w, mocks := createStartedWalletWithMocks(t)

	privKeyDefault, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addrDefault, err := address.NewAddressPubKey(
		privKeyDefault.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	pkScriptDefault, err := txscript.PayToAddrScript(addrDefault)
	require.NoError(t, err)

	utxoInfo := &db.UtxoInfo{
		OutPoint:     wire.OutPoint{Hash: [32]byte{1}, Index: 0},
		Amount:       100000,
		PkScript:     pkScriptDefault,
		Height:       1,
		FromCoinBase: true,
		AccountName:  defaultAccountName,
		AddrType:     db.WitnessPubKey,
	}

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: utxoInfo.OutPoint,
	}).Return(utxoInfo, nil).Once()

	// Act: Retrieve the coinbase UTXO via the point-lookup API.
	utxo, err := w.GetUtxo(t.Context(), utxoInfo.OutPoint)

	// Assert: Verify the returned UTXO propagates IsCoinbase=true and
	// reports Spendable=false because 1 confirmation is below maturity.
	expectedUtxo := &Utxo{
		OutPoint:      utxoInfo.OutPoint,
		Amount:        utxoInfo.Amount,
		PkScript:      utxoInfo.PkScript,
		Confirmations: 1,
		Spendable:     false,
		Address:       addrDefault,
		Account:       defaultAccountName,
		AddressType:   waddrmgr.WitnessPubKey,
		Locked:        false,
		IsCoinbase:    true,
	}

	require.NoError(t, err)
	require.Equal(t, expectedUtxo, utxo)
}

// TestGetUtxoUsesStoreSpendableOverride verifies that backend-specific UTXO
// spendability overrides are preserved in the wallet-facing result.
func TestGetUtxoUsesStoreSpendableOverride(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedWalletWithMocks(t)

	privKeyDefault, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addrDefault, err := address.NewAddressPubKey(
		privKeyDefault.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	pkScriptDefault, err := txscript.PayToAddrScript(addrDefault)
	require.NoError(t, err)

	spendable := false
	utxoInfo := &db.UtxoInfo{
		OutPoint:    wire.OutPoint{Hash: [32]byte{1}, Index: 0},
		Amount:      100000,
		PkScript:    pkScriptDefault,
		Height:      1,
		AccountName: defaultAccountName,
		AddrType:    db.WitnessPubKey,
		Spendable:   &spendable,
	}

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: utxoInfo.OutPoint,
	}).Return(utxoInfo, nil).Once()

	utxo, err := w.GetUtxo(t.Context(), utxoInfo.OutPoint)
	require.NoError(t, err)
	require.False(t, utxo.Spendable)
}

// TestGetUtxoUsesStoreSyncedHeight verifies that SQL-mode GetUtxo computes
// confirmations from the store row's inline SyncedHeight without calling
// GetWallet.
func TestGetUtxoUsesStoreSyncedHeight(t *testing.T) {
	t.Parallel()

	// Arrange: Build one deterministic P2PK script shared across both
	// synced-tip and unknown-tip cases.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	addr, err := address.NewAddressPubKey(
		privKey.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	testCases := []struct {
		name          string
		syncedHeight  int32
		expectedConfs int32
	}{
		{
			name:          "inline synced tip",
			syncedHeight:  100,
			expectedConfs: 10,
		},
		{
			name:          "unknown synced tip",
			syncedHeight:  -1,
			expectedConfs: 0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Start a SQL-mode mock wallet (addrStore == nil)
			// with only a GetUtxo expectation so any GetWallet call fails.
			w, mocks := createStartedSQLWalletWithMocks(t)
			outPoint := wire.OutPoint{Hash: [32]byte{7}, Index: 0}
			utxoInfo := &db.UtxoInfo{
				OutPoint:     outPoint,
				Amount:       50000,
				PkScript:     pkScript,
				Height:       91,
				AccountName:  defaultAccountName,
				AddrType:     db.WitnessPubKey,
				SyncedHeight: tc.syncedHeight,
			}

			mocks.store.On(
				"GetUtxo", mock.Anything, db.GetUtxoQuery{
					WalletID: w.id,
					OutPoint: outPoint,
				},
			).Return(utxoInfo, nil).Once()

			// Act: Resolve the UTXO through Wallet.GetUtxo.
			utxo, err := w.GetUtxo(t.Context(), outPoint)

			// Assert: Confirmations reflect inline SyncedHeight directly.
			require.NoError(t, err)
			require.Equal(t, tc.expectedConfs, utxo.Confirmations)
		})
	}
}

// TestGetUtxoErr tests that a missing UTXO maps to ErrUnknownOutput and skips
// any follow-up wallet lookup on SQL wallets.
func TestGetUtxoErr(t *testing.T) {
	t.Parallel()

	// Arrange: Use a SQL-mode mock wallet with only a GetUtxo miss expectation
	// so any unexpected GetWallet lookup fails the test.
	w, mocks := createStartedSQLWalletWithMocks(t)

	utxoNotFound := wire.OutPoint{Hash: [32]byte{2}, Index: 0}
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: utxoNotFound,
	}).Return((*db.UtxoInfo)(nil), db.ErrUtxoNotFound).Once()

	// Act: Request the missing outpoint through Wallet.GetUtxo.
	utxo, err := w.GetUtxo(t.Context(), utxoNotFound)

	// Assert: Miss returns ErrUnknownOutput with a nil UTXO result.
	require.ErrorIs(t, err, ErrUnknownOutput)
	require.Nil(t, utxo)
}

// TestLeaseOutput tests the LeaseOutput method.
func TestLeaseOutput(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedWalletWithMocks(t)

	outPoint := wire.OutPoint{Hash: [32]byte{1}, Index: 0}
	expiration := time.Now().Add(time.Hour).UTC()

	mocks.store.On("LeaseOutput", mock.Anything, db.LeaseOutputParams{
		WalletID: w.id,
		ID:       db.LockID{1},
		OutPoint: outPoint,
		Duration: time.Hour,
	}).Return(&db.LeasedOutput{
		OutPoint:   outPoint,
		LockID:     db.LockID{1},
		Expiration: expiration,
	}, nil).Once()

	actualExpiration, err := w.LeaseOutput(
		t.Context(), wtxmgr.LockID{1}, outPoint, time.Hour,
	)
	require.NoError(t, err)
	require.Equal(t, expiration, actualExpiration)
}

// TestLeaseOutputNoExpiry verifies that WithNoExpiry requests a lease without
// expiry from the store and reports it through a zero expiration.
func TestLeaseOutputNoExpiry(t *testing.T) {
	t.Parallel()

	// Arrange: Expect a store lease without expiry.
	w, mocks := createStartedWalletWithMocks(t)
	outPoint := wire.OutPoint{Hash: [32]byte{1}, Index: 0}

	mocks.store.On("LeaseOutput", mock.Anything, db.LeaseOutputParams{
		WalletID: w.id,
		ID:       db.LockID{1},
		OutPoint: outPoint,
		NoExpiry: true,
	}).Return(&db.LeasedOutput{
		OutPoint: outPoint,
		LockID:   db.LockID{1},
		NoExpiry: true,
	}, nil).Once()

	// Act: Lease the output without expiry.
	expiration, err := w.LeaseOutput(
		t.Context(), wtxmgr.LockID{1}, outPoint, 0, WithNoExpiry(),
	)

	// Assert: The lease reports a zero expiration.
	require.NoError(t, err)
	require.True(t, expiration.IsZero())
}

// TestLeaseOutputErr tests that LeaseOutput translates the store's db-native
// sentinels into the public, wallet-owned errors.
func TestLeaseOutputErr(t *testing.T) {
	t.Parallel()

	outPoint := wire.OutPoint{Hash: [32]byte{1}, Index: 0}

	tests := []struct {
		name          string
		storeErr      error
		expectedErr   error
		indeterminate bool
	}{
		{
			name:        "missing output",
			storeErr:    db.ErrUtxoNotFound,
			expectedErr: ErrUnknownOutput,
		},
		{
			name:        "already leased",
			storeErr:    db.ErrOutputAlreadyLeased,
			expectedErr: ErrOutputAlreadyLocked,
		},
		{
			name:        "invalid parameter",
			storeErr:    db.ErrInvalidParam,
			expectedErr: ErrInvalidParam,
		},
		{
			name:          "ambiguous commit",
			storeErr:      db.ErrIndeterminateCommit,
			expectedErr:   ErrIndeterminateCommit,
			indeterminate: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w, mocks := createStartedWalletWithMocks(t)

			mocks.store.On(
				"LeaseOutput", mock.Anything,
				db.LeaseOutputParams{
					WalletID: w.id,
					ID:       db.LockID{1},
					OutPoint: outPoint,
					Duration: time.Hour,
				},
			).Return((*db.LeasedOutput)(nil), tc.storeErr).Once()

			expiration, err := w.LeaseOutput(
				t.Context(), wtxmgr.LockID{1}, outPoint,
				time.Hour,
			)
			require.ErrorIs(t, err, tc.expectedErr)
			require.True(t, expiration.IsZero())

			// An ambiguous commit surfaces only the wallet-owned
			// identity, never the Store sentinel.
			if tc.indeterminate {
				require.NotErrorIs(
					t, err, db.ErrIndeterminateCommit,
				)
			}
		})
	}
}

// TestReleaseOutput tests the ReleaseOutput method.
func TestReleaseOutput(t *testing.T) {
	t.Parallel()

	// Create a new test wallet with mocks.
	w, mocks := createStartedWalletWithID(t, 7)

	// Create a UTXO.
	utxo := wire.OutPoint{
		Hash:  [32]byte{1},
		Index: 0,
	}

	// Mock the UTXOStore ReleaseOutput method to return nil.
	mocks.store.On("ReleaseOutput", mock.Anything, db.ReleaseOutputParams{
		WalletID: 7,
		ID:       [32]byte{1},
		OutPoint: utxo,
	}).Return(nil)

	// Now, try to release the output.
	leaseID := wtxmgr.LockID{1}
	err := w.ReleaseOutput(t.Context(), leaseID, utxo)
	require.NoError(t, err)
}

// TestReleaseOutputErr tests that ReleaseOutput translates the store's
// db-native sentinels into the public, wallet-owned errors.
func TestReleaseOutputErr(t *testing.T) {
	t.Parallel()

	outPoint := wire.OutPoint{Hash: [32]byte{1}, Index: 0}
	leaseID := wtxmgr.LockID{1}

	tests := []struct {
		name        string
		storeErr    error
		expectedErr error
	}{
		{
			name:        "missing output",
			storeErr:    db.ErrUtxoNotFound,
			expectedErr: ErrUnknownOutput,
		},
		{
			name:        "wrong lock id",
			storeErr:    db.ErrOutputUnlockNotAllowed,
			expectedErr: ErrOutputUnlockNotAllowed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w, mocks := createStartedWalletWithID(t, 7)

			mocks.store.On(
				"ReleaseOutput", mock.Anything,
				db.ReleaseOutputParams{
					WalletID: 7,
					ID:       [32]byte{1},
					OutPoint: outPoint,
				},
			).Return(tc.storeErr).Once()

			err := w.ReleaseOutput(t.Context(), leaseID, outPoint)
			require.ErrorIs(t, err, tc.expectedErr)
		})
	}
}

// TestListLeasedOutputs tests that ListLeasedOutputs reports timed leases and
// leases without expiry.
func TestListLeasedOutputs(t *testing.T) {
	t.Parallel()

	// Arrange: Return one timed store lease and one without expiry.
	w, mocks := createStartedWalletWithMocks(t)
	expiration := time.Now().Add(time.Hour)

	mocks.store.On("ListLeasedOutputs", mock.Anything, w.id).Return(
		[]db.LeasedOutput{{
			OutPoint:   wire.OutPoint{Hash: [32]byte{1}, Index: 0},
			LockID:     db.LockID{1},
			Expiration: expiration,
		}, {
			OutPoint: wire.OutPoint{Hash: [32]byte{2}, Index: 0},
			LockID:   db.LockID{2},
			NoExpiry: true,
		}}, nil,
	).Once()

	// Act: List the leased outputs.
	leasedOutputs, err := w.ListLeasedOutputs(t.Context())

	// Assert: Both leases keep their owner and expiry policy.
	require.NoError(t, err)
	require.Equal(t, []*LeasedOutput{{
		OutPoint:   wire.OutPoint{Hash: [32]byte{1}, Index: 0},
		LockID:     wtxmgr.LockID{1},
		Expiration: expiration,
	}, {
		OutPoint: wire.OutPoint{Hash: [32]byte{2}, Index: 0},
		LockID:   wtxmgr.LockID{2},
		NoExpiry: true,
	}}, leasedOutputs)
}
