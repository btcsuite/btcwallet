// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"testing"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// admissionTestSnapshot returns one account snapshot covering every shape
// Rescan admission distinguishes, keyed by a short label.
func admissionTestSnapshot() map[string]db.AccountInfo {
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0084)
	u32 := func(v uint32) *uint32 { return &v }

	return map[string]db.AccountInfo{
		"default": {
			AccountID:     u32(1),
			AccountNumber: u32(0),
			AccountName:   waddrmgr.DefaultAccountName,
			KeyScope:      scope,
		},
		"derived": {
			AccountID:     u32(2),
			AccountNumber: u32(1),
			AccountName:   "savings",
			KeyScope:      scope,
		},
		"numberless": {
			AccountID:   u32(3),
			AccountName: "xpub-numberless",
			KeyScope:    scope,
			IsImported:  true,
		},
		"numbered": {
			AccountID:     u32(4),
			AccountNumber: u32(7),
			AccountName:   "xpub-numbered",
			KeyScope:      scope,
			IsImported:    true,
		},
		// The SQL row ID matches a number no derived account owns.
		"coincident": {
			AccountID:     u32(9),
			AccountNumber: u32(12),
			AccountName:   "xpub-coincident",
			KeyScope:      scope,
			IsImported:    true,
		},
		// KVDB returns the keyless raw-import bucket for a name-filtered
		// listing; admission must refuse it even when a snapshot has it.
		"rawimport": {
			AccountID:   u32(waddrmgr.ImportedAddrAccount),
			AccountName: waddrmgr.ImportedAddrAccountName,
			KeyScope:    scope,
			IsImported:  true,
		},
		"nochainsync": {
			AccountID:     u32(5),
			AccountNumber: u32(2),
			AccountName:   "key-only",
			KeyScope:      scope,
			NoChainSync:   true,
		},
	}
}

// TestResolveScanTargets verifies Rescan admission accepts every nameable
// account shape, collapses selectors for one account, and rejects missing,
// raw-import, and NoChainSync targets as a whole request.
func TestResolveScanTargets(t *testing.T) {
	t.Parallel()

	scope := waddrmgr.KeyScopeBIP0084
	snapshot := admissionTestSnapshot()
	accounts := make([]db.AccountInfo, 0, len(snapshot))

	for _, info := range snapshot {
		accounts = append(accounts, info)
	}

	target := func(label string) scanTarget {
		return scanTarget{
			Scope:     scope,
			AccountID: *snapshot[label].AccountID,
		}
	}
	byName := func(name string) AccountSelector {
		return NewAccountSelectorByName(scope, name)
	}
	byNumber := func(number uint32) AccountSelector {
		return NewAccountSelectorByNumber(scope, AccountNumber(number))
	}

	tests := []struct {
		name    string
		targets []AccountSelector
		want    []scanTarget
		wantErr error
	}{
		{
			name:    "derived by number",
			targets: []AccountSelector{byNumber(1)},
			want:    []scanTarget{target("derived")},
		},
		{
			name:    "derived by name",
			targets: []AccountSelector{byName("savings")},
			want:    []scanTarget{target("derived")},
		},
		{
			name: "imported xpubs by name",
			targets: []AccountSelector{
				byName("xpub-numberless"), byName("xpub-numbered"),
			},
			want: []scanTarget{
				target("numberless"), target("numbered"),
			},
		},
		{
			name: "duplicates collapse in first seen order",
			targets: []AccountSelector{
				byName("savings"), byNumber(0), byNumber(1),
				byName(waddrmgr.DefaultAccountName),
			},
			want: []scanTarget{target("derived"), target("default")},
		},
		{
			name:    "imported number rejected",
			targets: []AccountSelector{byNumber(7)},
			wantErr: ErrAccountNotFound,
		},
		{
			name:    "imported row id is not a number",
			targets: []AccountSelector{byNumber(9)},
			wantErr: ErrAccountNotFound,
		},
		{
			name:    "numberless row id is not a number",
			targets: []AccountSelector{byNumber(3)},
			wantErr: ErrAccountNotFound,
		},
		{
			name:    "unknown name",
			targets: []AccountSelector{byName("missing")},
			wantErr: ErrAccountNotFound,
		},
		{
			name: "unknown scope",
			targets: []AccountSelector{NewAccountSelectorByNumber(
				waddrmgr.KeyScope{Purpose: 99}, 0,
			)},
			wantErr: ErrAccountNotFound,
		},
		{
			name: "raw import name rejected",
			targets: []AccountSelector{
				byName(waddrmgr.ImportedAddrAccountName),
			},
			wantErr: ErrAccountNotFound,
		},
		{
			name: "raw import number rejected",
			targets: []AccountSelector{
				byNumber(waddrmgr.ImportedAddrAccount),
			},
			wantErr: ErrAccountNotFound,
		},
		{
			name:    "nochainsync by number rejected",
			targets: []AccountSelector{byNumber(2)},
			wantErr: ErrNoChainSyncRecoveryTarget,
		},
		{
			name:    "nochainsync by name rejected",
			targets: []AccountSelector{byName("key-only")},
			wantErr: ErrNoChainSyncRecoveryTarget,
		},
		{
			name: "one bad target rejects all",
			targets: []AccountSelector{
				byNumber(0), byName("missing"),
			},
			wantErr: ErrAccountNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: admit the selectors against the snapshot.
			got, err := resolveScanTargets(accounts, tc.targets)

			// Assert: either the exact durable set or a rejection.
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Nil(t, got)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// TestControllerRescanRejectsTargets verifies Rescan returns admission errors
// to the caller before any chain access or scan transfer, even when a valid
// target precedes the bad one, and that its Store read includes NoChainSync
// accounts so they are not reported as missing.
func TestControllerRescanRejectsTargets(t *testing.T) {
	t.Parallel()

	scope := waddrmgr.KeyScopeBIP0084
	keyOnly := newRescanTestAccount(scope, 2, 5)
	keyOnly.NoChainSync = true

	valid := NewAccountSelectorByNumber(scope, 0)
	missing := NewAccountSelectorByNumber(scope, 3)

	tests := []struct {
		name    string
		targets []AccountSelector
		wantErr error
	}{
		{
			name:    "missing account",
			targets: []AccountSelector{missing},
			wantErr: ErrAccountNotFound,
		},
		{
			name: "nochainsync account",
			targets: []AccountSelector{
				NewAccountSelectorByNumber(scope, 2),
			},
			wantErr: ErrNoChainSyncRecoveryTarget,
		},
		{
			name:    "valid then missing",
			targets: []AccountSelector{valid, missing},
			wantErr: ErrAccountNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a synced wallet whose only call beyond admission
			// state is the account snapshot.
			w, deps := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)

			deps.syncer.On("syncState").Return(syncStateSynced).Once()
			expectRescanAccounts(
				deps.store, w.id,
				newRescanTestAccount(scope, 0, 1), keyOnly,
			)

			// Act: request a rescan of the row's targets.
			err := w.Rescan(t.Context(), 50, tc.targets)

			// Assert: the call fails, and the strict mocks prove no
			// tip read or scan transfer happened.
			require.ErrorIs(t, err, tc.wantErr)
			deps.chain.AssertNotCalled(t, "GetBestBlock")
			deps.syncer.AssertNotCalled(
				t, "requestScan", mock.Anything, mock.Anything,
			)
		})
	}
}

// TestControllerRescanStoreError verifies a failed admission read is returned
// to the caller instead of starting a scan.
func TestControllerRescanStoreError(t *testing.T) {
	t.Parallel()

	// Arrange: a synced wallet whose account snapshot read fails.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:    w.id,
		SkipBalance: true,
	}).Return([]db.AccountInfo(nil), errDBMock).Once()

	// Act: request a rescan of any target.
	err := w.Rescan(t.Context(), 50, []AccountSelector{
		NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, 0),
	})

	// Assert: the Store error reaches the caller.
	require.ErrorIs(t, err, errDBMock)
	deps.syncer.AssertNotCalled(
		t, "requestScan", mock.Anything, mock.Anything,
	)
}
