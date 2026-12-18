package db

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/stretchr/testify/require"
)

const (
	// cachedWalletID identifies the wallet of the account cache fixture.
	cachedWalletID = 1

	// savingsAccountName names the fixture account with disabled chain
	// synchronization.
	savingsAccountName = "savings"

	// importedAccountName names the fixture account without a number.
	importedAccountName = "imported-xpub"
)

// testCachedAccounts returns one wallet's accounts in list order: two
// numbered BIP84 accounts, a BIP86 account sharing the first one's name and
// number, and a numberless imported BIP84 account. Row IDs are 1 through 4.
func testCachedAccounts() []AccountInfo {
	zero, one := uint32(0), uint32(1)

	return []AccountInfo{
		{
			AccountNumber:    &zero,
			AccountName:      defaultAccountName,
			KeyScope:         KeyScopeBIP0084,
			ExternalKeyCount: 5,
			PublicKey:        []byte{1, 2, 3},
			rowID:            1,
		},
		{
			AccountNumber: &one,
			AccountName:   savingsAccountName,
			KeyScope:      KeyScopeBIP0084,
			NoChainSync:   true,
			rowID:         2,
		},
		{
			AccountNumber: &zero,
			AccountName:   defaultAccountName,
			KeyScope:      KeyScopeBIP0086,
			rowID:         3,
		},
		{
			AccountName: importedAccountName,
			IsImported:  true,
			KeyScope:    KeyScopeBIP0084,
			rowID:       4,
		},
	}
}

// newTestAccountCache returns a cache whose wallet holds testCachedAccounts,
// a confirmed credit of 1000 for account row 1 and an unmined credit of 200
// for account row 3. Stale reads load testCachedAccounts and count the loads.
func newTestAccountCache() (*Cache, *int) {
	update := CacheUpdate{
		Rows: []UtxoCacheRow{
			{
				Info: UtxoInfo{
					OutPoint: testLeaseOutPoint(),
					Amount:   1000,
					Height:   10,
				},
				Confirmed:      true,
				BalanceAccount: sql.NullInt64{Int64: 1, Valid: true},
			},
			{
				Info: UtxoInfo{
					OutPoint: wire.OutPoint{
						Hash:  testLeaseOutPoint().Hash,
						Index: 1,
					},
					Amount: 200,
					Height: UnminedHeight,
				},
				BalanceAccount: sql.NullInt64{Int64: 3, Valid: true},
			},
		},
		Tip:      sql.NullInt64{Int64: 10, Valid: true},
		Accounts: testCachedAccounts(),
	}
	update.prepare()

	loads := 0
	cache := &Cache{
		wallets: map[uint32]*walletView{
			cachedWalletID: newWalletView(update),
		},
		loadAccounts: func(context.Context, uint32) ([]AccountInfo,
			error) {

			loads++

			return testCachedAccounts(), nil
		},
	}

	return cache, &loads
}

// accountNames returns the names of infos in order.
func accountNames(infos []AccountInfo) []string {
	names := make([]string, len(infos))
	for i := range infos {
		names[i] = infos[i].AccountName
	}

	return names
}

// TestCacheGetAccount checks that a name or number selects the account of
// its own key scope.
func TestCacheGetAccount(t *testing.T) {
	t.Parallel()

	name, imported := defaultAccountName, importedAccountName
	one := uint32(1)

	tests := []struct {
		name      string
		query     GetAccountQuery
		wantRowID int64
	}{
		{
			name: "name in the first scope",
			query: GetAccountQuery{
				WalletID: cachedWalletID, Scope: KeyScopeBIP0084,
				Name: &name, SkipBalance: true,
			},
			wantRowID: 1,
		},
		{
			name: "same name in another scope",
			query: GetAccountQuery{
				WalletID: cachedWalletID, Scope: KeyScopeBIP0086,
				Name: &name, SkipBalance: true,
			},
			wantRowID: 3,
		},
		{
			name: "number",
			query: GetAccountQuery{
				WalletID: cachedWalletID, Scope: KeyScopeBIP0084,
				AccountNumber: &one, SkipBalance: true,
			},
			wantRowID: 2,
		},
		{
			name: "numberless import by name",
			query: GetAccountQuery{
				WalletID: cachedWalletID, Scope: KeyScopeBIP0084,
				Name: &imported, SkipBalance: true,
			},
			wantRowID: 4,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cache, _ := newTestAccountCache()

			info, err := cache.GetAccount(t.Context(), tc.query)

			require.NoError(t, err)
			require.Equal(t, tc.wantRowID, info.rowID)
		})
	}
}

// TestCacheGetAccountNotFound checks that selectors without a matching
// account return the formatted not-found error, and that a number never
// reaches a numberless import.
func TestCacheGetAccountNotFound(t *testing.T) {
	t.Parallel()

	missing, savings := "missing", savingsAccountName
	two := uint32(2)

	tests := []struct {
		name  string
		query GetAccountQuery
	}{
		{
			name: "unknown name",
			query: GetAccountQuery{
				WalletID: cachedWalletID, Scope: KeyScopeBIP0084,
				Name: &missing,
			},
		},
		{
			name: "name of another scope",
			query: GetAccountQuery{
				WalletID: cachedWalletID, Scope: KeyScopeBIP0086,
				Name: &savings,
			},
		},
		{
			name: "unknown number beside a numberless import",
			query: GetAccountQuery{
				WalletID: cachedWalletID, Scope: KeyScopeBIP0084,
				AccountNumber: &two,
			},
		},
		{
			name: "unknown wallet",
			query: GetAccountQuery{
				WalletID: 2, Scope: KeyScopeBIP0084, Name: &savings,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cache, _ := newTestAccountCache()

			info, err := cache.GetAccount(t.Context(), tc.query)

			require.Nil(t, info)
			require.ErrorIs(t, err, ErrAccountNotFound)
			require.EqualError(
				t, err, formatGetAccountNotFound(tc.query).Error(),
			)
		})
	}
}

// TestCacheGetAccountNumberSkipsImports checks that a number selects only a
// derived account, as the SQL lookups do, even when a numbered import shares
// its slot or holds a slot no derived account has. A name still selects the
// import.
func TestCacheGetAccountNumberSkipsImports(t *testing.T) {
	t.Parallel()

	// Arrange: derived slot 0, an import sharing slot 0, listed after it so
	// it would win a shared index, and an import alone at slot 1.
	zero, one := uint32(0), uint32(1)
	importName := "imported-zero"
	update := CacheUpdate{
		Tip: sql.NullInt64{Int64: 10, Valid: true},
		Accounts: []AccountInfo{
			{
				AccountNumber: &zero,
				AccountName:   defaultAccountName,
				KeyScope:      KeyScopeBIP0084,
				rowID:         1,
			},
			{
				AccountNumber: &zero,
				AccountName:   importName,
				IsImported:    true,
				KeyScope:      KeyScopeBIP0084,
				rowID:         2,
			},
			{
				AccountNumber: &one,
				AccountName:   "imported-one",
				IsImported:    true,
				KeyScope:      KeyScopeBIP0084,
				rowID:         3,
			},
		},
	}
	update.prepare()
	cache := &Cache{
		wallets: map[uint32]*walletView{
			cachedWalletID: newWalletView(update),
		},
	}
	query := func(number *uint32, name *string) GetAccountQuery {
		return GetAccountQuery{
			WalletID: cachedWalletID, Scope: KeyScopeBIP0084,
			AccountNumber: number, Name: name, SkipBalance: true,
		}
	}

	// Act: look up both slots by number and the shared-slot import by
	// name.
	shared, errShared := cache.GetAccount(t.Context(), query(&zero, nil))
	alone, errAlone := cache.GetAccount(t.Context(), query(&one, nil))
	named, errNamed := cache.GetAccount(
		t.Context(), query(nil, &importName),
	)

	// Assert: slot 0 is the derived account, slot 1 is not found, and the
	// import is still reachable by name.
	require.NoError(t, errShared)
	require.Equal(t, int64(1), shared.rowID)
	require.Nil(t, alone)
	require.ErrorIs(t, errAlone, ErrAccountNotFound)
	require.NoError(t, errNamed)
	require.Equal(t, int64(2), named.rowID)
}

// TestCacheListAccounts checks that every list filter selects from the
// cached accounts and keeps their order, and that no match is an empty,
// non-nil list.
func TestCacheListAccounts(t *testing.T) {
	t.Parallel()

	bip84, bip44 := KeyScopeBIP0084, KeyScopeBIP0044
	name := defaultAccountName

	tests := []struct {
		name  string
		query ListAccountsQuery
		want  []string
	}{
		{
			name:  "all",
			query: ListAccountsQuery{WalletID: cachedWalletID},
			want: []string{
				defaultAccountName, savingsAccountName,
				defaultAccountName, importedAccountName,
			},
		},
		{
			name: "scope",
			query: ListAccountsQuery{
				WalletID: cachedWalletID, Scope: &bip84,
			},
			want: []string{
				defaultAccountName, savingsAccountName,
				importedAccountName,
			},
		},
		{
			name: "name across scopes",
			query: ListAccountsQuery{
				WalletID: cachedWalletID, Name: &name,
			},
			want: []string{defaultAccountName, defaultAccountName},
		},
		{
			name: "chain sync only",
			query: ListAccountsQuery{
				WalletID: cachedWalletID, Scope: &bip84,
				ChainSyncOnly: true,
			},
			want: []string{defaultAccountName, importedAccountName},
		},
		{
			name: "no match",
			query: ListAccountsQuery{
				WalletID: cachedWalletID, Scope: &bip44,
			},
			want: []string{},
		},
		{
			name:  "unknown wallet",
			query: ListAccountsQuery{WalletID: 2},
			want:  []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cache, _ := newTestAccountCache()

			infos, err := cache.ListAccounts(t.Context(), tc.query)

			require.NoError(t, err)
			require.NotNil(t, infos)
			require.Equal(t, tc.want, accountNames(infos))
		})
	}
}

// TestCacheAccountsAttachBalances checks that account reads add each
// account's own totals from the same view, and leave them at zero when the
// query skips them.
func TestCacheAccountsAttachBalances(t *testing.T) {
	t.Parallel()

	// Arrange queries for the funded BIP84 default account.
	cache, _ := newTestAccountCache()
	name := defaultAccountName
	query := GetAccountQuery{
		WalletID: cachedWalletID, Scope: KeyScopeBIP0084, Name: &name,
	}
	skip := query
	skip.SkipBalance = true

	// Act.
	funded, err := cache.GetAccount(t.Context(), query)
	require.NoError(t, err)

	skipped, err := cache.GetAccount(t.Context(), skip)
	require.NoError(t, err)

	infos, err := cache.ListAccounts(
		t.Context(), ListAccountsQuery{WalletID: cachedWalletID},
	)
	require.NoError(t, err)

	// Assert: rows 1 and 3 carry their credits, others are zero.
	require.Equal(t, btcutil.Amount(1000), funded.ConfirmedBalance)
	require.Zero(t, funded.UnconfirmedBalance)
	require.Zero(t, skipped.ConfirmedBalance)

	require.Len(t, infos, 4)
	require.Equal(t, btcutil.Amount(1000), infos[0].ConfirmedBalance)
	require.Zero(t, infos[1].ConfirmedBalance+infos[1].UnconfirmedBalance)
	require.Zero(t, infos[2].ConfirmedBalance)
	require.Equal(t, btcutil.Amount(200), infos[2].UnconfirmedBalance)
	require.Zero(t, infos[3].ConfirmedBalance+infos[3].UnconfirmedBalance)
}

// TestCacheAccountResultsBelongToCaller checks that changing an account
// returned by GetAccount or ListAccounts leaves later reads unchanged.
func TestCacheAccountResultsBelongToCaller(t *testing.T) {
	t.Parallel()

	// Arrange a query for the account with a public key.
	cache, _ := newTestAccountCache()
	name := defaultAccountName
	query := GetAccountQuery{
		WalletID: cachedWalletID, Scope: KeyScopeBIP0084, Name: &name,
		SkipBalance: true,
	}
	listQuery := ListAccountsQuery{
		WalletID: cachedWalletID, SkipBalance: true,
	}

	// Act: change a single result and a listed result, then read again.
	got, err := cache.GetAccount(t.Context(), query)
	require.NoError(t, err)

	got.PublicKey[0] = 9
	*got.AccountNumber = 5

	listed, err := cache.ListAccounts(t.Context(), listQuery)
	require.NoError(t, err)

	listed[0].PublicKey[0] = 8
	listed[0].AccountName = "changed"

	again, err := cache.GetAccount(t.Context(), query)
	require.NoError(t, err)

	// Assert: the last read still sees the cached account.
	require.Equal(t, testCachedAccounts()[0], *again)
}

// TestCacheAccountsWithoutUtxoView checks that account reads wanting a
// balance fail once the UTXO view is unavailable, including a list that
// matches no account, while reads that skip the balance still succeed.
func TestCacheAccountsWithoutUtxoView(t *testing.T) {
	t.Parallel()

	// Arrange a cache whose UTXO view a lost commit disabled.
	cache, _ := newTestAccountCache()
	cache.utxoErr = ErrUtxoCacheUnavailable

	name, bip44 := defaultAccountName, KeyScopeBIP0044
	query := GetAccountQuery{
		WalletID: cachedWalletID, Scope: KeyScopeBIP0084, Name: &name,
	}
	skip := query
	skip.SkipBalance = true
	emptyList := ListAccountsQuery{WalletID: cachedWalletID, Scope: &bip44}

	// Act.
	_, getErr := cache.GetAccount(t.Context(), query)
	_, listErr := cache.ListAccounts(t.Context(), emptyList)
	skipped, skipErr := cache.GetAccount(t.Context(), skip)

	// Assert.
	require.ErrorIs(t, getErr, ErrUtxoCacheUnavailable)
	require.ErrorIs(t, listErr, ErrUtxoCacheUnavailable)
	require.NoError(t, skipErr)
	require.Equal(t, defaultAccountName, skipped.AccountName)
}

// TestCacheAccountsAfterClose checks that every account read fails once the
// Store closed, including one that skips the balance.
func TestCacheAccountsAfterClose(t *testing.T) {
	t.Parallel()

	// Arrange a closed cache.
	cache, loads := newTestAccountCache()
	cache.Close()

	name := defaultAccountName
	query := GetAccountQuery{
		WalletID: cachedWalletID, Scope: KeyScopeBIP0084, Name: &name,
		SkipBalance: true,
	}

	// Act.
	_, getErr := cache.GetAccount(t.Context(), query)
	_, listErr := cache.ListAccounts(
		t.Context(), ListAccountsQuery{
			WalletID: cachedWalletID, SkipBalance: true,
		},
	)

	// Assert: both fail without reaching SQL.
	require.ErrorIs(t, getErr, dbruntime.ErrStoreUnhealthy)
	require.ErrorIs(t, listErr, dbruntime.ErrStoreUnhealthy)
	require.Zero(t, *loads)
}

// TestCacheStaleAccountsReadFromSQL checks that stale accounts are read from
// SQL on every read, without being cached again, and still get their
// balances from the UTXO view.
func TestCacheStaleAccountsReadFromSQL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		walletStale bool
	}{
		{name: "stale wallet", walletStale: true},
		{name: "all wallets stale"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange stale accounts.
			cache, loads := newTestAccountCache()
			cache.accountsStale = !tc.walletStale
			cache.wallets[cachedWalletID].accountsStale = tc.walletStale

			name := defaultAccountName
			query := GetAccountQuery{
				WalletID: cachedWalletID, Scope: KeyScopeBIP0084,
				Name: &name,
			}

			// Act: read twice.
			_, err := cache.GetAccount(t.Context(), query)
			require.NoError(t, err)

			info, err := cache.GetAccount(t.Context(), query)
			require.NoError(t, err)

			// Assert: each read loaded, and the balance is attached.
			require.Equal(t, 2, *loads)
			require.Equal(
				t, btcutil.Amount(1000), info.ConfirmedBalance,
			)
		})
	}
}

// TestCacheApplyAccountCounters checks that a counter update raises only its
// own branch, never lowers a counter, and that a replacement keeps a higher
// counter published while it ran.
func TestCacheApplyAccountCounters(t *testing.T) {
	t.Parallel()

	// Arrange the cached default account with external count 5.
	cache, _ := newTestAccountCache()
	view := cache.wallets[cachedWalletID]

	// Act: raise the external counter, try to lower it, raise the
	// internal counter, then replace the accounts with a list read before
	// those counters advanced.
	view.apply(CacheUpdate{
		Counters: []AccountCounter{
			{AccountID: 1, Next: 9},
			{AccountID: 1, Next: 7},
			{AccountID: 1, Internal: true, Next: 2},
			{AccountID: 99, Next: 1},
		},
	})
	counted := view.accounts.infos[0]

	replacement := testCachedAccounts()
	replacement[0].AccountName = "renamed"

	update := CacheUpdate{Accounts: replacement}
	update.prepare()
	view.apply(update)
	replaced := view.accounts.infos[0]

	// Assert.
	require.Equal(t, uint32(9), counted.ExternalKeyCount)
	require.Equal(t, uint32(2), counted.InternalKeyCount)
	require.Equal(t, "renamed", replaced.AccountName)
	require.Equal(t, uint32(9), replaced.ExternalKeyCount)
	require.Equal(t, uint32(2), replaced.InternalKeyCount)
}

// TestCacheUnknownCommits checks which cached facts a write with an unknown
// commit outcome disables: a UTXO write disables UTXO reads and balances, an
// account change makes that wallet's accounts stale, and a wallet creation
// makes every wallet's accounts stale.
func TestCacheUnknownCommits(t *testing.T) {
	t.Parallel()

	walletID := uint32(cachedWalletID)

	tests := []struct {
		name          string
		walletID      *uint32
		write         CacheWrite
		update        CacheUpdate
		wantUtxoErr   bool
		wantStale     bool
		wantAllStale  bool
		wantUtxoReads bool
	}{
		{
			name:          "utxo write",
			walletID:      &walletID,
			write:         UtxoWrite,
			update:        CacheUpdate{Tip: sql.NullInt64{Valid: true}},
			wantUtxoErr:   true,
			wantUtxoReads: false,
		},
		{
			name:     "counter write",
			walletID: &walletID,
			write:    CounterWrite,
			update: CacheUpdate{
				Counters: []AccountCounter{{AccountID: 1, Next: 9}},
			},
			wantStale:     true,
			wantUtxoReads: true,
		},
		{
			name:          "account write",
			walletID:      &walletID,
			write:         AccountWrite,
			update:        CacheUpdate{Accounts: testCachedAccounts()},
			wantStale:     true,
			wantUtxoReads: true,
		},
		{
			name:         "wallet creation",
			write:        UtxoWrite,
			update:       CacheUpdate{Accounts: []AccountInfo{}},
			wantUtxoErr:  true,
			wantAllStale: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange a commit whose outcome is unknown.
			cache, _ := newTestAccountCache()
			view := cache.wallets[cachedWalletID]
			lost := &dbruntime.AmbiguousTxCommitError{
				Err: errors.New("connection lost"),
			}

			// Act.
			err := cache.commit(
				t.Context(), tc.walletID, view, tc.write, tc.update,
				func() error { return lost },
			)
			_, utxoErr := cache.GetUtxo(
				t.Context(), GetUtxoQuery{
					WalletID: cachedWalletID,
					OutPoint: testLeaseOutPoint(),
				}, time.Now(),
			)

			// Assert.
			require.ErrorIs(t, err, dbruntime.ErrAmbiguousTxCommit)
			require.Equal(t, tc.wantUtxoErr, cache.utxoErr != nil)
			require.Equal(t, tc.wantStale, view.accountsStale)
			require.Equal(t, tc.wantAllStale, cache.accountsStale)
			require.Equal(t, tc.wantUtxoReads, utxoErr == nil)
		})
	}
}

// TestCacheAdmitsAccountWritesWithoutUtxoView checks that account and
// counter writes stay admitted after a lost UTXO commit, while UTXO writes
// and every write after Close are refused.
func TestCacheAdmitsAccountWritesWithoutUtxoView(t *testing.T) {
	t.Parallel()

	// Arrange one cache without a UTXO view and one closed cache.
	unavailable, _ := newTestAccountCache()
	unavailable.utxoErr = ErrUtxoCacheUnavailable

	closed, _ := newTestAccountCache()
	closed.Close()

	walletID := uint32(cachedWalletID)

	// Act and assert.
	_, err := unavailable.admitWrite(&walletID, UtxoWrite)
	require.ErrorIs(t, err, ErrUtxoCacheUnavailable)

	for _, write := range []CacheWrite{AccountWrite, CounterWrite} {
		view, err := unavailable.admitWrite(&walletID, write)
		require.NoError(t, err)
		require.NotNil(t, view)

		_, err = closed.admitWrite(&walletID, write)
		require.ErrorIs(t, err, dbruntime.ErrStoreUnhealthy)
	}
}

// TestAccountCountersRecord checks that a recorded counter keeps its account
// and branch, and that an index outside the uint32 range fails.
func TestAccountCountersRecord(t *testing.T) {
	t.Parallel()

	var counters AccountCounters

	err := counters.Record(7, true, 12)
	require.NoError(t, err)

	err = counters.Record(7, false, math.MaxUint32+1)
	require.ErrorIs(t, err, ErrCastingOverflow)

	require.Equal(
		t,
		AccountCounters{{AccountID: 7, Internal: true, Next: 12}},
		counters,
	)
}
