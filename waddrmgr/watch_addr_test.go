package waddrmgr

import (
	"crypto/sha256"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/stretchr/testify/require"
)

// walkWatchAddrs walks the watch addresses of the manager's current database
// snapshot and returns them encoded. It is safe to call from any goroutine.
func walkWatchAddrs(tb testing.TB, db walletdb.DB,
	mgr *Manager) ([]string, error) {

	tb.Helper()

	var addrs []string

	err := walletdb.View(db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgrNamespaceKey)

		return mgr.ForEachWatchAddress(
			tb.Context(), ns, func(addr address.Address) error {
				addrs = append(addrs, addr.String())

				return nil
			},
		)
	})

	return addrs, err
}

// collectWatchAddrs is walkWatchAddrs for the test goroutine, failing the test
// on error.
func collectWatchAddrs(t *testing.T, db walletdb.DB, mgr *Manager) []string {
	t.Helper()

	addrs, err := walkWatchAddrs(t, db, mgr)
	require.NoError(t, err)

	return addrs
}

// deriveWatchAddrs persists count new addresses on the given branch of the
// default account in scope.
func deriveWatchAddrs(tb testing.TB, db walletdb.DB, mgr *Manager,
	scope KeyScope, internal bool, count uint32) []ManagedAddress {

	tb.Helper()

	scoped, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(tb, err)

	var addrs []ManagedAddress

	err = walletdb.Update(db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)
		if internal {
			addrs, err = scoped.NextInternalAddresses(
				ns, DefaultAccountNum, count,
			)
		} else {
			addrs, err = scoped.NextExternalAddresses(
				ns, DefaultAccountNum, count,
			)
		}

		return err
	})
	require.NoError(tb, err)

	return addrs
}

// watchAddrMemoLen returns the number of rows memoized.
func watchAddrMemoLen(mgr *Manager) int {
	mgr.watchAddrMtx.Lock()
	defer mgr.watchAddrMtx.Unlock()

	return len(mgr.watchAddrs)
}

// TestForEachWatchAddressMemo verifies that ForEachWatchAddress decodes each
// address row once and serves later walks from its memo, while each walk still
// takes its membership from its own database snapshot. The chain syncer walks
// every watched address on each catch-up batch, so re-deriving every row on
// every walk made catch-up on a large KVDB wallet slower than block arrival
// (lnd#11834).
func TestForEachWatchAddressMemo(t *testing.T) {
	t.Parallel()

	teardown, db, mgr := setupManager(t)
	t.Cleanup(teardown)

	// Arrange: Persist external and internal addresses across two default
	// scopes, so the walk decodes both P2WKH and P2TR rows.
	derived := deriveWatchAddrs(t, db, mgr, KeyScopeBIP0084, false, 5)
	derived = append(
		derived, deriveWatchAddrs(t, db, mgr, KeyScopeBIP0084, true, 5)...,
	)
	derived = append(
		derived, deriveWatchAddrs(t, db, mgr, KeyScopeBIP0086, false, 3)...,
	)

	want := make([]string, 0, len(derived))
	for _, addr := range derived {
		want = append(want, addr.Address().String())
	}

	// Act: Walk twice.
	first := collectWatchAddrs(t, db, mgr)
	second := collectWatchAddrs(t, db, mgr)

	// Assert: The decoding walk derives the same addresses the manager
	// handed out, the memo holds one entry per visited row, and the
	// memoized walk returns the same addresses as the decoding walk.
	require.ElementsMatch(t, want, first)
	require.Equal(t, 13, watchAddrMemoLen(mgr))
	require.Equal(t, first, second)

	// Arrange: Replace the memo entry of one persisted row with a sentinel
	// address that the row cannot decode to.
	target := derived[0].Address()
	key := watchAddrKey{
		scope:   KeyScopeBIP0084,
		account: DefaultAccountNum,
		id:      sha256.Sum256(target.ScriptAddress()),
	}

	sentinel, err := address.NewAddressPubKeyHash(
		make([]byte, 20), &chaincfg.MainNetParams,
	)
	require.NoError(t, err)

	mgr.watchAddrMtx.Lock()
	mgr.watchAddrs[key] = sentinel
	mgr.watchAddrMtx.Unlock()

	// Act: Walk again.
	planted := collectWatchAddrs(t, db, mgr)

	// Assert: The walk served the row from the memo instead of deriving
	// its key again.
	require.Contains(t, planted, sentinel.String())
	require.NotContains(t, planted, target.String())

	// Arrange: Persist more rows after the memo was filled.
	added := deriveWatchAddrs(t, db, mgr, KeyScopeBIP0084, false, 2)

	// Act: Walk again.
	extended := collectWatchAddrs(t, db, mgr)

	// Assert: Rows new to this snapshot are decoded and memoized.
	require.Len(t, extended, 15)
	require.Equal(t, 15, watchAddrMemoLen(mgr))

	for _, addr := range added {
		require.Contains(t, extended, addr.Address().String())
	}

	// Act: Close the manager.
	mgr.Close()

	// Assert: Close releases the memo.
	require.Zero(t, watchAddrMemoLen(mgr))
}

// TestForEachWatchAddressAccountRewrite verifies that a memoized row rewritten
// by another account decodes to the new account's address. P2PKH and P2WKH of
// one key share a row key, so an account with a P2PKH schema that derives the
// same key as a P2WKH account rewrites that row in place.
func TestForEachWatchAddressAccountRewrite(t *testing.T) {
	t.Parallel()

	teardown, db, mgr := setupManager(t)
	t.Cleanup(teardown)

	// Arrange: Derive the first external P2WKH address of the default
	// account and walk once so the memo holds its row.
	p2wkh := deriveWatchAddrs(t, db, mgr, KeyScopeBIP0084, false, 1)[0]
	collectWatchAddrs(t, db, mgr)

	// Import the same account key as a watch-only account with a P2PKH
	// schema, and derive its first external address. It has the same key
	// hash as the P2WKH address, so it rewrites that row.
	scoped, err := mgr.FetchScopedKeyManager(KeyScopeBIP0084)
	require.NoError(t, err)

	var p2pkh []ManagedAddress

	err = walletdb.Update(db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		props, err := scoped.AccountProperties(ns, DefaultAccountNum)
		if err != nil {
			return err
		}

		account, err := scoped.NewAccountWatchingOnly(
			ns, "rewrite", props.AccountPubKey, 0,
			&ScopeAddrSchema{
				ExternalAddrType: PubKeyHash,
				InternalAddrType: PubKeyHash,
			},
		)
		if err != nil {
			return err
		}

		p2pkh, err = scoped.NextExternalAddresses(ns, account, 1)

		return err
	})
	require.NoError(t, err)
	require.Equal(
		t, p2wkh.Address().ScriptAddress(),
		p2pkh[0].Address().ScriptAddress(),
	)

	// Act: Walk again.
	addrs := collectWatchAddrs(t, db, mgr)

	// Assert: The walk decodes the rewritten row as the P2PKH address
	// rather than serving the P2WKH address memoized for the old row.
	require.Equal(t, []string{p2pkh[0].Address().String()}, addrs)
}

// TestForEachWatchAddressRowKinds verifies that the memo leaves the walk's
// selection unchanged: a custom scope's external rows stay out of the walk and
// the memo, and an imported key row is decoded and memoized like a derived one.
func TestForEachWatchAddressRowKinds(t *testing.T) {
	t.Parallel()

	teardown, db, mgr := setupManager(t)
	t.Cleanup(teardown)

	// Arrange: Create a custom scope, derive both branches in it, and import
	// a raw public key into a default scope.
	customScope := KeyScope{Purpose: 1017, Coin: 1}

	err := walletdb.Update(db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		err := mgr.Unlock(ns, privPassphrase)
		if err != nil {
			return err
		}

		_, err = mgr.NewScopedKeyManager(
			ns, customScope, ScopeAddrMap[KeyScopeBIP0084],
		)

		return err
	})
	require.NoError(t, err)

	deriveWatchAddrs(t, db, mgr, customScope, false, 2)
	internal := deriveWatchAddrs(t, db, mgr, customScope, true, 2)

	scoped, err := mgr.FetchScopedKeyManager(KeyScopeBIP0084)
	require.NoError(t, err)

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	var imported ManagedAddress

	err = walletdb.Update(db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		imported, err = scoped.ImportPublicKey(
			ns, privKey.PubKey(), nil,
		)

		return err
	})
	require.NoError(t, err)

	want := []string{imported.Address().String()}
	for _, addr := range internal {
		want = append(want, addr.Address().String())
	}

	// Act: Walk twice.
	first := collectWatchAddrs(t, db, mgr)
	second := collectWatchAddrs(t, db, mgr)

	// Assert: Both walks return the custom scope's internal rows and the
	// imported row, and the memo holds exactly those rows.
	require.ElementsMatch(t, want, first)
	require.Equal(t, first, second)
	require.Equal(t, len(want), watchAddrMemoLen(mgr))
}

// TestForEachWatchAddressConcurrent verifies that concurrent walks share the
// memo safely and each returns the full watch set. Run it with -race.
func TestForEachWatchAddressConcurrent(t *testing.T) {
	t.Parallel()

	teardown, db, mgr := setupManager(t)
	t.Cleanup(teardown)

	// Arrange: Persist addresses in two default scopes.
	deriveWatchAddrs(t, db, mgr, KeyScopeBIP0084, false, 20)
	deriveWatchAddrs(t, db, mgr, KeyScopeBIP0086, true, 20)

	// Act: Walk from several goroutines while the memo is still empty.
	const walkers = 4

	results := make([][]string, walkers)
	errs := make([]error, walkers)

	var wg sync.WaitGroup
	for i := range walkers {
		wg.Go(func() {
			results[i], errs[i] = walkWatchAddrs(t, db, mgr)
		})
	}

	wg.Wait()

	// Assert: Every walk returns the same 40 addresses, and the memo holds
	// each row once.
	for i := range walkers {
		require.NoError(t, errs[i])
		require.Len(t, results[i], 40)
		require.Equal(t, results[0], results[i])
	}

	require.Equal(t, 40, watchAddrMemoLen(mgr))
}

// BenchmarkForEachWatchAddress measures one watch address walk over a wallet
// with 2000 rows, with an empty memo (every row derived) and with a memo
// filled by an earlier walk (the chain syncer's steady state).
func BenchmarkForEachWatchAddress(b *testing.B) {
	teardown, db, mgr := setupManager(b)
	b.Cleanup(teardown)

	deriveWatchAddrs(b, db, mgr, KeyScopeBIP0084, false, 1000)
	deriveWatchAddrs(b, db, mgr, KeyScopeBIP0086, false, 1000)

	// Count rows rather than encode them, so the timing is the walk's.
	walk := func(b *testing.B) {
		b.Helper()

		var n int

		err := walletdb.View(db, func(tx walletdb.ReadTx) error {
			ns := tx.ReadBucket(waddrmgrNamespaceKey)

			return mgr.ForEachWatchAddress(
				b.Context(), ns, func(address.Address) error {
					n++

					return nil
				},
			)
		})
		require.NoError(b, err)
		require.Equal(b, 2000, n)
	}

	b.Run("empty memo", func(b *testing.B) {
		for b.Loop() {
			b.StopTimer()
			mgr.watchAddrMtx.Lock()
			mgr.watchAddrs = nil
			mgr.watchAddrMtx.Unlock()
			b.StartTimer()

			walk(b)
		}
	})

	b.Run("filled memo", func(b *testing.B) {
		walk(b)

		for b.Loop() {
			walk(b)
		}
	})
}
