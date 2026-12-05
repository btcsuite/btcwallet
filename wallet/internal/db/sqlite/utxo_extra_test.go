package sqlite

import (
	"database/sql"
	"database/sql/driver"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"github.com/stretchr/testify/require"
)

// TestUtxoSnapshotObserverLoss verifies that losing the fixed observer leaves
// the ordinary SQL listing available without a reusable revision.
func TestUtxoSnapshotObserverLoss(t *testing.T) {
	t.Parallel()

	// Arrange: Open a WAL Store and obtain a proof using its observer.
	identity, err := db.NewDatabaseIdentity(&chaincfg.RegressionNetParams, nil)
	require.NoError(t, err)
	store, err := NewStore(t.Context(), Config{
		DBPath:   filepath.Join(t.TempDir(), "wallet.db"),
		Identity: identity,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	query := db.ListUtxosQuery{}
	want, proof, err := store.ListUTXOSnapshot(t.Context(), query)
	require.NoError(t, err)
	require.NotEmpty(t, proof)

	// Act: Report a bad driver connection so database/sql retires the
	// observer, then ask the Store for the same listing again.
	err = store.utxoCacheReader.Raw(func(any) error {
		return driver.ErrBadConn
	})
	require.ErrorIs(t, err, driver.ErrBadConn)
	rows, proof, err := store.ListUTXOSnapshot(t.Context(), query)

	// Assert: Normal queries still work, but the old proof cannot be reused.
	require.NoError(t, err)
	require.Equal(t, want, rows)
	require.Empty(t, proof)
}

// TestUtxoInfoFromSqliteRowInvalidOutputIndex verifies sqlite row decoding.
func TestUtxoInfoFromSqliteRowInvalidOutputIndex(t *testing.T) {
	t.Parallel()

	hash := chainhash.Hash{13}
	_, err := utxoInfoFromRow(
		hash[:], -1, 1000, []byte{0x57}, time.Unix(888, 0), false,
		sql.NullInt64{},
	)
	require.ErrorContains(t, err, "utxo output index")
}

// TestUtxoInfoFromSqliteRowInvalidBlockHeight verifies sqlite row decoding.
func TestUtxoInfoFromSqliteRowInvalidBlockHeight(t *testing.T) {
	t.Parallel()

	hash := chainhash.Hash{14}
	_, err := utxoInfoFromRow(
		hash[:], 0, 1000, []byte{0x58}, time.Unix(999, 0), false,
		sql.NullInt64{Int64: -1, Valid: true},
	)
	require.ErrorContains(t, err, "utxo block height")
}

// TestListUtxosQueryPlanScopedToWallet guards against scanning other
// wallets' credits before checking which wallet owns each transaction.
func TestListUtxosQueryPlanScopedToWallet(t *testing.T) {
	t.Parallel()

	// Arrange: Use the migrated schema without planner statistics. This
	// exposes the credit-first plan without populating a large wallet.
	store, closeStore := newTestStore(t)
	t.Cleanup(closeStore)

	// Act: Explain the prepared listing with a wallet ID and the
	// confirmation bounds used by an unfiltered Wallet request.
	rows, err := store.db.QueryContext(
		t.Context(), "EXPLAIN QUERY PLAN "+sqlc.ListUtxos,
		leaseNow(time.Now().UTC()), int64(2), nil, nil, nil, nil,
		int64(0), int64(2147483647),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, rows.Close()) })

	// Assert: The outer listing starts with wallet-keyed transactions.
	// An unrestricted credit scan visits other wallets before filtering.
	var walletSearch bool
	for rows.Next() {
		var (
			id, parent, unused int
			detail             string
		)

		require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))

		if parent != 0 {
			continue
		}

		creditScan := detail == "SCAN u" || strings.HasPrefix(detail, "SCAN u ")
		require.False(t, creditScan, "unrestricted credit scan: %s", detail)

		walletSearch = walletSearch || (strings.HasPrefix(detail,
			"SEARCH t ") && strings.Contains(detail, "(wallet_id=?"))
	}

	require.NoError(t, rows.Err())
	require.True(t, walletSearch, "expected wallet-scoped transaction access")
}
