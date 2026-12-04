package sqlite

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"github.com/stretchr/testify/require"
)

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
