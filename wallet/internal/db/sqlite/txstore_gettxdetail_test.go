package sqlite

import (
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"github.com/stretchr/testify/require"
)

// TestTxHashesJSON verifies that txHashesJSON encodes hashes in stored byte
// order, which is what the owned-input query compares after unhex.
func TestTxHashesJSON(t *testing.T) {
	t.Parallel()

	// Arrange: Use hashes whose first and last bytes differ, so a reversed
	// (display-order) encoding would not match.
	var first, second chainhash.Hash

	first[0] = 0x01
	first[31] = 0xff
	second[0] = 0xab

	tests := []struct {
		name   string
		hashes []chainhash.Hash
		want   string
	}{
		{
			name:   "empty",
			hashes: nil,
			want:   "[]",
		},
		{
			name:   "two hashes",
			hashes: []chainhash.Hash{first, second},
			want: `["01` + strings.Repeat("00", 30) + `ff","ab` +
				strings.Repeat("00", 31) + `"]`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: Encode the hashes.
			got := txHashesJSON(test.hashes)

			// Assert: The JSON lists each hash's stored bytes in hex.
			require.Equal(t, test.want, got)
		})
	}
}

// TestTxOwnedEdgeQueryPlansStartFromRow guards the unified GetTxDetailByHash
// query against plans that walk the wallet's addresses or credits before
// reaching the requested transaction row.
func TestTxOwnedEdgeQueryPlansStartFromRow(t *testing.T) {
	t.Parallel()

	// Arrange: Use the migrated schema without planner statistics and
	// prepare EXPLAIN QUERY PLAN for GetTxDetailByHash.
	store, closeStore := newTestStore(t)
	t.Cleanup(closeStore)

	// Act: Explain the unified GetTxDetailByHash query for one wallet and
	// transaction hash.
	rows, err := store.db.QueryContext(
		t.Context(), "EXPLAIN QUERY PLAN "+sqlc.GetTxDetailByHash,
		int64(1), make([]byte, chainhash.HashSize),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, rows.Close()) })

	var details []string
	for rows.Next() {
		var (
			id, parent, unused int
			detail             string
		)

		require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))
		details = append(details, detail)
	}

	require.NoError(t, rows.Err())
	require.NotEmpty(t, details)

	// Assert: The plan starts with an indexed hash lookup on transactions
	// and never falls back to a table SCAN in the base query or correlated
	// edge subqueries.
	require.Equal(
		t,
		"SEARCH t USING INDEX sqlite_autoindex_transactions_2 "+
			"(wallet_id=? AND tx_hash=?)",
		details[0],
	)

	for _, detail := range details {
		require.NotContains(
			t, detail, "SCAN ", "unexpected scan step: %s", detail,
		)
	}
}
