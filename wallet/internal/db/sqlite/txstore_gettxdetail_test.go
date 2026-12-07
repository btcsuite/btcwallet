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

// TestTxOwnedEdgeQueryPlansStartFromRow guards the GetTxDetail edge queries
// against plans that walk the wallet's addresses or credits before reaching
// the requested transaction row.
func TestTxOwnedEdgeQueryPlansStartFromRow(t *testing.T) {
	t.Parallel()

	// Arrange: Use the migrated schema without planner statistics.
	store, closeStore := newTestStore(t)
	t.Cleanup(closeStore)

	tests := []struct {
		name      string
		query     string
		args      []any
		wantFirst string
	}{
		{
			name:  "owned outputs",
			query: sqlc.ListTxOwnedOutputs,
			args:  []any{int64(2), int64(1)},
			wantFirst: "SEARCH u USING INDEX sqlite_autoindex_utxos_1 " +
				"(tx_id=?)",
		},
		{
			name:  "owned inputs",
			query: sqlc.ListTxOwnedInputs,
			args:  []any{int64(1), int64(2)},
			wantFirst: "SEARCH i USING PRIMARY KEY " +
				"(wallet_id=? AND tx_id=?)",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: Explain the query for one wallet and one row.
			rows, err := store.db.QueryContext(
				t.Context(), "EXPLAIN QUERY PLAN "+test.query,
				test.args...,
			)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, rows.Close()) })

			var details []string
			for rows.Next() {
				var (
					id, parent, unused int
					detail             string
				)

				require.NoError(t, rows.Scan(
					&id, &parent, &unused, &detail,
				))
				details = append(details, detail)
			}

			require.NoError(t, rows.Err())

			// Assert: The plan starts from the requested row and every
			// later step is an index search.
			require.Equal(t, test.wantFirst, details[0])

			for _, detail := range details {
				require.True(t, strings.HasPrefix(detail, "SEARCH "),
					"unexpected plan step: %s", detail)
			}
		})
	}
}
