package sqlite

import (
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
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
