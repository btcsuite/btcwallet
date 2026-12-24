package chain

import (
	"errors"
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/stretchr/testify/require"
)

// TestIsBlockPrunedErr checks that isBlockPrunedErr recognizes Core's
// pruned-block reply whether or not it is wrapped. GetBlocks only falls back
// to fetching pruned blocks from peers when this matches, and its batch path
// wraps the RPC error before returning it.
func TestIsBlockPrunedErr(t *testing.T) {
	t.Parallel()

	// Hold the RPC error as an error value, as the batch path does when it
	// wraps what rpcclient returned.
	var pruned error = &btcjson.RPCError{
		Code:    btcjson.ErrRPCMisc,
		Message: errBlockPrunedStr,
	}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "bare pruned error",
			err:  pruned,
			want: true,
		},
		{
			name: "wrapped pruned error",
			err:  fmt.Errorf("receive block: %w", pruned),
			want: true,
		},
		{
			name: "other misc rpc error",
			err: &btcjson.RPCError{
				Code:    btcjson.ErrRPCMisc,
				Message: "Block not found",
			},
			want: false,
		},
		{
			name: "same message other code",
			err: &btcjson.RPCError{
				Code:    btcjson.ErrRPCInvalidParameter,
				Message: errBlockPrunedStr,
			},
			want: false,
		},
		{
			name: "plain error with pruned text",
			err:  errors.New(errBlockPrunedStr),
			want: false,
		},
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, isBlockPrunedErr(tc.err))
		})
	}
}
