package bench

import (
	"fmt"
	"testing"

	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
)

// BenchmarkListTxnsLabel looks one transaction up by its label over the same
// full range as BenchmarkListTxns. Comparing the two shows what the label
// filter saves over listing the history and filtering it in the caller.
func BenchmarkListTxnsLabel(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			_ bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			ctx := b.Context()
			query := wallet.TxQuery{
				StartHeight: 0,
				EndHeight:   -1,
			}

			txns, err := w.ListTxns(ctx, query)
			require.NoError(b, err)

			// The saved history carries no labels. Give every row of the
			// private copy its own one, so the label index covers the
			// whole history.
			for i, txn := range txns {
				err := w.LabelTx(ctx, txn.Hash, fmt.Sprintf("send-%d", i))
				require.NoError(b, err)
			}

			// An empty result would time as a fast read, so check the
			// match once before timing.
			target := len(txns) / 2
			query.Label = fmt.Sprintf("send-%d", target)

			matches, err := w.ListTxns(ctx, query)
			require.NoError(b, err)
			require.Len(b, matches, 1)
			require.Equal(b, txns[target].Hash, matches[0].Hash)

			return func() error {
				_, err := w.ListTxns(ctx, query)

				return err
			}
		},
	)
}
