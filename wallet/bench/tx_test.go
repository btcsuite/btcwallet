package bench

import (
	"runtime"
	"testing"

	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
)

// BenchmarkGetTx selects one native SQL backend on shared node data.
func BenchmarkGetTx(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			hash := SQLBenchmarkTarget(b, w).OutPoint.Hash
			ctx := b.Context()

			return func() error {
				_, err := w.GetTx(ctx, hash)

				return err
			}
		},
	)
}

// BenchmarkGetTxDifferent reads a different existing item on each call.
func BenchmarkGetTxDifferent(b *testing.B) {
	runSQLPointReads(b, false, wallet.ErrTxNotFound, prepareGetTx)
}

// BenchmarkGetTxNotFound reads a different missing item on each call.
func BenchmarkGetTxNotFound(b *testing.B) {
	runSQLPointReads(b, true, wallet.ErrTxNotFound, prepareGetTx)
}

// prepareGetTx resolves all lookup inputs before timing.
func prepareGetTx(b *testing.B, w *wallet.Wallet,
	_ bwtest.NodeBenchmarkWorkload, count int, missing bool) func(int) error {

	b.Helper()

	targets := benchmarkReadTargets(b, w, count, missing)
	ctx := b.Context()

	// Retain the native result so its construction is part of the read.
	return func(i int) error {
		result, err := w.GetTx(ctx, targets[i].OutPoint.Hash)
		runtime.KeepAlive(result)

		return err
	}
}

// BenchmarkListTxns selects one native SQL backend on shared node data.
func BenchmarkListTxns(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			ctx := b.Context()
			query := wallet.TxQuery{
				StartHeight: 0,
				EndHeight:   -1,
			}

			return func() error {
				_, err := w.ListTxns(ctx, query)

				return err
			}
		},
	)
}
