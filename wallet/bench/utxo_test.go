package bench

import (
	"runtime"
	"testing"

	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
)

// BenchmarkGetUtxo selects one native SQL backend on shared node data.
func BenchmarkGetUtxo(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			point := SQLBenchmarkTarget(b, w).OutPoint
			ctx := b.Context()

			return func() error {
				_, err := w.GetUtxo(ctx, point)

				return err
			}
		},
	)
}

// BenchmarkGetUtxoDifferent reads a different existing item on each call.
func BenchmarkGetUtxoDifferent(b *testing.B) {
	runSQLPointReads(b, false, wallet.ErrUnknownOutput, prepareGetUtxo)
}

// BenchmarkGetUtxoNotFound reads a different missing item on each call.
func BenchmarkGetUtxoNotFound(b *testing.B) {
	runSQLPointReads(b, true, wallet.ErrUnknownOutput, prepareGetUtxo)
}

// prepareGetUtxo resolves all lookup inputs before timing.
func prepareGetUtxo(b *testing.B, w *wallet.Wallet,
	_ bwtest.NodeBenchmarkWorkload, count int, missing bool) func(int) error {

	b.Helper()

	targets := benchmarkReadTargets(b, w, count, missing)
	ctx := b.Context()

	// Retain the native result so its construction is part of the read.
	return func(i int) error {
		result, err := w.GetUtxo(ctx, targets[i].OutPoint)
		runtime.KeepAlive(result)

		return err
	}
}

// BenchmarkListUnspent selects one native SQL backend on shared node
// data.
func BenchmarkListUnspent(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			query := wallet.UtxoQuery{
				Account: workload.Account, MinConfs: workload.MinConfs,
				MaxConfs: workload.MaxConfs,
			}
			ctx := b.Context()

			return func() error {
				_, err := w.ListUnspent(ctx, query)

				return err
			}
		},
	)
}
