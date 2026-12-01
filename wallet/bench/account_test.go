package bench

import (
	"runtime"
	"testing"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
)

// BenchmarkGetAccount selects one native SQL backend on shared node data.
func BenchmarkGetAccount(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			ctx := b.Context()

			return func() error {
				result, err := w.GetAccount(
					ctx, waddrmgr.KeyScopeBIP0086,
					"default",
				)

				// Retain the complete result so the
				// call includes its construction.
				runtime.KeepAlive(result)

				return err
			}
		},
	)
}

// BenchmarkGetAccountDifferent reads a different existing item on each call.
func BenchmarkGetAccountDifferent(b *testing.B) {
	runSQLPointReads(b, false, wallet.ErrAccountNotFound, prepareGetAccount)
}

// BenchmarkGetAccountNotFound reads a different missing item on each call.
func BenchmarkGetAccountNotFound(b *testing.B) {
	runSQLPointReads(b, true, wallet.ErrAccountNotFound, prepareGetAccount)
}

// prepareGetAccount resolves all lookup inputs before timing.
func prepareGetAccount(b *testing.B, w *wallet.Wallet,
	workload bwtest.NodeBenchmarkWorkload, count int,
	missing bool) func(int) error {

	b.Helper()

	scopes, names := bwtest.NodeBenchmarkAccountReadTargets(
		b, workload, count, missing,
	)
	ctx := b.Context()

	// Retain the native result so its construction is part of the read.
	return func(i int) error {
		result, err := w.GetAccount(ctx, scopes[i], names[i])
		runtime.KeepAlive(result)

		return err
	}
}

// BenchmarkListAccounts selects one native SQL backend on shared node
// data.
func BenchmarkListAccounts(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			ctx := b.Context()

			return func() error {
				_, err := w.ListAccounts(ctx)

				return err
			}
		},
	)
}
