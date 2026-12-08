package bench

import (
	"runtime"
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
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

// prepareSQLBroadcastTx constructs a deterministic 1-in/2-out spend tx from
// the first two cooperative UTXOs for SQL Broadcast and DeleteUnconfirmedTx
// benchmarks.
func prepareSQLBroadcastTx(b *testing.B, w *wallet.Wallet) *wire.MsgTx {
	b.Helper()

	const targetCount = 2

	targets := benchmarkPointReadTargets(b, w, targetCount)

	return bwtest.BuildNodeBenchmarkSpendTx(
		b, targets[0].OutPoint, int64(targets[0].Amount),
		targets[1].PkScript,
	)
}

// BenchmarkBroadcast measures SQL tx broadcasting onto the fake mempool chain
// while keeping mempool reset and unconfirmed tx deletion outside timing.
func BenchmarkBroadcast(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, _ *sqlBenchmarkFixture, w *wallet.Wallet,
			chain *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			tx := prepareSQLBroadcastTx(b, w)
			txHash := tx.TxHash()

			// Reset both the simulated mempool and unconfirmed wallet tx record
			// outside timing so every timed Broadcast inserts a fresh tx.
			return bwtest.WriteBenchmarkOps{
				Write: func() error {
					return w.Broadcast(ctx, tx, "")
				},
				Reset: func() error {
					chain.Reset()

					return w.DeleteUnconfirmedTx(ctx, txHash)
				},
			}
		},
	)
}
