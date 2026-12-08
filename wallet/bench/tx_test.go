package bench

import (
	"runtime"
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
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

// BenchmarkCreateTransaction measures persistent CreateTransaction authoring on
// one native SQL backend while resetting the internal change branch outside
// timing.
func BenchmarkCreateTransaction(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, fixture *sqlBenchmarkFixture,
			w *wallet.Wallet, _ *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			// Snapshot the BIP86 internal change branch cursor so each untimed
			// reset deletes the persisted change address and restores the
			// derivation index without disturbing UTXOs or transactions.
			branch := fixture.captureDerivedBranch(
				b, w.ID(), waddrmgr.KeyScopeBIP0086,
				waddrmgr.DefaultAccountNum, true,
			)
			scopedAccount := wallet.ScopedAccount{
				AccountName: waddrmgr.DefaultAccountName,
				KeyScope:    waddrmgr.KeyScopeBIP0086,
			}
			extScript := bwtest.NodeBenchmarkExternalScript(b)
			intent := &wallet.TxIntent{
				Outputs: []wire.TxOut{
					*wire.NewTxOut(
						bwtest.NodeBenchmarkSpendAmount,
						extScript,
					),
				},
				Inputs: &wallet.InputsPolicy{
					Strategy: wallet.CoinSelectionLargest,
					MinConfs: bwtest.
						NodeBenchmarkSpendMinConfs,
					Source: &scopedAccount,
				},
				ChangeSource: &scopedAccount,
				FeeRate: btcunit.NewSatPerKVByte(
					bwtest.
						NodeBenchmarkSpendFeeRateSatPerKVByte,
				),
				DryRun: false,
			}

			return bwtest.WriteBenchmarkOps{
				Write: func() error {
					tx, err := w.CreateTransaction(
						ctx, intent,
					)
					runtime.KeepAlive(tx)

					return err
				},
				Reset: func() error {
					return branch.reset(ctx)
				},
			}
		},
	)
}

// BenchmarkFundPsbt measures persistent FundPsbt funding on one native SQL
// backend while releasing selected input leases and resetting change outside
// timing.
func BenchmarkFundPsbt(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, fixture *sqlBenchmarkFixture,
			w *wallet.Wallet, _ *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			// Snapshot the BIP86 internal change branch so each untimed reset
			// deletes the derived change row after releasing leased inputs.
			branch := fixture.captureDerivedBranch(
				b, w.ID(), waddrmgr.KeyScopeBIP0086,
				waddrmgr.DefaultAccountNum, true,
			)
			scopedAccount := wallet.ScopedAccount{
				AccountName: waddrmgr.DefaultAccountName,
				KeyScope:    waddrmgr.KeyScopeBIP0086,
			}
			packet := bwtest.NewNodeBenchmarkPsbtPacket(
				b, bwtest.NodeBenchmarkExternalScript(b),
			)
			intent := &wallet.FundIntent{
				Packet: packet,
				Policy: &wallet.InputsPolicy{
					Strategy: wallet.CoinSelectionLargest,
					MinConfs: bwtest.
						NodeBenchmarkSpendMinConfs,
					Source: &scopedAccount,
				},
				FeeRate: btcunit.NewSatPerKVByte(
					bwtest.
						NodeBenchmarkSpendFeeRateSatPerKVByte,
				),
				ChangeSource: &scopedAccount,
				NoLease:      false,
			}

			var funded *wallet.FundResult

			// Measure persistent PSBT funding with input leases,
			// then release leases and reset change outside timing
			// so coin selection keeps seeing the same UTXOs.
			return bwtest.WriteBenchmarkOps{
				Write: func() error {
					res, err := w.FundPsbt(ctx, intent)
					funded = res

					return err
				},
				Reset: func() error {
					ins := funded.Packet.UnsignedTx.TxIn
					for _, txIn := range ins {
						op := txIn.PreviousOutPoint
						err := w.ReleaseOutput(
							ctx, funded.LeaseID, op,
						)
						if err != nil {
							return err
						}
					}

					return branch.reset(ctx)
				},
			}
		},
	)
}

// BenchmarkLabelTx measures in-place LabelTx updates on one native SQL
// backend by pre-seeding one label and alternating equal-length labels.
func BenchmarkLabelTx(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, _ *sqlBenchmarkFixture, w *wallet.Wallet,
			_ *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			txHash := SQLBenchmarkTarget(b, w).OutPoint.Hash

			// Pre-seed a label once before timing so each timed
			// call updates an existing equal-length label.
			err := w.LabelTx(
				ctx, txHash, bwtest.NodeBenchmarkTxLabelInitial,
			)
			require.NoError(b, err)

			labels := [2]string{
				bwtest.NodeBenchmarkTxLabelAlternate,
				bwtest.NodeBenchmarkTxLabelInitial,
			}
			idx := 0

			return bwtest.WriteBenchmarkOps{
				Write: func() error {
					label := labels[idx&1]
					idx++

					return w.LabelTx(ctx, txHash, label)
				},
			}
		},
	)
}

// BenchmarkDeleteUnconfirmedTx measures DeleteUnconfirmedTx on one native SQL
// backend while broadcasting the deterministic spend tx outside timing.
func BenchmarkDeleteUnconfirmedTx(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, _ *sqlBenchmarkFixture, w *wallet.Wallet,
			chain *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			tx := prepareSQLBroadcastTx(b, w)
			txHash := tx.TxHash()

			// Clear mempool state and rebroadcast outside timing
			// before DeleteUnconfirmedTx so it removes a fresh tx.
			return bwtest.WriteBenchmarkOps{
				Prepare: func() error {
					chain.Reset()

					return w.Broadcast(ctx, tx, "")
				},
				Write: func() error {
					return w.DeleteUnconfirmedTx(
						ctx, txHash,
					)
				},
			}
		},
	)
}
