package bench

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
)

// TestPrepareStartToSyncedFixture builds exactly one closed startup fixture
// via the native backend's preparation path, without running a benchmark.
func TestPrepareStartToSyncedFixture(t *testing.T) {
	t.Parallel()

	// Arrange: select the runner's requested fixture from the shared case
	// list so ordinary tests skip before touching a backend.
	scenario := bwtest.SyncBenchmarkPreparationCase(t)

	// Act: prepare and close the native Wallet baseline and its shared
	// Bitcoin Core target through the existing backend helper.
	_, fixture, target := prepareSQLSyncBenchmarkWallet(t, scenario)

	// Assert: the saved baseline and chain target are available for later
	// runs to restore from disk.
	require.FileExists(t, fixture)
	require.DirExists(t, target)
}

// BenchmarkStartToSynced restores closed build-selected SQL storage before
// each sample. Only Manager.Start through exact public readiness is timed,
// including observation, with native SQLite and PostgreSQL fixtures.
func BenchmarkStartToSynced(b *testing.B) {
	benchmarkStartToSynced(b, wallet.SyncMethodFullBlocks)
}

// BenchmarkStartToSyncedCFilters forces compact filters on the same native SQL
// fixtures, making an unavailable filter source a failure rather than Auto.
func BenchmarkStartToSyncedCFilters(b *testing.B) {
	benchmarkStartToSynced(b, wallet.SyncMethodCFilters)
}

// benchmarkStartToSynced keeps both strategies on the existing closed restore
// and public readiness boundary; preparation remains independent of the mode.
func benchmarkStartToSynced(b *testing.B, method wallet.SyncMethod) {
	b.Helper()

	for _, scenario := range bwtest.SyncBenchmarkCases() {
		b.Run(scenario.ID, func(b *testing.B) {
			native, fixture, target := prepareSQLSyncBenchmarkWallet(
				b, scenario,
			)
			config := native.config
			config.SyncMethod = method
			_, node, rpc, _ := bwtest.RestoreSyncBenchmarkNode(
				b.Context(), b, target,
			)
			hash, err := rpc.GetBestBlockHash()
			require.NoError(b, err)
			header, err := rpc.GetBlockHeaderVerbose(hash)
			require.NoError(b, err)

			height := header.Height
			b.Logf("startup target: %d:%s", height, hash)

			if os.Getenv("BTCWALLET_BENCH_PROFILE") != "" {
				require.Equal(
					b, 1, b.N, "startup profiles require benchtime=1x",
				)
			}

			b.ReportAllocs()
			b.ResetTimer()
			b.StopTimer()

			for range b.N {
				// A per-sample scope drains all owners before the next restore;
				// it adds no priming call, worker or alternate lifecycle.
				func() {
					ctx, cancel := context.WithTimeout(
						b.Context(), 30*time.Minute,
					)
					defer cancel()

					started := time.Now()

					native.restore(b, fixture)
					b.Logf("fixture restoration: %s", time.Since(started))

					source, stopSource := bwtest.NewSyncBenchmarkClient(
						ctx, b, node,
					)
					defer stopSource()

					config.ChainSource = source
					manager, err := wallet.NewManager(ctx, config)

					require.NoError(b, err)
					defer func() { require.NoError(b, manager.Stop()) }()

					finishProfile := bwtest.StartBenchmarkProfile(b)
					defer finishProfile()

					b.StartTimer()

					wallets, err := manager.Start(ctx)
					require.NoError(b, err)

					// Wait for internal syncer readiness without
					// polling, then run one final SyncInfo check
					// inside the measured boundary to prove exact
					// target-tip agreement externally.
					require.NoError(
						b, wallets[0].WaitForSync(ctx),
					)

					info, err := wallets[0].SyncInfo(ctx)
					require.NoError(b, err)
					require.True(b, info.Synced)
					require.Equal(b, height, info.SyncedTo.Height)
					require.True(
						b, info.SyncedTo.Hash.IsEqual(hash),
					)

					b.StopTimer()
					finishProfile()

					// A public output census after time/profile capture lets
					// receipts verify equivalent discovery across native modes.
					assertSQLStartToSyncedDiscovery(
						ctx, b, wallets[0], scenario, height,
					)
					b.Logf("perf db size bytes: %d",
						perfDBSize(b, native))
					// Keep census check outside timer and profile capture.
				}()
			}
		})
	}
}

// assertSQLStartToSyncedDiscovery verifies untimed post-sync UTXO counts and
// confirmed hit-block heights and logs the compact output census line.
func assertSQLStartToSyncedDiscovery(ctx context.Context, b *testing.B,
	w *wallet.Wallet, scenario bwtest.SyncBenchmarkCase, height int32) {

	b.Helper()

	utxos, err := w.ListUnspent(ctx, wallet.UtxoQuery{
		MinConfs: 0,
		MaxConfs: 999999,
	})
	require.NoError(b, err)
	require.Len(b, utxos, bwtest.SyncBenchmarkExpectedUTXOs(scenario))

	txns, err := w.ListTxns(ctx, wallet.TxQuery{
		StartHeight: 1,
		EndHeight:   height,
	})
	require.NoError(b, err)

	hitBlocks := bwtest.SyncBenchmarkUniqueHitBlocks(
		len(txns), func(i int) int32 {
			return txns[i].Block.Height
		},
	)

	require.Equal(b, bwtest.SyncBenchmarkExpectedHitBlocks(scenario), hitBlocks)

	outputs := make([]string, 0, len(utxos))
	for _, utxo := range utxos {
		outputs = append(outputs, fmt.Sprintf(
			"%s=%d", utxo.OutPoint.String(), utxo.Amount,
		))
	}

	// Keep census fields inside Go’s ten-line benchmark log limit.
	b.Logf("startup outputs: %d, hit blocks: %d, startup output set: %s",
		len(utxos), len(hitBlocks), strings.Join(outputs, ","))
}
