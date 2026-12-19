package bench

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
)

// BenchmarkPerfWatch measures the two watch-set loaders on a restored SQL
// read fixture, with extra unmined transaction chains layered on top. The
// Store is opened directly so no Wallet workers run during measurement.
func BenchmarkPerfWatch(b *testing.B) {
	for _, id := range bwtest.PerfCaseIDs() {
		workload := bwtest.PerfWorkload(b, id)

		for _, variant := range bwtest.PerfUnminedVariants() {
			b.Run(id+"/"+variant.Name, func(b *testing.B) {
				fixtureDir := os.Getenv("BTCWALLET_BENCH_FIXTURE_DIR")
				require.NotEmpty(b, fixtureDir)

				native := newSQLBenchmarkFixture(b)
				fixture := filepath.Join(
					fixtureDir, string(native.config.Backend),
					workload.ID+".db",
				)
				_, err := os.Stat(fixture)
				require.NoError(b, err, "restore the saved fixture first")

				native.restore(b, fixture)

				store, closeStore := native.openStore(b)
				b.Cleanup(func() { require.NoError(b, closeStore()) })

				walletID := bwtest.PerfWalletID(b, store)
				bwtest.PerfAddUnminedChains(b, store, walletID, variant)
				perfAnalyze(b, native)

				bwtest.PerfWatchBenchmarks(b, store, walletID)
			})
		}
	}
}
