package wallet

import (
	"testing"

	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
)

// BenchmarkPerfWatchKVDB measures the kvdb watch-set loaders on the shared
// read fixture, with extra unmined transaction chains layered on top.
func BenchmarkPerfWatchKVDB(b *testing.B) {
	for _, id := range bwtest.PerfCaseIDs() {
		workload := bwtest.PerfWorkload(b, id)

		for _, variant := range bwtest.PerfUnminedVariants() {
			b.Run(id+"/"+variant.Name, func(b *testing.B) {
				path := nodeBenchmarkKVDBPath(b, workload)
				manager := testKVDBManagerAt(b, path)
				w := manager.wallets[""]
				require.NotNil(b, w)

				bwtest.PerfAddUnminedChains(b, w.store, w.id, variant)
				bwtest.PerfWatchBenchmarks(b, w.store, w.id)
			})
		}
	}
}
