//go:build bench

package bwtest

import (
	"testing"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestBuildSyncBenchmarkTargetPlanPopulated verifies the shared 1,000-block
// populated plan's block-4 fan-out, disjoint outpoint graph, hit-block caps,
// and strict block weight margin below 4,000,000 WU.
func TestBuildSyncBenchmarkTargetPlanPopulated(t *testing.T) {
	t.Parallel()

	// Arrange: resolve populated coinbase heights, synthesize matching miner
	// coinbases, and measure a single-payment background bound with two WU of
	// DER-signature headroom.
	heights := syncBenchmarkTargetCoinbaseHeights(
		syncBenchmarkTargetPopulated,
	)
	coinbases, prevouts := newTestSyncCoinbases(t, len(heights))
	probe, err := buildSyncBenchmarkFunding(coinbases[:1], 1)
	require.NoError(t, err)
	probeBg, err := buildSyncBenchmarkBackground(
		t.Context(), []*wire.MsgTx{probe},
	)
	require.NoError(t, err)

	bgTx := probeBg[0]
	bgTxWeight := int64(3*bgTx.SerializeSizeStripped()+bgTx.SerializeSize()) + 2

	// Act: build the complete populated target plan across all cases.
	plan, err := buildSyncBenchmarkTargetPlan(
		t.Context(), syncBenchmarkTargetPopulated, coinbases,
	)
	require.NoError(t, err)

	// Assert: block 4 executes the 5-in/233-out deposit fan-out cleanly with
	// positive change margin, all 47,532 case txns maintain creation-before-
	// spend without double spends, caps match hit blocks, and weights stay
	// strictly under 4,000,000 WU per block.
	const (
		expectedFanoutOuts = 233
		expectedGraphTxns  = 47532
		minDepositOutSat   = 100_000_000 + syncBenchmarkDepositFee + 1
		coinbaseReserveWU  = 2_000
		largeHits10Start   = 97
		largeHits10Step    = 100
		mediumHits1Height  = 502
	)

	assertPopulatedCoinbaseHeights(t, heights)
	require.Equal(t, int32(1000), plan.blocks)
	require.True(t, plan.withBackground)
	require.Equal(t, expectedGraphTxns, plan.totalGraphTxs)
	require.Len(t, plan.blockTxs[syncBenchmarkDepositFanoutBlock], 1)

	fanout := plan.blockTxs[syncBenchmarkDepositFanoutBlock][0]
	require.Len(t, fanout.TxIn, 5)
	require.Len(t, fanout.TxOut, expectedFanoutOuts)
	fanoutFee := verifySyncBenchmarkSpend(t, fanout, prevouts)
	require.GreaterOrEqual(t, fanoutFee, int64(syncBenchmarkDepositFee))
	maxFanoutFee := int64(syncBenchmarkDepositFee + expectedFanoutOuts)
	require.Less(t, fanoutFee, maxFanoutFee)

	fanoutHash := fanout.TxHash()
	unspent := make(map[wire.OutPoint]bool, expectedFanoutOuts)

	for i, output := range fanout.TxOut {
		require.GreaterOrEqual(t, output.Value, int64(minDepositOutSat))

		unspent[wire.OutPoint{Hash: fanoutHash, Index: uint32(i)}] = true
	}

	spentFanoutIndexes := make(map[uint32]bool, expectedFanoutOuts)
	for height := int32(1); height <= plan.blocks; height++ {
		blockWeight := int64(coinbaseReserveWU)
		lanes := syncBenchmarkBackgroundLanes

		if limit, capped := plan.blockLimit[height]; capped {
			lanes = limit
		}

		blockWeight += int64(lanes) * bgTxWeight

		for _, tx := range plan.blockTxs[height] {
			w := 3*tx.SerializeSizeStripped() + tx.SerializeSize()
			blockWeight += int64(w)

			if height == syncBenchmarkDepositFanoutBlock {
				continue
			}

			for _, txIn := range tx.TxIn {
				point := txIn.PreviousOutPoint
				require.True(t, unspent[point], "h=%d p=%s", height, point)
				delete(unspent, point)

				if point.Hash == fanoutHash {
					spentFanoutIndexes[point.Index] = true
				}
			}

			txid := tx.TxHash()
			for index := range tx.TxOut {
				unspent[wire.OutPoint{Hash: txid, Index: uint32(index)}] = true
			}
		}

		require.Less(t, blockWeight, int64(blockchain.MaxBlockWeight))
	}

	require.Len(t, spentFanoutIndexes, expectedFanoutOuts)

	lim := map[int32]int{mediumHits1Height: syncBenchmarkTrimmedPayments}
	for h := int32(largeHits10Start); h < plan.blocks; h += largeHits10Step {
		lim[h] = syncBenchmarkTrimmedPayments
	}

	require.Equal(t, lim, plan.blockLimit)
}

// assertPopulatedCoinbaseHeights verifies that populated target coinbase
// heights match base blocks outside the funding fan-out range and are mature by
// block syncBenchmarkDepositFanoutBlock.
func assertPopulatedCoinbaseHeights(t *testing.T, heights []int64) {
	t.Helper()

	require.Equal(t, []int64{1, 5, 6, 7, 8}, heights)

	maturity := int32(chaincfg.RegressionNetParams.CoinbaseMaturity)

	fanoutHeight := syncBenchmarkBaseHeight + syncBenchmarkDepositFanoutBlock
	for _, h := range heights {
		inFunding := h >= firstFundingHeight && h <= lastFundingHeight
		require.False(t, inFunding)
		require.GreaterOrEqual(t, fanoutHeight-int32(h), maturity)
	}
}
