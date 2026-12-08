package bwtest

import (
	"context"
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

// TestSyncHistoryBuildsValidSpends proves that the shared unsigned graph can
// become a valid spend chain, including both force-close ancestors and sweeps.
func TestSyncHistoryBuildsValidSpends(t *testing.T) {
	t.Parallel()

	// Arrange: use the existing smoke graph with known witness/Taproot keys.
	// Real preparation supplies the same ordinary script classes and actual
	// mined coinbases; this test isolates signatures and ancestry from mining.
	workload := NodeBenchmarkCases()[3]

	key, pub := btcec.PrivKeyFromBytes([]byte{2})
	defer key.Zero()

	params := &chaincfg.RegressionNetParams
	receive, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pub.SerializeCompressed()), params,
	)
	require.NoError(t, err)
	miner, minerKey, err := syncBenchmarkMinerAddress()
	require.NoError(t, err)

	defer minerKey.Zero()

	change, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(txscript.ComputeTaprootKeyNoScript(pub)),
		params,
	)
	require.NoError(t, err)

	scripts := make([][]byte, workload.NumAddresses)
	for index := range scripts {
		scripts[index], err = txscript.PayToAddrScript(change)
		require.NoError(t, err)
	}

	scripts[0], err = txscript.PayToAddrScript(receive)
	require.NoError(t, err)
	minerScript, err := txscript.PayToAddrScript(miner)
	require.NoError(t, err)

	funding := wire.NewMsgTx(2)
	funding.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Index: ^uint32(0),
	}, []byte{1, 1}, nil))
	funding.AddTxOut(wire.NewTxOut(1_000_000, minerScript))
	funding.AddTxOut(wire.NewTxOut(5_000_000_000, minerScript))

	fundingOutputs := []syncBenchmarkFundingOutput{
		{
			outPoint: wire.OutPoint{
				Hash:  funding.TxHash(),
				Index: 1,
			},
			txOut: funding.TxOut[1],
		},
	}

	// Act: sign the materialized graph with its selected modes and known keys
	// so the script engine can verify it without starting a wallet.
	history, err := buildSyncBenchmarkHistory(
		t.Context(), workload, scripts, fundingOutputs,
		func(_ context.Context, tx *wire.MsgTx, index int,
			output *wire.TxOut, hashes *txscript.TxSigHashes,
			hashType txscript.SigHashType) (wire.TxWitness, error) {

			if txscript.IsPayToTaproot(output.PkScript) {
				return txscript.TaprootWitnessSignature(
					tx, hashes, index, output.Value, output.PkScript,
					hashType, key,
				)
			}

			return txscript.WitnessSignature(
				tx, hashes, index, output.Value, output.PkScript,
				hashType, key, true,
			)
		},
	)
	require.NoError(t, err)

	// Assert: every input must already exist, conserve value and execute under
	// standard script flags. This includes the multi-parent mixed-input sweep.
	prevouts := txscript.NewMultiPrevOutFetcher(nil)
	prevouts.AddPrevOut(fundingOutputs[0].outPoint, fundingOutputs[0].txOut)

	contracts := make(map[string]bool)

	for _, tx := range history {
		fee := verifySyncBenchmarkSpend(t, tx, prevouts)
		require.GreaterOrEqual(t, fee, int64(0))

		// Distinct foreign scripts preserve the modeled filter contents
		// even when the transactions would spend without this property.
		for _, output := range tx.TxOut {
			if txscript.IsPayToWitnessScriptHash(output.PkScript) {
				require.False(t, contracts[string(output.PkScript)])
				contracts[string(output.PkScript)] = true
			}
		}
	}

	// Assert: a missing P2WPKH witness must fail the program's stack check.
	unsigned := history[1].Copy()
	unsigned.TxIn[0].Witness = nil
	output := prevouts.FetchPrevOutput(unsigned.TxIn[0].PreviousOutPoint)
	engine, err := txscript.NewEngine(
		output.PkScript, unsigned, 0,
		txscript.StandardVerifyFlags, nil,
		txscript.NewTxSigHashes(unsigned, prevouts), output.Value, prevouts,
	)
	require.NoError(t, err)
	require.True(t, txscript.IsErrorCode(
		engine.Execute(), txscript.ErrWitnessProgramMismatch,
	))
}

// TestSyncBenchmarkCasesPlaceWalletMatches checks actual owned-match heights,
// distinguishing zero-history and empty-block controls from foreign parents.
func TestSyncBenchmarkCasesPlaceWalletMatches(t *testing.T) {
	t.Parallel()

	// Arrange: reference credits come from each case's lnd workload.
	// Fixed script bytes suffice to check placement without signing.
	script := append(
		[]byte{txscript.OP_0, txscript.OP_DATA_20}, make([]byte, 20)...,
	)
	tests := []struct {
		id       string
		targetID string
		workload string
		blocks   int32
		matches  int
		txns     int
		first    int32
		last     int32
		step     int32
		hitCap   int
	}{
		{
			id:       "smoke",
			targetID: syncBenchmarkTargetSmoke,
			workload: "small-node",
			blocks:   10,
			matches:  1,
			first:    5,
			last:     5,
			step:     1,
		},
		{
			id:       "empty",
			targetID: syncBenchmarkTargetEmpty,
			workload: "small-node",
			blocks:   1000,
		},
		{
			id:       "hits-0",
			targetID: syncBenchmarkTargetPopulated,
			workload: "small-node",
			blocks:   1000,
		},
		{
			id:       "hits-1",
			targetID: syncBenchmarkTargetPopulated,
			workload: "small-node",
			blocks:   1000,
			matches:  1,
			first:    501,
			last:     501,
			step:     1,
		},
		{
			id:       "small-node",
			targetID: syncBenchmarkTargetPopulated,
			workload: "small-node",
			blocks:   1000,
			matches:  10,
			first:    95,
			last:     995,
			step:     100,
		},
		{
			id:       "hits-100",
			targetID: syncBenchmarkTargetPopulated,
			workload: "small-node",
			blocks:   1000,
			matches:  100,
			first:    8,
			last:     998,
			step:     10,
		},
		{
			id:       "medium-node",
			targetID: syncBenchmarkTargetPopulated,
			workload: "medium-node",
			blocks:   1000,
			matches:  100,
			txns:     2040,
			first:    9,
			last:     999,
			step:     10,
		},
		{
			id:       "large-node",
			targetID: syncBenchmarkTargetPopulated,
			workload: "large-node",
			blocks:   1000,
			matches:  100,
			txns:     20400,
			first:    10,
			last:     1000,
			step:     10,
		},
		{
			id:       "medium-empty",
			targetID: syncBenchmarkTargetEmpty,
			workload: "medium-node",
			blocks:   1000,
		},
		{
			id:       "large-empty",
			targetID: syncBenchmarkTargetEmpty,
			workload: "large-node",
			blocks:   1000,
		},
		{
			id:       "medium-hits-0",
			targetID: syncBenchmarkTargetPopulated,
			workload: "medium-node",
			blocks:   1000,
		},
		{
			id:       "medium-hits-10",
			targetID: syncBenchmarkTargetPopulated,
			workload: "medium-node",
			blocks:   1000,
			matches:  10,
			txns:     2040,
			first:    96,
			last:     996,
			step:     100,
		},
		{
			id:       "large-hits-0",
			targetID: syncBenchmarkTargetPopulated,
			workload: "large-node",
			blocks:   1000,
		},
		{
			id:       "large-hits-10",
			targetID: syncBenchmarkTargetPopulated,
			workload: "large-node",
			blocks:   1000,
			matches:  10,
			txns:     20400,
			first:    97,
			last:     997,
			step:     100,
			hitCap:   4000,
		},
		{
			id:       "medium-hits-1",
			targetID: syncBenchmarkTargetPopulated,
			workload: "medium-node",
			blocks:   1000,
			matches:  1,
			txns:     2040,
			first:    502,
			last:     502,
			step:     1,
			hitCap:   4000,
		},
	}

	// Act: obtain only the public case factory's schedules. Expectations above
	// state the requested experiment independently of its grouping algorithm.
	cases := SyncBenchmarkCases()

	// Assert: count blocks with owned credits, verify pairwise-disjoint
	// populated hit blocks strictly after block 4, and verify expected chain
	// hit heights.
	require.Len(t, cases, len(tests))

	populatedMatched := make(map[int32]string)
	for i, test := range tests {
		scenario := cases[i]
		require.Equal(t, test.id, scenario.ID)
		require.Equal(t, test.targetID, scenario.TargetID)
		require.Equal(t, test.workload, scenario.Workload.ID)
		require.Equal(t, test.hitCap, scenario.HitBlockBackgroundPayments)

		if test.matches == 0 {
			require.Empty(t, scenario.HistoryBlocks)
			require.Nil(t, SyncBenchmarkExpectedHitBlocks(scenario))
			require.Zero(t, SyncBenchmarkExpectedUTXOs(scenario))

			continue
		}

		scripts := make([][]byte, scenario.Workload.NumAddresses)
		for i := range scripts {
			scripts[i] = script
		}

		records := scenario.Workload.Batch(1, scripts).Transactions
		require.Len(t, scenario.HistoryBlocks, len(records))

		if test.txns != 0 {
			require.Len(t, scenario.HistoryBlocks, test.txns)
		}

		matched := make(map[int32]bool)

		var previous int32
		for index, height := range scenario.HistoryBlocks {
			require.GreaterOrEqual(t, height, previous)
			require.Positive(t, height)
			require.LessOrEqual(t, height, test.blocks)

			if len(records[index].Credits) != 0 {
				matched[height] = true
			}

			previous = height
		}

		require.Len(t, matched, test.matches)

		expectedHits := make([]int32, 0, test.matches)
		for height := test.first; height <= test.last; height += test.step {
			require.True(t, matched[height])
			expectedHits = append(
				expectedHits, syncBenchmarkBaseHeight+height,
			)

			if scenario.TargetID == syncBenchmarkTargetPopulated {
				require.Greater(
					t, height, syncBenchmarkDepositFanoutBlock,
				)
				owner, conflict := populatedMatched[height]
				require.False(
					t, conflict,
					"hit block %d overlaps %s and %s",
					height, owner, scenario.ID,
				)
				populatedMatched[height] = scenario.ID
			}
		}

		require.Equal(
			t, expectedHits, SyncBenchmarkExpectedHitBlocks(scenario),
		)
		require.Equal(
			t, int(scenario.Workload.NumUTXOs),
			SyncBenchmarkExpectedUTXOs(scenario),
		)
	}
}

// TestSyncBenchmarkUniqueSeedsAndScripts verifies that every startup case
// owns a distinct deterministic seed and derives pairwise-disjoint ordinary
// payment scripts so wallets on a shared chain discover only their own txns.
func TestSyncBenchmarkUniqueSeedsAndScripts(t *testing.T) {
	t.Parallel()

	// Arrange: obtain the read-benchmark baseline seed and the full sync
	// case list, plus a compact single-channel workload template for fast
	// cross-case script checks across all 15 seeds under the race detector.
	readSeed := NodeBenchmarkCases()[0].Seed
	cases := SyncBenchmarkCases()
	template := NodeBenchmarkWorkload{
		ID:              "template",
		NumFundingUTXOs: 1,
		NumChannels:     1,
		NumAddresses:    5,
	}

	// Act: derive complete ordinary script sets for populated small-node
	// cases and representative branch scripts for remaining cases without
	// asserting isolation invariants inside derivation setup.
	scriptsByCase := make(map[string][][]byte, len(cases))
	fullKeyCounts := make(map[string]int)

	for _, scenario := range cases {
		target := template
		target.Seed = scenario.Workload.Seed

		isFull := scenario.TargetID == syncBenchmarkTargetPopulated &&
			scenario.Workload.ID == "small-node"
		if isFull {
			target = scenario.Workload
		}

		scripts, privKeys, zero, err := deriveSyncBenchmarkKeys(target)
		require.NoError(t, err)

		scriptsByCase[scenario.ID] = scripts
		if isFull {
			fullKeyCounts[scenario.ID] = len(privKeys)
		}

		zero()
	}

	// Assert: distinct seeds and pairwise-disjoint derived ordinary scripts
	// establish cross-case wallet isolation on shared chain targets.
	const expectedFullCases = 4

	seenSeeds := make(map[string]string, len(cases))
	seenScripts := make(map[string]string)

	for _, scenario := range cases {
		require.Len(t, scenario.Workload.Seed, len(readSeed))
		require.NotEqual(t, readSeed, scenario.Workload.Seed)

		seedKey := string(scenario.Workload.Seed)
		prevCase, duplicateSeed := seenSeeds[seedKey]
		require.False(
			t, duplicateSeed, "seed shared by %s and %s",
			prevCase, scenario.ID,
		)
		seenSeeds[seedKey] = scenario.ID

		scripts := scriptsByCase[scenario.ID]
		if keyCount, full := fullKeyCounts[scenario.ID]; full {
			addrCount := int(scenario.Workload.NumAddresses)
			require.Len(t, scripts, addrCount)
			require.Equal(t, addrCount, keyCount)
		}

		for _, script := range scripts {
			owner, conflict := seenScripts[string(script)]
			require.False(
				t, conflict,
				"script overlaps %s and %s",
				owner, scenario.ID,
			)
			seenScripts[string(script)] = scenario.ID
		}
	}

	expectedScripts := expectedFullCases*
		int(NodeBenchmarkCases()[0].NumAddresses) +
		(len(cases)-expectedFullCases)*int(template.NumAddresses)
	require.Len(t, seenSeeds, len(cases))
	require.Len(t, fullKeyCounts, expectedFullCases)
	require.Len(t, seenScripts, expectedScripts)
}

// newTestSyncCoinbases builds count synthetic miner coinbase transactions and
// registers their outputs in a prevout fetcher for script verification.
func newTestSyncCoinbases(t *testing.T, count int) ([]*wire.MsgTx,
	*txscript.MultiPrevOutFetcher) {

	t.Helper()

	addr, minerKey, err := syncBenchmarkMinerAddress()
	require.NoError(t, err)

	defer minerKey.Zero()

	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	coinbases := make([]*wire.MsgTx, 0, count)
	prevouts := txscript.NewMultiPrevOutFetcher(nil)

	for i := range count {
		cb := wire.NewMsgTx(syncBenchmarkTxVersion)
		cb.AddTxIn(wire.NewTxIn(&wire.OutPoint{
			Index: ^uint32(0),
		}, []byte{1, byte(i + 1)}, nil))
		cb.AddTxOut(wire.NewTxOut(5_000_000_000, script))
		coinbases = append(coinbases, cb)
		prevouts.AddPrevOut(
			wire.OutPoint{Hash: cb.TxHash()}, cb.TxOut[0],
		)
	}

	return coinbases, prevouts
}

// TestBuildSyncBenchmarkTargetPlanControls verifies that control target plans
// build both the 10-block seed-signed smoke plan (exercising P2WPKH and P2TR
// witness execution under StandardVerifyFlags) and the 1,000-block empty plan.
func TestBuildSyncBenchmarkTargetPlanControls(t *testing.T) {
	t.Parallel()

	// Arrange: synthesize one miner coinbase tx for smoke deposit funding.
	coinbases, prevouts := newTestSyncCoinbases(t, 1)

	// Act: resolve control coinbase heights and build both control plans.
	smokeHeights := syncBenchmarkTargetCoinbaseHeights(
		syncBenchmarkTargetSmoke,
	)
	emptyHeights := syncBenchmarkTargetCoinbaseHeights(
		syncBenchmarkTargetEmpty,
	)
	smoke, err := buildSyncBenchmarkTargetPlan(
		t.Context(), syncBenchmarkTargetSmoke, coinbases,
	)
	require.NoError(t, err)
	empty, err := buildSyncBenchmarkTargetPlan(
		t.Context(), syncBenchmarkTargetEmpty, nil,
	)
	require.NoError(t, err)

	// Assert: smoke uses coinbase height 1 and executes all 204 seed-signed
	// transactions at block 5 under StandardVerifyFlags, while empty stays
	// coinbase-only with no consumed coinbase heights across 1,000 blocks.
	require.Equal(t, []int64{1}, smokeHeights)
	require.Nil(t, emptyHeights)
	require.Equal(t, int32(10), smoke.blocks)
	require.True(t, smoke.withBackground)
	require.Equal(t, 204, smoke.totalGraphTxs)
	require.Len(t, smoke.blockTxs, 1)
	require.Len(t, smoke.blockTxs[5], 204)
	require.Empty(t, smoke.blockLimit)

	for _, tx := range smoke.blockTxs[5] {
		fee := verifySyncBenchmarkSpend(t, tx, prevouts)
		require.GreaterOrEqual(t, fee, int64(0))
	}

	require.Equal(t, int32(1000), empty.blocks)
	require.False(t, empty.withBackground)
	require.Zero(t, empty.totalGraphTxs)
	require.Empty(t, empty.blockTxs)
	require.Empty(t, empty.blockLimit)
}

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

// TestSyncBackgroundBuildsValidSpends checks two successive real payment blocks
// so rolling change, independent lanes and valid signatures are exercised.
func TestSyncBackgroundBuildsValidSpends(t *testing.T) {
	t.Parallel()

	// Arrange: give three distinct coinbases to the same fixed preparation
	// miner. The small fan-out is a dependency, not the operation under test.
	funding, prevouts := newTestSyncCoinbases(t, 3)

	fanout, err := buildSyncBenchmarkFunding(funding, 3)
	require.NoError(t, err)

	// Act: build consecutive blocks through the background builder,
	// passing only the prior block rather than a whole retained chain graph.
	first, err := buildSyncBenchmarkBackground(
		t.Context(), []*wire.MsgTx{fanout},
	)
	require.NoError(t, err)
	second, err := buildSyncBenchmarkBackground(t.Context(), first)
	require.NoError(t, err)

	// Assert: both blocks retain exactly three lanes. Every fan-out/payment
	// input must reference a known output, execute and conserve total value.
	require.Len(t, first, 3)
	require.Len(t, second, 3)

	transactions := append([]*wire.MsgTx{fanout}, first...)

	transactions = append(transactions, second...)
	for _, tx := range transactions {
		require.Positive(t, verifySyncBenchmarkSpend(t, tx, prevouts))

		// Rolling change and foreign payments both retain spendable value.
		for _, output := range tx.TxOut {
			require.Positive(t, output.Value)
		}
	}
}

// verifySyncBenchmarkSpend executes inputs against earlier outputs, adds the
// new outputs for descendants and returns the fee for the case-specific check.
func verifySyncBenchmarkSpend(t *testing.T, tx *wire.MsgTx,
	prevouts *txscript.MultiPrevOutFetcher) int64 {

	t.Helper()

	hashes := txscript.NewTxSigHashes(tx, prevouts)

	var fee int64
	for index, input := range tx.TxIn {
		output := prevouts.FetchPrevOutput(input.PreviousOutPoint)
		require.NotNil(t, output)
		engine, err := txscript.NewEngine(
			output.PkScript, tx, index, txscript.StandardVerifyFlags,
			nil, hashes, output.Value, prevouts,
		)
		require.NoError(t, err)
		require.NoError(t, engine.Execute())

		fee += output.Value
	}

	// Publish outputs for the next transaction only after execution succeeds.
	hash := tx.TxHash()
	for index, output := range tx.TxOut {
		fee -= output.Value
		prevouts.AddPrevOut(wire.OutPoint{
			Hash: hash, Index: uint32(index),
		}, output)
	}

	return fee
}

// TestSyncBenchmarkUniqueHitBlocks verifies ordered adjacent hit-block
// deduplication and nil return when no confirmed transactions exist.
func TestSyncBenchmarkUniqueHitBlocks(t *testing.T) {
	t.Parallel()

	// Arrange: cover empty inputs and ordered confirmed heights with repeated
	// entries.
	cases := []struct {
		name    string
		heights []int32
		want    []int32
	}{
		{
			name: "empty input",
		},
		{
			name:    "repeated confirmed heights",
			heights: []int32{5, 5, 10, 42, 42, 42},
			want:    []int32{5, 10, 42},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: deduplicate ordered hit-block heights via the callback.
			got := SyncBenchmarkUniqueHitBlocks(
				len(tc.heights),
				func(i int) int32 {
					return tc.heights[i]
				},
			)

			// Assert: slice matches nil or deduplicated ordered heights.
			require.Equal(t, tc.want, got)
		})
	}
}

// TestNodeBenchmarkWorkloadSyncedTip verifies that SyncedTip matches the final
// confirmed block tip produced by Batch on the shared smoke workload.
func TestNodeBenchmarkWorkloadSyncedTip(t *testing.T) {
	t.Parallel()

	// Arrange: prepare deterministic dummy P2TR scripts covering the ordinary
	// address count of the smoke workload and generate its transaction batch.
	workload := NodeBenchmarkCases()[3]
	scripts := make([][]byte, workload.NumAddresses)

	externalScript := NodeBenchmarkExternalScript(t)
	for i := range scripts {
		scripts[i] = externalScript
	}

	batch := workload.Batch(1, scripts)
	require.NotNil(t, batch.SyncedTo)

	// Act: compute the tip height and block hash directly from the workload
	// counters without consulting the generated batch from Arrange.
	gotHash, gotHeight := workload.SyncedTip()

	// Assert: SyncedTip matches the final confirmed block height and hash from
	// Batch without building the full transaction slice.
	require.Equal(t, int32(batch.SyncedTo.Height), gotHeight)
	require.Equal(t, batch.SyncedTo.Hash, gotHash)
}

// TestNodeBenchmarkChainBlockHashes verifies that NodeBenchmarkChain serves
// deterministic reference block hashes across inclusive height ranges up to tip
// and omits heights past tip.
func TestNodeBenchmarkChainBlockHashes(t *testing.T) {
	t.Parallel()

	// Arrange: build NodeBenchmarkChain for the smoke workload and fetch its
	// expected final confirmed tip hash and height.
	workload := NodeBenchmarkCases()[3]
	chain := NewNodeBenchmarkChain(workload)
	tipHash, tipHeight := workload.SyncedTip()

	// Act: request a block hash range spanning across the chain tip height.
	hashes, err := chain.GetBlockHashes(
		int64(tipHeight-1), int64(tipHeight+5),
	)

	// Assert: only confirmed heights up to tip are returned, ending at tipHash.
	require.NoError(t, err)
	require.Len(t, hashes, 2)
	require.Equal(
		t, lndReferenceBlockHash(uint32(tipHeight-1)), hashes[0],
	)
	require.Equal(t, tipHash, hashes[1])
}

// TestNodeBenchmarkImportAccountKeyDistinct verifies that consecutive
// NodeBenchmarkImportAccountKey calls derive distinct neutered regtest BIP84
// keys configured with WitnessPubKey.
func TestNodeBenchmarkImportAccountKeyDistinct(t *testing.T) {
	t.Parallel()

	// Arrange: select two distinct account derivation indexes for import-key
	// comparison under regtest parameters.
	const (
		firstIndex  = 0
		secondIndex = 1
	)

	// Act: derive two import keys by varying only the seed index while
	// holding the regtest BIP84 derivation path constant so each key stays
	// distinct across ImportAccount iterations.
	key0, fp0, addrType0 := NodeBenchmarkImportAccountKey(t, firstIndex)
	key1, fp1, addrType1 := NodeBenchmarkImportAccountKey(t, secondIndex)

	// Assert: both keys are neutered regtest BIP84 keys with distinct
	// serialized XPubs and fingerprints.
	require.False(t, key0.IsPrivate())
	require.False(t, key1.IsPrivate())
	require.True(t, key0.IsForNet(&chaincfg.RegressionNetParams))
	require.True(t, key1.IsForNet(&chaincfg.RegressionNetParams))
	require.Equal(t, waddrmgr.WitnessPubKey, addrType0)
	require.Equal(t, waddrmgr.WitnessPubKey, addrType1)
	require.NotEqual(t, key0.String(), key1.String())
	require.NotEqual(t, fp0, fp1)
}
