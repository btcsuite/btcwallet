package bwtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
	"github.com/stretchr/testify/require"
)

// syncBenchmarkDepositFee keeps external funding fees separate from the
// canonical wallet-owned model values.
const syncBenchmarkDepositFee = 1000

// syncBenchmarkBackgroundLanes calibrates unrelated traffic near full-block
// payload while leaving room for the complete lnd graph in one matching block.
const (
	syncBenchmarkBackgroundLanes = 6000
	syncBenchmarkPaymentValue    = 1000
	syncBenchmarkPaymentFee      = 1000
	syncBenchmarkTxVersion       = 2
)

// syncBenchmarkTrimmedPayments fits ten lnd units (2,040 transactions, about
// 1.38M WU) beside about 2.44M WU of background, under the 4M WU block limit.
const syncBenchmarkTrimmedPayments = 4000

// Startup chain target layout constants keep the base height, fan-out block,
// and target directory identifiers consistent across cases and backends.
const (
	syncBenchmarkBaseHeight         int32 = syncBenchmarkMaturityBlocks + 1
	syncBenchmarkDepositFanoutBlock int32 = 4
	syncBenchmarkSmokeBlockCount    int32 = 10
	syncBenchmarkHistoryBlockCount  int32 = 1000
	syncBenchmarkTargetSmoke              = "smoke"
	syncBenchmarkTargetEmpty              = "empty"
	syncBenchmarkTargetPopulated          = "populated"
)

// SyncBenchmarkCase separates block placement from Wallet inventory.
// TargetID selects the closed regtest chain target shared across compatible
// cases. HistoryBlocks gives each modeled transaction's one-based catch-up
// block; an empty schedule requests metadata only, including populated
// zero-hit cases. WithBackgroundPayments enables the fixed lanes in each
// catch-up block. A nonzero HitBlockBackgroundPayments caps those lanes in
// blocks that carry Wallet history; held payments replace their lanes' next
// payments.
type SyncBenchmarkCase struct {
	ID                         string
	TargetID                   string
	Workload                   NodeBenchmarkWorkload
	Blocks                     int32
	WithBackgroundPayments     bool
	HistoryBlocks              []int32
	HitBlockBackgroundPayments int
}

// SyncBenchmarkCases uses the small-node inventory for the placement cases
// and coinbase-only control. Medium and large vary the Wallet inventory on
// the dense schedule, and at the other block-weight-feasible rates.
// Populated 1,000-block cases share one chain target by deriving distinct
// deterministic seeds and staggered pairwise-disjoint hit-block schedules.
func SyncBenchmarkCases() []SyncBenchmarkCase {
	const (
		smokeBlocks                            = syncBenchmarkSmokeBlockCount
		historyBlocks                          = syncBenchmarkHistoryBlockCount
		denseStep                        int32 = 10
		periodicStep                     int32 = 100
		hits1Block                       int32 = 501
		mediumHits1Block                 int32 = 502
		small1PctStart, small1PctEnd     int32 = 95, 995
		medium1PctStart, medium1PctEnd   int32 = 96, 996
		large1PctStart, large1PctEnd     int32 = 97, 997
		small10PctStart, small10PctEnd   int32 = 8, 998
		medium10PctStart, medium10PctEnd int32 = 9, 999
		large10PctStart, large10PctEnd   int32 = 10, 1000
	)

	transactions := NodeBenchmarkCases()[0].NumTransactions

	// Stagger nonzero populated hit blocks into pairwise-disjoint mod-10
	// residue classes after block 4 so every case shares one chain target
	// without overlapping hit blocks or colliding with deposit fan-out.
	occ := syncBenchmarkOccupiedBlocks
	smallPeriodic := occ(small1PctStart, small1PctEnd, periodicStep)
	mediumPeriodic := occ(medium1PctStart, medium1PctEnd, periodicStep)
	largePeriodic := occ(large1PctStart, large1PctEnd, periodicStep)
	smallDense := occ(small10PctStart, small10PctEnd, denseStep)
	mediumDense := occ(medium10PctStart, medium10PctEnd, denseStep)
	largeDense := occ(large10PctStart, large10PctEnd, denseStep)
	emp := syncBenchmarkTargetEmpty
	pop := syncBenchmarkTargetPopulated

	cases := []SyncBenchmarkCase{
		{
			ID:                     "smoke",
			TargetID:               syncBenchmarkTargetSmoke,
			Blocks:                 smokeBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				transactions, []int32{smokeBlocks / 2},
			),
		},
		{
			ID:       "empty",
			TargetID: emp,
			Blocks:   historyBlocks,
		},
		{
			ID:                     "hits-0",
			TargetID:               pop,
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
		},
		{
			ID:                     "hits-1",
			TargetID:               pop,
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				transactions, []int32{hits1Block},
			),
		},
		{
			ID:                     "small-node",
			TargetID:               pop,
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				transactions, smallPeriodic,
			),
		},
		{
			ID:                     "hits-100",
			TargetID:               pop,
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				transactions, smallDense,
			),
		},
	}

	// Reuse native allocation inputs without sharing mutable seed storage
	// between independent case preparations or changing the read cases.
	for i := range cases {
		cases[i].Workload = NodeBenchmarkCases()[0]
	}

	// Medium and large use distinct mod-10 dense hit blocks so both
	// share the populated target without hit-block overlap.
	for i, workload := range NodeBenchmarkCases()[1:3] {
		dense := mediumDense
		if i == 1 {
			dense = largeDense
		}

		cases = append(cases, SyncBenchmarkCase{
			ID:                     workload.ID,
			TargetID:               pop,
			Workload:               workload,
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				workload.NumTransactions, dense,
			),
		})
	}

	// Coinbase-only and zero-hit medium and large inventories differ from
	// empty and hits-0 only in watch-set size. Medium 1%-hit places one
	// 204-tx unit in each staggered hit block.
	cases = append(cases,
		SyncBenchmarkCase{
			ID:       "medium-empty",
			TargetID: emp,
			Workload: NodeBenchmarkCases()[1],
			Blocks:   historyBlocks,
		},
		SyncBenchmarkCase{
			ID:       "large-empty",
			TargetID: emp,
			Workload: NodeBenchmarkCases()[2],
			Blocks:   historyBlocks,
		},
		SyncBenchmarkCase{
			ID:                     "medium-hits-0",
			TargetID:               pop,
			Workload:               NodeBenchmarkCases()[1],
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
		},
		SyncBenchmarkCase{
			ID:                     "medium-hits-10",
			TargetID:               pop,
			Workload:               NodeBenchmarkCases()[1],
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				NodeBenchmarkCases()[1].NumTransactions, mediumPeriodic,
			),
		},
		SyncBenchmarkCase{
			ID:                     "large-hits-0",
			TargetID:               pop,
			Workload:               NodeBenchmarkCases()[2],
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
		},
	)

	// Large 1%-hit needs 2,040 Wallet txns per hit block, which do not fit
	// beside all lanes. Trimming only its ten hit blocks removes 20,000 of
	// 6,000,000 background payments.
	cases = append(cases, SyncBenchmarkCase{
		ID:                     "large-hits-10",
		TargetID:               pop,
		Workload:               NodeBenchmarkCases()[2],
		Blocks:                 historyBlocks,
		WithBackgroundPayments: true,
		HistoryBlocks: syncBenchmarkHistoryBlocks(
			NodeBenchmarkCases()[2].NumTransactions, largePeriodic,
		),
		HitBlockBackgroundPayments: syncBenchmarkTrimmedPayments,
	})

	// Medium 0.1%-hit places the same 2,040 txns in its single staggered
	// hit block, so the same cap removes 2,000 background payments.
	cases = append(cases, SyncBenchmarkCase{
		ID:                     "medium-hits-1",
		TargetID:               pop,
		Workload:               NodeBenchmarkCases()[1],
		Blocks:                 historyBlocks,
		WithBackgroundPayments: true,
		HistoryBlocks: syncBenchmarkHistoryBlocks(
			NodeBenchmarkCases()[1].NumTransactions,
			[]int32{mediumHits1Block},
		),
		HitBlockBackgroundPayments: syncBenchmarkTrimmedPayments,
	})

	// Derive each startup case's deterministic 32-byte seed without altering
	// read fixtures so they retain v1 seeds.
	for i := range cases {
		seed := sha256.Sum256(
			[]byte("btcwallet/bench/start-to-synced/" + cases[i].ID),
		)
		cases[i].Workload.Seed = seed[:]
	}

	return cases
}

// syncBenchmarkOccupiedBlocks returns evenly spaced one-based catch-up block
// heights from first through last inclusive.
func syncBenchmarkOccupiedBlocks(first, last, step int32) []int32 {
	var heights []int32
	for height := first; height <= last; height += step {
		heights = append(heights, height)
	}

	return heights
}

// SyncBenchmarkExpectedHitBlocks returns the sorted regtest chain heights that
// carry Wallet history for scenario, or nil for zero-history cases.
func SyncBenchmarkExpectedHitBlocks(scenario SyncBenchmarkCase) []int32 {
	if len(scenario.HistoryBlocks) == 0 {
		return nil
	}

	// Offset each non-decreasing catch-up block by the height-104 base and
	// deduplicate contiguous heights to match confirmed transaction blocks.
	hits := make([]int32, 0)
	for _, catchUpHeight := range scenario.HistoryBlocks {
		chainHeight := syncBenchmarkBaseHeight + catchUpHeight
		if len(hits) == 0 || hits[len(hits)-1] != chainHeight {
			hits = append(hits, chainHeight)
		}
	}

	return hits
}

// SyncBenchmarkExpectedUTXOs returns the spendable UTXO count expected after
// syncing scenario to its target tip, or zero for no-history controls.
func SyncBenchmarkExpectedUTXOs(scenario SyncBenchmarkCase) int {
	if len(scenario.HistoryBlocks) == 0 {
		return 0
	}

	return int(scenario.Workload.NumUTXOs)
}

// deriveSyncBenchmarkKeys derives all ordinary receiving, change, and closing
// payment scripts and their private keys from workload.Seed, matching the
// native key derivation order without opening a Wallet database.
func deriveSyncBenchmarkKeys(workload NodeBenchmarkWorkload) ([][]byte,
	map[string]*btcec.PrivateKey, func(), error) {

	root, err := hdkeychain.NewMaster(
		workload.Seed, &chaincfg.RegressionNetParams,
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("derive master key: %w", err)
	}
	defer root.Zero()

	scripts := make([][]byte, 0, workload.NumAddresses)
	privKeys := make(map[string]*btcec.PrivateKey, workload.NumAddresses)
	zero := func() {
		for _, privKey := range privKeys {
			privKey.Zero()
		}
	}

	channelScope := NodeBenchmarkChannelScope()
	for _, batch := range workload.AddressBatches() {
		// Channel scope keys are internal protocol keys, not ordinary
		// payment scripts credited in modeled transactions.
		if batch.Scope == channelScope {
			continue
		}

		err := deriveSyncBenchmarkBatch(
			root, batch, &scripts, privKeys,
		)
		if err != nil {
			zero()
			return nil, nil, nil, err
		}
	}

	return scripts, privKeys, zero, nil
}

// deriveSyncBenchmarkBatch derives one ordinary scope/branch address batch
// using keyvault.DeriveAccountKey and appends scripts and keys in order.
func deriveSyncBenchmarkBatch(root *hdkeychain.ExtendedKey,
	batch NodeBenchmarkAddressBatch, scripts *[][]byte,
	privKeys map[string]*btcec.PrivateKey) error {

	schema := waddrmgr.ScopeAddrMap[batch.Scope]

	branch, addrType := uint32(0), schema.ExternalAddrType
	if batch.Internal {
		branch, addrType = 1, schema.InternalAddrType
	}

	accountKey, err := keyvault.DeriveAccountKey(
		root, batch.Scope, batch.Account,
	)
	if err != nil {
		return fmt.Errorf("derive account key: %w", err)
	}
	defer accountKey.Zero()

	branchKey, err := keyvault.DeriveChild(accountKey, branch)
	if err != nil {
		return fmt.Errorf("derive branch key: %w", err)
	}
	defer branchKey.Zero()

	for index := range batch.Count {
		childKey, err := keyvault.DeriveChild(branchKey, index)
		if err != nil {
			return fmt.Errorf("derive child key: %w", err)
		}

		privKey, err := childKey.ECPrivKey()
		if err != nil {
			childKey.Zero()
			return fmt.Errorf("extract private key: %w", err)
		}

		childKey.Zero()

		pubBytes := privKey.PubKey().SerializeCompressed()

		addr, err := addrType.AddrFromPubKeyBytes(
			pubBytes, &chaincfg.RegressionNetParams,
		)
		if err != nil {
			privKey.Zero()
			return fmt.Errorf("derive address: %w", err)
		}

		script, err := txscript.PayToAddrScript(addr)
		if err != nil {
			privKey.Zero()
			return fmt.Errorf("pay to address script: %w", err)
		}

		*scripts = append(*scripts, script)
		privKeys[string(script)] = privKey
	}

	return nil
}

// SyncBenchmarkPreparationCase returns the runner's explicit fixture case.
// Ordinary tests skip, and unknown requests fail before opening a backend.
func SyncBenchmarkPreparationCase(tb testing.TB) SyncBenchmarkCase {
	tb.Helper()

	caseID := os.Getenv("BTCWALLET_BENCH_PREPARE_CASE")
	if caseID == "" {
		tb.Skip("startup fixture preparation not requested")
	}

	// Use the same case list as measured runs so both preparation
	// entrypoints validate names against the actual fixture definitions.
	for _, scenario := range SyncBenchmarkCases() {
		if scenario.ID == caseID {
			return scenario
		}
	}

	require.FailNow(tb, "unknown startup fixture case", "%q", caseID)

	return SyncBenchmarkCase{}
}

// syncBenchmarkHistoryBlocks evenly groups the ordered graph into the explicit
// occupied blocks without changing parent-before-child transaction order.
func syncBenchmarkHistoryBlocks(transactions uint32,
	occupied []int32) []int32 {

	heights := make([]int32, transactions)
	for i := range heights {
		heights[i] = occupied[i*len(occupied)/len(heights)]
	}

	return heights
}

// syncBenchmarkFundingOutput pairs a funding outpoint with its prevout.
type syncBenchmarkFundingOutput struct {
	outPoint wire.OutPoint
	txOut    *wire.TxOut
}

// syncBenchmarkTargetPlan holds pre-signed non-background txns and caps.
type syncBenchmarkTargetPlan struct {
	blocks         int32
	withBackground bool
	blockTxs       map[int32][]*wire.MsgTx
	blockLimit     map[int32]int
	totalGraphTxs  int
}

// buildSyncBenchmarkTargetPlan signs and places case histories for targetID.
func buildSyncBenchmarkTargetPlan(ctx context.Context, targetID string,
	coinbases []*wire.MsgTx) (*syncBenchmarkTargetPlan, error) {

	// Filter to history-bearing cases for targetID: zero-hit cases can share a
	// target without consuming modeled deposit outputs, and summing
	// NumFundingUTXOs sizes the shared deposit funding.
	allCases := SyncBenchmarkCases()

	var (
		cases         = make([]SyncBenchmarkCase, 0, len(allCases))
		totalDeposits int
	)
	for _, s := range allCases {
		if s.TargetID != targetID || len(s.HistoryBlocks) == 0 {
			continue
		}

		cases = append(cases, s)
		totalDeposits += int(s.Workload.NumFundingUTXOs)
	}

	// Keep the smoke window short so verification stays fast while exercising
	// background lanes; hold catch-up length constant across the full windows
	// so coinbase-only cases serve as controls for populated cases.
	plan := &syncBenchmarkTargetPlan{
		blocks:     syncBenchmarkHistoryBlockCount,
		blockTxs:   make(map[int32][]*wire.MsgTx),
		blockLimit: make(map[int32]int),
	}

	switch targetID {
	case syncBenchmarkTargetSmoke:
		plan.blocks = syncBenchmarkSmokeBlockCount
		plan.withBackground = true
	case syncBenchmarkTargetPopulated:
		plan.withBackground = true
	}

	if totalDeposits == 0 {
		return plan, nil
	}

	outs, err := targetCaseFunding(targetID, coinbases, totalDeposits, plan)
	if err != nil {
		return nil, err
	}

	// Assign contiguous slices so nonzero seeds claim disjoint deposits.
	offset := 0
	for _, s := range cases {
		end := offset + int(s.Workload.NumFundingUTXOs)

		txs, err := signSyncBenchmarkHistory(ctx, s.Workload, outs[offset:end])
		if err != nil {
			return nil, fmt.Errorf("sign %s: %w", s.ID, err)
		}

		offset = end

		placeSyncTargetCase(plan, s, txs)
	}

	return plan, nil
}

// placeSyncTargetCase assigns signed transactions to scheduled catch-up blocks.
func placeSyncTargetCase(plan *syncBenchmarkTargetPlan, s SyncBenchmarkCase,
	txs []*wire.MsgTx) {

	plan.totalGraphTxs += len(txs)
	for index, tx := range txs {
		h := s.HistoryBlocks[index]
		plan.blockTxs[h] = append(plan.blockTxs[h], tx)

		if s.HitBlockBackgroundPayments > 0 {
			plan.blockLimit[h] = s.HitBlockBackgroundPayments
		}
	}
}

// targetCaseFunding returns flat deposit outputs and adds populated fan-out.
func targetCaseFunding(targetID string, coinbases []*wire.MsgTx, total int,
	plan *syncBenchmarkTargetPlan) ([]syncBenchmarkFundingOutput, error) {

	// Pool populated deposits into block 4; smoke spends coinbase 0.
	fanout := coinbases[0]
	if targetID == syncBenchmarkTargetPopulated {
		built, err := buildSyncBenchmarkFunding(coinbases, total)
		if err != nil {
			return nil, fmt.Errorf("build deposit fan-out: %w", err)
		}

		fanout = built
		plan.blockTxs[syncBenchmarkDepositFanoutBlock] = []*wire.MsgTx{fanout}
	}

	hash := fanout.TxHash()
	outputs := make([]syncBenchmarkFundingOutput, len(fanout.TxOut))

	for i, txOut := range fanout.TxOut {
		op := wire.OutPoint{Hash: hash, Index: uint32(i)}
		outputs[i] = syncBenchmarkFundingOutput{outPoint: op, txOut: txOut}
	}

	return outputs, nil
}

// signSyncBenchmarkHistory signs modeled inputs with seed-derived keys.
func signSyncBenchmarkHistory(ctx context.Context, w NodeBenchmarkWorkload,
	funding []syncBenchmarkFundingOutput) ([]*wire.MsgTx, error) {

	scripts, privKeys, zero, err := deriveSyncBenchmarkKeys(w)
	if err != nil {
		return nil, err
	}
	defer zero()

	return buildSyncBenchmarkHistory(ctx, w, scripts, funding,
		func(_ context.Context, tx *wire.MsgTx, i int, out *wire.TxOut,
			h *txscript.TxSigHashes,
			ht txscript.SigHashType) (wire.TxWitness, error) {

			k, p, v := privKeys[string(out.PkScript)], out.PkScript, out.Value
			if txscript.IsPayToTaproot(p) {
				return txscript.TaprootWitnessSignature(tx, h, i, v, p, ht, k)
			}

			return txscript.WitnessSignature(tx, h, i, v, p, ht, k, true)
		},
	)
}

// buildSyncBenchmarkHistory materializes the graph with an explicit funding
// output per deposit and signs owned inputs using sign.
func buildSyncBenchmarkHistory(ctx context.Context,
	workload NodeBenchmarkWorkload, scripts [][]byte,
	funding []syncBenchmarkFundingOutput,
	sign func(context.Context, *wire.MsgTx, int, *wire.TxOut,
		*txscript.TxSigHashes, txscript.SigHashType) (wire.TxWitness,
		error)) ([]*wire.MsgTx, error) {

	_, minerKey, err := syncBenchmarkMinerAddress()
	if err != nil {
		return nil, err
	}
	defer minerKey.Zero()

	// Rewrite identities and foreign witnesses while preserving credits.
	records := workload.Batch(0, scripts).Transactions
	root := records[0].Tx.TxIn[0].PreviousOutPoint.Hash
	parents := make(map[chainhash.Hash]chainhash.Hash)
	prevouts := txscript.NewMultiPrevOutFetcher(nil)

	minerInputs := make(map[wire.OutPoint]bool, len(funding))
	for _, deposit := range funding {
		prevouts.AddPrevOut(deposit.outPoint, deposit.txOut)
		minerInputs[deposit.outPoint] = true
	}

	history := make([]*wire.MsgTx, 0, len(records))
	for _, record := range records {
		tx := materializeSyncBenchmarkTransaction(
			record.Tx, root, funding, parents,
		)

		// Taproot sighashes need all prevouts, including foreign sweep inputs.
		hashes := txscript.NewTxSigHashes(tx, prevouts)
		for index, input := range tx.TxIn {
			point := input.PreviousOutPoint
			output := prevouts.FetchPrevOutput(point)

			var witness wire.TxWitness
			switch {
			case minerInputs[point]:
				// Real coinbases belong to the fixed preparation miner,
				// independently of the Wallet's derived inventory.
				witness, err = txscript.WitnessSignature(
					tx, hashes, index, output.Value, output.PkScript,
					txscript.SigHashAll, minerKey, true,
				)

			case txscript.IsPayToWitnessScriptHash(output.PkScript):
				// Reconstruct the parent's distinct contract from the
				// original outpoint, without another retained key map.
				_, witnessScript := syncBenchmarkContract(
					record.Tx.TxIn[index].PreviousOutPoint,
				)
				witness = wire.TxWitness{witnessScript}

			default:
				hashType := syncBenchmarkWalletSigHash(output.PkScript)
				witness, err = sign(ctx, tx, index, output, hashes, hashType)
			}

			if err != nil {
				return nil, fmt.Errorf("sign modeled input: %w", err)
			}

			input.Witness = witness
		}

		// Descendants spend materialized prevouts from the current graph.
		txid := tx.TxHash()
		parents[record.Tx.TxHash()] = txid

		var index uint32
		for _, output := range tx.TxOut {
			prevouts.AddPrevOut(wire.OutPoint{
				Hash: txid, Index: index,
			}, output)
			index++
		}

		history = append(history, tx)
	}

	return history, nil
}

// syncBenchmarkWalletSigHash preserves the modeled wallet witness encodings.
func syncBenchmarkWalletSigHash(script []byte) txscript.SigHashType {
	if txscript.IsPayToTaproot(script) {
		return txscript.SigHashDefault
	}

	return txscript.SigHashAll
}

// materializeSyncBenchmarkTransaction replaces synthetic parent identities.
// Ordinary model scripts are P2WPKH/P2TR; all P2WSH outputs are foreign.
func materializeSyncBenchmarkTransaction(original *wire.MsgTx,
	root chainhash.Hash, funding []syncBenchmarkFundingOutput,
	parents map[chainhash.Hash]chainhash.Hash) *wire.MsgTx {

	tx := original.Copy()
	for _, input := range tx.TxIn {
		point := input.PreviousOutPoint
		if point.Hash == root {
			deposit := funding[point.Index]
			input.PreviousOutPoint = deposit.outPoint
			tx.TxOut[1].Value = deposit.txOut.Value -
				tx.TxOut[0].Value - syncBenchmarkDepositFee
		} else {
			input.PreviousOutPoint.Hash = parents[point.Hash]
		}
	}

	var index uint32
	for _, output := range tx.TxOut {
		if txscript.IsPayToWitnessScriptHash(output.PkScript) {
			// Preserve foreign address distinctness while replacing
			// Lightning timelocks with a valid controlled witness.
			output.PkScript, _ = syncBenchmarkContract(wire.OutPoint{
				Hash: original.TxHash(), Index: index,
			})
		}

		index++
	}

	return tx
}

// syncBenchmarkContract gives each foreign output a distinct known witness.
// The outpoint tag preserves script diversity without modeling CSV or CLTV.
func syncBenchmarkContract(point wire.OutPoint) ([]byte, []byte) {
	var material [chainhash.HashSize + 4]byte
	copy(material[:], point.Hash[:])
	binary.LittleEndian.PutUint32(material[chainhash.HashSize:], point.Index)
	tag := sha256.Sum256(material[:])
	witness := append([]byte{txscript.OP_DATA_32}, tag[:]...)
	witness = append(witness, txscript.OP_DROP, txscript.OP_TRUE)
	hash := sha256.Sum256(witness)
	script := append([]byte{txscript.OP_0, txscript.OP_DATA_32}, hash[:]...)

	return script, witness
}

// buildSyncBenchmarkFunding fans mature miner coinbases into independent
// P2WPKH lanes. Callers supply positive lanes and mature miner-owned coinbases;
// three coinbases fund 6,000 lanes through the full 1,000-block history.
func buildSyncBenchmarkFunding(funding []*wire.MsgTx,
	lanes int) (*wire.MsgTx, error) {

	addr, key, err := syncBenchmarkMinerAddress()
	if err != nil {
		return nil, err
	}
	defer key.Zero()

	script, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return nil, fmt.Errorf("miner script: %w", err)
	}

	// All source outputs belong to the existing preparation miner; divide
	// their value after the fixed fee rather than introducing funding state.
	tx := wire.NewMsgTx(syncBenchmarkTxVersion)
	prevouts := txscript.NewMultiPrevOutFetcher(nil)

	value := -int64(syncBenchmarkDepositFee)
	for _, parent := range funding {
		point := wire.OutPoint{Hash: parent.TxHash()}
		tx.AddTxIn(wire.NewTxIn(&point, nil, nil))
		prevouts.AddPrevOut(point, parent.TxOut[0])
		value += parent.TxOut[0].Value
	}

	for range lanes {
		tx.AddTxOut(wire.NewTxOut(value/int64(lanes), script))
	}

	hashes := txscript.NewTxSigHashes(tx, prevouts)
	for index, parent := range funding {
		tx.TxIn[index].Witness, err = txscript.WitnessSignature(
			tx, hashes, index, parent.TxOut[0].Value, script,
			txscript.SigHashAll, key, true,
		)
		if err != nil {
			return nil, fmt.Errorf("sign background funding: %w", err)
		}
	}

	return tx, nil
}

// buildSyncBenchmarkBackground spends miner outputs from either the initial
// fan-out or the prior background block. Each payment leaves one miner change
// output for the next block, so callers retain only the previous block.
func buildSyncBenchmarkBackground(ctx context.Context,
	previous []*wire.MsgTx) ([]*wire.MsgTx, error) {

	addr, key, err := syncBenchmarkMinerAddress()
	if err != nil {
		return nil, err
	}
	defer key.Zero()

	script, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return nil, fmt.Errorf("miner script: %w", err)
	}

	var transactions []*wire.MsgTx
	for _, parent := range previous {
		hash := parent.TxHash()

		var index uint32
		for _, output := range parent.TxOut {
			point := wire.OutPoint{Hash: hash, Index: index}
			index++

			// Only miner change rolls forward. Distinct foreign P2WSH
			// payments stay unrelated to every Wallet and later lane.
			if !bytes.Equal(output.PkScript, script) {
				continue
			}

			err = ctx.Err()
			if err != nil {
				return nil, err
			}

			recipient, _ := syncBenchmarkContract(point)
			tx := wire.NewMsgTx(syncBenchmarkTxVersion)
			tx.AddTxIn(wire.NewTxIn(&point, nil, nil))
			tx.AddTxOut(wire.NewTxOut(syncBenchmarkPaymentValue, recipient))
			tx.AddTxOut(wire.NewTxOut(
				output.Value-syncBenchmarkPaymentValue-syncBenchmarkPaymentFee,
				script,
			))
			prevout := txscript.NewCannedPrevOutputFetcher(script, output.Value)
			hashes := txscript.NewTxSigHashes(tx, prevout)

			tx.TxIn[0].Witness, err = txscript.WitnessSignature(
				tx, hashes, 0, output.Value, script,
				txscript.SigHashAll, key, true,
			)
			if err != nil {
				return nil, fmt.Errorf("sign background payment: %w", err)
			}

			transactions = append(transactions, tx)
		}
	}

	return transactions, nil
}

// syncBenchmarkMinerAddress fixes coinbase ownership independently of Wallet
// allocation, so the shared fixture needs neither bitcoind's wallet nor lnd.
func syncBenchmarkMinerAddress() (address.Address, *btcec.PrivateKey, error) {
	key, pub := btcec.PrivKeyFromBytes([]byte{1})

	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pub.SerializeCompressed()),
		&chaincfg.RegressionNetParams,
	)
	if err != nil {
		key.Zero()
		return nil, nil, fmt.Errorf("miner address: %w", err)
	}

	return addr, key, nil
}
