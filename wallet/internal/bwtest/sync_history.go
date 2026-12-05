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
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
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

// SyncBenchmarkCase separates block placement from Wallet inventory.
// HistoryBlocks gives each modeled transaction's one-based catch-up block;
// an empty schedule requests metadata only, including populated zero-hit cases.
// WithBackgroundPayments enables the fixed lanes in each catch-up block.
// A nonzero HitBlockBackgroundPayments caps those lanes in blocks that carry
// Wallet history; held payments replace their lanes' next payments.
type SyncBenchmarkCase struct {
	ID                         string
	Workload                   NodeBenchmarkWorkload
	Blocks                     int32
	WithBackgroundPayments     bool
	HistoryBlocks              []int32
	HitBlockBackgroundPayments int
}

// SyncBenchmarkCases uses the small-node inventory for the placement cases
// and coinbase-only control. Medium and large vary the Wallet inventory on
// the same dense schedule, and at the other block-weight-feasible rates.
// Each case owns its deterministic seed.
func SyncBenchmarkCases() []SyncBenchmarkCase {
	const (
		smokeBlocks   int32 = 10
		historyBlocks int32 = 1000
		denseStep     int32 = 10
		periodicStep  int32 = 100
	)

	transactions := NodeBenchmarkCases()[0].NumTransactions

	var periodic, dense []int32
	for height := denseStep; height <= historyBlocks; height += denseStep {
		dense = append(dense, height)
		if height%periodicStep == 0 {
			periodic = append(periodic, height)
		}
	}

	cases := []SyncBenchmarkCase{
		{
			ID:                     "smoke",
			Blocks:                 smokeBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				transactions, []int32{smokeBlocks / 2},
			),
		},
		{
			ID:     "empty",
			Blocks: historyBlocks,
		},
		{
			ID:                     "hits-0",
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
		},
		{
			ID:                     "hits-1",
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				transactions, []int32{historyBlocks / 2},
			),
		},
		{
			ID:                     "small-node",
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				transactions, periodic,
			),
		},
		{
			ID:                     "hits-100",
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				transactions, dense,
			),
		},
	}

	// Reuse native allocation inputs without sharing mutable seed storage
	// between independent case preparations or changing the read cases.
	for i := range cases {
		cases[i].Workload = NodeBenchmarkCases()[0]
	}

	// Medium and large use the same occupied heights so their wallet
	// graph sizes can vary without changing the block schedule.
	for _, workload := range NodeBenchmarkCases()[1:3] {
		cases = append(cases, SyncBenchmarkCase{
			ID:                     workload.ID,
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
	// 204-transaction unit in each hit block, the per-block load of
	// large-node at 10%-hit.
	cases = append(cases,
		SyncBenchmarkCase{
			ID:       "medium-empty",
			Workload: NodeBenchmarkCases()[1],
			Blocks:   historyBlocks,
		},
		SyncBenchmarkCase{
			ID:       "large-empty",
			Workload: NodeBenchmarkCases()[2],
			Blocks:   historyBlocks,
		},
		SyncBenchmarkCase{
			ID:                     "medium-hits-0",
			Workload:               NodeBenchmarkCases()[1],
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
		},
		SyncBenchmarkCase{
			ID:                     "medium-hits-10",
			Workload:               NodeBenchmarkCases()[1],
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
			HistoryBlocks: syncBenchmarkHistoryBlocks(
				NodeBenchmarkCases()[1].NumTransactions, periodic,
			),
		},
		SyncBenchmarkCase{
			ID:                     "large-hits-0",
			Workload:               NodeBenchmarkCases()[2],
			Blocks:                 historyBlocks,
			WithBackgroundPayments: true,
		},
	)

	// Large 1%-hit needs 2,040 Wallet transactions per hit block, which do
	// not fit beside all lanes. Trimming only its ten hit blocks removes
	// 20,000 of 6,000,000 background payments.
	cases = append(cases, SyncBenchmarkCase{
		ID:                     "large-hits-10",
		Workload:               NodeBenchmarkCases()[2],
		Blocks:                 historyBlocks,
		WithBackgroundPayments: true,
		HistoryBlocks: syncBenchmarkHistoryBlocks(
			NodeBenchmarkCases()[2].NumTransactions, periodic,
		),
		HitBlockBackgroundPayments: syncBenchmarkTrimmedPayments,
	})

	// Medium 0.1%-hit places the same 2,040 transactions in its single hit
	// block, so the same cap removes 2,000 background payments.
	cases = append(cases, SyncBenchmarkCase{
		ID:                     "medium-hits-1",
		Workload:               NodeBenchmarkCases()[1],
		Blocks:                 historyBlocks,
		WithBackgroundPayments: true,
		HistoryBlocks: syncBenchmarkHistoryBlocks(
			NodeBenchmarkCases()[1].NumTransactions,
			[]int32{historyBlocks / 2},
		),
		HitBlockBackgroundPayments: syncBenchmarkTrimmedPayments,
	})

	return cases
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

// buildSyncBenchmarkHistory materializes the graph with a coinbase per deposit
// in model order. The unlocked wallet signs owned inputs in the supplied mode.
func buildSyncBenchmarkHistory(ctx context.Context,
	workload NodeBenchmarkWorkload, scripts [][]byte, funding []*wire.MsgTx,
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

	minerInputs := make(map[wire.OutPoint]bool)
	for _, coinbase := range funding {
		point := wire.OutPoint{Hash: coinbase.TxHash()}
		prevouts.AddPrevOut(point, coinbase.TxOut[0])
		minerInputs[point] = true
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
	root chainhash.Hash, funding []*wire.MsgTx,
	parents map[chainhash.Hash]chainhash.Hash) *wire.MsgTx {

	tx := original.Copy()
	for _, input := range tx.TxIn {
		point := input.PreviousOutPoint
		if point.Hash == root {
			coinbase := funding[point.Index]
			input.PreviousOutPoint = wire.OutPoint{
				Hash: coinbase.TxHash(),
			}
			// The wallet deposit stays fixed; miner change absorbs
			// the real coinbase value and a fixed preparation fee.
			tx.TxOut[1].Value = coinbase.TxOut[0].Value -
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
