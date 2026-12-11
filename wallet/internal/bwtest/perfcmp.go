package bwtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// PerfUnminedVariant names a number of unmined wallet transaction chains
// layered on top of a restored read fixture for the watch-set benchmarks.
type PerfUnminedVariant struct {
	// Name labels the sub-benchmark.
	Name string

	// Chains is the number of confirmed UTXOs that start an unmined chain.
	Chains int

	// Depth is the number of unmined transactions in each chain.
	Depth int
}

const (
	// perfChainDepth is the number of unmined transactions in each chain
	// of the unmined variants.
	perfChainDepth = 10

	// perfWalletPage is the page size used to read the fixture's wallets.
	perfWalletPage = 10

	// perfReceivedUnix is the receive time stamped on the extra unmined
	// transactions.
	perfReceivedUnix = 1_900_000_000

	// perfTxVersion is the version of the extra unmined transactions.
	perfTxVersion = 2

	// perfHopFee is the fee each unmined hop pays.
	perfHopFee = 2_000

	// perfForeignValue is the value of each hop's foreign output.
	perfForeignValue = 1_000
)

// PerfUnminedVariants returns the unmined-history variants measured by the
// watch-set benchmarks: the fixture as saved, then 1,000 and 5,000 extra
// unmined transactions arranged as chains ten deep.
func PerfUnminedVariants() []PerfUnminedVariant {
	return []PerfUnminedVariant{
		{Name: "unmined-base"},
		{Name: "unmined-1k", Chains: 100, Depth: perfChainDepth}, //nolint:mnd
		{Name: "unmined-5k", Chains: 500, Depth: perfChainDepth}, //nolint:mnd
	}
}

// PerfWalletID returns the ID of the only wallet in a restored fixture.
func PerfWalletID(tb testing.TB, store db.Store) uint32 {
	tb.Helper()

	req, err := page.NewRequest[uint32](perfWalletPage)
	require.NoError(tb, err)

	wallets, err := store.ListWallets(tb.Context(), db.ListWalletsQuery{
		Page: req,
	})
	require.NoError(tb, err)
	require.NotEmpty(tb, wallets.Items)

	return wallets.Items[0].ID
}

// PerfAddUnminedChains records variant.Chains chains of unmined transactions
// on top of the first confirmed wallet UTXOs, in one batch. Each transaction
// spends the previous wallet output and one foreign outpoint, and pays a
// wallet credit to the same script plus a foreign output. The result has
// owned unmined rows with recorded unmined ancestors and one foreign input
// per row, which is the shape the owned-branch watch rule walks.
func PerfAddUnminedChains(tb testing.TB, store db.Store, walletID uint32,
	variant PerfUnminedVariant) {

	tb.Helper()

	if variant.Chains == 0 {
		return
	}

	utxos, err := store.ListUTXOs(tb.Context(), db.ListUtxosQuery{
		WalletID: walletID,
	})
	require.NoError(tb, err)

	// Use only confirmed outputs, in a fixed order, so both revisions build
	// the same transactions.
	confirmed := make([]db.UtxoInfo, 0, len(utxos))
	for _, utxo := range utxos {
		if utxo.Height > 0 && utxo.Amount > 100_000 {
			confirmed = append(confirmed, utxo)
		}
	}

	sort.Slice(confirmed, func(i, j int) bool {
		a, b := confirmed[i].OutPoint, confirmed[j].OutPoint
		if c := bytes.Compare(a.Hash[:], b.Hash[:]); c != 0 {
			return c < 0
		}

		return a.Index < b.Index
	})
	require.GreaterOrEqual(tb, len(confirmed), variant.Chains,
		"fixture has too few confirmed UTXOs")

	received := time.Unix(perfReceivedUnix, 0).UTC()
	txns := make([]db.CreateTxParams, 0, variant.Chains*variant.Depth)

	for chain := range variant.Chains {
		prev := confirmed[chain].OutPoint
		value := int64(confirmed[chain].Amount)
		script := confirmed[chain].PkScript

		for step := range variant.Depth {
			var seed [12]byte
			copy(seed[:4], "perf")
			binary.BigEndian.PutUint32(seed[4:], uint32(chain))
			binary.BigEndian.PutUint32(seed[8:], uint32(step))
			foreign := chainhash.Hash(sha256.Sum256(seed[:]))
			foreignPkh := sha256.Sum256(foreign[:])

			value -= perfHopFee
			tx := wire.NewMsgTx(perfTxVersion)
			tx.AddTxIn(wire.NewTxIn(&prev, nil, nil))
			tx.AddTxIn(wire.NewTxIn(
				wire.NewOutPoint(&foreign, uint32(step)), nil, nil,
			))
			tx.AddTxOut(wire.NewTxOut(value, script))
			tx.AddTxOut(wire.NewTxOut(
				perfForeignValue,
				append([]byte{0x00, 0x14}, foreignPkh[:20]...),
			))

			txns = append(txns, db.CreateTxParams{
				WalletID: walletID,
				Tx:       tx,
				Received: received,
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: nil},
			})

			prev = wire.OutPoint{Hash: tx.TxHash(), Index: 0}
		}
	}

	started := time.Now()

	require.NoError(tb, store.ApplyTxBatch(tb.Context(), db.TxBatchParams{
		WalletID:     walletID,
		Transactions: txns,
	}))
	tb.Logf("perf: recorded %d unmined txns in %v", len(txns),
		time.Since(started))
}

// PerfCountRows returns the total length of every slice field in a struct
// value, so a watch set can be sized without naming fields that differ
// between revisions.
func PerfCountRows(value any) int {
	v := reflect.ValueOf(value)
	if v.Kind() == reflect.Slice {
		return v.Len()
	}

	total := 0
	for i := range v.NumField() {
		if v.Field(i).Kind() == reflect.Slice {
			total += v.Field(i).Len()
		}
	}

	return total
}

// PerfWatchBenchmarks runs LoadWatchSet and ListOutputsToWatch as two
// sub-benchmarks over the same prepared Store.
func PerfWatchBenchmarks(b *testing.B, store db.Store, walletID uint32) {
	b.Helper()

	ctx := b.Context()

	b.Run("LoadWatchSet", func(b *testing.B) {
		var rows int
		BenchmarkRead(b, func() error {
			ws, err := store.LoadWatchSet(ctx, walletID)
			rows = PerfCountRows(ws)

			return err
		})
		b.ReportMetric(float64(rows), "rows")
	})

	b.Run("ListOutputsToWatch", func(b *testing.B) {
		var rows int
		BenchmarkRead(b, func() error {
			utxos, err := store.ListOutputsToWatch(ctx, walletID)
			rows = len(utxos)

			return err
		})
		b.ReportMetric(float64(rows), "rows")
	})
}

// PerfCaseIDs returns the read fixture sizes the watch-set benchmarks use.
func PerfCaseIDs() []string {
	return []string{"medium-node", "large-node"}
}

// PerfWorkload returns the shared read workload with the given ID.
func PerfWorkload(tb testing.TB, id string) NodeBenchmarkWorkload {
	tb.Helper()

	for _, workload := range NodeBenchmarkCases() {
		if workload.ID == id {
			return workload
		}
	}

	tb.Fatalf("unknown workload %q", id)

	return NodeBenchmarkWorkload{}
}

// PerfRecentWindow is the number of recent block hashes the rollback check
// compares at startup.
const PerfRecentWindow = 10

// PerfWalletTip returns the sync tip saved in a fixture Store and the hashes
// of the PerfRecentWindow blocks ending at it.
func PerfWalletTip(tb testing.TB, store db.Store) (db.Block,
	[]chainhash.Hash) {

	tb.Helper()

	req, err := page.NewRequest[uint32](perfWalletPage)
	require.NoError(tb, err)

	wallets, err := store.ListWallets(tb.Context(), db.ListWalletsQuery{
		Page: req,
	})
	require.NoError(tb, err)
	require.NotEmpty(tb, wallets.Items)
	require.NotNil(tb, wallets.Items[0].SyncedTo)

	tip := *wallets.Items[0].SyncedTo
	blocks, err := store.ListSyncedBlocks(tb.Context(),
		db.ListSyncedBlocksQuery{
			WalletID:    wallets.Items[0].ID,
			StartHeight: tip.Height - PerfRecentWindow + 1,
			EndHeight:   tip.Height,
		})
	require.NoError(tb, err)
	require.Len(tb, blocks, PerfRecentWindow)

	recent := make([]chainhash.Hash, 0, len(blocks))
	for _, block := range blocks {
		recent = append(recent, block.Hash)
	}

	return tip, recent
}

// PerfTipChain returns a mock chain backend whose current tip is the given
// block, so a Wallet restored from a read fixture at that tip starts synced
// and accepts transaction authoring. It otherwise matches the genesis mock.
func PerfTipChain(tb testing.TB, tip db.Block,
	recent []chainhash.Hash) *bwmock.Chain {

	tb.Helper()

	m := &bwmock.Chain{}
	sub := &bwmock.EventSubscription{}
	sub.On("BlockEvents").Return((<-chan chain.Event)(nil)).Maybe()
	sub.On("MempoolTxns").Return((<-chan *wtxmgr.TxRecord)(nil)).Maybe()
	sub.On("Done").Return((<-chan struct{})(nil)).Maybe()
	sub.On("Err").Return(nil).Maybe()
	sub.On("Cancel").Return().Maybe()
	sub.On("WatchAddrs", mock.Anything, mock.Anything).Return(nil).Maybe()
	sub.On("WatchOutputs", mock.Anything, mock.Anything).Return(nil).Maybe()

	header := &wire.BlockHeader{Timestamp: tip.Timestamp}
	hash := tip.Hash

	m.On("BackEnd").Return("mock").Maybe()
	m.On("Notifications").Return((<-chan any)(nil)).Maybe()
	m.On("SubscribeChainEvents", mock.Anything).Return(sub).Maybe()
	m.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Maybe()
	m.On("NotifySpent", mock.Anything).Return(nil).Maybe()
	m.On("NotifyBlocks").Return(nil).Maybe()
	m.On("IsCurrent").Return(true).Maybe()
	m.On("GetBestBlock").Return(&hash, int32(tip.Height), nil).Maybe()
	m.On("GetBlockHash", int64(tip.Height)).Return(&hash, nil).Maybe()
	m.On("GetBlockHeader", &hash).Return(header, nil).Maybe()
	m.On("GetBlockHeader", mock.Anything).Return(header, nil).Maybe()

	// Rebroadcast of the fixture's unmined rows on entering live mode sees
	// every tx as already in the mempool, so no history changes.
	m.On("TestMempoolAccept", mock.Anything, mock.Anything).Return(
		nil, chain.ErrTxAlreadyInMempool,
	).Maybe()
	m.On("SendRawTransaction", mock.Anything, mock.Anything).Return(
		nil, chain.ErrTxAlreadyInMempool,
	).Maybe()
	m.On("MapRPCErr", mock.Anything).Return(
		chain.ErrTxAlreadyInMempool,
	).Maybe()

	// The startup rollback check compares the most recent recorded hashes
	// with the backend's; recent covers heights ending at the tip.
	start := int64(tip.Height) - int64(len(recent)) + 1
	m.On("GetBlockHashes", start, int64(tip.Height)).Return(
		recent, nil,
	).Maybe()

	return m
}
