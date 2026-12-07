package bwtest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
)

// Closed fixtures stay private on the shared volume; base mining matures
// the first coinbase before the first modeled deposit is broadcast.
const (
	syncBenchmarkDirectoryMode  = 0o700
	syncBenchmarkMaturityBlocks = 103

	// Reserve the deposit coinbase independently of background fan-out.
	walletDepositHeight       int64 = 1
	firstFundingHeight        int64 = 2
	lastFundingHeight         int64 = 4
	populatedDepositCoinbases       = 4
)

// PrepareSyncBenchmarkBase saves one maturity/fan-out base for all cases.
func PrepareSyncBenchmarkBase(ctx context.Context, tb testing.TB) string {
	tb.Helper()

	root := os.Getenv("BTCWALLET_BENCH_SYNC_FIXTURE_DIR")
	require.NotEmpty(tb, root, "use the shared Docker benchmark runner")
	base := filepath.Join(root, "chain", "base")

	_, err := os.Stat(base)
	if !errors.Is(err, os.ErrNotExist) {
		require.NoError(tb, err)
		return base
	}

	// The fixed miner key owns all coinbases; model deposits can later spend
	// distinct mature ancestors without a daemon wallet or synthetic funding.
	started := time.Now()
	dir, err := syncBenchmarkScratch()
	require.NoError(tb, err)
	tb.Cleanup(func() { require.NoError(tb, os.RemoveAll(dir)) })
	_, rpc, stop := startSyncBenchmarkNode(ctx, tb, dir)
	addr, key, err := syncBenchmarkMinerAddress()
	require.NoError(tb, err)
	key.Zero()

	_, err = rpc.GenerateToAddress(syncBenchmarkMaturityBlocks, addr, nil)
	require.NoError(tb, err)

	// Three mature coinbases fund every lane through 1,000 history blocks.
	var funding []*wire.MsgTx
	for height := firstFundingHeight; height <= lastFundingHeight; height++ {
		hash, err := rpc.GetBlockHash(height)
		require.NoError(tb, err)
		block, err := rpc.GetBlock(hash)
		require.NoError(tb, err)

		funding = append(funding, block.Transactions[0])
	}

	fanout, err := buildSyncBenchmarkFunding(
		funding, syncBenchmarkBackgroundLanes,
	)
	require.NoError(tb, err)

	var raw bytes.Buffer
	require.NoError(tb, fanout.Serialize(&raw))

	addressJSON, err := json.Marshal(addr.EncodeAddress())
	require.NoError(tb, err)
	transactionsJSON, err := json.Marshal([]string{
		hex.EncodeToString(raw.Bytes()),
	})
	require.NoError(tb, err)
	result, err := rpc.RawRequest("generateblock", []json.RawMessage{
		addressJSON, transactionsJSON,
	})
	require.NoError(tb, err)
	stop()
	saveSyncBenchmarkDirectory(tb, dir, base)
	tb.Logf("chain base preparation: %s; lanes=%d result=%s",
		time.Since(started), syncBenchmarkBackgroundLanes, result)

	return base
}

// syncBenchmarkTargetCoinbaseHeights returns the mature base coinbase heights
// consumed by the shared chain target identified by targetID.
func syncBenchmarkTargetCoinbaseHeights(targetID string) []int64 {
	switch targetID {
	case syncBenchmarkTargetSmoke:
		return []int64{walletDepositHeight}
	case syncBenchmarkTargetPopulated:
		heights := make([]int64, 0, 1+populatedDepositCoinbases)
		heights = append(heights, walletDepositHeight)

		for offset := range int64(populatedDepositCoinbases) {
			heights = append(heights, lastFundingHeight+1+offset)
		}

		return heights
	default:
		return nil
	}
}

// PrepareSyncBenchmarkTarget resolves the closed regtest chain target for
// scenario, mining and saving it on demand from PrepareSyncBenchmarkBase.
func PrepareSyncBenchmarkTarget(ctx context.Context, tb testing.TB,
	scenario SyncBenchmarkCase) string {

	tb.Helper()

	root := os.Getenv("BTCWALLET_BENCH_SYNC_FIXTURE_DIR")
	require.NotEmpty(tb, root, "use the shared Docker benchmark runner")
	target := filepath.Join(root, "chain", scenario.TargetID, "target")

	_, err := os.Stat(target)
	if !errors.Is(err, os.ErrNotExist) {
		require.NoError(tb, err)
		return target
	}

	base := PrepareSyncBenchmarkBase(ctx, tb)
	dir, _, rpc, stop := RestoreSyncBenchmarkNode(ctx, tb, base)
	heights := syncBenchmarkTargetCoinbaseHeights(scenario.TargetID)
	coinbases := make([]*wire.MsgTx, 0, len(heights))

	for _, height := range heights {
		hash, err := rpc.GetBlockHash(height)
		require.NoError(tb, err)
		block, err := rpc.GetBlock(hash)
		require.NoError(tb, err)

		coinbases = append(coinbases, block.Transactions[0])
	}

	plan, err := buildSyncBenchmarkTargetPlan(
		ctx, scenario.TargetID, coinbases,
	)
	require.NoError(tb, err)
	mineSyncBenchmarkTarget(ctx, tb, dir, target, rpc, stop, plan)

	return target
}

// mineSyncBenchmarkTarget mines the planned target blocks over the restored
// base node and publishes the stopped directory.
func mineSyncBenchmarkTarget(ctx context.Context, tb testing.TB, dir,
	target string, rpc *rpcclient.Client, stop func(),
	plan *syncBenchmarkTargetPlan) {

	tb.Helper()

	started := time.Now()
	addr, key, err := syncBenchmarkMinerAddress()
	require.NoError(tb, err)
	key.Zero()

	addressJSON, err := json.Marshal(addr.EncodeAddress())
	require.NoError(tb, err)

	var previous, held []*wire.MsgTx
	if plan.withBackground {
		// The common base ends with exactly the miner fan-out. Later
		// blocks consume only its rolling change, never a full graph.
		hash, err := rpc.GetBestBlockHash()
		require.NoError(tb, err)
		block, err := rpc.GetBlock(hash)
		require.NoError(tb, err)

		previous = block.Transactions[1:]
	}

	background := 0
	for height := int32(1); height <= plan.blocks; height++ {
		require.NoError(tb, ctx.Err())

		var payments []*wire.MsgTx
		if plan.withBackground {
			payments, err = buildSyncBenchmarkBackground(ctx, previous)
			require.NoError(tb, err)

			// Held payments replace their lanes' new payments.
			payments = slices.Concat(held, payments)
			held = nil
		}

		// Place block transactions after rolling background lanes while
		// honoring capped hit-block payment limits.
		history := plan.blockTxs[height]

		limit := plan.blockLimit[height]
		if limit > 0 && len(payments) > limit {
			held = payments[limit:]
			payments = payments[:limit]
		}

		previous = payments
		transactions := slices.Concat(payments, history)

		// An allocated empty slice encodes as [], which generateblock
		// requires for coinbase-only blocks. Mining stays outside timing.
		raw := make([]string, 0, len(transactions))
		for _, tx := range transactions {
			var serialized bytes.Buffer
			require.NoError(tb, tx.Serialize(&serialized))
			raw = append(raw, hex.EncodeToString(serialized.Bytes()))
		}

		transactionsJSON, err := json.Marshal(raw)
		require.NoError(tb, err)
		_, err = rpc.RawRequest("generateblock", []json.RawMessage{
			addressJSON, transactionsJSON,
		})
		require.NoError(tb, err)

		background += len(previous)
	}

	tip, err := rpc.GetBlockChainInfo()
	require.NoError(tb, err)
	stop()
	saveSyncBenchmarkDirectory(tb, dir, target)
	// One summary survives Go's ten-line successful benchmark log limit.
	tb.Logf("chain target preparation: %s; tip=%d:%s "+
		"blocks=%d background=%d graph=%d", time.Since(started),
		tip.Blocks, tip.BestBlockHash, plan.blocks, background,
		plan.totalGraphTxs)
}

// RestoreSyncBenchmarkNode opens a private copy. Scratch cleanup is registered
// before daemon cleanup, so the node releases every writer before removal.
func RestoreSyncBenchmarkNode(ctx context.Context, tb testing.TB,
	fixture string) (string, *testcontainers.DockerContainer,
	*rpcclient.Client, func()) {

	tb.Helper()

	started := time.Now()
	dir, err := syncBenchmarkScratch()
	require.NoError(tb, err)
	tb.Cleanup(func() { require.NoError(tb, os.RemoveAll(dir)) })
	require.NoError(tb, os.CopyFS(dir, os.DirFS(fixture)))
	tb.Logf("chain fixture restoration: %s", time.Since(started))
	node, rpc, stop := startSyncBenchmarkNode(ctx, tb, dir)

	return dir, node, rpc, stop
}

// syncBenchmarkScratch keeps both containers on the same filesystem while
// assigning each invocation its own disposable database directory.
func syncBenchmarkScratch() (string, error) {
	root := filepath.Join(
		os.Getenv("BTCWALLET_BENCH_SYNC_FIXTURE_DIR"), "scratch",
	)

	err := os.MkdirAll(root, syncBenchmarkDirectoryMode)
	if err != nil {
		return "", fmt.Errorf("create shared scratch root: %w", err)
	}

	dir, err := os.MkdirTemp(root, "node-")
	if err != nil {
		return "", fmt.Errorf("create shared scratch directory: %w", err)
	}

	return dir, nil
}

// saveSyncBenchmarkDirectory atomically publishes a stopped scratch directory.
// The caller's cleanup owns the scratch path if the move fails.
func saveSyncBenchmarkDirectory(tb testing.TB, source, target string) {
	tb.Helper()

	require.NoError(
		tb, os.MkdirAll(filepath.Dir(target), syncBenchmarkDirectoryMode),
	)
	require.NoError(tb, os.Rename(source, target))
}
