package bwtest

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/stretchr/testify/require"
)

var (
	// errPrunedNotSynced is returned while the pruned daemon lags the miner.
	errPrunedNotSynced = errors.New("pruned bitcoind not synced")
)

// PrunedBitcoind is a manually pruned bitcoind owned by one case. It follows
// the shared miner like the suite backend, but a case decides when and how far
// it prunes.
type PrunedBitcoind struct {
	h *HarnessTest

	// client is a direct RPC client for pruning and block probes.
	client *rpcclient.Client
}

// UsePrunedBitcoind starts a case-owned pruned bitcoind and replaces
// h.ChainClient with a client connected to it. Call it before
// NewWalletManager, which hands the client to every Wallet it assembles.
// blockFilterIndex selects whether the daemon serves compact filters.
func (h *HarnessTest) UsePrunedBitcoind(blockFilterIndex bool) *PrunedBitcoind {
	h.Helper()

	// Register ownership before starting so partial setup cannot leak a
	// daemon.
	logDir := createUniqueLogSubDir(h.T, h.logDir, "pruned-bitcoind")
	backend := NewBitcoindBackend(h.T, logDir)
	backend.pruned = true
	backend.noBlockFilterIndex = !blockFilterIndex
	h.Cleanup(func() {
		require.NoError(h, backend.Stop(), "stop pruned bitcoind")
	})
	require.NoError(h, backend.ConnectMiner(h.miner.P2PAddress()))
	require.NoError(h, backend.Start(), "start pruned bitcoind")

	client, err := rpcclient.New(backend.rpcConfig(), nil)
	require.NoError(h, err, "create pruned bitcoind RPC client")
	h.Cleanup(func() {
		client.Shutdown()
		client.WaitForShutdown()
	})

	p := &PrunedBitcoind{h: h, client: client}
	p.AssertSynced()

	// The chain client cleanup is registered after the daemon's, so it runs
	// first; Managers registered later stop before either.
	chainClient, cleanup, err := backend.NewChainClient(h.Context())
	require.NoError(h, err, "create pruned bitcoind chain client")
	h.Cleanup(cleanup)

	minerTip, _ := h.GetBestBlock()
	require.Eventually(h, func() bool {
		tip, _, err := chainClient.GetBestBlock()

		return err == nil && minerTip.IsEqual(tip) &&
			chainClient.IsCurrent()
	}, defaultTestTimeout, wait.PollInterval)

	h.ChainClient = chainClient

	return p
}

// AssertSynced waits until the pruned daemon's tip equals the miner's tip.
func (p *PrunedBitcoind) AssertSynced() {
	p.h.Helper()

	err := wait.NoError(func() error {
		wantHash, _ := p.h.GetBestBlock()

		hash, err := p.client.GetBestBlockHash()
		if err != nil {
			return fmt.Errorf("get pruned tip: %w", err)
		}

		if !hash.IsEqual(wantHash) {
			return fmt.Errorf("%w: pruned=%v miner=%v",
				errPrunedNotSynced, hash, wantHash)
		}

		return nil
	}, defaultTestTimeout)
	require.NoError(p.h, err, "pruned bitcoind sync timeout")
}

// Prune asks the daemon to prune block files whose blocks all lie below
// height, after it has caught up with the miner, and returns the first height
// whose block data is still stored.
func (p *PrunedBitcoind) Prune(height int32) int32 {
	p.h.Helper()

	p.AssertSynced()

	param, err := json.Marshal(height)
	require.NoError(p.h, err)

	_, err = p.client.RawRequest(
		"pruneblockchain", []json.RawMessage{param},
	)
	require.NoError(p.h, err, "pruneblockchain")

	info, err := p.client.GetBlockChainInfo()
	require.NoError(p.h, err, "get pruned blockchain info")
	require.True(p.h, info.Pruned, "bitcoind does not report pruning")

	return info.PruneHeight
}

// HasBlock reports whether the daemon still stores the block's data. Any
// error other than Core's pruned-data reply fails the test, so a transient RPC
// failure can't pass for a pruned block.
func (p *PrunedBitcoind) HasBlock(hash chainhash.Hash) bool {
	p.h.Helper()

	_, err := p.client.GetBlock(&hash)
	if err == nil {
		return true
	}

	require.ErrorContains(p.h, err, "pruned data", "get block %v", hash)

	return false
}
