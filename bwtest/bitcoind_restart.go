package bwtest

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/stretchr/testify/require"
)

// errRestartableNotSynced is returned while the case-owned daemon lags the
// miner.
var errRestartableNotSynced = errors.New("restartable bitcoind not synced")

// RestartableBitcoind is a bitcoind owned by one case, which can kill it and
// start it again while the wallets using it keep running. A restart keeps the
// data directory and every port, so chain clients created before the kill
// reach the daemon again without being rebuilt.
type RestartableBitcoind struct {
	h *HarnessTest

	// backend is the daemon process this case controls.
	backend *BitcoindBackend

	// client is a direct RPC client for tip probes. It posts one HTTP
	// request per call, so it outlives a restart of the daemon.
	client *rpcclient.Client
}

// UseRestartableBitcoind starts a case-owned bitcoind and replaces
// h.ChainClient with a client connected to it. Call it before
// NewWalletManager, which hands the client to every Wallet it assembles.
func (h *HarnessTest) UseRestartableBitcoind() *RestartableBitcoind {
	h.Helper()

	// Register ownership before starting so partial setup cannot leak a
	// daemon. Stop is a no-op after Kill, so one cleanup covers every
	// process the case starts on this backend.
	logDir := createUniqueLogSubDir(h.T, h.logDir, "restartable-bitcoind")
	backend := NewBitcoindBackend(h.T, logDir)
	h.Cleanup(func() {
		require.NoError(h, backend.Stop(), "stop restartable bitcoind")
	})
	require.NoError(h, backend.ConnectMiner(h.miner.P2PAddress()))
	require.NoError(h, backend.Start(), "start restartable bitcoind")

	client, err := rpcclient.New(backend.rpcConfig(), nil)
	require.NoError(h, err, "create restartable bitcoind RPC client")
	h.Cleanup(func() {
		client.Shutdown()
		client.WaitForShutdown()
	})

	r := &RestartableBitcoind{h: h, backend: backend, client: client}
	r.AssertSynced()

	// The chain client cleanup is registered after the daemon's, so it runs
	// first; Managers registered later stop before either.
	chainClient, cleanup, err := backend.NewChainClient(h.Context())
	require.NoError(h, err, "create restartable bitcoind chain client")
	h.Cleanup(cleanup)

	minerTip, _ := h.GetBestBlock()
	require.Eventually(h, func() bool {
		tip, _, err := chainClient.GetBestBlock()

		return err == nil && minerTip.IsEqual(tip) &&
			chainClient.IsCurrent()
	}, defaultTestTimeout, wait.PollInterval)

	h.ChainClient = chainClient

	return r
}

// Kill ends the daemon with SIGKILL, as a crash or an OOM kill would. Chain
// clients are left running and see their connections drop.
func (r *RestartableBitcoind) Kill() {
	r.h.Helper()

	require.NoError(r.h, r.backend.Stop(), "kill restartable bitcoind")
}

// Start starts the killed daemon again on the same data directory and ports,
// and returns once it has caught up with the miner.
func (r *RestartableBitcoind) Start() {
	r.h.Helper()

	r.start(false)
}

// StartWithoutZMQ starts the killed daemon without its ZMQ publishers and
// returns once it has caught up with the miner. No chain client can subscribe
// while it runs, so none of the blocks it connects is announced: a case uses
// it to pin down the order of a restart race, in which the daemon fetches the
// blocks it missed before a client's subscription is back.
func (r *RestartableBitcoind) StartWithoutZMQ() {
	r.h.Helper()

	r.start(true)
}

// start runs the daemon with or without its ZMQ publishers and waits for it
// to reach the miner's tip.
func (r *RestartableBitcoind) start(noZMQ bool) {
	r.h.Helper()

	r.backend.noZMQ = noZMQ
	require.NoError(r.h, r.backend.Start(), "start restartable bitcoind")

	r.AssertSynced()
}

// AssertSynced waits until the daemon's tip equals the miner's tip.
func (r *RestartableBitcoind) AssertSynced() {
	r.h.Helper()

	err := wait.NoError(func() error {
		wantHash, _ := r.h.GetBestBlock()

		hash, err := r.client.GetBestBlockHash()
		if err != nil {
			return fmt.Errorf("get restartable tip: %w", err)
		}

		if !hash.IsEqual(wantHash) {
			return fmt.Errorf("%w: daemon=%v miner=%v",
				errRestartableNotSynced, hash, wantHash)
		}

		return nil
	}, defaultTestTimeout)
	require.NoError(r.h, err, "restartable bitcoind sync timeout")
}
