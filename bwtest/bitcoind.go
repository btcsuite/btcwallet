package bwtest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/chain/port"
	"github.com/stretchr/testify/require"
)

const (
	// bitcoindRPCUser/bitcoindRPCPass are test-only credentials used by the
	// chain client. They match the static rpcauth entry below.
	bitcoindRPCUser = "weks"
	bitcoindRPCPass = "weks"

	// zmqTCPScheme prefixes the ZMQ endpoints bitcoind publishes on.
	zmqTCPScheme = "tcp://"

	// bitcoindLogFilePerm protects daemon stdout/stderr logs written by the
	// harness.
	bitcoindLogFilePerm = 0o600

	// bitcoindZMQReadDeadline bounds how long we wait on each ZMQ read.
	bitcoindZMQReadDeadline = 5 * time.Second
	// bitcoindMempoolPollingInterval controls fallback mempool polling cadence.
	bitcoindMempoolPollingInterval = 100 * time.Millisecond
	// bitcoindMaxConnections keeps descriptor requirements low in CI.
	bitcoindMaxConnections = 16
	// bitcoindMaxMempoolMB reduces memory usage for short-lived test runs.
	bitcoindMaxMempoolMB = 50

	// bitcoindRPCAuthorization enables RPC access with user/pass without
	// storing cleartext credentials in the datadir.
	//
	// Generated with: bitcoind -rpcauth=weks:weks.
	bitcoindRPCAuthorization = "weks:469e9bb14ab2360f8e226efed5ca6f" +
		"d$507c670e800a95284294edb5773b05544b" +
		"220110063096c221be9933c82d38e1"
)

var (
	errBitcoindNotSynced = errors.New("bitcoind not synced")
)

// BitcoindBackend is a ChainBackend backed by a bitcoind process.
type BitcoindBackend struct {
	// binary is the resolved bitcoind executable path.
	binary string

	// cmd is the running bitcoind process.
	cmd *exec.Cmd

	// logDir is the bitcoind data directory used by this backend instance.
	logDir string

	// rpcPort is the HTTP-RPC port used by bitcoind.
	rpcPort int
	// p2pPort is the inbound/outbound p2p port used by bitcoind.
	p2pPort int

	// zmqBlockHost publishes raw block notifications for chain clients.
	zmqBlockHost string
	// zmqTxHost publishes raw transaction notifications for chain clients.
	zmqTxHost string

	// minerAddr is the shared miner peer address that bitcoind connects to.
	minerAddr string

	// stdoutPath/stderrPath are harness-managed daemon log files.
	stdoutPath string
	stderrPath string

	// stdoutFile/stderrFile stay open for the lifetime of the daemon process.
	stdoutFile *os.File
	stderrFile *os.File

	// cmdCancel cancels the process context to unblock shutdown paths.
	cmdCancel context.CancelFunc

	// pruned starts the daemon in manual pruning mode with small regtest
	// block files, so a case can prune blocks with pruneblockchain. Core
	// rejects -txindex in pruned mode, so it is dropped.
	pruned bool

	// noBlockFilterIndex disables the compact filter index, so wallets must
	// fall back to full block scans.
	noBlockFilterIndex bool

	// noZMQ starts the daemon without its ZMQ publishers, so nothing it
	// connects is announced to chain clients.
	noZMQ bool
}

// NewBitcoindBackend creates a new BitcoindBackend.
//
// The backend writes its stdout/stderr into the passed logDir and uses ZMQ for
// block and transaction notifications.
func NewBitcoindBackend(t *testing.T, logDir string) *BitcoindBackend {
	t.Helper()

	bitcoindBinary, err := GetBitcoindBinary()
	require.NoError(t, err, "unable to find bitcoind binary")

	absLogDir, err := filepath.Abs(logDir)
	require.NoError(t, err, "unable to get absolute bitcoind log dir")

	err = ensureLogDir(absLogDir)
	require.NoError(t, err, "unable to create bitcoind log dir")

	// Reserve ports in a stable order so diagnostics are easier to read when a
	// setup step fails and reports one of these endpoints.
	zmqBlockPort := port.NextAvailablePort()
	zmqTxPort := port.NextAvailablePort()
	rpcPort := port.NextAvailablePort()
	p2pPort := port.NextAvailablePort()

	zmqBlockHost := fmt.Sprintf("%s127.0.0.1:%d", zmqTCPScheme, zmqBlockPort)
	zmqTxHost := fmt.Sprintf("%s127.0.0.1:%d", zmqTCPScheme, zmqTxPort)

	return &BitcoindBackend{
		binary:       bitcoindBinary,
		logDir:       absLogDir,
		rpcPort:      rpcPort,
		p2pPort:      p2pPort,
		zmqBlockHost: zmqBlockHost,
		zmqTxHost:    zmqTxHost,
		stdoutPath:   filepath.Join(absLogDir, "bitcoind.stdout.log"),
		stderrPath:   filepath.Join(absLogDir, "bitcoind.stderr.log"),
	}
}

// SupportsMempoolAcceptance reports that bitcoind answers the mempool
// acceptance test: it serves testmempoolaccept over RPC.
//
// NOTE: This is part of the ChainBackend interface.
func (b *BitcoindBackend) SupportsMempoolAcceptance() bool {
	return true
}

// Name returns the identifier of the backend.
func (b *BitcoindBackend) Name() string {
	return backendBitcoind
}

// indexArgs returns the pruning and index flags for the daemon. Manual
// pruning (-prune=1) lets a case pick the prune height, and -fastprune keeps
// regtest block files small enough that a few hundred blocks span several
// files. Core rejects -txindex when pruning.
func (b *BitcoindBackend) indexArgs() []string {
	var args []string
	if b.pruned {
		args = append(args, "-prune=1", "-fastprune")
	} else {
		args = append(args, "-txindex")
	}

	if !b.noBlockFilterIndex {
		args = append(args, "-blockfilterindex=1")
	}

	return args
}

// zmqArgs returns the flags for the daemon's ZMQ publishers (blocks + txs),
// which give chain clients low-latency chain updates, or none when the daemon
// is to run without them.
func (b *BitcoindBackend) zmqArgs() []string {
	if b.noZMQ {
		return nil
	}

	return []string{
		"-zmqpubrawblock=" + b.zmqBlockHost,
		"-zmqpubrawtx=" + b.zmqTxHost,
	}
}

// Start launches the backend daemon without Core wallet resources.
func (b *BitcoindBackend) Start() error {
	return b.start(true)
}

// start reuses the daemon lifecycle with optional Core wallet disabling.
func (b *BitcoindBackend) start(disableWallet bool) error {
	// Startup sequence overview:
	//  1. Validate harness wiring (miner address + process limits).
	//  2. Build daemon arguments (regtest, rpc, zmq, resource limits).
	//  3. Redirect stdout/stderr to harness-managed log files.
	//  4. Start the daemon process and retain file handles.
	//  5. Probe RPC until the node is responsive and chain-synced.
	//
	// If any step fails we return an error that points to the collected logs so
	// CI failures can be diagnosed from artifacts.
	if b.minerAddr == "" {
		return fmt.Errorf("bitcoind: %w", errMissingMinerAddr)
	}

	// Best-effort attempt to increase the file descriptor limit before starting
	// bitcoind. This helps avoid startup failures on systems with a low default
	// RLIMIT_NOFILE.
	_ = raiseNoFileLimit()

	// Core parses booleans numerically; the literal "true" would enable the
	// wallet instead. Keep that encoding at the command-line boundary.
	walletFlag := map[bool]int{
		false: 0,
		true:  1,
	}[disableWallet]

	args := []string{
		// Core regtest + connectivity setup.
		"-datadir=" + b.logDir,
		"-regtest",
		"-connect=" + b.minerAddr,

		// bitcoind enables P2P v2 by default, but the shared btcd miner keeps
		// v2 transport disabled by default. Pin bitcoind to v1 here so harness
		// startup does not rely on downgrade timing during the first peer
		// handshake.
		"-v2transport=0",

		// Enable RPC auth.
		fmt.Sprintf("-disablewallet=%d", walletFlag),
		"-rpcauth=" + bitcoindRPCAuthorization,
		fmt.Sprintf("-rpcport=%d", b.rpcPort),
		fmt.Sprintf("-port=%d", b.p2pPort),

		// Reduce resource usage for test environments.
		//
		// NOTE: bitcoind performs a file descriptor sanity check on startup.
		// Keeping the connection count low reduces the required number of file
		// descriptors.
		fmt.Sprintf("-maxconnections=%d", bitcoindMaxConnections),
		fmt.Sprintf("-maxmempool=%d", bitcoindMaxMempoolMB),
	}

	args = append(args, b.zmqArgs()...)
	args = append(args, b.indexArgs()...)

	cmdCtx, cmdCancel := context.WithCancel(context.Background())
	b.cmdCancel = cmdCancel

	// #nosec G204 -- b.binary is looked up from PATH and args are controlled.
	cmd := exec.CommandContext(cmdCtx, b.binary, args...)

	// #nosec G304 -- b.stdoutPath is created by the test harness.
	stdout, err := os.OpenFile(
		b.stdoutPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, bitcoindLogFilePerm,
	)
	if err != nil {
		return fmt.Errorf("open bitcoind stdout log: %w", err)
	}

	// #nosec G304 -- b.stderrPath is created by the test harness.
	stderr, err := os.OpenFile(
		b.stderrPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, bitcoindLogFilePerm,
	)
	if err != nil {
		_ = stdout.Close()
		return fmt.Errorf("open bitcoind stderr log: %w", err)
	}

	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err = cmd.Start()
	if err != nil {
		_ = stdout.Close()
		_ = stderr.Close()

		return fmt.Errorf("start bitcoind: %w", err)
	}

	// Keep handles alive for the duration of the process.
	b.cmd = cmd
	b.stdoutFile = stdout
	b.stderrFile = stderr

	// Wait until bitcoind is ready to serve RPC calls.
	//
	// This readiness check also verifies that bitcoind has synced to the
	// pre-mined harness chain height.
	clientCfg := b.rpcConfig()

	err = wait.NoError(func() error {
		// Construct a short-lived RPC client for readiness probing.
		client, err := rpcclient.New(clientCfg, nil)
		if err != nil {
			return fmt.Errorf("create bitcoind rpc client: %w", err)
		}

		defer func() {
			client.Shutdown()
			client.WaitForShutdown()
		}()

		_, err = client.GetBlockChainInfo()
		if err != nil {
			return fmt.Errorf("get blockchain info: %w", err)
		}

		count, err := client.GetBlockCount()
		if err != nil {
			return fmt.Errorf("get block count: %w", err)
		}

		if count < int64(minMatureBlocks) {
			return fmt.Errorf("%w (height=%d)", errBitcoindNotSynced,
				count)
		}

		return nil
	}, defaultTestTimeout)
	if err != nil {
		_ = b.Stop()

		const errFmt = "bitcoind not ready: %w; logs: %s %s"

		return fmt.Errorf(errFmt, err, b.stdoutPath, b.stderrPath)
	}

	return nil
}

// rpcConfig keeps readiness and wallet RPC clients on the same transport/auth.
func (b *BitcoindBackend) rpcConfig() *rpcclient.ConnConfig {
	return &rpcclient.ConnConfig{
		Host:                fmt.Sprintf("127.0.0.1:%d", b.rpcPort),
		User:                bitcoindRPCUser,
		Pass:                bitcoindRPCPass,
		DisableConnectOnNew: true,
		DisableTLS:          true,
		HTTPPostMode:        true,
	}
}

// NewBitcoindWallet starts a watch-only Core wallet on the shared chain.
// Cleanup joins its independent client and daemon even after setup failures.
func (h *HarnessTest) NewBitcoindWallet() *rpcclient.Client {
	h.Helper()

	// Register ownership before starting so partial setup cannot leak a daemon.
	logDir := createUniqueLogSubDir(h.T, h.logDir, "core-wallet")
	backend := NewBitcoindBackend(h.T, logDir)
	h.Cleanup(func() {
		require.NoError(h, backend.Stop(), "stop Core wallet oracle")
	})
	require.NoError(h, backend.ConnectMiner(h.miner.P2PAddress()))
	require.NoError(h, backend.start(false), "start Core wallet oracle")

	// One loaded wallet lets Core route wallet RPCs on this isolated endpoint.
	client, err := rpcclient.New(backend.rpcConfig(), nil)
	require.NoError(h, err, "create Core wallet RPC client")
	h.Cleanup(func() {
		client.Shutdown()
		client.WaitForShutdown()
	})

	_, err = client.CreateWallet(
		"compatibility", rpcclient.WithCreateWalletDisablePrivateKeys(),
		rpcclient.WithCreateWalletBlank(),
	)
	require.NoError(h, err, "create Core watch-only wallet")

	return client
}

// ImportBitcoindWalletScripts watches public fixture scripts in Core. The
// synchronous rescan discovers funding even when it predates the oracle.
func (h *HarnessTest) ImportBitcoindWalletScripts(client *rpcclient.Client,
	scripts ...[]byte) {

	h.Helper()

	// Core checksums the descriptors without wallet keys or Store data.
	for _, script := range scripts {
		descriptor, err := client.GetDescriptorInfo(
			"raw(" + hex.EncodeToString(script) + ")",
		)
		require.NoError(h, err, "describe Core watched script")
		request, err := json.Marshal([]map[string]any{{
			"desc":      descriptor.Descriptor,
			"timestamp": 0,
		}})
		require.NoError(h, err)
		response, err := client.RawRequest(
			"importdescriptors", []json.RawMessage{request},
		)
		require.NoError(h, err, "import Core watched script")

		// Core can reject one descriptor while the outer RPC still succeeds.
		var results []struct {
			Success bool              `json:"success"`
			Error   *btcjson.RPCError `json:"error"`
		}
		require.NoError(h, json.Unmarshal(response, &results))
		require.Len(h, results, 1)
		require.True(h, results[0].Success, "Core import: %v", results[0].Error)
	}
}

// AssertBitcoindWalletSynced waits for Core's independently processed chain to
// reach the miner's exact tip. It never retries the btcwallet observation.
func (h *HarnessTest) AssertBitcoindWalletSynced(client *rpcclient.Client) {
	h.Helper()

	wantHash, _ := h.GetBestBlock()
	err := wait.NoError(func() error {
		// listsinceblock synchronizes Core's wallet before returning its tip.
		history, err := client.ListSinceBlockMinConfWatchOnly(nil, 1, true)
		if err != nil {
			return fmt.Errorf("read Core wallet tip: %w", err)
		}

		if history.LastBlock != wantHash.String() {
			return fmt.Errorf("%w: Core wallet=%s miner=%v",
				ErrMinerNotSynced, history.LastBlock, wantHash)
		}

		return nil
	}, defaultTestTimeout)
	require.NoError(h, err, "Core wallet sync timeout")
}

// Stop shuts down the backend daemon.
func (b *BitcoindBackend) Stop() error {
	if b.cmdCancel != nil {
		b.cmdCancel()
		b.cmdCancel = nil
	}

	if b.cmd != nil && b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
		_ = b.cmd.Wait()
	}

	// Mark the process handle as stopped so repeated Stop calls are no-ops.
	b.cmd = nil

	if b.stdoutFile != nil {
		_ = b.stdoutFile.Close()
		b.stdoutFile = nil
	}

	if b.stderrFile != nil {
		_ = b.stderrFile.Close()
		b.stderrFile = nil
	}

	return nil
}

// ConnectMiner records the miner address for later use.
func (b *BitcoindBackend) ConnectMiner(minerAddr string) error {
	b.minerAddr = minerAddr

	return nil
}

// NewChainClient creates a new bitcoind-backed chain.Interface connected to
// this backend.
//
// For each subtest, we create a fresh BitcoindConn and client pair so test
// teardown can fully dispose chain resources without affecting other subtests.
// Startup order matters:
//  1. Construct BitcoindConn.
//  2. Start the connection so RPC + ZMQ subscriptions become active.
//  3. Construct and start the chain client that wallets will use.
//
// Cleanup runs in reverse order to avoid races between client shutdown and
// connection teardown.
func (b *BitcoindBackend) NewChainClient(ctx context.Context) (chain.Interface,
	func(), error) {

	return b.newChainClient(
		ctx, b.rpcHost(), b.zmqBlockHost, b.zmqTxHost,
	)
}

// rpcHost returns the address of the daemon's RPC server.
func (b *BitcoindBackend) rpcHost() string {
	return fmt.Sprintf("127.0.0.1:%d", b.rpcPort)
}

// linkTargets returns the daemon's RPC server and its block and transaction
// ZMQ publishers.
//
// NOTE: This is part of the linkedBackend interface.
func (b *BitcoindBackend) linkTargets() []string {
	return []string{
		b.rpcHost(), strings.TrimPrefix(b.zmqBlockHost, zmqTCPScheme),
		strings.TrimPrefix(b.zmqTxHost, zmqTCPScheme),
	}
}

// newLinkedChainClient creates a chain client that reaches the daemon's RPC
// server and both ZMQ publishers through links.
//
// NOTE: This is part of the linkedBackend interface.
func (b *BitcoindBackend) newLinkedChainClient(ctx context.Context,
	links []string) (*linkedChainClient, error) {

	client, cleanup, err := b.newChainClient(
		ctx, links[0], zmqTCPScheme+links[1], zmqTCPScheme+links[2],
	)
	if err != nil {
		return nil, err
	}

	// The tip probe talks to the daemon directly, so it works while the
	// links are cut.
	probe, err := rpcclient.New(b.rpcConfig(), nil)
	if err != nil {
		cleanup()

		return nil, fmt.Errorf("create bitcoind tip probe: %w", err)
	}

	return &linkedChainClient{
		client:    client,
		sourceTip: probe.GetBestBlockHash,
		cleanup: func() {
			probe.Shutdown()
			probe.WaitForShutdown()
			cleanup()
		},
	}, nil
}

// newChainClient creates and starts a chain client that uses the given RPC
// and ZMQ endpoints, which are the daemon's own or links to them.
func (b *BitcoindBackend) newChainClient(ctx context.Context, host,
	zmqBlockHost, zmqTxHost string) (chain.Interface, func(), error) {

	// Create a fresh chain connection for each subtest.
	cfg := &chain.BitcoindConfig{
		ChainParams: harnessNetParams,
		Host:        host,
		User:        bitcoindRPCUser,
		Pass:        bitcoindRPCPass,
		// The pruned block dispatcher only runs against a pruned daemon.
		// It dials the daemon's outbound peers, which is the shared miner.
		Dialer: func(addr string) (net.Conn, error) {
			var d net.Dialer

			return d.DialContext(context.Background(), "tcp", addr)
		},
		PrunedModeMaxPeers: 1,
		// ZMQ endpoints are passed in the same block/tx order used by the
		// daemon startup flags above.
		ZMQConfig: &chain.ZMQConfig{
			ZMQBlockHost:           zmqBlockHost,
			ZMQTxHost:              zmqTxHost,
			ZMQReadDeadline:        bitcoindZMQReadDeadline,
			MempoolPollingInterval: bitcoindMempoolPollingInterval,
		},
	}

	var (
		conn *chain.BitcoindConn
		err  error
	)

	err = wait.NoError(func() error {
		conn, err = chain.NewBitcoindConn(cfg)
		if err != nil {
			return fmt.Errorf("create bitcoind conn: %w", err)
		}

		return nil
	}, defaultTestTimeout)
	if err != nil {
		return nil, nil, fmt.Errorf("create bitcoind conn: %w", err)
	}

	err = conn.Start()
	if err != nil {
		return nil, nil, fmt.Errorf("start bitcoind conn: %w", err)
	}

	client, err := conn.NewBitcoindClient()
	if err != nil {
		conn.Stop()
		return nil, nil, fmt.Errorf("create bitcoind client: %w", err)
	}

	err = client.Start(ctx)
	if err != nil {
		conn.Stop()
		return nil, nil, fmt.Errorf("start bitcoind client: %w", err)
	}

	cleanup := func() {
		client.Stop()
		conn.Stop()
	}

	return client, cleanup, nil
}

// LogDir returns the directory where bitcoind wrote its logs for this run.
func (b *BitcoindBackend) LogDir() string {
	return b.logDir
}

var (
	_ ChainBackend  = (*BitcoindBackend)(nil)
	_ linkedBackend = (*BitcoindBackend)(nil)
)
