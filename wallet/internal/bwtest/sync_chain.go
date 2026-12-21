package bwtest

import (
	"context"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/rpcclient"
	bwwait "github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/btcsuite/btcwallet/chain"
	dockercontainer "github.com/docker/docker/api/types/container"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// syncBenchmarkCoreImage fixes daemon behavior across all native consumers.
const syncBenchmarkCoreImage = "lightninglabs/bitcoin-core:30@sha256:" +
	"844f2a308e243ce3aa3df7918bd2fe230259419280f7826a62b896510ad3dcbd"

// syncBenchmarkRPCAuth shares a test credential between daemon and clients.
const syncBenchmarkRPCAuth = "weks"

// Daemon binds, exposed ports and client lookups share one protocol definition.
const (
	syncBenchmarkRPCPort   = "18443"
	syncBenchmarkBlockPort = "28332"
	syncBenchmarkTxPort    = "28333"
)

// Native daemon resources and notification cadence match every implementation.
const (
	syncBenchmarkMemory          = 12 << 30
	syncBenchmarkZMQDeadline     = 5 * time.Second
	syncBenchmarkMempoolInterval = 100 * time.Millisecond
)

// startSyncBenchmarkNode opens a private directory on the runner's fixture
// volume. The fixed future regtest clock keeps saved tips current across runs;
// Wallet timing uses the real Go clock. Stop before publishing a fixture.
func startSyncBenchmarkNode(ctx context.Context, tb testing.TB,
	dir string) (*testcontainers.DockerContainer, *rpcclient.Client, func()) {

	tb.Helper()

	volume := os.Getenv("BTCWALLET_BENCH_FIXTURE_VOLUME")
	root := os.Getenv("BTCWALLET_BENCH_FIXTURE_ROOT")

	require.NotEmpty(tb, volume, "use the shared Docker benchmark runner")
	require.NotEmpty(tb, root, "runner fixture mount root is required")

	var hostConfig *dockercontainer.HostConfig

	// Clear host bindings after Testcontainers applies the image defaults.
	withoutPortBindings := testcontainers.ContainerLifecycleHooks{
		PreCreates: []testcontainers.ContainerRequestHook{
			func(context.Context, testcontainers.ContainerRequest) error {
				hostConfig.PortBindings = nil
				return nil
			},
		},
	}

	// Both containers see this directory through the same named volume.
	node, err := testcontainers.Run(
		ctx, syncBenchmarkCoreImage,
		testcontainers.WithEntrypoint("bitcoind"),
		testcontainers.WithCmd(
			"-regtest", "-server", "-datadir="+dir, "-disablewallet",
			"-rpcbind=0.0.0.0", "-rpcallowip=0.0.0.0/0",
			"-rpcport="+syncBenchmarkRPCPort,
			"-rpcuser="+syncBenchmarkRPCAuth,
			"-rpcpassword="+syncBenchmarkRPCAuth,
			"-txindex", "-blockfilterindex=1", "-listen=0",
			"-mocktime=2100000000", "-printtoconsole=1",
			"-zmqpubrawblock=tcp://0.0.0.0:"+syncBenchmarkBlockPort,
			"-zmqpubrawtx=tcp://0.0.0.0:"+syncBenchmarkTxPort,
		),
		testcontainers.WithMounts(
			testcontainers.VolumeMount(
				volume, testcontainers.ContainerMountTarget(root),
			),
		),
		testcontainers.WithHostConfigModifier(
			func(config *dockercontainer.HostConfig) {
				hostConfig = config
				config.NanoCPUs = 1_000_000_000
				config.Memory = syncBenchmarkMemory
				config.MemorySwap = syncBenchmarkMemory
				config.CpusetCpus = os.Getenv(
					"BTCWALLET_BENCH_SERVER_CPUSET",
				)
			},
		),
		testcontainers.WithLifecycleHooks(withoutPortBindings),
		testcontainers.WithWaitStrategy(
			wait.ForLog("Done loading").WithStartupTimeout(time.Minute),
		),
	)

	var rpc *rpcclient.Client

	stop := sync.OnceFunc(func() {
		cleanupCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx), time.Minute,
		)
		defer cancel()
		// Removal still runs when partial setup or graceful shutdown fails.
		defer func() { require.NoError(tb, node.Terminate(cleanupCtx)) }()

		if rpc != nil {
			defer func() {
				rpc.Shutdown()
				rpc.WaitForShutdown()
			}()

			// Wait for Core to close chainstate before publishing a fixture.
			_, err := rpc.RawRequest("stop", nil)
			require.NoError(tb, err)
			require.NoError(
				tb, wait.ForExit().WithExitTimeout(time.Minute).
					WaitUntilReady(cleanupCtx, node),
			)
		}
	})
	if node != nil {
		tb.Cleanup(stop)
	}

	require.NoError(tb, err)
	ip, err := node.ContainerIP(ctx)
	require.NoError(tb, err)
	rpc, err = rpcclient.New(&rpcclient.ConnConfig{
		Host: net.JoinHostPort(ip, syncBenchmarkRPCPort),
		User: syncBenchmarkRPCAuth, Pass: syncBenchmarkRPCAuth,
		HTTPPostMode: true, DisableTLS: true,
	}, nil)
	require.NoError(tb, err)
	// Filter indexing can finish after RPC starts. Complete that readiness
	// work here, including the native legacy client's filter dependency.
	require.NoError(tb, bwwait.NoError(func() error {
		height, err := rpc.GetBlockCount()
		if err != nil || height == 0 {
			return err
		}

		hash, err := rpc.GetBlockHash(height)
		if err != nil {
			return err
		}

		_, err = rpc.GetBlockFilter(*hash, nil)

		return err
	}, time.Minute))

	return node, rpc, stop
}

// NewSyncBenchmarkClient follows the legacy real RPC/ZMQ connection order.
// Each sample gets its own client; explicit stop joins it before the next one.
func NewSyncBenchmarkClient(ctx context.Context, tb testing.TB,
	node *testcontainers.DockerContainer) (chain.Interface, func()) {

	tb.Helper()

	ip, err := node.ContainerIP(ctx)
	require.NoError(tb, err)

	blocks := "tcp://" + net.JoinHostPort(ip, syncBenchmarkBlockPort)
	txs := "tcp://" + net.JoinHostPort(ip, syncBenchmarkTxPort)
	conn, err := chain.NewBitcoindConn(&chain.BitcoindConfig{
		ChainParams: &chaincfg.RegressionNetParams,
		Host:        net.JoinHostPort(ip, syncBenchmarkRPCPort),
		User:        syncBenchmarkRPCAuth, Pass: syncBenchmarkRPCAuth,
		ZMQConfig: &chain.ZMQConfig{
			ZMQBlockHost: blocks, ZMQTxHost: txs,
			ZMQReadDeadline:        syncBenchmarkZMQDeadline,
			MempoolPollingInterval: syncBenchmarkMempoolInterval,
		},
	})
	require.NoError(tb, err)
	tb.Cleanup(conn.Stop)
	require.NoError(tb, conn.Start())
	client, err := conn.NewBitcoindClient()
	require.NoError(tb, err)

	stop := func() {
		client.Stop()
		client.WaitForShutdown()
		conn.Stop()
	}
	tb.Cleanup(stop)
	require.NoError(tb, client.Start(ctx))
	require.True(tb, client.IsCurrent(), "restored chain must be current")

	return client, stop
}
