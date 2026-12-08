package chain

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

const (
	// testBatchRPCHost is a dummy loopback host for non-dialing pool tests.
	testBatchRPCHost = "127.0.0.1:1"

	// testBatchRPCUser is the dummy RPC user for local batch pool tests.
	testBatchRPCUser = "batchuser"

	// testBatchRPCPass is the dummy RPC password for local batch pool tests.
	testBatchRPCPass = "batchpass"
)

// testBatchConnConfig returns a minimal HTTP POST ConnConfig targeting host.
func testBatchConnConfig(host string) rpcclient.ConnConfig {
	return rpcclient.ConnConfig{
		Host:         host,
		HTTPPostMode: true,
		DisableTLS:   true,
		User:         testBatchRPCUser,
		Pass:         testBatchRPCPass,
	}
}

// newTestBatchPool creates a batchClientPool and registers deterministic
// Shutdown + WaitForShutdown teardown on t.Cleanup.
func newTestBatchPool(t *testing.T,
	cfg rpcclient.ConnConfig) *batchClientPool {

	t.Helper()

	pool, err := newBatchClientPool(cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Shutdown()
		waitClosed(
			t, startAsync(pool.WaitForShutdown),
			"batch pool WaitForShutdown timed out",
		)
	})

	return pool
}

// startAsync runs fn in a goroutine and returns a channel closed on return.
func startAsync(fn func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()

	return done
}

// TestBatchClientPoolReusesIdleClient verifies that sequential clean checkouts
// reuse the same idle rpcclient.Client instead of creating a new one per call.
func TestBatchClientPoolReusesIdleClient(t *testing.T) {
	t.Parallel()

	// Arrange: Construct a pool seeded with one idle HTTP POST client.
	pool := newTestBatchPool(t, testBatchConnConfig(testBatchRPCHost))

	// Act: Run two sequential checkouts and capture both client pointers.
	var first, second *rpcclient.Client

	err := pool.withClient(func(client *rpcclient.Client) error {
		first = client
		return nil
	})
	require.NoError(t, err)

	err = pool.withClient(func(client *rpcclient.Client) error {
		second = client
		return nil
	})
	require.NoError(t, err)

	// Assert: Both calls reused the same client and left one idle client.
	require.Same(t, first, second)

	pool.mu.Lock()
	idleCount, activeCount := len(pool.idle), len(pool.active)
	pool.mu.Unlock()

	require.Equal(t, 1, idleCount)
	require.Zero(t, activeCount)
}

// batchHashPeer wraps a local HTTP JSON-RPC test server serving getblockhash
// for heights 0 and 1, holding height-0 requests until release is called.
type batchHashPeer struct {
	// host is the host:port address of the local httptest JSON-RPC peer.
	host string

	// hashes holds the deterministic block hashes for heights 0 and 1.
	hashes []chainhash.Hash

	// held closes once the first height-0 batch POST reaches the peer.
	held <-chan struct{}

	// release unblocks any held height-0 batch POST idempotently.
	release func()
}

// newBatchHashPeer starts a local HTTP JSON-RPC peer serving getblockhash for
// heights 0 and 1, holding height-0 requests until release is called. Any
// request matching omitHeight (>= 0) is omitted from the JSON batch reply.
func newBatchHashPeer(t *testing.T, omitHeight int) *batchHashPeer {
	t.Helper()

	genesis := *chaincfg.RegressionNetParams.GenesisHash
	blockOne := wire.BlockHeader{
		PrevBlock: genesis,
	}
	hashes := []chainhash.Hash{genesis, blockOne.BlockHash()}

	started := make(chan struct{})
	releaseCh := make(chan struct{})

	var startOnce, releaseOnce sync.Once

	release := func() {
		releaseOnce.Do(func() { close(releaseCh) })
	}

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			var calls []struct {
				ID     json.RawMessage `json:"id"`
				Params []int           `json:"params"`
			}

			err := json.NewDecoder(r.Body).Decode(&calls)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			replies := make([]map[string]any, 0, len(calls))
			for _, call := range calls {
				height := call.Params[0]
				if height == 0 {
					startOnce.Do(func() { close(started) })

					select {
					case <-releaseCh:
					case <-r.Context().Done():
						return
					}
				}

				if height == omitHeight {
					continue
				}

				replies = append(replies, map[string]any{
					"jsonrpc": "2.0",
					"id":      call.ID,
					"result":  hashes[height].String(),
				})
			}

			_ = json.NewEncoder(w).Encode(replies)
		},
	))

	t.Cleanup(func() {
		release()
		server.Close()
	})

	return &batchHashPeer{
		host:    strings.TrimPrefix(server.URL, "http://"),
		hashes:  hashes,
		held:    started,
		release: release,
	}
}

// TestBatchClientPoolDiscardsErroredClient verifies that a failing callback
// retires the checked-out client so the next caller gets a fresh one.
func TestBatchClientPoolDiscardsErroredClient(t *testing.T) {
	t.Parallel()

	// Arrange: Construct a pool with one idle client and a sentinel error.
	pool := newTestBatchPool(t, testBatchConnConfig(testBatchRPCHost))
	batchErr := errors.New("simulated batch error")

	// Act: Fail the first checkout to discard it, then check out cleanly.
	var first, second *rpcclient.Client

	err := pool.withClient(func(client *rpcclient.Client) error {
		first = client
		return batchErr
	})
	require.ErrorIs(t, err, batchErr)

	pool.mu.Lock()
	idleAfterErr := len(pool.idle)
	pool.mu.Unlock()

	err = pool.withClient(func(client *rpcclient.Client) error {
		second = client
		return nil
	})
	require.NoError(t, err)

	// Assert: The errored client was evicted and shut down, and the next
	// checkout received a distinct fresh client.
	require.Zero(t, idleAfterErr)
	require.NotSame(t, first, second)
	waitClosed(
		t, startAsync(first.WaitForShutdown),
		"errored batch client was not shut down",
	)
}

// TestBatchClientPoolCapsIdleClients verifies that releasing more than
// maxIdleBatchClients clean clients retains only the cap and stops surplus.
func TestBatchClientPoolCapsIdleClients(t *testing.T) {
	t.Parallel()

	// Arrange: Create a pool and acquire maxIdleBatchClients + 1 clients.
	pool := newTestBatchPool(t, testBatchConnConfig(testBatchRPCHost))
	total := maxIdleBatchClients + 1
	clients := make([]*rpcclient.Client, 0, total)

	for range total {
		client, acqErr := pool.acquire()
		require.NoError(t, acqErr)

		clients = append(clients, client)
	}

	// Act: Release all checked-out clients cleanly so the last overflows.
	for _, client := range clients {
		pool.release(client, false)
	}

	// Assert: Only maxIdleBatchClients remain idle, active is empty, and
	// the overflow client was shut down rather than retained.
	pool.mu.Lock()
	idleCount, activeCount := len(pool.idle), len(pool.active)
	pool.mu.Unlock()

	require.Equal(t, maxIdleBatchClients, idleCount)
	require.Zero(t, activeCount)

	surplusDone := startAsync(clients[total-1].WaitForShutdown)
	waitClosed(t, surplusDone, "overflow batch client was not shut down")
}

// TestBatchClientPoolWaitForShutdownBlocksUntilShutdown verifies that
// WaitForShutdown blocks until Shutdown even when zero clients exist.
func TestBatchClientPoolWaitForShutdownBlocksUntilShutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Discard the initial client so idle and active are zero.
	pool := newTestBatchPool(t, testBatchConnConfig(testBatchRPCHost))
	discardErr := errors.New("discard initial client")

	err := pool.withClient(func(_ *rpcclient.Client) error {
		return discardErr
	})
	require.ErrorIs(t, err, discardErr)

	// Act: Start WaitForShutdown with zero clients, run a checkout to
	// verify no WaitGroup reuse race, then call Shutdown.
	waitDone := startAsync(pool.WaitForShutdown)

	select {
	case <-waitDone:
		require.Fail(t, "WaitForShutdown returned before Shutdown")

	case <-time.After(50 * time.Millisecond):
	}

	err = pool.withClient(func(_ *rpcclient.Client) error { return nil })
	require.NoError(t, err)

	pool.Shutdown()

	// Assert: WaitForShutdown returns promptly once Shutdown closes quit.
	waitClosed(t, waitDone, "WaitForShutdown did not return after Shutdown")
}

// TestBatchClientPoolShutdownAbortsInFlight verifies that Shutdown aborts an
// active HTTP POST, rejects later callers, and lets WaitForShutdown finish.
func TestBatchClientPoolShutdownAbortsInFlight(t *testing.T) {
	t.Parallel()

	// Arrange: Create a pool targeting a peer that holds height-0 POSTs.
	peer := newBatchHashPeer(t, -1)
	pool := newTestBatchPool(t, testBatchConnConfig(peer.host))
	reqDone := make(chan error, 1)

	// Act: Start a blocking height-0 batch send, wait for it to reach the
	// peer, then invoke Shutdown and WaitForShutdown without releasing.
	go func() {
		_, reqErr := pool.getBlockHashes(0, 0)
		reqDone <- reqErr
	}()

	select {
	case <-peer.held:

	case sendErr := <-reqDone:
		require.Failf(t, "batch exited before peer", "%v", sendErr)

	case <-time.After(defaultTestTimeout):
		require.Fail(t, "batch POST never reached peer")
	}

	pool.Shutdown()
	waitDone := startAsync(pool.WaitForShutdown)

	// Assert: The in-flight POST aborts with ErrClientShutdown,
	// WaitForShutdown finishes, and later checkouts fail immediately.
	select {
	case sendErr := <-reqDone:
		require.ErrorIs(t, sendErr, rpcclient.ErrClientShutdown)

	case <-time.After(defaultTestTimeout):
		require.Fail(t, "Shutdown did not abort in-flight batch POST")
	}

	waitClosed(t, waitDone, "WaitForShutdown did not complete")

	err := pool.withClient(func(_ *rpcclient.Client) error { return nil })
	require.ErrorIs(t, err, rpcclient.ErrClientShutdown)
}

// TestBatchClientPoolShutdownDuringReplyDispatch simulates a post-Send
// unresolved future across Shutdown and verifies checkFutureReady maps it to
// ErrClientShutdown without hanging WaitForShutdown.
func TestBatchClientPoolShutdownDuringReplyDispatch(t *testing.T) {
	t.Parallel()

	// Arrange: Use a peer omitting height 1 so Send returns nil with the
	// second future unresolved, reproducing the post-Send shutdown state.
	peer := newBatchHashPeer(t, 1)
	peer.release()
	pool := newTestBatchPool(t, testBatchConnConfig(peer.host))

	// Act: Send heights 0 and 1, shut down the pool before checking
	// futures, verify the resolved first future succeeds, and return the
	// readiness error for the unresolved second future.
	err := pool.withClient(func(client *rpcclient.Client) error {
		first := client.GetBlockHashAsync(0)
		second := client.GetBlockHashAsync(1)
		require.NoError(t, client.Send())

		pool.Shutdown()

		require.NoError(t, pool.checkFutureReady(first))

		firstHash, recvErr := first.Receive()
		require.NoError(t, recvErr)
		require.Equal(t, &peer.hashes[0], firstHash)

		return pool.checkFutureReady(second)
	})
	waitDone := startAsync(pool.WaitForShutdown)

	// Assert: The unresolved second future failed with ErrClientShutdown
	// and WaitForShutdown completed promptly.
	require.ErrorIs(t, err, rpcclient.ErrClientShutdown)
	waitClosed(t, waitDone, "WaitForShutdown hung after unresolved future")
}

// TestBatchClientPoolGetBlockHashesMissingResponse verifies that the
// production getBlockHashes readiness guard fails within a bound instead of
// hanging when a batch reply leaves a future unresolved.
func TestBatchClientPoolGetBlockHashesMissingResponse(t *testing.T) {
	t.Parallel()

	// Arrange: Target a peer that omits height 1 from its JSON batch reply.
	peer := newBatchHashPeer(t, 1)
	peer.release()
	pool := newTestBatchPool(t, testBatchConnConfig(peer.host))

	// Act: Call the production getBlockHashes method across heights 0..1.
	errCh := make(chan error, 1)
	go func() {
		_, err := pool.getBlockHashes(0, 1)
		errCh <- err
	}()

	// Assert: getBlockHashes returns a missing-response error promptly
	// instead of blocking indefinitely on the unresolved future.
	select {
	case err := <-errCh:
		require.ErrorIs(t, err, errMissingBatchResponse)

	case <-time.After(defaultTestTimeout):
		require.Fail(t, "getBlockHashes hung on missing batch response")
	}
}

// assertConcurrentBatchIsolation runs overlapping height-0 and height-1 calls,
// verifies height 1 finishes while height 0 is held, and returns both slices.
func assertConcurrentBatchIsolation(t *testing.T, peer *batchHashPeer,
	client Interface) ([]chainhash.Hash, []chainhash.Hash) {

	t.Helper()

	type result struct {
		hashes []chainhash.Hash
		err    error
	}

	call := func(height int64) <-chan result {
		done := make(chan result, 1)
		go func() {
			hashes, err := client.GetBlockHashes(height, height)
			done <- result{
				hashes: hashes,
				err:    err,
			}
		}()

		return done
	}

	// Start the held height-0 batch and wait until its POST reaches peer.
	historicalDone := call(0)

	select {
	case <-peer.held:

	case res := <-historicalDone:
		require.Failf(t, "historical batch exited early", "%v", res.err)

	case <-time.After(defaultTestTimeout):
		require.Fail(t, "historical POST never reached peer")
	}

	// Issue a concurrent height-1 batch while height 0 stays held.
	catchUpDone := call(1)

	var catchUpRes result
	select {
	case catchUpRes = <-catchUpDone:

	case <-time.After(defaultTestTimeout):
		peer.release()
		require.Fail(t, "concurrent batch stalled behind held POST")
	}

	require.NoError(t, catchUpRes.err)
	peer.release()

	histRes := <-historicalDone
	require.NoError(t, histRes.err)

	return histRes.hashes, catchUpRes.hashes
}

// TestRPCClientConcurrentBatchRequests verifies that NewRPCClient runs
// concurrent GetBlockHashes POSTs without stalling or batchList corruption.
func TestRPCClientConcurrentBatchRequests(t *testing.T) {
	t.Parallel()

	// Arrange: Build RPCClient via NewRPCClient against a held-POST peer.
	peer := newBatchHashPeer(t, -1)
	client, err := NewRPCClient(
		&chaincfg.RegressionNetParams, peer.host, testBatchRPCUser,
		testBatchRPCPass, nil, true, 0,
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		peer.release()
		client.Stop()
		client.WaitForShutdown()
	})

	// Act: Run overlapping height-0 and height-1 GetBlockHashes calls,
	// releasing height 0 only after height 1 finishes independently.
	histHashes, catchUpHashes := assertConcurrentBatchIsolation(
		t, peer, client,
	)

	// Assert: Both callers received their exact expected block hashes.
	require.Equal(t, peer.hashes[0:1], histHashes)
	require.Equal(t, peer.hashes[1:2], catchUpHashes)
}

// TestBitcoindClientConcurrentBatchRequests verifies that NewBitcoindClient
// runs concurrent GetBlockHashes POSTs without stalling or batch corruption.
func TestBitcoindClientConcurrentBatchRequests(t *testing.T) {
	t.Parallel()

	// Arrange: Build BitcoindClient via NewBitcoindClient against peer.
	peer := newBatchHashPeer(t, -1)
	conn := &BitcoindConn{
		cfg: BitcoindConfig{
			Host: peer.host,
			User: testBatchRPCUser,
			Pass: testBatchRPCPass,
		},
		rescanClients: make(map[uint64]*BitcoindClient),
	}

	client, err := conn.NewBitcoindClient()
	require.NoError(t, err)
	t.Cleanup(func() {
		peer.release()
		client.Stop()
	})

	// Act: Run overlapping height-0 and height-1 GetBlockHashes calls,
	// releasing height 0 only after height 1 finishes independently.
	histHashes, catchUpHashes := assertConcurrentBatchIsolation(
		t, peer, client,
	)

	// Assert: Both callers received their exact expected block hashes.
	require.Equal(t, peer.hashes[0:1], histHashes)
	require.Equal(t, peer.hashes[1:2], catchUpHashes)
}
