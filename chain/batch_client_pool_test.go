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

// batchHashPeer wraps a local HTTP JSON-RPC test server that serves
// getblockhash for heights 0 and 1, holding height-0 requests until release is
// called.
type batchHashPeer struct {
	// server is the local httptest JSON-RPC peer.
	server *httptest.Server

	// hashes holds the deterministic block hashes for heights 0 and 1.
	hashes []chainhash.Hash

	// held closes once the first height-0 batch POST reaches the peer.
	held <-chan struct{}

	// release unblocks any held height-0 batch POST idempotently.
	release func()
}

// connConfig returns an HTTP POST ConnConfig targeting this peer.
func (p *batchHashPeer) connConfig() rpcclient.ConnConfig {
	return rpcclient.ConnConfig{
		Host:         strings.TrimPrefix(p.server.URL, "http://"),
		HTTPPostMode: true,
		DisableTLS:   true,
		User:         "user",
		Pass:         "pass",
	}
}

// newBatchHashPeer starts a local HTTP JSON-RPC peer serving getblockhash for
// heights 0 and 1. Requests for height 0 close held and block until release is
// called so callers can verify concurrent batch isolation.
func newBatchHashPeer(t *testing.T) *batchHashPeer {
	t.Helper()

	genesis := *chaincfg.RegressionNetParams.GenesisHash
	blockOne := wire.BlockHeader{PrevBlock: genesis}
	hashes := []chainhash.Hash{genesis, blockOne.BlockHash()}

	started := make(chan struct{})
	releaseCh := make(chan struct{})

	var startOnce, releaseOnce sync.Once

	release := func() {
		releaseOnce.Do(func() {
			close(releaseCh)
		})
	}

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			var calls []struct {
				ID     json.RawMessage `json:"id"`
				Params []int           `json:"params"`
			}

			err := json.NewDecoder(r.Body).Decode(&calls)
			if err != nil {
				http.Error(w, err.Error(),
					http.StatusBadRequest)

				return
			}

			replies := make([]map[string]any, 0, len(calls))
			for _, call := range calls {
				height := call.Params[0]
				if height == 0 {
					startOnce.Do(func() {
						close(started)
					})

					select {
					case <-releaseCh:
					case <-r.Context().Done():
						return
					}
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
		server:  server,
		hashes:  hashes,
		held:    started,
		release: release,
	}
}

// assertConcurrentBatchIsolation proves that getHashes executes a concurrent
// height-1 batch while a height-0 batch POST is held on the peer, returning
// exact expected hashes for both callers without head-of-line stalling.
func assertConcurrentBatchIsolation(t *testing.T, wantHashes []chainhash.Hash,
	held <-chan struct{}, release func(),
	getHashes func(int64, int64) ([]chainhash.Hash, error)) {

	t.Helper()

	type result struct {
		hashes []chainhash.Hash
		err    error
	}

	historicalDone := make(chan result, 1)

	// Act: Launch a slow historical batch read for height 0, wait until
	// its POST reaches the peer, then issue a concurrent catch-up batch
	// read for height 1.
	go func() {
		hashes, err := getHashes(0, 0)
		historicalDone <- result{
			hashes: hashes,
			err:    err,
		}
	}()

	select {
	case <-held:

	case res := <-historicalDone:
		require.Failf(
			t, "historical batch exited early", "err=%v", res.err,
		)

	case <-time.After(2 * time.Second):
		require.Fail(t, "historical POST never reached peer")
	}

	catchUpDone := make(chan result, 1)
	go func() {
		hashes, err := getHashes(1, 1)
		catchUpDone <- result{
			hashes: hashes,
			err:    err,
		}
	}()

	// Assert: The concurrent height-1 batch completes while height 0 is
	// still held, and both calls return their exact expected hashes.
	var catchUpRes result
	select {
	case catchUpRes = <-catchUpDone:

	case <-time.After(2 * time.Second):
		release()
		require.Fail(
			t, "concurrent batch stalled behind held historical "+
				"POST",
		)
	}

	require.NoError(t, catchUpRes.err)
	require.Equal(t, wantHashes[1:2], catchUpRes.hashes)

	release()

	histRes := <-historicalDone
	require.NoError(t, histRes.err)
	require.Equal(t, wantHashes[0:1], histRes.hashes)
}

// TestRPCClientConcurrentBatchRequests verifies that concurrent batch callers
// on btcd RPCClient execute independent HTTP POSTs without blocking behind a
// held historical batch or corrupting a shared batch queue.
func TestRPCClientConcurrentBatchRequests(t *testing.T) {
	t.Parallel()

	// Arrange: Start a JSON-RPC peer that holds height-0 batch reads until
	// released while answering height-1 reads immediately, and wire an
	// RPCClient backed by a batchClientPool.
	peer := newBatchHashPeer(t)
	pool, err := newBatchClientPool(peer.connConfig())
	require.NoError(t, err)
	t.Cleanup(func() {
		peer.release()
		pool.Shutdown()
		pool.WaitForShutdown()
	})

	client := &RPCClient{batchClients: pool}

	// Execute two concurrent GetBlockHashes calls and verify that the
	// height-1 read completes before the held height-0 POST is released.
	assertConcurrentBatchIsolation(
		t, peer.hashes, peer.held, peer.release, client.GetBlockHashes,
	)
}

// TestBitcoindClientConcurrentBatchRequests verifies that concurrent batch
// callers on BitcoindClient execute independent HTTP POSTs without blocking
// behind a held historical batch or corrupting a shared batch queue.
func TestBitcoindClientConcurrentBatchRequests(t *testing.T) {
	t.Parallel()

	// Arrange: Start a JSON-RPC peer that holds height-0 batch reads until
	// released while answering height-1 reads immediately, and wire a
	// BitcoindClient backed by a batchClientPool.
	peer := newBatchHashPeer(t)
	pool, err := newBatchClientPool(peer.connConfig())
	require.NoError(t, err)
	t.Cleanup(func() {
		peer.release()
		pool.Shutdown()
		pool.WaitForShutdown()
	})

	client := &BitcoindClient{batchClients: pool}

	// Execute two concurrent GetBlockHashes calls and verify that the
	// height-1 read completes before the held height-0 POST is released.
	assertConcurrentBatchIsolation(
		t, peer.hashes, peer.held, peer.release, client.GetBlockHashes,
	)
}

// TestBatchClientPoolReusesIdleClient verifies that sequential batch calls
// reuse the warm idle rpcclient.Client instead of creating a new client per
// request.
func TestBatchClientPoolReusesIdleClient(t *testing.T) {
	t.Parallel()

	// Arrange: Create a pool backed by a local HTTP peer with one warm
	// idle client.
	peer := newBatchHashPeer(t)
	pool, err := newBatchClientPool(peer.connConfig())
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Shutdown()
		pool.WaitForShutdown()
	})

	// Act: Acquire and release cleanly twice in sequence and capture the
	// underlying client pointers.
	var first, second *rpcclient.Client

	err = pool.withClient(func(client *rpcclient.Client) error {
		first = client

		return nil
	})
	require.NoError(t, err)

	err = pool.withClient(func(client *rpcclient.Client) error {
		second = client

		return nil
	})
	require.NoError(t, err)

	// Assert: Both calls reused the exact same warm client instance and
	// left one client in the idle pool.
	require.Same(t, first, second)
	pool.mu.Lock()
	require.Len(t, pool.idle, 1)
	require.Empty(t, pool.active)
	pool.mu.Unlock()
}

// TestBatchClientPoolDiscardsErroredClient verifies that a failed batch call
// shuts down and discards the errored client rather than returning it to the
// idle pool, and that subsequent calls succeed on a fresh client.
func TestBatchClientPoolDiscardsErroredClient(t *testing.T) {
	t.Parallel()

	// Arrange: Create a pool with one warm client and define a sentinel
	// error returned from the first batch invocation.
	peer := newBatchHashPeer(t)
	pool, err := newBatchClientPool(peer.connConfig())
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Shutdown()
		pool.WaitForShutdown()
	})

	batchErr := errors.New("simulated batch error")

	// Act: Fail the first invocation to force discard, then run a clean
	// second invocation.
	var first, second *rpcclient.Client

	err = pool.withClient(func(client *rpcclient.Client) error {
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

	// Assert: The errored client was discarded (idle pool empty right
	// after failure) and the follow-up call received a fresh client.
	require.Zero(t, idleAfterErr)
	require.NotSame(t, first, second)
}

// TestBatchClientPoolShutdownAbortsInFlight verifies that Shutdown aborts an
// active in-flight batch HTTP POST, rejects subsequent callers with
// ErrClientShutdown, and lets WaitForShutdown finish cleanly once active and
// idle clients exit.
func TestBatchClientPoolShutdownAbortsInFlight(t *testing.T) {
	t.Parallel()

	// Arrange: Create a pool targeting a peer that holds height-0 batch
	// requests until canceled or released.
	peer := newBatchHashPeer(t)
	pool, err := newBatchClientPool(peer.connConfig())
	require.NoError(t, err)
	t.Cleanup(peer.release)

	reqDone := make(chan error, 1)

	// Act: Start a blocking height-0 batch call, wait until its POST
	// reaches the peer, then invoke Shutdown and WaitForShutdown without
	// releasing the server handler.
	go func() {
		_, err := pool.getBlockHashes(0, 0)
		reqDone <- err
	}()

	select {
	case <-peer.held:

	case err := <-reqDone:
		require.Failf(t, "batch call exited before reaching peer",
			"err=%v", err)

	case <-time.After(2 * time.Second):
		require.Fail(t, "batch POST never reached peer")
	}

	pool.Shutdown()

	waitDone := make(chan struct{})
	go func() {
		pool.WaitForShutdown()
		close(waitDone)
	}()

	// Assert: The in-flight batch fails immediately with
	// ErrClientShutdown, WaitForShutdown unblocks without waiting for
	// release, and new calls fail immediately with ErrClientShutdown.
	select {
	case err := <-reqDone:
		require.ErrorIs(t, err, rpcclient.ErrClientShutdown)

	case <-time.After(2 * time.Second):
		require.Fail(t, "Shutdown did not abort in-flight batch POST")
	}

	select {
	case <-waitDone:

	case <-time.After(2 * time.Second):
		require.Fail(t, "WaitForShutdown did not complete")
	}

	err = pool.withClient(func(_ *rpcclient.Client) error {
		return nil
	})
	require.ErrorIs(t, err, rpcclient.ErrClientShutdown)
}
