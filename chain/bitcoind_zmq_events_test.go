package chain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// fakeZMQConn is a deterministic zmqConn test double that blocks in Receive
// until Close unblocks it with a wrapped net.ErrClosed error.
type fakeZMQConn struct {
	quit           <-chan struct{}
	entered        chan struct{}
	enterOnce      sync.Once
	closed         chan struct{}
	closeOnce      sync.Once
	closeDelay     time.Duration
	receiveCalls   atomic.Int32
	sawQuitOnClose atomic.Bool
}

// newFakeZMQConn initializes a fakeZMQConn observing quit.
func newFakeZMQConn(quit <-chan struct{},
	closeDelay time.Duration) *fakeZMQConn {

	return &fakeZMQConn{
		quit:       quit,
		entered:    make(chan struct{}),
		closed:     make(chan struct{}),
		closeDelay: closeDelay,
	}
}

// Receive records the call, signals the first entry, waits until Close is
// invoked, and returns a wrapped net.ErrClosed matching a closed TCP socket.
func (f *fakeZMQConn) Receive([][]byte) ([][]byte, error) {
	f.receiveCalls.Add(1)
	f.enterOnce.Do(func() {
		close(f.entered)
	})

	<-f.closed

	return nil, &net.OpError{
		Op:  "read",
		Net: "tcp",
		Err: net.ErrClosed,
	}
}

// Close records whether quit was already closed, unblocks Receive, and
// optionally sleeps briefly to expose any shutdown race window.
func (f *fakeZMQConn) Close() error {
	select {
	case <-f.quit:
		f.sawQuitOnClose.Store(true)
	default:
	}

	f.closeOnce.Do(func() {
		close(f.closed)
	})

	if f.closeDelay > 0 {
		time.Sleep(f.closeDelay)
	}

	return nil
}

// RemoteAddr returns a deterministic loopback address for startup logging.
func (f *fakeZMQConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10062}
}

// fakeTimeoutError implements net.Error with Timeout() == true.
type fakeTimeoutError struct{}

// Error returns a static timeout description.
func (fakeTimeoutError) Error() string { return "i/o timeout" }

// Timeout reports true.
func (fakeTimeoutError) Timeout() bool { return true }

// Temporary reports true.
func (fakeTimeoutError) Temporary() bool { return true }

// TestBitcoindZMQEventsStopClosesQuitBeforeSockets verifies that Stop signals
// quit before closing the ZMQ connections so neither txEventHandler nor
// blockEventHandler spins on closed-socket Receive errors during shutdown.
func TestBitcoindZMQEventsStopClosesQuitBeforeSockets(t *testing.T) {
	t.Parallel()

	// Arrange: start bitcoindZMQEvents with fake sockets where
	// blockConn.Close delays briefly to widen the window after
	// txConn.Close returns.
	quit := make(chan struct{})
	txConn := newFakeZMQConn(quit, 0)
	blockConn := newFakeZMQConn(quit, 20*time.Millisecond)

	events := &bitcoindZMQEvents{
		cfg:           &ZMQConfig{},
		blockConn:     blockConn,
		txConn:        txConn,
		hasPrevoutRPC: true,
		blockNtfns:    make(chan *wire.MsgBlock),
		txNtfns:       make(chan *wire.MsgTx),
		mempool:       newMempool(&mempoolConfig{}),
		quit:          quit,
	}

	require.NoError(t, events.Start())

	select {
	case <-txConn.entered:
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "txEventHandler did not enter Receive")
	}

	select {
	case <-blockConn.entered:
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "blockEventHandler did not enter Receive")
	}

	// Act: stop bitcoindZMQEvents while both handlers are blocked in
	// Receive.
	err := events.Stop()

	// Assert: Stop succeeded, quit was closed before either socket closed,
	// and each handler exited after a single Receive without spinning.
	require.NoError(t, err)
	require.True(t, txConn.sawQuitOnClose.Load())
	require.True(t, blockConn.sawQuitOnClose.Load())
	require.Equal(t, int32(1), txConn.receiveCalls.Load())
	require.Equal(t, int32(1), blockConn.receiveCalls.Load())
}

// TestHandleZMQReceiveError verifies that handleZMQReceiveError exits quietly
// on shutdown, io.EOF, and wrapped net.ErrClosed while keeping the loop alive
// for timeouts and transient errors.
func TestHandleZMQReceiveError(t *testing.T) {
	t.Parallel()

	closedQuit := make(chan struct{})
	close(closedQuit)

	openQuit := make(chan struct{})

	testCases := []struct {
		name       string
		quit       <-chan struct{}
		err        error
		wantReturn bool
	}{
		{
			name:       "closed quit exits on any error",
			quit:       closedQuit,
			err:        errors.New("transient read failure"),
			wantReturn: true,
		},
		{
			name:       "eof exits",
			quit:       openQuit,
			err:        io.EOF,
			wantReturn: true,
		},
		{
			name: "wrapped closed conn exits",
			quit: openQuit,
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: net.ErrClosed,
			},
			wantReturn: true,
		},
		{
			name:       "timeout continues",
			quit:       openQuit,
			err:        fakeTimeoutError{},
			wantReturn: false,
		},
		{
			name:       "unexpected error continues",
			quit:       openQuit,
			err:        errors.New("unexpected zmq frame"),
			wantReturn: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: classify the Receive error under the case's quit
			// channel state.
			got := handleZMQReceiveError(
				tc.quit, rawTxZMQCommand, tc.err,
			)

			// Assert: handler exit decision matches expectation.
			require.Equal(t, tc.wantReturn, got)
		})
	}
}

// reconnectingZMQConn is a zmqConn test double whose Receive reports a
// timeout, as a socket does after it tried to reconnect, each time the test
// sends on reconnects, and blocks otherwise until Close.
type reconnectingZMQConn struct {
	reconnects chan struct{}
	closed     chan struct{}
	closeOnce  sync.Once
}

// Receive returns a timeout for each pending reconnect and a wrapped
// net.ErrClosed once the connection is closed.
func (c *reconnectingZMQConn) Receive([][]byte) ([][]byte, error) {
	select {
	case <-c.reconnects:
		return nil, fakeTimeoutError{}

	case <-c.closed:
		return nil, &net.OpError{
			Op:  "read",
			Net: "tcp",
			Err: net.ErrClosed,
		}
	}
}

// Close unblocks Receive.
func (c *reconnectingZMQConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})

	return nil
}

// RemoteAddr returns a deterministic loopback address for startup logging.
func (c *reconnectingZMQConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10063}
}

// tipRPCObserver is a proxy in front of a bitcoind RPC server that reports
// the tip calls it has answered and can fail some of them.
type tipRPCObserver struct {
	// client reaches bitcoind through the proxy.
	client *rpcclient.Client

	// tipHashes receives once for every answered getbestblockhash call,
	// including the ones the proxy failed.
	tipHashes chan struct{}

	// blocks receives once for every getblock call the node has answered.
	blocks chan struct{}

	// failTipHashes is how many more getbestblockhash calls the proxy
	// answers itself with bitcoind's still-loading error.
	failTipHashes atomic.Int32
}

// newTipRPCObserver starts the proxy in front of the backend's bitcoind.
func newTipRPCObserver(t *testing.T, backend *BitcoindClient) *tipRPCObserver {
	t.Helper()

	forwarder := httputil.NewSingleHostReverseProxy(&url.URL{
		Scheme: "http",
		Host:   backend.chainConn.cfg.Host,
	})
	o := &tipRPCObserver{
		tipHashes: make(chan struct{}, 64),
		blocks:    make(chan struct{}, 64),
	}

	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, request *http.Request) {

		body, err := io.ReadAll(request.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		var req btcjson.Request

		err = json.Unmarshal(body, &req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		isTipHash := req.Method == "getbestblockhash"
		if isTipHash && o.failTipHashes.Add(-1) >= 0 {
			_ = json.NewEncoder(w).Encode(btcjson.Response{
				ID: &req.ID,
				Error: &btcjson.RPCError{
					Code:    btcjson.ErrRPCInWarmup,
					Message: "Loading block index...",
				},
			})

			o.tipHashes <- struct{}{}

			return
		}

		request.Body = io.NopCloser(bytes.NewReader(body))
		forwarder.ServeHTTP(w, request)

		switch {
		case isTipHash:
			o.tipHashes <- struct{}{}

		case req.Method == "getblock":
			o.blocks <- struct{}{}
		}
	}))
	t.Cleanup(server.Close)

	client, err := rpcclient.New(&rpcclient.ConnConfig{
		Host:         strings.TrimPrefix(server.URL, "http://"),
		User:         backend.chainConn.cfg.User,
		Pass:         backend.chainConn.cfg.Pass,
		HTTPPostMode: true,
		DisableTLS:   true,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Shutdown()
		client.WaitForShutdown()
	})

	o.client = client

	return o
}

// waitTipHash waits for the proxy to answer one more getbestblockhash call.
func (o *tipRPCObserver) waitTipHash(t *testing.T) {
	t.Helper()

	select {
	case <-o.tipHashes:
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "tip was not checked")
	}
}

// startTipCheckEvents starts a ZMQ event source on fake sockets whose tip
// checks go to rpc, and returns it with its block socket. No block is ever
// announced over ZMQ.
func startTipCheckEvents(t *testing.T,
	rpc *rpcclient.Client) (*bitcoindZMQEvents, *reconnectingZMQConn) {

	t.Helper()

	quit := make(chan struct{})
	blockConn := &reconnectingZMQConn{
		reconnects: make(chan struct{}),
		closed:     make(chan struct{}),
	}
	events := &bitcoindZMQEvents{
		cfg:              &ZMQConfig{},
		client:           rpc,
		blockConn:        blockConn,
		txConn:           newFakeZMQConn(quit, 0),
		hasPrevoutRPC:    true,
		blockNtfns:       make(chan *wire.MsgBlock),
		txNtfns:          make(chan *wire.MsgTx),
		mempool:          newMempool(&mempoolConfig{}),
		blockReconnect:   make(chan struct{}, 1),
		tipRetryInterval: 10 * time.Millisecond,
		tipConfirmDelay:  10 * time.Millisecond,
		quit:             quit,
	}

	require.NoError(t, events.Start())
	t.Cleanup(func() {
		require.NoError(t, events.Stop())
	})

	return events, blockConn
}

// receiveTipBlock reads the next delivered block or fails on timeout.
func receiveTipBlock(t *testing.T, events *bitcoindZMQEvents) *wire.MsgBlock {
	t.Helper()

	select {
	case block := <-events.BlockNotifications():
		return block
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "tip was not delivered")
	}

	return nil
}

// TestBitcoindZMQEventsDeliverTipAfterReconnect verifies that after the block
// socket reconnected, the tip bitcoind reached while nobody was subscribed is
// delivered like a block ZMQ announced, and that a block connected right after
// that check is delivered by the check that follows it.
//
// ZMQ publishes to whoever is subscribed at that moment. A restarted bitcoind
// fetches the blocks it missed before the socket is back, and it applies a new
// subscription some time after the subscriber sent it, so without both checks
// the readers stay at their old tip until the next block.
func TestBitcoindZMQEventsDeliverTipAfterReconnect(t *testing.T) {
	t.Parallel()

	// Arrange: a real bitcoind at the miner's tip answers the tip checks,
	// through a proxy that reports each block it served.
	miner := setupMiner(t)
	backend := setupBitcoind(t, miner, true)
	rpc := newTipRPCObserver(t, backend)

	firstTip, err := rpc.client.GetBestBlockHash()
	require.NoError(t, err)

	events, blockConn := startTipCheckEvents(t, rpc.client)

	// Act: the socket reconnects. Once the first check has fetched the tip
	// and waits for its reader, the node connects another block, which the
	// first check can no longer see.
	blockConn.reconnects <- struct{}{}

	select {
	case <-rpc.blocks:
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "tip was not fetched after reconnect")
	}

	hashes, err := miner.Client.Generate(1)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		tip, err := rpc.client.GetBestBlockHash()

		return err == nil && *tip == *hashes[0]
	}, defaultTestTimeout, 10*time.Millisecond)

	first := receiveTipBlock(t, events)
	second := receiveTipBlock(t, events)

	// Assert: both tips were delivered, in chain order.
	require.Equal(t, *firstTip, first.BlockHash())
	require.Equal(t, *hashes[0], second.BlockHash())
}

// TestBitcoindZMQEventsTipCheckRetries verifies that the tip check after a
// reconnect asks again when bitcoind does not answer yet.
//
// A restarted node accepts ZMQ subscribers while its RPC server still
// reports that it is loading, and the socket signals no further attempt once
// it is connected. A check that gave up at the first error would leave the
// readers at their old tip.
func TestBitcoindZMQEventsTipCheckRetries(t *testing.T) {
	t.Parallel()

	// Arrange: the node's first two tip answers are its loading error.
	miner := setupMiner(t)
	backend := setupBitcoind(t, miner, true)
	rpc := newTipRPCObserver(t, backend)

	tip, err := rpc.client.GetBestBlockHash()
	require.NoError(t, err)

	rpc.failTipHashes.Store(2)

	events, blockConn := startTipCheckEvents(t, rpc.client)

	// Act: the socket reconnects once.
	blockConn.reconnects <- struct{}{}

	// Assert: the tip is delivered all the same.
	require.Equal(t, *tip, receiveTipBlock(t, events).BlockHash())
}

// TestBitcoindZMQEventsSkipAnnouncedTip verifies that a tip check delivers
// nothing, and downloads no block, when ZMQ already announced the tip.
//
// The check runs on every attempt to reconnect, including each failed one
// while only the ZMQ port is unreachable, so a redundant delivery or block
// download would repeat for as long as that lasts.
func TestBitcoindZMQEventsSkipAnnouncedTip(t *testing.T) {
	t.Parallel()

	// Arrange: the node's tip is the last block the event source sent.
	miner := setupMiner(t)
	backend := setupBitcoind(t, miner, true)
	rpc := newTipRPCObserver(t, backend)

	tip, err := rpc.client.GetBestBlockHash()
	require.NoError(t, err)

	events, blockConn := startTipCheckEvents(t, rpc.client)

	events.lastBlockMtx.Lock()
	events.lastBlock = *tip
	events.lastBlockMtx.Unlock()

	// Act: the socket reconnects twice. The tip checker takes the second
	// signal only after both checks of the first have finished, which a
	// check blocked on delivering a block never would.
	blockConn.reconnects <- struct{}{}

	rpc.waitTipHash(t)
	rpc.waitTipHash(t)

	blockConn.reconnects <- struct{}{}

	rpc.waitTipHash(t)

	// Assert: no block was downloaded.
	require.Empty(t, rpc.blocks)
}
