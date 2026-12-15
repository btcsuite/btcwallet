package chain

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/gozmq"
	"github.com/stretchr/testify/require"
)

// zmqTestPublisher is a minimal ZMTP 3.0 publisher. It completes the NULL
// handshake with each subscriber, hands the test every subscribed connection,
// and lets the test publish on it or reset it.
type zmqTestPublisher struct {
	listener net.Listener

	// subscribed delivers each connection once its subscription arrived.
	subscribed chan *net.TCPConn

	wg sync.WaitGroup
}

// newZMQTestPublisher starts a publisher on a free loopback port.
func newZMQTestPublisher(t *testing.T) *zmqTestPublisher {
	t.Helper()

	var cfg net.ListenConfig

	listener, err := cfg.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	p := &zmqTestPublisher{
		listener:   listener,
		subscribed: make(chan *net.TCPConn, 8),
	}
	p.wg.Go(p.accept)

	t.Cleanup(func() {
		_ = listener.Close()

		p.wg.Wait()
	})

	return p
}

// host returns the publisher's endpoint in the form ZMQConfig expects.
func (p *zmqTestPublisher) host() string {
	return "tcp://" + p.listener.Addr().String()
}

// accept completes the handshake on every incoming connection.
func (p *zmqTestPublisher) accept() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}

		tcpConn, ok := conn.(*net.TCPConn)
		if !ok || p.handshake(tcpConn) != nil {
			_ = conn.Close()

			continue
		}

		p.subscribed <- tcpConn
	}
}

// handshake exchanges ZMTP greetings and READY commands with a subscriber
// and reads its one subscription message.
func (p *zmqTestPublisher) handshake(conn *net.TCPConn) error {
	const greetingLen = 64

	greeting := make([]byte, greetingLen)

	_, err := io.ReadFull(conn, greeting)
	if err != nil {
		return err
	}

	// Signature, version 3.0, the NULL mechanism, and as-server zero.
	reply := make([]byte, greetingLen)
	reply[0], reply[9], reply[10] = 0xff, 0x7f, 3
	copy(reply[12:], "NULL")

	_, err = conn.Write(reply)
	if err != nil {
		return err
	}

	// The subscriber's READY command, then ours.
	err = skipZMQTestFrame(conn)
	if err != nil {
		return err
	}

	ready := []byte{5}
	ready = append(ready, "READY"...)
	ready = append(ready, 11)
	ready = append(ready, "Socket-Type"...)
	ready = append(ready, 0, 0, 0, 3)
	ready = append(ready, "PUB"...)

	err = writeZMQTestFrame(conn, 4, ready)
	if err != nil {
		return err
	}

	return skipZMQTestFrame(conn)
}

// skipZMQTestFrame reads and discards one short ZMTP frame.
func skipZMQTestFrame(conn net.Conn) error {
	var header [2]byte

	_, err := io.ReadFull(conn, header[:])
	if err != nil {
		return err
	}

	_, err = io.CopyN(io.Discard, conn, int64(header[1]))

	return err
}

// writeZMQTestFrame writes one ZMTP frame, in the long form when the body
// does not fit a single size byte.
func writeZMQTestFrame(conn net.Conn, flag byte, body []byte) error {
	const maxShortFrame = 255

	var frame bytes.Buffer
	if len(body) > maxShortFrame {
		frame.WriteByte(flag | 2)
		frame.Write([]byte{
			0, 0, 0, 0, byte(len(body) >> 24), byte(len(body) >> 16),
			byte(len(body) >> 8), byte(len(body)),
		})
	} else {
		frame.WriteByte(flag)
		frame.WriteByte(byte(len(body)))
	}

	frame.Write(body)

	_, err := conn.Write(frame.Bytes())

	return err
}

// publishZMQTestBlock sends block as a three-part rawblock message.
func publishZMQTestBlock(t *testing.T, conn net.Conn, block *wire.MsgBlock) {
	t.Helper()

	var raw bytes.Buffer
	require.NoError(t, block.Serialize(&raw))

	const more = 1

	require.NoError(
		t, writeZMQTestFrame(conn, more, []byte(rawBlockZMQCommand)),
	)
	require.NoError(t, writeZMQTestFrame(conn, more, raw.Bytes()))
	require.NoError(t, writeZMQTestFrame(conn, 0, []byte{0, 0, 0, 0}))
}

// newWarmingUpRPCClient returns an RPC client whose server answers every
// call with bitcoind's still-loading error, so a tip check never delivers.
func newWarmingUpRPCClient(t *testing.T) *rpcclient.Client {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, request *http.Request) {

		var req btcjson.Request

		err := json.NewDecoder(request.Body).Decode(&req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		_ = json.NewEncoder(w).Encode(btcjson.Response{
			ID: &req.ID,
			Error: &btcjson.RPCError{
				Code:    btcjson.ErrRPCInWarmup,
				Message: "Loading block index...",
			},
		})
	}))
	t.Cleanup(server.Close)

	client, err := rpcclient.New(&rpcclient.ConnConfig{
		Host:         strings.TrimPrefix(server.URL, "http://"),
		User:         "user",
		Pass:         "pass",
		HTTPPostMode: true,
		DisableTLS:   true,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Shutdown()
		client.WaitForShutdown()
	})

	return client
}

// TestBitcoindZMQEventsReconnectAfterReset verifies that the block socket is
// subscribed again after its connection was reset, and that a block published
// on the new connection is delivered.
//
// A publisher that goes away without closing the connection, such as a host
// that reboots, answers the next packet with a reset. The socket library
// reconnects only when a read ends with EOF, and a reset is a different
// error. The reader keeps reading, the next read on the dead connection ends
// with EOF, and the library reconnects then. The test pins that sequence,
// which a reader that stopped or slept on the first error would break.
func TestBitcoindZMQEventsReconnectAfterReset(t *testing.T) {
	t.Parallel()

	// Arrange: a publisher with one subscribed block socket, and an event
	// source reading from it.
	publisher := newZMQTestPublisher(t)

	const readDeadline = 50 * time.Millisecond

	blockConn, err := gozmq.Subscribe(
		publisher.host(), []string{rawBlockZMQCommand}, readDeadline,
	)
	require.NoError(t, err)

	quit := make(chan struct{})
	events := &bitcoindZMQEvents{
		cfg: &ZMQConfig{
			ZMQBlockHost:    publisher.host(),
			ZMQReadDeadline: readDeadline,
		},
		client:           newWarmingUpRPCClient(t),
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

	var first *net.TCPConn
	select {
	case first = <-publisher.subscribed:
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "block socket did not subscribe")
	}

	// Act: reset the connection instead of closing it.
	require.NoError(t, first.SetLinger(0))
	require.NoError(t, first.Close())

	// Assert: the socket subscribes again and delivers the next block.
	var second *net.TCPConn
	select {
	case second = <-publisher.subscribed:
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "block socket did not reconnect")
	}

	block := chaincfg.RegressionNetParams.GenesisBlock
	publishZMQTestBlock(t, second, block)

	select {
	case got := <-events.BlockNotifications():
		require.Equal(t, block.BlockHash(), got.BlockHash())
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "block was not delivered after reconnect")
	}
}
