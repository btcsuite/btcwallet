package chain

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// spendLookupEvents answers mempool spend lookups from a fixed map. The other
// BitcoindEvents methods are not used by NotifySpent.
type spendLookupEvents struct {
	BitcoindEvents

	spenders map[wire.OutPoint]chainhash.Hash
}

// LookupInputSpend returns the mempool spender recorded for op.
func (e *spendLookupEvents) LookupInputSpend(
	op wire.OutPoint) (chainhash.Hash, bool) {

	txid, ok := e.spenders[op]

	return txid, ok
}

// newRawTxRPC returns an RPC client whose server answers getrawtransaction
// with rawHex and counts calls in fetches.
func newRawTxRPC(t *testing.T, rawHex string,
	fetches *atomic.Int32) *rpcclient.Client {

	t.Helper()

	result, err := json.Marshal(rawHex)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			var req btcjson.Request

			err := json.NewDecoder(r.Body).Decode(&req)
			if err != nil {
				t.Error(err)

				return
			}

			if req.Method != "getrawtransaction" {
				t.Errorf("unexpected RPC %q", req.Method)

				return
			}

			fetches.Add(1)

			err = json.NewEncoder(w).Encode(btcjson.Response{
				Jsonrpc: req.Jsonrpc,
				ID:      &req.ID,
				Result:  result,
			})
			if err != nil {
				t.Error(err)
			}
		},
	))
	t.Cleanup(server.Close)

	rpc, err := rpcclient.New(&rpcclient.ConnConfig{
		Host:         strings.TrimPrefix(server.URL, "http://"),
		User:         "test",
		Pass:         "test",
		HTTPPostMode: true,
		DisableTLS:   true,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(rpc.WaitForShutdown)
	t.Cleanup(rpc.Shutdown)

	return rpc
}

// TestBitcoindNotifySpentDedupesSpender checks that NotifySpent fetches and
// delivers a mempool tx once even when it spends several of the requested
// outpoints. The wallet registers every input of a recorded tx at once, so a
// per-outpoint fetch would cost one RPC and one duplicate delivery per input.
func TestBitcoindNotifySpentDedupesSpender(t *testing.T) {
	t.Parallel()

	// Arrange a mempool tx that spends three outpoints, plus an unrelated
	// outpoint with no spender.
	spender := wire.NewMsgTx(2)
	for i := range uint32(3) {
		spender.AddTxIn(&wire.TxIn{
			PreviousOutPoint: wire.OutPoint{
				Hash:  chainhash.Hash{1},
				Index: i,
			},
		})
	}

	spender.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})

	var raw bytes.Buffer
	require.NoError(t, spender.Serialize(&raw))

	var fetches atomic.Int32

	rpc := newRawTxRPC(t, hex.EncodeToString(raw.Bytes()), &fetches)
	spenderHash := spender.TxHash()

	spenders := make(map[wire.OutPoint]chainhash.Hash)
	outPoints := []*wire.OutPoint{{Hash: chainhash.Hash{2}}}

	for _, txIn := range spender.TxIn {
		spenders[txIn.PreviousOutPoint] = spenderHash
		outPoints = append(outPoints, &txIn.PreviousOutPoint)
	}

	queue := NewConcurrentQueue(len(outPoints))
	queue.Start()
	t.Cleanup(queue.Stop)

	client := &BitcoindClient{
		chainConn: &BitcoindConn{
			client: rpc,
			events: &spendLookupEvents{spenders: spenders},
			quit:   make(chan struct{}),
		},
		watchedOutPoints:  make(map[wire.OutPoint]struct{}),
		notificationQueue: queue,
		quit:              make(chan struct{}),
	}

	// Block notifications are already active, so NotifySpent does not
	// query the tip.
	client.notifyBlocks = 1

	// Act.
	require.NoError(t, client.NotifySpent(outPoints))

	// Assert every outpoint is watched, and the spender was fetched and
	// delivered exactly once.
	require.Len(t, client.watchedOutPoints, len(outPoints))
	require.EqualValues(t, 1, fetches.Load())

	select {
	case ntfn := <-queue.ChanOut():
		relevant, ok := ntfn.(RelevantTx)
		require.True(t, ok)
		require.Equal(t, spenderHash, relevant.TxRecord.Hash)

	case <-time.After(defaultTestTimeout):
		require.Fail(t, "timed out waiting for spender delivery")
	}

	select {
	case ntfn := <-queue.ChanOut():
		require.Failf(t, "duplicate delivery", "got %v", ntfn)

	case <-time.After(100 * time.Millisecond):
	}
}
