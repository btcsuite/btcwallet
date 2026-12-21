package chain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

const (
	// rpcMethodGetBlockChainInfo is the bitcoind chain info RPC method.
	rpcMethodGetBlockChainInfo = "getblockchaininfo"

	// rpcMethodGetBlockHeader is the bitcoind block header RPC method.
	rpcMethodGetBlockHeader = "getblockheader"

	// errMsgBlockNotFound is bitcoind's error string for missing blocks.
	errMsgBlockNotFound = "Block not found"
)

// newBitcoindRPCTestClient starts an HTTP test server running handler and
// returns a BitcoindClient wired to it.
func newBitcoindRPCTestClient(t *testing.T,
	handler http.HandlerFunc) *BitcoindClient {

	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	return newBitcoindRPCTestClientForHost(
		t, strings.TrimPrefix(server.URL, "http://"),
	)
}

// newPreV23BitcoindClient serves a pre-v23 getblockchaininfo response without
// time alongside headerResult or headerErr for fallback getblockheader calls.
func newPreV23BitcoindClient(t *testing.T, tipHash chainhash.Hash,
	tipHeight int32, headerResult string,
	headerErr *btcjson.RPCError) *BitcoindClient {

	t.Helper()

	return newBitcoindRPCTestClient(
		t, func(w http.ResponseWriter, r *http.Request) {
			var req btcjson.Request

			err := json.NewDecoder(r.Body).Decode(&req)
			if err != nil {
				t.Error(err)
				return
			}

			resp := btcjson.Response{
				Jsonrpc: req.Jsonrpc,
				ID:      &req.ID,
			}
			switch req.Method {
			case rpcMethodGetBlockChainInfo:
				resp.Result = json.RawMessage(fmt.Sprintf(
					`{"blocks":%d,"bestblockhash":%q}`,
					tipHeight, tipHash.String(),
				))

			case rpcMethodGetBlockHeader:
				if headerErr != nil {
					resp.Error = headerErr
				} else {
					resp.Result = json.RawMessage(
						headerResult,
					)
				}

			default:
				t.Errorf("unexpected RPC %q", req.Method)
				return
			}

			err = json.NewEncoder(w).Encode(resp)
			if err != nil {
				t.Error(err)
			}
		},
	)
}

// TestBitcoindBestBlockStampNoTime verifies that pre-v23 bitcoind without time
// in getblockchaininfo falls back to getblockheader to populate the stamp.
func TestBitcoindBestBlockStampNoTime(t *testing.T) {
	t.Parallel()

	// Arrange: Serve pre-v23 chain info without time and a tip header.
	const (
		tipHeight = int32(42)
		tipUnix   = int64(1_700_000_000)
	)

	tipHash := chainhash.Hash{1}
	client := newPreV23BitcoindClient(
		t, tipHash, tipHeight, fmt.Sprintf(`{"time":%d}`, tipUnix), nil,
	)

	// Act: Request the best block stamp through the public client method.
	stamp, err := client.GetBestBlockStamp(t.Context())

	// Assert: Height, hash, and fallback header timestamp match exactly.
	require.NoError(t, err)
	require.Equal(t, waddrmgr.BlockStamp{
		Hash:      tipHash,
		Height:    tipHeight,
		Timestamp: time.Unix(tipUnix, 0),
	}, *stamp)
}

// TestBitcoindBestBlockStampNoTimeHeaderError verifies that pre-v23 fallback
// header errors propagate as typed RPC errors instead of zero timestamps.
func TestBitcoindBestBlockStampNoTimeHeaderError(t *testing.T) {
	t.Parallel()

	// Arrange: Omit time in chain info and fail the fallback header RPC.
	client := newPreV23BitcoindClient(
		t, chainhash.Hash{1}, 42, "", &btcjson.RPCError{
			Code:    btcjson.ErrRPCInvalidAddressOrKey,
			Message: errMsgBlockNotFound,
		},
	)

	// Act: Request the stamp when the fallback header lookup fails.
	stamp, err := client.GetBestBlockStamp(t.Context())

	// Assert: No stamp is returned and the typed RPC error is preserved.
	require.Nil(t, stamp)

	var rpcErr *btcjson.RPCError
	require.ErrorAs(t, err, &rpcErr)
	require.Equal(t, btcjson.ErrRPCInvalidAddressOrKey, rpcErr.Code)
}

// TestBitcoindBestBlockStampCanceledContext verifies that a canceled caller
// context aborts GetBestBlockStamp before issuing any RPC request.
func TestBitcoindBestBlockStampCanceledContext(t *testing.T) {
	t.Parallel()

	// Arrange: Fail the test if any RPC reaches the server, and construct
	// an already-canceled caller context.
	handler := func(_ http.ResponseWriter, r *http.Request) {
		var req btcjson.Request

		_ = json.NewDecoder(r.Body).Decode(&req)
		t.Errorf("unexpected RPC %q on canceled context", req.Method)
	}
	client := newBitcoindRPCTestClient(t, handler)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Invoke GetBestBlockStamp with the canceled context.
	stamp, err := client.GetBestBlockStamp(ctx)

	// Assert: The call returns context.Canceled without touching the RPC.
	require.Nil(t, stamp)
	require.ErrorIs(t, err, context.Canceled)
}

// newReplicaRPCServer starts an in-process bitcoind v23+ JSON-RPC replica that
// answers only getblockchaininfo and fails immediately on any other RPC.
func newReplicaRPCServer(t *testing.T, tip waddrmgr.BlockStamp,
	chainInfoCalls *atomic.Int64) *url.URL {

	t.Helper()

	handler := func(w http.ResponseWriter, r *http.Request) {
		var req btcjson.Request

		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil {
			t.Error(err)
			return
		}

		if req.Method != rpcMethodGetBlockChainInfo {
			t.Errorf("unexpected RPC %q", req.Method)
			return
		}

		chainInfoCalls.Add(1)

		resp := btcjson.Response{
			Jsonrpc: req.Jsonrpc,
			ID:      &req.ID,
			Result: json.RawMessage(fmt.Sprintf(
				`{"blocks":%d,"bestblockhash":%q,"time":%d}`,
				tip.Height, tip.Hash.String(),
				tip.Timestamp.Unix(),
			)),
		}

		err = json.NewEncoder(w).Encode(resp)
		if err != nil {
			t.Error(err)
		}
	}

	server := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(server.Close)

	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	return target
}

// TestBitcoindBestBlockStampLoadBalanced verifies GetBestBlockStamp and
// IsCurrent against two round-robin in-process v23+ JSON-RPC replicas at
// different heights. Because each replica rejects any RPC other than
// getblockchaininfo, any follow-up getblockheader lookup fails immediately.
func TestBitcoindBestBlockStampLoadBalanced(t *testing.T) {
	t.Parallel()

	// Arrange: Build two replicas at heights 102 and 101 routed in order
	// through a round-robin reverse proxy.
	now := time.Now().Truncate(time.Second)
	tipA := waddrmgr.BlockStamp{
		Hash:      chainhash.Hash{0xaa},
		Height:    102,
		Timestamp: now,
	}
	tipB := waddrmgr.BlockStamp{
		Hash:      chainhash.Hash{0xbb},
		Height:    101,
		Timestamp: now.Add(-time.Minute),
	}

	var chainInfoCalls atomic.Int64

	urlA := newReplicaRPCServer(t, tipA, &chainInfoCalls)
	urlB := newReplicaRPCServer(t, tipB, &chainInfoCalls)

	var next atomic.Uint64

	targets := []*url.URL{urlA, urlB}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(targets[(next.Add(1)-1)%2])
		},
	}
	lb := httptest.NewServer(proxy)
	t.Cleanup(lb.Close)

	client := newBitcoindRPCTestClientForHost(
		t, lb.Listener.Addr().String(),
	)

	// Act: Call GetBestBlockStamp and IsCurrent across alternating
	// replicas and capture each result alongside cumulative RPC counts.
	stampA, errA := client.GetBestBlockStamp(t.Context())
	callsAfterStampA := chainInfoCalls.Load()

	stampB, errB := client.GetBestBlockStamp(t.Context())
	callsAfterStampB := chainInfoCalls.Load()

	currentA := client.IsCurrent()
	callsAfterCurrentA := chainInfoCalls.Load()

	currentB := client.IsCurrent()
	callsAfterCurrentB := chainInfoCalls.Load()

	// Assert: Each call returns its replica's tip with exactly one
	// getblockchaininfo RPC and zero fallback lookups.
	require.NoError(t, errA)
	require.NoError(t, errB)
	require.Equal(t, tipA, *stampA)
	require.Equal(t, tipB, *stampB)
	require.True(t, currentA)
	require.True(t, currentB)
	require.EqualValues(t, 1, callsAfterStampA)
	require.EqualValues(t, 2, callsAfterStampB)
	require.EqualValues(t, 3, callsAfterCurrentA)
	require.EqualValues(t, 4, callsAfterCurrentB)
}
