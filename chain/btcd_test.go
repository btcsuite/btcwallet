package chain

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/integration/rpctest"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/btcsuite/websocket"
	"github.com/stretchr/testify/require"
)

// setupBtcd starts up a btcd node with cfilters enabled and returns a client
// wrapper of this connection.
func setupBtcd(t *testing.T) (*rpctest.Harness, *RPCClient) {
	t.Helper()

	miner := setupBtcdMiner(t)
	client := setupBtcdClient(t, miner)

	return miner, client
}

// setupBtcdMiner starts a cfilter-enabled btcd harness independently from its
// notification client so tests can establish chain history before subscribing.
func setupBtcdMiner(t *testing.T) *rpctest.Harness {
	t.Helper()

	trickle := fmt.Sprintf("--trickleinterval=%v", 10*time.Millisecond)
	args := []string{trickle}

	miner, err := rpctest.New(
		&chaincfg.RegressionNetParams, nil, args, "",
	)
	require.NoError(t, err)

	require.NoError(t, miner.SetUp(true, 1))

	t.Cleanup(func() {
		require.NoError(t, miner.TearDown())
	})

	return miner
}

// setupBtcdClient connects the production websocket adapter after any test
// history exists, preventing pre-subscription transactions from entering its
// notification stream.
func setupBtcdClient(t *testing.T, miner *rpctest.Harness) *RPCClient {
	t.Helper()

	rpcConf := miner.RPCConfig()
	client, err := NewRPCClientWithConfig(&RPCClientConfig{
		ReconnectAttempts: 1,
		Chain:             &chaincfg.RegressionNetParams,
		Conn: &rpcclient.ConnConfig{
			Host:                 rpcConf.Host,
			User:                 rpcConf.User,
			Pass:                 rpcConf.Pass,
			Certificates:         rpcConf.Certificates,
			DisableTLS:           false,
			DisableAutoReconnect: false,
			DisableConnectOnNew:  true,
			HTTPPostMode:         false,
			Endpoint:             "ws",
		},
	})
	require.NoError(t, err)

	err = client.Start(t.Context())
	require.NoError(t, err)

	t.Cleanup(func() {
		client.Stop()
	})

	return client
}

// TestValidateConfig checks the `validate` method on the RPCClientConfig
// behaves as expected.
func TestValidateConfig(t *testing.T) {
	t.Parallel()

	rt := require.New(t)

	// ReconnectAttempts must be positive.
	cfg := &RPCClientConfig{
		ReconnectAttempts: -1,
	}
	rt.ErrorContains(cfg.validate(), "reconnectAttempts")

	// Must specify a chain params.
	cfg = &RPCClientConfig{
		ReconnectAttempts: 1,
	}
	rt.ErrorContains(cfg.validate(), "chain params")

	// Must specify a connection config.
	cfg = &RPCClientConfig{
		ReconnectAttempts: 1,
		Chain:             &chaincfg.Params{},
	}
	rt.ErrorContains(cfg.validate(), "conn config")

	// Must specify a certificate when using TLS.
	cfg = &RPCClientConfig{
		ReconnectAttempts: 1,
		Chain:             &chaincfg.Params{},
		Conn:              &rpcclient.ConnConfig{},
	}
	rt.ErrorContains(cfg.validate(), "certs")

	// Validate config.
	cfg = &RPCClientConfig{
		ReconnectAttempts: 1,
		Chain:             &chaincfg.Params{},
		Conn: &rpcclient.ConnConfig{
			DisableTLS: true,
		},
	}
	rt.NoError(cfg.validate())

	// When a nil config is provided, it should return an error.
	_, err := NewRPCClientWithConfig(nil)
	rt.ErrorContains(err, "missing rpc config")
}

// testInterfaceBatchMethods verifies the batch fetching methods implementation
// for a given chain.Interface client.
func testInterfaceBatchMethods(t *testing.T, miner *rpctest.Harness,
	client Interface) {

	t.Helper()

	require := require.New(t)

	// Generate blocks to have a chain to query.
	const numBlocks = 5

	_, err := miner.Client.Generate(numBlocks)
	require.NoError(err)

	// Test GetBlockHashes.
	// Query from height 1 to 3.
	startHeight := int64(1)
	endHeight := int64(3)
	hashes, err := client.GetBlockHashes(startHeight, endHeight)
	require.NoError(err, "GetBlockHashes failed")
	require.Len(hashes, 3)

	// Verify hashes match miner.
	for i, hash := range hashes {
		minerHash, err := miner.Client.GetBlockHash(int64(i) + 1)
		require.NoError(err)
		require.Equal(*minerHash, hash)
	}

	// Test GetBlocks.
	blocks, err := client.GetBlocks(hashes)
	require.NoError(err, "GetBlocks failed")
	require.Len(blocks, 3)

	for i, block := range blocks {
		require.Equal(hashes[i], block.BlockHash())
	}

	// Test GetBlockHeaders.
	headers, err := client.GetBlockHeaders(hashes)
	require.NoError(err, "GetBlockHeaders failed")
	require.Len(headers, 3)

	for i, header := range headers {
		require.Equal(hashes[i], header.BlockHash())
	}

	// Test GetCFilters.
	// Note: bitcoind needs -blockfilterindex=1 for this to work, which is
	// set in setupBitcoind.
	// We use Eventually because filter indexing is asynchronous.
	require.Eventually(func() bool {
		filters, err := client.GetCFilters(
			hashes, wire.GCSFilterRegular,
		)
		if err != nil {
			return false
		}

		if len(filters) != 3 {
			return false
		}
		// Verify filters are not empty/nil.
		for _, f := range filters {
			if f == nil || f.N() == 0 {
				return false
			}
		}

		return true
	}, defaultTestTimeout, 100*time.Millisecond,
		"GetCFilters failed or timed out")
}

// TestRPCClientBatchMethods verifies the RPCClient's batch fetching methods
// implementation against a live btcd node.
func TestRPCClientBatchMethods(t *testing.T) {
	t.Parallel()

	// Set up a miner (btcd node) and client.
	miner, client := setupBtcd(t)

	// Run batch method tests.
	testInterfaceBatchMethods(t, miner, client)
}

// TestRPCClientWatchAddrsFromTip verifies btcd against the shared live-tip
// registration contract.
func TestRPCClientWatchAddrsFromTip(t *testing.T) {
	t.Parallel()

	// Arrange: mine the historical payment before starting the production
	// websocket client, ensuring no pre-registration event remains in flight.
	miner := setupBtcdMiner(t)
	addr := mineHistoricalWatchAddr(t, miner)
	client := setupBtcdClient(t, miner)

	// Act: run the backend-neutral sequence against the established history,
	// repeat registration, and publish a distinct future payment.
	testWatchAddrsFromTipConformance(t, miner, client, addr)

	// Assert: the shared routine returns only after exactly one future payment
	// and a later block barrier exclude historical or duplicate delivery.
}

// TestRPCClientSubscriptionLifecycle checks live delivery, cancellation, and
// shutdown through btcd's native filtered notification handler.
func TestRPCClientSubscriptionLifecycle(t *testing.T) {
	t.Parallel()

	// Arrange a live client opted into block notifications and a
	// cancellable subscription.
	miner, client := setupBtcd(t)
	require.NoError(t, client.NotifyBlocks())

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sub := client.SubscribeChainEvents(ctx)
	_, startHeight, err := miner.Client.GetBestBlock()
	require.NoError(t, err)

	wantHeight := startHeight + 1

	// Act by mining a block after enrollment and reading it from both the
	// filtered subscription and legacy Notifications().
	hashes, err := miner.Client.Generate(1)
	require.NoError(t, err)
	require.Len(t, hashes, 1)

	select {
	case ev := <-sub.BlockEvents():
		require.Equal(t, EventBlockConnected, ev.Type)
		require.NotNil(t, ev.Block)
		require.Equal(t, *hashes[0], ev.Block.Hash)
		require.Equal(t, wantHeight, ev.Block.Height)
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "missed EventBlockConnected")
	}

	legacyHash := waitForBlockNtfn(
		t, client.Notifications(), wantHeight, true,
	)
	require.Equal(t, *hashes[0], legacyHash)
	cancel()

	// Assert cancellation retires this reader with context.Canceled while
	// the owner is still running. A different live context then exercises
	// handler shutdown (nil Err).
	waitSubDone(t, sub)
	require.ErrorIs(t, sub.Err(), context.Canceled)

	live := client.SubscribeChainEvents(t.Context())
	client.Stop()
	waitSubDone(t, live)
	require.NoError(t, live.Err())
}

// mineHistoricalWatchAddr confirms a payment before a notification client is
// started, proving later registration does not initiate a backend history scan
// without relying on ordering between independent transport event streams.
func mineHistoricalWatchAddr(t *testing.T,
	miner *rpctest.Harness) address.Address {

	t.Helper()

	addr, err := miner.NewAddress()
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)
	historicalTx, err := miner.CreateTransaction(
		[]*wire.TxOut{{Value: 1000, PkScript: pkScript}}, 5, false,
	)
	require.NoError(t, err)
	_, err = miner.GenerateAndSubmitBlock(
		[]*btcutil.Tx{btcutil.NewTx(historicalTx)}, -1, time.Time{},
	)
	require.NoError(t, err)

	return addr
}

// testWatchAddrsFromTipConformance proves the public no-history, idempotence,
// and future-delivery contract through the production backend interface.
func testWatchAddrsFromTipConformance(t *testing.T, miner *rpctest.Harness,
	client Interface, addr address.Address) {

	t.Helper()

	// Arrange: enable block notifications and drain the connection marker. The
	// supplied address was paid before this client started, so any delivery of
	// that confirmed payment can only come from an unintended historical scan.
	err := client.NotifyBlocks()
	require.NoError(t, err)

	ntfns := client.Notifications()
	waitForClientConnected(t, ntfns)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	// Act: register the same address twice, then create and publish a distinct
	// transaction whose first possible delivery is after both calls return.
	err = client.WatchAddrsFromTip(t.Context(), []address.Address{addr})
	require.NoError(t, err)
	err = client.WatchAddrsFromTip(t.Context(), []address.Address{addr})
	require.NoError(t, err)

	futureTx, err := miner.CreateTransaction(
		[]*wire.TxOut{{Value: 2000, PkScript: pkScript}}, 5, false,
	)
	require.NoError(t, err)
	_, err = client.SendRawTransaction(futureTx, true)
	require.NoError(t, err)

	// Assert: accept only the future transaction, then mine an empty block as a
	// post-delivery synchronization barrier. Any historical or duplicate
	// relevant transaction observed before that later block fails the contract.
	futureHash := futureTx.TxHash()
	waitForExclusiveRelevantTx(t, ntfns, &futureHash)

	barrierBlock, err := miner.GenerateAndSubmitBlock(nil, -1, time.Time{})
	require.NoError(t, err)
	waitForNoRelevantTxUntilBlock(t, ntfns, barrierBlock.Hash())
}

// TestRPCClientWatchAddrsFromTipCanceled verifies that cancellation is checked
// before the concrete btcd client is used or any registration can occur.
func TestRPCClientWatchAddrsFromTipCanceled(t *testing.T) {
	t.Parallel()

	// Arrange: create an intentionally uninitialized client and an already
	// canceled context. The test would panic if registration reached btcd.
	client := &RPCClient{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: invoke the live-tip API with no addresses after cancellation.
	err := client.WatchAddrsFromTip(ctx, nil)

	// Assert: require the context error, proving cancellation was evaluated
	// before dereferencing or mutating the backend client.
	require.ErrorIs(t, err, context.Canceled)
}

// TestRPCClientNotifySpentNilOutpoint verifies NotifySpent rejects nil
// outpoints with ErrInvalidParam before invoking btcd RPCs.
func TestRPCClientNotifySpentNilOutpoint(t *testing.T) {
	t.Parallel()

	// Create an uninitialized client so any RPC call would panic.
	client := &RPCClient{}

	// Call NotifySpent with a slice containing a nil outpoint.
	err := client.NotifySpent([]*wire.OutPoint{nil})

	// Confirm ErrInvalidParam is returned before touching the RPC client.
	require.ErrorIs(t, err, ErrInvalidParam)
}

// testWPKHKey holds a regtest key pair, its P2WPKH address, and its pkScript.
type testWPKHKey struct {
	// priv is the signing key for the P2WPKH output.
	priv *btcec.PrivateKey

	// addr is the regtest P2WPKH address derived from priv.
	addr address.Address

	// pkScript is the PayToAddrScript for addr.
	pkScript []byte
}

// newTestWPKHKey generates a regtest P2WPKH key bundle.
func newTestWPKHKey(t *testing.T) testWPKHKey {
	t.Helper()

	params := &chaincfg.RegressionNetParams
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubAddr, err := address.NewAddressPubKey(
		priv.PubKey().SerializeCompressed(), params,
	)
	require.NoError(t, err)
	addr, err := address.NewAddressWitnessPubKeyHash(
		pubAddr.AddressPubKeyHash().ScriptAddress(), params,
	)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return testWPKHKey{priv: priv, addr: addr, pkScript: pkScript}
}

// fundConfirmedWPKH funds k with 10000 satoshis in a mined block on miner and
// returns the funded outpoint.
func fundConfirmedWPKH(t *testing.T, miner *rpctest.Harness,
	k testWPKHKey) wire.OutPoint {

	t.Helper()

	tx, err := miner.CreateTransaction(
		[]*wire.TxOut{{Value: 10000, PkScript: k.pkScript}}, 5, false,
	)
	require.NoError(t, err)
	_, err = miner.GenerateAndSubmitBlock(
		[]*btcutil.Tx{btcutil.NewTx(tx)}, -1, time.Time{},
	)
	require.NoError(t, err)

	for i, out := range tx.TxOut {
		if string(out.PkScript) == string(k.pkScript) {
			return wire.OutPoint{
				Hash:  tx.TxHash(),
				Index: uint32(i),
			}
		}
	}

	require.FailNow(t, "funded output not found")

	return wire.OutPoint{}
}

// signWPKHSpend constructs and signs a single-input SegWit tx spending input
// owned by key/inAmt to a single output.
func signWPKHSpend(t *testing.T, input wire.OutPoint, key testWPKHKey,
	inAmt int64, destScript []byte, sendAmt int64) *wire.MsgTx {

	t.Helper()

	tx := wire.NewMsgTx(wire.TxVersion)
	tx.AddTxIn(wire.NewTxIn(&input, nil, nil))
	tx.AddTxOut(wire.NewTxOut(sendAmt, destScript))

	fetcher := txscript.NewCannedPrevOutputFetcher(key.pkScript, inAmt)
	sigHashes := txscript.NewTxSigHashes(tx, fetcher)
	wit, err := txscript.WitnessSignature(
		tx, sigHashes, 0, inAmt, key.pkScript, txscript.SigHashAll,
		key.priv, true,
	)
	require.NoError(t, err)

	tx.TxIn[0].Witness = wit

	return tx
}

// TestRPCClientRelevantTxWitnessTxid verifies onRelevantTxAccepted decodes raw
// SegWit txns using their canonical txid rather than their witness hash.
func TestRPCClientRelevantTxWitnessTxid(t *testing.T) {
	t.Parallel()

	// Construct a signed SegWit spend whose txid differs from its witness
	// hash and serialize it with witness data as btcd sends on the wire.
	key := newTestWPKHKey(t)
	dest := newTestWPKHKey(t)
	tx := signWPKHSpend(
		t, wire.OutPoint{Hash: chainhash.Hash{1}, Index: 0}, key,
		10000, dest.pkScript, 9000,
	)
	require.NotEqual(t, tx.TxHash(), tx.WitnessHash())

	var raw bytes.Buffer
	require.NoError(t, tx.Serialize(&raw))

	stream := newChainEventStream(&chaincfg.RegressionNetParams, nil)
	sub := stream.subscribe(t.Context())
	_, err := registerWatchKeys(
		t.Context(), stream, sub.listener, t.Context().Done(),
		&stream.scriptListeners, &sub.listener.scripts,
		[]string{string(dest.pkScript)},
	)
	require.NoError(t, err)

	client := &RPCClient{eventStream: stream}

	// Feed the serialized witness tx into onRelevantTxAccepted.
	client.onRelevantTxAccepted(raw.Bytes())

	// Confirm an unconfirmed mempool tx with canonical txid was published
	// on the subscription's MempoolTxns channel.
	rec := waitMempoolTx(t, sub.MempoolTxns())
	require.Equal(t, tx.TxHash(), rec.Hash)
}

// waitChainEvent reads the next Event from ch or fails on timeout.
func waitChainEvent(t *testing.T, ch <-chan Event) Event {
	t.Helper()

	select {
	case ev, ok := <-ch:
		require.True(t, ok, "unexpected closed Event channel")
		return ev
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "timed out waiting for Event")
		return Event{}
	}
}

// waitMempoolTx reads the next mempool *wtxmgr.TxRecord from ch or fails on
// timeout.
func waitMempoolTx(t *testing.T, ch <-chan *wtxmgr.TxRecord) *wtxmgr.TxRecord {
	t.Helper()

	select {
	case rec, ok := <-ch:
		require.True(t, ok, "unexpected closed MempoolTxns channel")
		return rec
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "timed out waiting for mempool tx")
		return nil
	}
}

// TestRPCClientScopedWatch verifies live btcd scoped mempool and confirmed
// same-block parent-to-child block delivery, unwatched sibling isolation, and
// legacy Notifications compatibility.
func TestRPCClientScopedWatch(t *testing.T) {
	t.Parallel()

	// Fund a confirmed output for keyA and subscribe with keyA's address
	// and fundOP watched on watched, an unwatched sibling, and legacy
	// Notifications.
	miner := setupBtcdMiner(t)
	keyA := newTestWPKHKey(t)
	keyOther := newTestWPKHKey(t)
	fundOP := fundConfirmedWPKH(t, miner, keyA)

	client := setupBtcdClient(t, miner)
	require.NoError(t, client.NotifyBlocks())
	legacy := client.Notifications()
	waitForClientConnected(t, legacy)

	watched := client.SubscribeChainEvents(t.Context())
	unwatched := client.SubscribeChainEvents(t.Context())
	require.NoError(
		t, watched.WatchAddrs(t.Context(), []address.Address{keyA.addr}),
	)
	require.NoError(
		t, watched.WatchOutputs(t.Context(), watchedOutputs(&fundOP)),
	)

	// Broadcast the spend parent in mempool first so watched sees it via
	// MempoolTxns before confirmation.
	parent := signWPKHSpend(
		t, fundOP, keyA, 10000, keyA.pkScript, 9000,
	)
	parentHash := parent.TxHash()
	_, err := client.SendRawTransaction(parent, true)
	require.NoError(t, err)

	memRec := waitMempoolTx(t, watched.MempoolTxns())
	require.Equal(t, parentHash, memRec.Hash)

	// Build a same-block child spending parent's self-funded output and
	// mine both directly in one block.
	parentOP := wire.OutPoint{Hash: parentHash, Index: 0}
	child := signWPKHSpend(
		t, parentOP, keyA, 9000, keyOther.pkScript, 8000,
	)

	minedBlk, err := miner.GenerateAndSubmitBlock(
		[]*btcutil.Tx{btcutil.NewTx(parent), btcutil.NewTx(child)},
		-1, time.Time{},
	)
	require.NoError(t, err)

	// Assert: Verify watched receives parent then child inside one
	// EventBlockConnected carrying the mined header's non-zero PrevBlock,
	// unwatched receives an empty block event with the same PrevBlock (and
	// no mempool txns), and legacy Notifications receives parent.
	wantPrev := minedBlk.MsgBlock().Header.PrevBlock
	require.NotEqual(t, chainhash.Hash{}, wantPrev)

	wBlk := waitChainEvent(t, watched.BlockEvents())
	require.Equal(t, EventBlockConnected, wBlk.Type)
	require.Equal(t, *minedBlk.Hash(), wBlk.Block.Hash)
	require.Equal(t, wantPrev, wBlk.PrevBlock)
	require.Len(t, wBlk.RelevantTxs, 2)
	require.Equal(t, parentHash, wBlk.RelevantTxs[0].Hash)
	require.Equal(t, child.TxHash(), wBlk.RelevantTxs[1].Hash)

	uBlk := waitChainEvent(t, unwatched.BlockEvents())
	require.Equal(t, EventBlockConnected, uBlk.Type)
	require.Equal(t, *minedBlk.Hash(), uBlk.Block.Hash)
	require.Equal(t, wantPrev, uBlk.PrevBlock)
	require.Empty(t, uBlk.RelevantTxs)

	select {
	case extra := <-unwatched.MempoolTxns():
		require.FailNowf(
			t, "unexpected mempool tx",
			"unwatched received %v", extra.Hash,
		)
	default:
	}

	waitForRelevantTx(t, legacy, &parentHash)
}

// TestRPCClientP2PKMatchesP2PKH verifies live btcd LoadTxFilter and
// EventSubscription routing when a subscriber watches solely a P2PKH address
// and an unwatched key broadcasts a P2PK output paying that same public key.
func TestRPCClientP2PKMatchesP2PKH(t *testing.T) {
	t.Parallel()

	// Arrange: Start btcd regtest, fund a confirmed output for an unwatched
	// WPKH key, derive a separate recipient's P2PK script and P2PKH watch
	// address, subscribe watching only that P2PKH address, and sign a spend
	// paying the recipient's P2PK script.
	miner := setupBtcdMiner(t)
	funder := newTestWPKHKey(t)
	fundOP := fundConfirmedWPKH(t, miner, funder)

	destPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	destPub, err := address.NewAddressPubKey(
		destPriv.PubKey().SerializeCompressed(),
		&chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)
	destP2PKScript, err := txscript.PayToAddrScript(destPub)
	require.NoError(t, err)

	destP2PKH := destPub.AddressPubKeyHash()

	client := setupBtcdClient(t, miner)
	sub := client.SubscribeChainEvents(t.Context())
	require.NoError(
		t, sub.WatchAddrs(t.Context(), []address.Address{destP2PKH}),
	)

	tx := signWPKHSpend(t, fundOP, funder, 10000, destP2PKScript, 9000)

	// Act: Broadcast the signed P2PK payment to btcd and wait for the
	// subscription's MempoolTxns channel to deliver the routed tx.
	_, err = client.SendRawTransaction(tx, true)
	require.NoError(t, err)

	memRec := waitMempoolTx(t, sub.MempoolTxns())

	// Assert: Compare the delivered mempool txid with the broadcast txid
	// to confirm btcd and chainEventStream routed the P2PK payment to the
	// sole-P2PKH subscription.
	require.Equal(t, tx.TxHash(), memRec.Hash)
}

// TestRPCClientWatchWithoutNotifyBlocks verifies calling WatchAddrs without
// NotifyBlocks does not stealth-enable legacy BlockConnected notifications on
// Notifications() while still delivering watched MempoolTxns notifications.
func TestRPCClientWatchWithoutNotifyBlocks(t *testing.T) {
	t.Parallel()

	// Start btcd without calling NotifyBlocks, drain the initial connect
	// marker, and register a scoped address watch.
	miner, client := setupBtcd(t)
	legacy := client.Notifications()
	waitForClientConnected(t, legacy)

	sub := client.SubscribeChainEvents(t.Context())
	dest := newTestWPKHKey(t)
	require.NoError(
		t, sub.WatchAddrs(t.Context(), []address.Address{dest.addr}),
	)

	// Mine an empty block first, then broadcast a watched mempool payment.
	_, err := miner.Client.Generate(1)
	require.NoError(t, err)

	tx, err := miner.CreateTransaction(
		[]*wire.TxOut{{Value: 3000, PkScript: dest.pkScript}}, 5, false,
	)
	require.NoError(t, err)

	txHash := tx.TxHash()
	_, err = client.SendRawTransaction(tx, true)
	require.NoError(t, err)

	// Verify sub receives the mempool tx and legacy Notifications() sees
	// no unrequested BlockConnected before the matching RelevantTx.
	memRec := waitMempoolTx(t, sub.MempoolTxns())
	require.Equal(t, txHash, memRec.Hash)

	deadline := time.After(defaultTestTimeout)
	for {
		select {
		case ntfn := <-legacy:
			_, isBlk := ntfn.(BlockConnected)
			require.False(
				t, isBlk, "WatchAddrs stealth-enabled "+
					"BlockConnected",
			)

			if rel, ok := ntfn.(RelevantTx); ok &&
				rel.TxRecord.Hash.IsEqual(&txHash) {

				return
			}
		case <-deadline:
			require.FailNow(t, "legacy Notifications missed tx")
		}
	}
}

// startTestRPCClientHandler starts an in-process RPCClient.handler goroutine
// rooted at height 0 without spawning a btcd subprocess.
func startTestRPCClientHandler(t *testing.T) *RPCClient {
	t.Helper()

	client := &RPCClient{
		chainParams:         &chaincfg.RegressionNetParams,
		enqueueNotification: make(chan any),
		dequeueNotification: make(chan any),
		currentBlock:        make(chan blockStampSnapshot),
		quit:                make(chan struct{}),
	}
	client.eventStream = newChainEventStream(client.chainParams, client)
	client.wg.Add(1)

	go client.handler(&waddrmgr.BlockStamp{})

	t.Cleanup(func() {
		close(client.quit)
		client.wg.Wait()
	})

	return client
}

// TestRPCClientLegacyQueueBoundedUntilNotifications verifies that RPCClient
// caps unread legacy notifications at legacyPreActivationCap while reserving
// one slot for the initial async ClientConnected marker, and delivers
// unbounded FIFO once Notifications() is called.
func TestRPCClientLegacyQueueBoundedUntilNotifications(t *testing.T) {
	t.Parallel()

	// Arrange: start an in-process RPCClient handler without opening
	// Notifications().
	client := startTestRPCClientHandler(t)
	burst := legacyPreActivationCap + 5

	// Act: enqueue 20 BlockConnected entries before ClientConnected so the
	// slot-reservation rule must hold back entry 20, then enqueue
	// ClientConnected and 5 more excess blocks before opening
	// Notifications() and enqueueing a post-activation burst.
	for i := int32(1); i <= int32(legacyPreActivationCap); i++ {
		hash := chainhash.Hash{byte(i)}
		client.onBlockConnected(&hash, i, time.Unix(int64(i), 0))
	}

	client.onClientConnect()

	for i := int32(legacyPreActivationCap) + 1; i <= int32(burst); i++ {
		hash := chainhash.Hash{byte(i)}
		client.onBlockConnected(&hash, i, time.Unix(int64(i), 0))
	}

	// Fence handler admission of the unactivated burst via BlockStamp().
	_, err := client.BlockStamp()
	require.NoError(t, err)

	legacy := client.Notifications()

	const sentinelHeight int32 = 100

	for i := int32(0); i <= int32(burst); i++ {
		h := sentinelHeight + i
		hash := chainhash.Hash{byte(h)}
		client.onBlockConnected(&hash, h, time.Unix(int64(h), 0))
	}

	// Assert: the first 19 prefix blocks and the preserved initial
	// ClientConnected marker precede the sentinel and every post-activation
	// block in FIFO order.
	for i := int32(1); i < int32(legacyPreActivationCap); i++ {
		blk, ok := waitLegacyNotification(t, legacy).(BlockConnected)
		require.True(t, ok, "expected prefix BlockConnected")
		require.Equal(t, i, blk.Height)
	}

	require.IsType(t, ClientConnected{}, waitLegacyNotification(t, legacy))

	for i := int32(0); i <= int32(burst); i++ {
		blk, ok := waitLegacyNotification(t, legacy).(BlockConnected)
		require.True(t, ok, "expected post-activation BlockConnected")
		require.Equal(t, sentinelHeight+i, blk.Height)
	}
}

// TestRPCClientBlockStampAdvancesAtIntake verifies that RPCClient.BlockStamp
// advances at handler intake while the legacy queue is unactivated (including
// past the 20-item prefix) and hands off to dequeue-driven updates once
// Notifications() is activated.
func TestRPCClientBlockStampAdvancesAtIntake(t *testing.T) {
	t.Parallel()

	// Arrange: start an in-process RPCClient handler and fill the 20-item
	// unactivated legacy prefix without calling Notifications().
	client := startTestRPCClientHandler(t)
	client.onClientConnect()

	for i := int32(1); i <= int32(legacyPreActivationCap); i++ {
		hash := chainhash.Hash{byte(i)}
		client.onBlockConnected(&hash, i, time.Unix(int64(i), 0))
	}

	// Act: deliver one distinct post-cap BlockConnected while
	// Notifications() remains unopened.
	const wantHeight int32 = 25

	wantHash := chainhash.Hash{byte(wantHeight)}
	client.onBlockConnected(&wantHash, wantHeight, time.Unix(25, 0))

	// Assert: BlockStamp() advances to the post-cap block without opening
	// or draining Notifications().
	bs, err := client.BlockStamp()
	require.NoError(t, err)
	require.Equal(t, wantHeight, bs.Height)
	require.Equal(t, wantHash, bs.Hash)

	// Act: activate Notifications() and deliver a newer block while leaving
	// the legacy channel unread.
	legacy := client.Notifications()

	bs, err = client.BlockStamp()
	require.NoError(t, err)
	require.Equal(t, int32(0), bs.Height)
	require.Equal(t, chainhash.Hash{}, bs.Hash)

	const nextHeight int32 = 26

	nextHash := chainhash.Hash{byte(nextHeight)}
	client.onBlockConnected(&nextHash, nextHeight, time.Unix(26, 0))

	// Assert: BlockStamp() stays at the last-dequeued legacy stamp until
	// nextHeight is dequeued from Notifications().
	bs, err = client.BlockStamp()
	require.NoError(t, err)
	require.Equal(t, int32(0), bs.Height)
	require.Equal(t, chainhash.Hash{}, bs.Hash)

	for {
		n := waitLegacyNotification(t, legacy)
		if blk, ok := n.(BlockConnected); ok &&
			blk.Height == nextHeight {

			break
		}
	}

	bs, err = client.BlockStamp()
	require.NoError(t, err)
	require.Equal(t, nextHeight, bs.Height)
	require.Equal(t, nextHash, bs.Hash)
}

// serveStartTestConn answers getcurrentnet with regtest and delegates
// getbestblock to onBestBlock until the websocket connection closes.
func serveStartTestConn(conn *websocket.Conn,
	onBestBlock func(id any) btcjson.Response) {

	defer func() {
		_ = conn.Close()
	}()

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}

		var req btcjson.Request
		if json.Unmarshal(raw, &req) != nil {
			return
		}

		var resp btcjson.Response
		switch req.Method {
		case "getcurrentnet":
			netVal := uint64(chaincfg.RegressionNetParams.Net)
			resp = btcjson.Response{
				Result: json.RawMessage(
					strconv.FormatUint(netVal, 10),
				),
				ID: &req.ID,
			}
		case "getbestblock":
			resp = onBestBlock(req.ID)
		case "rescan":
			resp = btcjson.Response{
				Result: json.RawMessage("null"),
				ID:     &req.ID,
			}
		default:
			return
		}

		out, err := json.Marshal(resp)
		if err != nil {
			return
		}

		err = conn.WriteMessage(websocket.TextMessage, out)
		if err != nil {
			return
		}
	}
}

// newStartTestRPCClient creates an RPCClient wired to a local websocket server
// that answers getcurrentnet with regtest and delegates getbestblock to
// onBestBlock, closing reconnected if a second websocket connection arrives.
func newStartTestRPCClient(t *testing.T,
	onBestBlock func(id any) btcjson.Response) (*RPCClient,
	<-chan struct{}) {

	t.Helper()

	var (
		conns       atomic.Int32
		reconnected = make(chan struct{})
		upgrader    websocket.Upgrader
	)

	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if conns.Add(1) == 2 {
				close(reconnected)
			}

			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}

			serveStartTestConn(conn, onBestBlock)
		},
	))
	t.Cleanup(srv.Close)

	client, err := NewRPCClientWithConfig(&RPCClientConfig{
		ReconnectAttempts: 1,
		Chain:             &chaincfg.RegressionNetParams,
		Conn: &rpcclient.ConnConfig{
			Host:       strings.TrimPrefix(srv.URL, "http://"),
			User:       "user",
			Pass:       "pass",
			Endpoint:   "ws",
			DisableTLS: true,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Stop()
		client.WaitForShutdown()
	})

	return client, reconnected
}

// TestRPCClientStartBestBlockError verifies that a failing startup
// getbestblock RPC stops the RPCClient cleanly without auto-reconnecting.
func TestRPCClientStartBestBlockError(t *testing.T) {
	t.Parallel()

	// Arrange: serve a failing getbestblock RPC after getcurrentnet.
	client, reconnected := newStartTestRPCClient(
		t, func(id any) btcjson.Response {
			return btcjson.Response{
				Error: btcjson.NewRPCError(
					btcjson.ErrRPCInternal.Code,
					"rejected startup probe",
				),
				ID: &id,
			}
		},
	)

	// Act: call Start and expect the wrapped RPC error.
	err := client.Start(t.Context())

	// Assert: Start returned the RPC error, closed quit, and never opened
	// a reconnect websocket.
	require.ErrorContains(t, err, "rejected startup probe")

	select {
	case <-client.quit:
	case <-reconnected:
		require.FailNow(t, "failed Start opened a second websocket")
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "failed Start left client running")
	}
}

// TestRPCClientStartBestBlockCanceled verifies that canceling the Start
// context while startup getbestblock is in flight unblocks Start with
// context.Canceled and shuts down the client.
func TestRPCClientStartBestBlockCanceled(t *testing.T) {
	t.Parallel()

	// Arrange: withhold the getbestblock reply until release closes so
	// Start stays blocked on that RPC until ctx is canceled.
	inBestBlock := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
	})

	client, _ := newStartTestRPCClient(
		t, func(id any) btcjson.Response {
			close(inBestBlock)
			<-release

			return btcjson.Response{ID: &id}
		},
	)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	started := make(chan error, 1)

	// Act: launch Start, wait until getbestblock is in flight, then cancel
	// the caller context.
	go func() {
		started <- client.Start(ctx)
	}()

	select {
	case <-inBestBlock:
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "Start did not issue getbestblock")
	}

	cancel()

	// Assert: Start returns context.Canceled promptly before release
	// closes and leaves the client stopped.
	select {
	case err := <-started:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "Start stayed blocked after cancel")
	}

	select {
	case <-client.quit:
	default:
		require.FailNow(t, "canceled Start left client running")
	}
}

// newReconnectHoldServer starts a local websocket server that drops the first
// connection on getbestblock and holds subsequent reconnect handshakes open
// until releaseHandshake closes, closing reconnectBlocked on the first retry.
func newReconnectHoldServer(t *testing.T, reconnectBlocked chan struct{},
	releaseHandshake <-chan struct{}) *httptest.Server {

	t.Helper()

	var (
		conns    atomic.Int32
		upgrader websocket.Upgrader
	)

	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if n := conns.Add(1); n >= 2 {
				if n == 2 {
					close(reconnectBlocked)
				}

				<-releaseHandshake

				conn, err := upgrader.Upgrade(w, r, nil)
				if err == nil {
					_ = conn.Close()
				}

				return
			}

			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}

			serveStartTestConn(conn, func(_ any) btcjson.Response {
				_ = conn.Close()

				return btcjson.Response{}
			})
		},
	))
	t.Cleanup(srv.Close)

	return srv
}

// waitClosed waits for ch to close within defaultTestTimeout or fails with msg.
func waitClosed(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()

	select {
	case <-ch:
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, msg)
	}
}

// TestRPCClientStartCancelDuringReconnect verifies that canceling Start while
// rpcclient is blocked in a stalled reconnect handshake returns
// context.Canceled promptly without waiting for the handshake to finish, while
// an explicit Stop waits for the reconnect worker until the handshake is
// released.
func TestRPCClientStartCancelDuringReconnect(t *testing.T) {
	t.Parallel()

	// Arrange: serve a local websocket endpoint that drops the first
	// connection when getbestblock arrives and holds the second reconnect
	// HTTP upgrade open until releaseHandshake closes.
	var (
		releaseOnce      sync.Once
		reconnectBlocked = make(chan struct{})
		releaseHandshake = make(chan struct{})
	)

	release := func() {
		releaseOnce.Do(func() {
			close(releaseHandshake)
		})
	}

	srv := newReconnectHoldServer(t, reconnectBlocked, releaseHandshake)

	client, err := NewRPCClientWithConfig(&RPCClientConfig{
		ReconnectAttempts: 1,
		Chain:             &chaincfg.RegressionNetParams,
		Conn: &rpcclient.ConnConfig{
			Host:       strings.TrimPrefix(srv.URL, "http://"),
			User:       "user",
			Pass:       "pass",
			Endpoint:   "ws",
			DisableTLS: true,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		release()
		client.Stop()
		client.WaitForShutdown()
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	started := make(chan error, 1)

	// Act: launch Start, wait until the reconnect handshake is held open
	// after the initial connection drops on getbestblock, then cancel ctx
	// while releaseHandshake remains open.
	go func() {
		started <- client.Start(ctx)
	}()

	waitClosed(t, reconnectBlocked, "client did not enter reconnect handshake")
	cancel()

	// Assert: Start returns context.Canceled immediately before the
	// stalled reconnect handshake is released, quit is closed, and an
	// explicit Stop waits until the handshake unblocks.
	select {
	case err := <-started:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(defaultTestTimeout):
		require.FailNow(
			t, "Start blocked on stalled reconnect after cancel",
		)
	}

	select {
	case <-client.quit:
	default:
		require.FailNow(t, "canceled Start left client running")
	}

	stopDone := make(chan struct{})

	go func() {
		client.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
		require.FailNow(
			t, "Stop returned before stalled reconnect exited",
		)
	case <-time.After(50 * time.Millisecond):
	}

	release()
	waitClosed(t, stopDone, "Stop did not finish after release")
	client.WaitForShutdown()
}

// TestRPCClientStartStopRace verifies that if Stop wins quitMtx after
// GetBestBlock succeeds and before Start marks the client started, Start
// returns ErrClientShutdown without spawning handler on the closed queue.
func TestRPCClientStartStopRace(t *testing.T) {
	t.Parallel()

	// Arrange: serve a valid getbestblock reply gated on reply so the test
	// can simulate unstarted channel retirement under quitMtx while
	// leaving the RPC transport live until GetBestBlock succeeds.
	inBestBlock := make(chan struct{})
	reply := make(chan struct{})
	tipHash := chainhash.Hash{0x11}

	var replyOnce sync.Once

	closeReply := func() {
		replyOnce.Do(func() {
			close(reply)
		})
	}

	client, _ := newStartTestRPCClient(
		t, func(id any) btcjson.Response {
			close(inBestBlock)
			<-reply

			resBytes, err := json.Marshal(&btcjson.GetBestBlockResult{
				Hash:   tipHash.String(),
				Height: 1,
			})
			if err != nil {
				return btcjson.Response{ID: &id}
			}

			return btcjson.Response{
				Result: resBytes,
				ID:     &id,
			}
		},
	)

	// Register transport shutdown after newStartTestRPCClient so LIFO
	// cleanup shuts down both RPC clients before the fixture's Stop joins
	// their workers, even if an assertion fails early.
	t.Cleanup(func() {
		closeReply()
		client.Shutdown()
		client.batchClients.Shutdown()
	})

	started := make(chan error, 1)

	// Act: launch Start, hold quitMtx once getbestblock is in flight, mark
	// quit and the unstarted channels closed under quitMtx while leaving
	// the RPC transport open so GetBestBlock deterministically succeeds,
	// then release reply and quitMtx so Start reaches the post-RPC lock.
	go func() {
		started <- client.Start(t.Context())
	}()

	waitClosed(t, inBestBlock, "Start did not issue getbestblock")

	client.quitMtx.Lock()
	close(client.quit)
	client.eventStream.close()
	close(client.dequeueNotification)
	closeReply()
	client.quitMtx.Unlock()

	// Assert: Start returns ErrClientShutdown without spawning handler or
	// panicking on a double-close of dequeueNotification.
	select {
	case err := <-started:
		require.ErrorIs(t, err, rpcclient.ErrClientShutdown)
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "Start did not return after shutdown")
	}
}

// TestRPCClientRescanActivatesLegacyQueue verifies that calling
// RPCClient.Rescan before Notifications() activates lossless legacy delivery
// so RescanFinished survives a full pre-activation startup prefix.
func TestRPCClientRescanActivatesLegacyQueue(t *testing.T) {
	t.Parallel()

	// Arrange: start an RPCClient against the local websocket server and
	// fill the 20-item pre-activation startup prefix without calling
	// Notifications().
	tipHash := chainhash.Hash{0x42}

	const wantTip int32 = 20

	client, _ := newStartTestRPCClient(
		t, func(id any) btcjson.Response {
			resBytes, err := json.Marshal(&btcjson.GetBestBlockResult{
				Hash:   tipHash.String(),
				Height: wantTip,
			})
			if err != nil {
				return btcjson.Response{ID: &id}
			}

			return btcjson.Response{
				Result: resBytes,
				ID:     &id,
			}
		},
	)
	require.NoError(t, client.Start(t.Context()))

	for i := int32(1); i <= int32(legacyPreActivationCap); i++ {
		hash := chainhash.Hash{byte(i)}
		client.onBlockConnected(&hash, i, time.Unix(int64(i), 0))
	}

	// Fence handler admission of the full prefix before invoking Rescan.
	_, err := client.BlockStamp()
	require.NoError(t, err)

	// Act: invoke Rescan before opening Notifications(), assert activation
	// immediately, deliver RescanFinished, and fence its admission before
	// Notifications() can mask a missing activation store.
	require.NoError(t, client.Rescan(&tipHash, nil, nil))
	require.True(t, client.legacyNotificationsActive.Load())

	client.onRescanFinished(&tipHash, wantTip, time.Unix(int64(wantTip), 0))

	_, err = client.BlockStamp()
	require.NoError(t, err)

	legacy := client.Notifications()

	// Assert: the 19 retained prefix blocks, the initial ClientConnected
	// marker (regardless of async arrival relative to Rescan), and
	// RescanFinished all arrive intact.
	var (
		gotBlocks    int32
		gotConnected bool
		gotFinished  *RescanFinished
	)

	for range legacyPreActivationCap + 1 {
		switch n := waitLegacyNotification(t, legacy).(type) {
		case BlockConnected:
			gotBlocks++
			require.Equal(t, gotBlocks, n.Height)
		case ClientConnected:
			gotConnected = true
		case *RescanFinished:
			gotFinished = n
		default:
			require.FailNowf(
				t, "unexpected notification", "%T", n,
			)
		}
	}

	require.Equal(t, int32(legacyPreActivationCap-1), gotBlocks)
	require.True(t, gotConnected)
	require.NotNil(t, gotFinished)
	require.Equal(t, &tipHash, gotFinished.Hash)
	require.Equal(t, wantTip, gotFinished.Height)
}

// TestRPCClientStartAfterStopError verifies that calling Start after Stop
// returns ErrClientShutdown, closes future subscriptions cleanly, and leaves
// repeated Stop calls safe.
func TestRPCClientStartAfterStopError(t *testing.T) {
	t.Parallel()

	// Arrange an unstarted RPCClient and stop it before Start is invoked.
	client, err := NewRPCClient(
		&chaincfg.RegressionNetParams, "127.0.0.1:1", "user", "pass",
		nil, true, 0,
	)
	require.NoError(t, err)

	client.Stop()

	// Act: attempt to start the stopped client and call Stop again.
	startErr := client.Start(t.Context())
	client.Stop()
	sub := client.SubscribeChainEvents(t.Context())

	// Assert: Start fails with ErrClientShutdown and new subscriptions are
	// already closed with a nil terminal error.
	require.ErrorIs(t, startErr, rpcclient.ErrClientShutdown)
	waitClosed(t, sub.Done(), "expected subscription Done to be closed")
	require.NoError(t, sub.Err())
}

// TestRPCClientConcurrentStart verifies that overlapping Start calls serialize
// until startup finishes rather than racing into ErrClientAlreadyConnected.
func TestRPCClientConcurrentStart(t *testing.T) {
	t.Parallel()

	// Arrange an unstarted RPCClient connected to a regtest btcd miner.
	miner := setupBtcdMiner(t)
	rpcConf := miner.RPCConfig()

	client, err := NewRPCClientWithConfig(&RPCClientConfig{
		ReconnectAttempts: 1,
		Chain:             &chaincfg.RegressionNetParams,
		Conn: &rpcclient.ConnConfig{
			Host:                 rpcConf.Host,
			User:                 rpcConf.User,
			Pass:                 rpcConf.Pass,
			Certificates:         rpcConf.Certificates,
			DisableTLS:           false,
			DisableAutoReconnect: false,
			DisableConnectOnNew:  true,
			HTTPPostMode:         false,
			Endpoint:             "ws",
		},
	})
	require.NoError(t, err)

	t.Cleanup(func() {
		client.Stop()
	})

	// Act: invoke Start concurrently from two goroutines.
	errs := make([]error, 2)

	var wg sync.WaitGroup

	for i := range errs {
		wg.Add(1)

		go func(idx int) {
			defer wg.Done()

			errs[idx] = client.Start(t.Context())
		}(i)
	}

	wg.Wait()

	// Assert: both Start calls succeed without ErrClientAlreadyConnected.
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
}

// TestRPCClientStartRejectsWhileStopAwaitsConnect verifies that Start returns
// ErrClientShutdown immediately once Stop closes quit, without waiting for an
// earlier in-flight Start to finish.
func TestRPCClientStartRejectsWhileStopAwaitsConnect(t *testing.T) {
	t.Parallel()

	// Arrange an unstarted RPCClient with simulated in-flight Start and
	// Connect channels, then invoke Stop in the background so quit closes
	// while Stop awaits connectDone.
	client, err := NewRPCClient(
		&chaincfg.RegressionNetParams, "127.0.0.1:1", "user", "pass",
		nil, true, 0,
	)
	require.NoError(t, err)

	startDone := make(chan struct{})
	connectDone := make(chan struct{})

	client.quitMtx.Lock()
	client.startDone = startDone
	client.connectDone = connectDone
	client.quitMtx.Unlock()

	var releaseOnce sync.Once

	release := func() {
		releaseOnce.Do(func() {
			close(connectDone)
			close(startDone)
		})
	}

	stopDone := make(chan struct{})

	t.Cleanup(func() {
		release()
		waitClosed(t, stopDone, "timed out waiting for Stop to finish")
	})

	go func() {
		defer close(stopDone)

		client.Stop()
	}()

	waitClosed(t, client.quit, "timed out waiting for Stop to close quit")

	// Act: call Start while the first Start and Stop are still blocked.
	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- client.Start(t.Context())
	}()

	// Assert: the second Start rejects immediately with ErrClientShutdown
	// before connectDone or startDone closes, while Stop remains blocked
	// ahead of client Shutdown.
	select {
	case startErr := <-startErrCh:
		require.ErrorIs(t, startErr, rpcclient.ErrClientShutdown)
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "Start blocked while Stop awaited connect")
	}

	select {
	case <-stopDone:
		require.FailNow(t, "Stop returned before connectDone closed")
	case <-time.After(50 * time.Millisecond):
	}

	require.False(t, client.batchClients.isClosed())

	// Release connectDone and startDone so Stop completes cleanly.
	release()
	waitClosed(t, stopDone, "timed out waiting for Stop to finish")
}

// TestRPCClientReconnectReplaysFilterAndAutoOutpoint verifies that a btcd
// websocket reconnect keeps EventSubscription alive, seeds auto-indexed
// outpoints in OnClientDisconnected before dialing socket 2, replays
// LoadTxFilter ahead of NotifyBlocks so post-reconnect spends are delivered,
// and delivers the tip btcd reached while disconnected.
func TestRPCClientReconnectReplaysFilterAndAutoOutpoint(t *testing.T) {
	t.Parallel()

	// Arrange a regtest btcd client with NotifyBlocks enabled, an observer
	// client to synchronize mined blocks, and an auto-indexed received
	// outpoint on sub.
	miner, client := setupBtcd(t)
	legacy := client.Notifications()
	waitForClientConnected(t, legacy)
	require.NoError(t, client.NotifyBlocks())

	obs := setupBtcdClient(t, miner)
	require.NoError(t, obs.NotifyBlocks())
	waitForClientConnected(t, obs.Notifications())

	keyA := newTestWPKHKey(t)
	keyOther := newTestWPKHKey(t)
	sub := client.SubscribeChainEvents(t.Context())
	require.NoError(
		t, sub.WatchAddrs(t.Context(), []address.Address{keyA.addr}),
	)

	fundOP := fundConfirmedWPKH(t, miner, keyA)
	fundEv := waitChainEvent(t, sub.BlockEvents())
	require.Equal(t, EventBlockConnected, fundEv.Type)
	require.Len(t, fundEv.RelevantTxs, 1)
	require.Equal(t, fundOP.Hash, fundEv.RelevantTxs[0].Hash)
	waitForBlockNtfn(t, legacy, fundEv.Block.Height, true)

	// Block watchSnapshot inside onClientDisconnect so btcd/rpcclient must
	// wait for SetReconnectTxFilter before dialing socket 2 and
	// re-enabling notifyblocks.
	locked := true

	client.eventStream.mu.Lock()
	defer func() {
		if locked {
			client.eventStream.mu.Unlock()
		}
	}()

	// Act: disconnect socket 1 and mine a probe block while
	// onClientDisconnect is still paused; socket 2 must not connect yet.
	client.Disconnect()

	probeBlk, err := miner.GenerateAndSubmitBlock(nil, -1, time.Time{})
	require.NoError(t, err)
	waitForBlockNtfn(t, obs.Notifications(), probeBlk.Height(), true)
	require.True(t, client.Disconnected())

	// Release onClientDisconnect so SetReconnectTxFilter seeds fundOP,
	// socket 2 reconnects with LoadTxFilter ahead of NotifyBlocks, then
	// mine a spend of fundOP to an unwatched key.
	client.eventStream.mu.Unlock()

	locked = false

	waitForClientConnected(t, legacy)

	// The probe block was connected while no socket was registered for
	// block notifications, so btcd never announced it. The client delivers
	// it as the tip once the reconnect is complete.
	probeEv := waitChainEvent(t, sub.BlockEvents())
	require.Equal(t, EventBlockConnected, probeEv.Type)
	require.Equal(t, *probeBlk.Hash(), probeEv.Block.Hash)
	require.Empty(t, probeEv.RelevantTxs)

	spendTx := signWPKHSpend(
		t, fundOP, keyA, 10000, keyOther.pkScript, 9000,
	)
	spendBlk, err := miner.GenerateAndSubmitBlock(
		[]*btcutil.Tx{btcutil.NewTx(spendTx)}, -1, time.Time{},
	)
	require.NoError(t, err)

	// Assert: sub stays open and delivers the spend matched purely through
	// the replayed auto-indexed outpoint.
	spendEv := waitChainEvent(t, sub.BlockEvents())
	select {
	case <-sub.Done():
		require.FailNowf(
			t, "subscription closed unexpectedly", "err=%v",
			sub.Err(),
		)
	default:
	}

	require.Equal(t, EventBlockConnected, spendEv.Type)
	require.Equal(t, *spendBlk.Hash(), spendEv.Block.Hash)
	require.Len(t, spendEv.RelevantTxs, 1)
	require.Equal(t, spendTx.TxHash(), spendEv.RelevantTxs[0].Hash)
}

// TestRPCClientReconnectDeliversMissedPayment verifies that a payment
// confirmed while the websocket was down reaches a subscription that watches
// its address, and that a later spend of the received output does too.
//
// btcd never announces a block it connected while no socket was registered
// for block notifications. The client delivers the tip after the reconnect
// with the transactions the subscription watches, and adds the outputs they
// pay to btcd's filter, which btcd would have done itself had it reported the
// block.
func TestRPCClientReconnectDeliversMissedPayment(t *testing.T) {
	t.Parallel()

	// Arrange a regtest btcd client with NotifyBlocks enabled and a reader
	// that watches one address.
	miner, client := setupBtcd(t)
	legacy := client.Notifications()
	waitForClientConnected(t, legacy)
	require.NoError(t, client.NotifyBlocks())

	keyA := newTestWPKHKey(t)
	keyOther := newTestWPKHKey(t)
	sub := client.SubscribeChainEvents(t.Context())
	require.NoError(
		t, sub.WatchAddrs(t.Context(), []address.Address{keyA.addr}),
	)

	// Block watchSnapshot inside onClientDisconnect so socket 2 cannot
	// connect before the payment is mined.
	locked := true

	client.eventStream.mu.Lock()
	defer func() {
		if locked {
			client.eventStream.mu.Unlock()
		}
	}()

	// Act: disconnect socket 1, confirm a payment to the watched address
	// while no socket is connected, then let the client reconnect.
	client.Disconnect()

	fundOP := fundConfirmedWPKH(t, miner, keyA)
	require.True(t, client.Disconnected())

	client.eventStream.mu.Unlock()

	locked = false

	waitForClientConnected(t, legacy)

	// Assert: the block is delivered with the payment.
	tip, _, err := miner.Client.GetBestBlock()
	require.NoError(t, err)

	fundEv := waitChainEvent(t, sub.BlockEvents())
	require.Equal(t, EventBlockConnected, fundEv.Type)
	require.Equal(t, *tip, fundEv.Block.Hash)
	require.Len(t, fundEv.RelevantTxs, 1)
	require.Equal(t, fundOP.Hash, fundEv.RelevantTxs[0].Hash)

	// A spend of the received output to an unwatched key is matched only
	// through that output, so it shows btcd's filter holds it.
	spendTx := signWPKHSpend(
		t, fundOP, keyA, 10000, keyOther.pkScript, 9000,
	)
	spendBlk, err := miner.GenerateAndSubmitBlock(
		[]*btcutil.Tx{btcutil.NewTx(spendTx)}, -1, time.Time{},
	)
	require.NoError(t, err)

	spendEv := waitChainEvent(t, sub.BlockEvents())
	require.Equal(t, EventBlockConnected, spendEv.Type)
	require.Equal(t, *spendBlk.Hash(), spendEv.Block.Hash)
	require.Len(t, spendEv.RelevantTxs, 1)
	require.Equal(t, spendTx.TxHash(), spendEv.RelevantTxs[0].Hash)
}
