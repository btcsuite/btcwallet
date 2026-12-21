package chain

import (
	"container/list"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/btcutil/v2/gcs/builder"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/davecgh/go-spew/spew"
)

// maxGetBlocksRPCBatchSize bounds each full-block reply so scans avoid
// replaying multi-gigabyte batches after an HTTP timeout.
const maxGetBlocksRPCBatchSize = 100

var (
	// ErrBitcoindClientShuttingDown is an error returned when we attempt
	// to receive a notification for a specific item and the bitcoind client
	// is in the middle of shutting down.
	ErrBitcoindClientShuttingDown = errors.New("client is shutting down")

	// ErrOnlyBasicFilters is an error returned when a filter type other
	// than basic is requested.
	ErrOnlyBasicFilters = errors.New("only basic filters are supported")
)

const (
	// rescanRetryMinBackoff is the wait before retrying a failed rescan.
	rescanRetryMinBackoff = time.Second

	// rescanRetryMaxBackoff is the longest wait between rescan attempts.
	rescanRetryMaxBackoff = time.Minute
)

// BitcoindClient represents a persistent client connection to a bitcoind server
// for information regarding the current best block chain.
type BitcoindClient struct {
	// notifyBlocks signals whether the client is sending block
	// notifications to the caller. This must be used atomically.
	notifyBlocks uint32

	stopped int32 // To be used atomically.

	// birthday is the earliest time for which we should begin scanning the
	// chain.
	birthday time.Time

	// id is the unique ID of this client assigned by the backing bitcoind
	// connection.
	id uint64

	// chainConn is the backing client to our rescan client that contains
	// the RPC and ZMQ connections to a bitcoind node.
	chainConn *BitcoindConn

	// batchClients provides isolated HTTP POST batch RPC clients so
	// concurrent callers avoid shared batchList corruption and POST
	// serialization.
	batchClients *batchClientPool

	// bestBlock keeps track of the tip of the current best chain.
	// bestBlockMtx also orders notification queue startup with retirement.
	bestBlockMtx sync.RWMutex
	bestBlock    waddrmgr.BlockStamp

	// watchedAddresses, watchedOutPoints, and watchedTxs are the set of
	// items we should match transactions against while processing a chain
	// rescan to determine if they are relevant to the client.
	//
	// TODO(yy): Move the watched filters into a struct so it's easier to
	// manage them.
	watchMtx         sync.RWMutex
	watchedAddresses map[string]struct{}
	watchedOutPoints map[wire.OutPoint]struct{}
	watchedTxs       map[chainhash.Hash]struct{}

	// mempool keeps track of all relevant transactions that have yet to be
	// confirmed. This is used to shortcut the filtering process of a
	// transaction when a new confirmed transaction notification is
	// received.
	//
	// NOTE: This requires the watchMtx to be held.
	mempool map[chainhash.Hash]struct{}

	// expiredMempool keeps track of a set of confirmed transactions along
	// with the height at which they were included in a block. These
	// transactions will then be removed from the mempool after a period of
	// 288 blocks. This is done to ensure the transactions are safe from a
	// reorg in the chain.
	//
	// NOTE: This requires the watchMtx to be held.
	expiredMempool map[int32]map[chainhash.Hash]struct{}

	// notificationQueue dispatches legacy notifications to callers of
	// Notifications(). Before Notifications() or Rescan() is called, it
	// retains at most legacyPreActivationCap entries in its output channel
	// and drops later notifications; once activated, it overflows into an
	// unbounded FIFO list that must be drained continually.
	notificationQueue *ConcurrentQueue
	eventStream       *chainEventStream

	// legacyNotificationsActive enables unbounded overflow once
	// Notifications() or Rescan() is called.
	legacyNotificationsActive atomic.Bool

	// txNtfns is a channel through which transaction events will be
	// retrieved from the backing bitcoind connection, either via ZMQ or
	// polling RPC.
	txNtfns chan *wire.MsgTx

	// blockNtfns is a channel through block events will be retrieved from
	// the backing bitcoind connection, either via ZMQ or polling RPC.
	blockNtfns chan *wire.MsgBlock

	quit chan struct{}
	wg   sync.WaitGroup
}

// A compile-time check to ensure that BitcoindClient satisfies the
// chain.Interface interface.
var _ Interface = (*BitcoindClient)(nil)

// BackEnd returns the name of the driver.
func (c *BitcoindClient) BackEnd() string {
	return "bitcoind"
}

// GetCFilter returns a compact filter for the given block hash and filter
// type.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) GetCFilter(hash *chainhash.Hash,
	filterType wire.FilterType) (*gcs.Filter, error) {

	if filterType != wire.GCSFilterRegular {
		return nil, ErrOnlyBasicFilters
	}

	// The getblockfilter RPC takes the block hash and the filter type.
	// Filter type defaults to "basic" if omitted, but we specify it for
	// clarity.
	params := []json.RawMessage{
		json.RawMessage(fmt.Sprintf("%q", hash.String())),
		json.RawMessage(fmt.Sprintf("%q", "basic")),
	}

	resp, err := c.chainConn.client.RawRequest("getblockfilter", params)
	if err != nil {
		return nil, c.MapRPCErr(err)
	}

	var res struct {
		Filter string `json:"filter"`
		Header string `json:"header"`
	}

	err = json.Unmarshal(resp, &res)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal filter: %w", err)
	}

	filterBytes, err := hex.DecodeString(res.Filter)
	if err != nil {
		return nil, fmt.Errorf("failed to decode filter: %w", err)
	}

	filter, err := gcs.FromNBytes(
		builder.DefaultP, builder.DefaultM, filterBytes,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create filter from bytes: %w",
			err)
	}

	return filter, nil
}

// GetBestBlock returns the highest block known to bitcoind.
func (c *BitcoindClient) GetBestBlock() (*chainhash.Hash, int32, error) {
	bcinfo, err := c.chainConn.client.GetBlockChainInfo()
	if err != nil {
		return nil, 0, err
	}

	hash, err := chainhash.NewHashFromStr(bcinfo.BestBlockHash)
	if err != nil {
		return nil, 0, err
	}

	return hash, bcinfo.Blocks, nil
}

// GetBestBlockStamp returns bitcoind's best block stamp from one
// getblockchaininfo reply on v23+, or via a header lookup on older versions.
func (c *BitcoindClient) GetBestBlockStamp(
	ctx context.Context) (*waddrmgr.BlockStamp, error) {

	return c.bestBlockStamp(ctx.Err)
}

// bestBlockStamp returns bitcoind's best block stamp from one getblockchaininfo
// reply on v23+, or via a header lookup on older versions, consulting
// checkCancel before each RPC when non-nil.
func (c *BitcoindClient) bestBlockStamp(
	checkCancel func() error) (*waddrmgr.BlockStamp, error) {

	if checkCancel == nil {
		checkCancel = func() error { return nil }
	}

	// Abort before issuing an RPC when the caller already canceled.
	err := checkCancel()
	if err != nil {
		return nil, err
	}

	// Read raw JSON so we capture v23+ time alongside canonical fields.
	raw, err := c.chainConn.client.RawRequest("getblockchaininfo", nil)
	if err != nil {
		return nil, fmt.Errorf("getblockchaininfo: %w", err)
	}

	var info struct {
		btcjson.GetBlockChainInfoResult

		Time int64 `json:"time"`
	}

	err = json.Unmarshal(raw, &info)
	if err != nil {
		return nil, fmt.Errorf("decode getblockchaininfo: %w", err)
	}

	hash, err := chainhash.NewHashFromStr(info.BestBlockHash)
	if err != nil {
		return nil, fmt.Errorf("parse best block hash: %w", err)
	}

	// Pre-v23 bitcoind omits time, so fall back to GetBlockHeaderVerbose.
	tipTime := info.Time
	if tipTime == 0 {
		err = checkCancel()
		if err != nil {
			return nil, err
		}

		header, err := c.chainConn.client.GetBlockHeaderVerbose(hash)
		if err != nil {
			return nil, fmt.Errorf("get best block header: %w", err)
		}

		tipTime = header.Time
	}

	return &waddrmgr.BlockStamp{
		Height: info.Blocks, Hash: *hash, Timestamp: time.Unix(tipTime, 0),
	}, nil
}

// GetBlockHeight returns the height for the hash, if known, or returns an
// error.
func (c *BitcoindClient) GetBlockHeight(hash *chainhash.Hash) (int32, error) {
	header, err := c.chainConn.client.GetBlockHeaderVerbose(hash)
	if err != nil {
		return 0, err
	}

	return header.Height, nil
}

// GetBlock returns a block from the hash.
func (c *BitcoindClient) GetBlock(hash *chainhash.Hash) (*wire.MsgBlock, error) {
	return c.chainConn.GetBlock(hash)
}

// GetBlockVerbose returns a verbose block from the hash.
func (c *BitcoindClient) GetBlockVerbose(
	hash *chainhash.Hash) (*btcjson.GetBlockVerboseResult, error) {

	return c.chainConn.client.GetBlockVerbose(hash)
}

// GetBlockHash returns a block hash from the height.
func (c *BitcoindClient) GetBlockHash(height int64) (*chainhash.Hash, error) {
	return c.chainConn.client.GetBlockHash(height)
}

// GetBlockHeader returns a block header from the hash.
func (c *BitcoindClient) GetBlockHeader(
	hash *chainhash.Hash) (*wire.BlockHeader, error) {

	return c.chainConn.client.GetBlockHeader(hash)
}

// GetBlockHeaderVerbose returns a block header from the hash.
func (c *BitcoindClient) GetBlockHeaderVerbose(
	hash *chainhash.Hash) (*btcjson.GetBlockHeaderVerboseResult, error) {

	return c.chainConn.client.GetBlockHeaderVerbose(hash)
}

// IsCurrent returns whether the chain backend considers its view of the network
// as "current".
func (c *BitcoindClient) IsCurrent() bool {
	best, err := c.bestBlockStamp(nil)
	if err != nil {
		return false
	}

	return best.Timestamp.After(time.Now().Add(-isCurrentDelta))
}

// GetRawTransactionVerbose returns a TxRawResult from the tx hash.
func (c *BitcoindClient) GetRawTransactionVerbose(
	hash *chainhash.Hash) (*btcjson.TxRawResult, error) {

	return c.chainConn.client.GetRawTransactionVerbose(hash)
}

// GetRawTransaction returns a `btcutil.Tx` from the tx hash.
func (c *BitcoindClient) GetRawTransaction(
	hash *chainhash.Hash) (*btcutil.Tx, error) {

	return c.chainConn.client.GetRawTransaction(hash)
}

// GetRawMempool returns the raw mempool.
func (c *BitcoindClient) GetRawMempool() ([]*chainhash.Hash, error) {
	return c.chainConn.client.GetRawMempool()
}

// GetTxOut returns a txout from the outpoint info provided.
func (c *BitcoindClient) GetTxOut(txHash *chainhash.Hash, index uint32,
	mempool bool) (*btcjson.GetTxOutResult, error) {

	return c.chainConn.client.GetTxOut(txHash, index, mempool)
}

// SendRawTransaction sends a raw transaction via bitcoind.
func (c *BitcoindClient) SendRawTransaction(tx *wire.MsgTx,
	allowHighFees bool) (*chainhash.Hash, error) {

	txid, err := c.chainConn.client.SendRawTransaction(tx, allowHighFees)
	if err != nil {
		return nil, c.MapRPCErr(err)
	}

	return txid, nil
}

// MapRPCErr takes an error returned from calling RPC methods from various
// chain backends and maps it to an defined error here.
func (c *BitcoindClient) MapRPCErr(rpcErr error) error {
	// Try to match it against bitcoind's error.
	for i := uint32(0); i < uint32(errSentinel); i++ {
		err := RPCErr(i)
		if matchErrStr(rpcErr, err.Error()) {
			return err
		}
	}

	// Perhaps the backend is a newer version of bitcoind, try to match it
	// against the v28.0 and later errors.
	for btcdErr, matchedErr := range Bitcoind28ErrMap {
		// Match it against btcd's error.
		if matchErrStr(rpcErr, btcdErr) {
			return matchedErr
		}
	}

	// If not matched, return the original error wrapped.
	return fmt.Errorf("%w: %v", ErrUndefined, rpcErr)
}

// TestMempoolAcceptCmd returns result of mempool acceptance tests indicating
// if raw transaction(s) would be accepted by mempool.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) TestMempoolAccept(txns []*wire.MsgTx,
	maxFeeRate float64) ([]*btcjson.TestMempoolAcceptResult, error) {

	return c.chainConn.client.TestMempoolAccept(txns, maxFeeRate)
}

// SubmitPackage submits a package of related transactions (topologically
// sorted, parents first and child last) to bitcoind's mempool for atomic
// validation and acceptance via the submitpackage RPC. This is what allows a
// zero-fee v3/TRUC parent to be accepted when paired with a fee-paying CPFP
// child, which sendrawtransaction (single-tx) rejects.
//
// maxFeeRate is the optional per-tx fee-rate ceiling in BTC/kvB (pass a
// pointer to 0 to disable the limit for high-feerate CPFP children).
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) SubmitPackage(txns []*wire.MsgTx,
	maxFeeRate *float64) (*btcjson.SubmitPackageResult, error) {

	// The rpcclient SubmitPackage exposes a maxBurnAmount limit too, which
	// we don't surface on chain.Interface; pass nil to use the node
	// default.
	result, err := c.chainConn.client.SubmitPackage(txns, maxFeeRate, nil)
	if err != nil {
		return nil, c.MapRPCErr(err)
	}

	return result, nil
}

// Notifications returns a channel to retrieve notifications from and activates
// unbounded overflow buffering; see Interface.Notifications for the contract.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) Notifications() <-chan interface{} {
	// Enable unbounded overflow now that a legacy consumer is reading.
	c.legacyNotificationsActive.Store(true)

	return c.notificationQueue.ChanOut()
}

// SubscribeChainEvents enrolls a reader on the started BitcoindClient.
func (c *BitcoindClient) SubscribeChainEvents(
	ctx context.Context) EventSubscription {

	return c.eventStream.subscribe(ctx)
}

// NotifyReceived allows the chain backend to notify the caller whenever a
// transaction pays to any of the given addresses.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) NotifyReceived(addrs []address.Address) error {
	c.updateWatchedFilters(addrs)

	_ = c.NotifyBlocks()

	return nil
}

// WatchAddrsFromTip adds addresses to bitcoind's existing in-memory
// notification filter and starts block notifications without invoking either
// historical rescan entry point. Reusing the filter maps also makes repeated
// registrations idempotent.
func (c *BitcoindClient) WatchAddrsFromTip(ctx context.Context,
	addrs []address.Address) error {

	err := ctx.Err()
	if err != nil {
		return err
	}

	c.updateWatchedFilters(addrs)

	return c.NotifyBlocks()
}

// NotifySpent allows the chain backend to notify the caller whenever a
// transaction spends any of the given outpoints.
func (c *BitcoindClient) NotifySpent(outPoints []*wire.OutPoint) error {
	// Send the outpoints so the client will cache them.
	c.updateWatchedFilters(outPoints)

	_ = c.NotifyBlocks()

	// Now we do a quick check in current mempool to see if we already have
	// txes that spends the given outpoints. A tx that spends several of
	// them is fetched and delivered only once.
	seen := make(map[chainhash.Hash]struct{})
	for _, op := range outPoints {
		op := op

		// Check if the input is seen in mempool.
		txid, found := c.chainConn.events.LookupInputSpend(*op)
		if !found {
			// Nothing found, continue to check the next.
			continue
		}

		if _, ok := seen[txid]; ok {
			continue
		}

		seen[txid] = struct{}{}

		// Found the tx that spends the input, now we fetch the raw tx
		// and send notification.
		tx, err := c.GetRawTransaction(&txid)
		if err != nil {
			log.Errorf("Unable to get raw transaction for %v, "+
				"err: %v", txid, err)
			continue
		}

		// Construct a record.
		rec, err := wtxmgr.NewTxRecordFromMsgTx(tx.MsgTx(), time.Now())
		if err != nil {
			log.Errorf("Cannot create transaction record for tx: "+
				"%v, err: %v", tx.Hash(), err)
			continue
		}

		// Send to notification immediately.
		c.onRelevantTx(rec, nil)
	}

	return nil
}

// NotifyTx allows the chain backend to notify the caller whenever any of the
// given transactions confirm within the chain.
func (c *BitcoindClient) NotifyTx(txids []chainhash.Hash) error {
	c.updateWatchedFilters(txids)

	_ = c.NotifyBlocks()

	return nil
}

// NotifyBlocks allows the chain backend to notify the caller whenever a block
// is connected or disconnected.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) NotifyBlocks() error {
	// We'll guard the goroutine being spawned below by the notifyBlocks
	// variable we'll use atomically. We'll make sure to reset it in case of
	// a failure before spawning the goroutine so that it can be retried.
	if !atomic.CompareAndSwapUint32(&c.notifyBlocks, 0, 1) {
		return nil
	}

	// Re-evaluate our known best block since it's possible that blocks have
	// occurred between now and when the client was created. This ensures we
	// don't detect a new notified block as a potential reorg.
	best, err := c.bestBlockStamp(nil)
	if err != nil {
		atomic.StoreUint32(&c.notifyBlocks, 0)
		return fmt.Errorf("unable to retrieve best block: %w", err)
	}

	c.bestBlockMtx.Lock()
	c.bestBlock = *best
	c.bestBlockMtx.Unlock()

	// Include the client in the set of rescan clients of the backing
	// bitcoind connection in order to receive ZMQ event notifications for
	// new blocks and transactions.
	c.chainConn.AddClient(c)

	c.wg.Add(1)
	go c.ntfnHandler()

	return nil
}

// shouldNotifyBlocks determines whether the client should send block
// notifications to the caller.
func (c *BitcoindClient) shouldNotifyBlocks() bool {
	return atomic.LoadUint32(&c.notifyBlocks) == 1
}

// LoadTxFilter uses the given filters to what we should match transactions
// against to determine if they are relevant to the client. The reset argument
// is used to reset the current filters.
//
// The current filters supported are of the following types:
//
//	[]address.Address
//	[]wire.OutPoint
//	[]*wire.OutPoint
//	map[wire.OutPoint]address.Address
//	[]chainhash.Hash
//	[]*chainhash.Hash
func (c *BitcoindClient) LoadTxFilter(reset bool, filters ...interface{}) error {
	if reset {
		c.resetWatchedFilters()
	}

	// In order to make this operation atomic, we'll iterate through the
	// filters twice: the first to ensure there aren't any unsupported
	// filter types, and the second to actually update our filters.
	for _, filter := range filters {
		switch filter := filter.(type) {
		case []address.Address, []wire.OutPoint, []*wire.OutPoint,
			map[wire.OutPoint]address.Address, []chainhash.Hash,
			[]*chainhash.Hash:

			// Proceed to check the next filter type.
		default:
			return fmt.Errorf("unsupported filter type %T", filter)
		}
	}

	for _, filter := range filters {
		c.updateWatchedFilters(filter)
	}

	return nil
}

// RescanBlocks rescans any blocks passed, returning only the blocks that
// matched as []btcjson.BlockDetails.
func (c *BitcoindClient) RescanBlocks(
	blockHashes []chainhash.Hash) ([]btcjson.RescannedBlock, error) {

	rescannedBlocks := make([]btcjson.RescannedBlock, 0, len(blockHashes))
	for _, hash := range blockHashes {
		hash := hash

		header, err := c.GetBlockHeaderVerbose(&hash)
		if err != nil {
			log.Warnf("Unable to get header %s from bitcoind: %s",
				hash, err)
			continue
		}

		// Prevent fetching the block completely if we know we shouldn't
		// filter it.
		if !c.shouldFilterBlock(time.Unix(header.Time, 0)) {
			continue
		}

		block, err := c.GetBlock(&hash)
		if err != nil {
			log.Warnf("Unable to get block %s from bitcoind: %s",
				hash, err)
			continue
		}

		relevantTxs := c.filterBlock(block, header.Height, false)
		if len(relevantTxs) > 0 {
			rescannedBlock := btcjson.RescannedBlock{
				Hash: hash.String(),
			}
			for _, tx := range relevantTxs {
				rescannedBlock.Transactions = append(
					rescannedBlock.Transactions,
					hex.EncodeToString(tx.SerializedTx),
				)
			}

			rescannedBlocks = append(rescannedBlocks, rescannedBlock)
		}
	}

	return rescannedBlocks, nil
}

// Rescan rescans from the block with the given hash until the current block,
// after adding the passed addresses and outpoints to the client's watch list.
// Calling Rescan activates unbounded legacy Notifications() buffering; drain
// Notifications() per its contract.
func (c *BitcoindClient) Rescan(blockHash *chainhash.Hash,
	addresses []address.Address,
	outPoints map[wire.OutPoint]address.Address) error {

	// A block hash is required to use as the starting point of the rescan.
	if blockHash == nil {
		return errors.New("rescan requires a starting block hash")
	}

	// Enable unbounded legacy buffering before rescan emits completion.
	c.legacyNotificationsActive.Store(true)

	// We'll then update our filters with the given outpoints and addresses.
	c.updateWatchedFilters(addresses)
	c.updateWatchedFilters(outPoints)

	// Once the filters have been updated, we can begin the rescan.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()

		c.rescanWithRetry(*blockHash)
	}()

	return nil
}

// rescanWithRetry runs a rescan until it finishes or the client shuts down.
// The wallet leaves its startup sync only when it receives RescanFinished, so
// a rescan that gives up on an RPC error would leave the caller waiting
// forever. Each retry resumes after the last delivered block that is still on
// the best chain.
func (c *BitcoindClient) rescanWithRetry(start chainhash.Hash) {
	backoff := rescanRetryMinBackoff

	for retry := false; ; retry = true {
		resumedFrom := start

		var err error
		if retry {
			err = c.rewindToBestChain(&start)
		}
		if err == nil {
			err = c.rescan(&start)
		}
		if err == nil {
			return
		}

		// RPCs fail while we shut down, which is not a rescan failure.
		select {
		case <-c.quit:
			return
		default:
		}

		// An attempt that delivered blocks starts a new backoff.
		if start != resumedFrom {
			backoff = rescanRetryMinBackoff
		}

		log.Errorf("Unable to complete chain rescan, retrying in %v: "+
			"%v", backoff, err)

		select {
		case <-time.After(backoff):
		case <-c.quit:
			return
		}

		backoff = min(backoff*2, rescanRetryMaxBackoff)
	}
}

// rewindToBestChain moves start back to the nearest block on the best chain,
// sending a disconnect for each block it leaves. A reorg can replace blocks a
// failed rescan already delivered while it waits to retry.
func (c *BitcoindClient) rewindToBestChain(start *chainhash.Hash) error {
	_, bestHeight, err := c.GetBestBlock()
	if err != nil {
		return err
	}

	for {
		header, err := c.GetBlockHeaderVerbose(start)
		if err != nil {
			return err
		}

		if header.Height <= bestHeight {
			hash, err := c.GetBlockHash(int64(header.Height))
			if err != nil {
				return err
			}

			if *hash == *start {
				return nil
			}
		}

		parent, err := chainhash.NewHashFromStr(header.PreviousHash)
		if err != nil {
			return err
		}

		c.onBlockDisconnected(
			start, header.Height, time.Unix(header.Time, 0),
		)
		*start = *parent
	}
}

// Start initializes the bitcoind rescan client using the backing bitcoind
// connection and starts all goroutines necessary in order to process rescans
// and ZMQ notifications. Concurrent starts launch a single queue worker.
// A failed tip lookup leaves startup retryable.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) Start(ctx context.Context) error {
	// A repeat start must succeed even if later tip RPCs would fail.
	c.bestBlockMtx.RLock()
	started := c.eventStream != nil
	c.bestBlockMtx.RUnlock()

	if started {
		return nil
	}

	// Resolve the tip first so a failed RPC leaves the queue untouched.
	best, err := c.GetBestBlockStamp(ctx)
	if err != nil {
		return fmt.Errorf("unable to retrieve best block: %w", err)
	}

	c.bestBlockMtx.Lock()
	defer c.bestBlockMtx.Unlock()

	// Another caller may have published the worker during the tip RPCs.
	if c.eventStream != nil {
		return nil
	}

	// Stop may have retired the queue while startup was reading the tip.
	if atomic.LoadInt32(&c.stopped) != 0 {
		return ErrBitcoindClientShuttingDown
	}

	c.bestBlock = *best

	stream := newChainEventStream(c.chainConn.cfg.ChainParams, c)

	// The startup marker predates enrollment. Seed it in the FIFO so
	// only future intake can publish to subscribers.
	c.notificationQueue.enqueue(ClientConnected{}, true)
	c.wg.Go(func() {
		defer stream.close()

		c.notificationQueue.run(
			stream, c.chainConn.quit, &c.legacyNotificationsActive,
		)
	})
	c.eventStream = stream

	return nil
}

// Stop stops the bitcoind rescan client from processing rescans and ZMQ
// notifications.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) Stop() {
	if !atomic.CompareAndSwapInt32(&c.stopped, 0, 1) {
		return
	}

	close(c.quit)

	// Retire the queue under the startup publication barrier before
	// waiting for the RPC client to shut down.
	c.bestBlockMtx.Lock()
	c.notificationQueue.Stop()
	c.bestBlockMtx.Unlock()

	// Remove this client's reference from the bitcoind connection to
	// prevent sending notifications to it after it's been stopped.
	c.chainConn.RemoveClient(c.id)

	c.batchClients.Shutdown()
	c.batchClients.WaitForShutdown()
}

// WaitForShutdown blocks until the client has finished disconnecting and all
// handlers have exited.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) WaitForShutdown() {
	c.wg.Wait()
}

// ntfnHandler handles the logic to retrieve ZMQ notifications from the backing
// bitcoind connection.
//
// NOTE: This must be called as a goroutine.
func (c *BitcoindClient) ntfnHandler() {
	defer c.wg.Done()

	for {
		select {
		case tx := <-c.txNtfns:
			txDetails := btcutil.NewTx(tx)
			_, _, err := c.filterTx(txDetails, nil, true)
			if err != nil {
				log.Errorf("Unable to filter transaction %v: %v",
					txDetails.Hash(), err)
			}

		case newBlock := <-c.blockNtfns:
			// If the new block's previous hash matches the best
			// hash known to us, then the new block is the next
			// successor, so we'll update our best block to reflect
			// this and determine if this new block matches any of
			// our existing filters.
			c.bestBlockMtx.RLock()
			bestBlock := c.bestBlock
			c.bestBlockMtx.RUnlock()
			if newBlock.Header.PrevBlock == bestBlock.Hash {
				newBlockHeight := bestBlock.Height + 1
				_ = c.filterBlock(newBlock, newBlockHeight, true)

				// With the block successfully filtered, we'll
				// make it our new best block.
				bestBlock.Hash = newBlock.BlockHash()
				bestBlock.Height = newBlockHeight
				bestBlock.Timestamp = newBlock.Header.Timestamp

				c.bestBlockMtx.Lock()
				c.bestBlock = bestBlock
				c.bestBlockMtx.Unlock()

				continue
			}

			// Otherwise, we've encountered a reorg.
			if err := c.reorg(bestBlock, newBlock); err != nil {
				log.Errorf("Unable to process chain reorg: %v",
					err)
			}
		case <-c.quit:
			return
		}
	}
}

// SetBirthday sets the birthday of the bitcoind rescan client.
//
// NOTE: This should be done before the client has been started in order for it
// to properly carry its duties.
func (c *BitcoindClient) SetBirthday(t time.Time) {
	c.birthday = t
}

// BlockStamp returns the latest block notified by the client, or an error
// if the client has been shut down.
func (c *BitcoindClient) BlockStamp() (*waddrmgr.BlockStamp, error) {
	c.bestBlockMtx.RLock()
	bestBlock := c.bestBlock
	c.bestBlockMtx.RUnlock()

	return &bestBlock, nil
}

// enqueueNotification submits a native event while its queue owner can still
// receive it. Connection shutdown can retire the owner before NotifyBlocks
// adds the client to the set that gets stopped directly.
func (c *BitcoindClient) enqueueNotification(event any) {
	select {
	case c.notificationQueue.ChanIn() <- event:
	case <-c.quit:
	case <-c.chainConn.quit:
	}
}

// onBlockConnected is a callback that's executed whenever a new block has been
// detected. This will queue a BlockConnected notification to the caller.
func (c *BitcoindClient) onBlockConnected(hash *chainhash.Hash, height int32,
	timestamp time.Time) {

	if c.shouldNotifyBlocks() {
		c.enqueueNotification(BlockConnected{
			Block: wtxmgr.Block{
				Hash:   *hash,
				Height: height,
			},
			Time: timestamp,
		})
	}
}

// onFilteredBlockConnected is an alternative callback that's executed whenever
// a new block has been detected. It serves the same purpose as
// onBlockConnected, but it also includes a list of the relevant transactions
// found within the block being connected. This will queue a
// FilteredBlockConnected notification to the caller.
func (c *BitcoindClient) onFilteredBlockConnected(height int32,
	header *wire.BlockHeader, relevantTxs []*wtxmgr.TxRecord) {

	if c.shouldNotifyBlocks() {
		// Preserve header.PrevBlock so subscribers can verify live
		// parent continuity without issuing an extra header RPC.
		c.enqueueNotification(FilteredBlockConnected{
			Block: &wtxmgr.BlockMeta{
				Block: wtxmgr.Block{
					Hash:   header.BlockHash(),
					Height: height,
				},
				Time: header.Timestamp,
			},
			PrevBlock:   header.PrevBlock,
			RelevantTxs: relevantTxs,
		})
	}
}

// onBlockDisconnected is a callback that's executed whenever a block has been
// disconnected. This will queue a BlockDisconnected notification to the caller
// with the details of the block being disconnected.
func (c *BitcoindClient) onBlockDisconnected(hash *chainhash.Hash, height int32,
	timestamp time.Time) {

	if c.shouldNotifyBlocks() {
		c.enqueueNotification(BlockDisconnected{
			Block: wtxmgr.Block{
				Hash:   *hash,
				Height: height,
			},
			Time: timestamp,
		})
	}
}

// onRelevantTx is a callback that's executed whenever a transaction is relevant
// to the caller. This means that the transaction matched a specific item in the
// client's different filters. This will queue a RelevantTx notification to the
// caller.
func (c *BitcoindClient) onRelevantTx(tx *wtxmgr.TxRecord,
	blockDetails *btcjson.BlockDetails) {

	block, err := parseBlock(blockDetails)
	if err != nil {
		log.Errorf("Unable to send onRelevantTx notification, failed "+
			"parse block: %v", err)
		return
	}

	c.enqueueNotification(RelevantTx{
		TxRecord: tx,
		Block:    block,
	})
}

// onRescanProgress is a callback that's executed whenever a rescan is in
// progress. This will queue a RescanProgress notification to the caller with
// the current rescan progress details.
func (c *BitcoindClient) onRescanProgress(hash *chainhash.Hash, height int32,
	timestamp time.Time) {

	c.enqueueNotification(&RescanProgress{
		Hash:   *hash,
		Height: height,
		Time:   timestamp,
	})
}

// onRescanFinished is a callback that's executed whenever a rescan has
// finished. This will queue a RescanFinished notification to the caller with
// the details of the last block in the range of the rescan.
func (c *BitcoindClient) onRescanFinished(hash *chainhash.Hash, height int32,
	timestamp time.Time) {

	c.enqueueNotification(&RescanFinished{
		Hash:   hash,
		Height: height,
		Time:   timestamp,
	})
}

// reorg processes a reorganization during chain synchronization. This is
// separate from a rescan's handling of a reorg. This will rewind back until it
// finds a common ancestor and notify all the new blocks since then.
func (c *BitcoindClient) reorg(currentBlock waddrmgr.BlockStamp,
	reorgBlock *wire.MsgBlock) error {

	// Retrieve the best known height based on the block which caused the
	// reorg. This way, we can preserve the chain of blocks we need to
	// retrieve.
	bestHash := reorgBlock.BlockHash()
	bestHeight, err := c.GetBlockHeight(&bestHash)
	if err != nil {
		return fmt.Errorf("unable to get block height for %v: %w",
			bestHash, err)
	}

	log.Debugf("Possible reorg at block: height=%v, hash=%v", bestHeight,
		bestHash)

	if bestHeight < currentBlock.Height {
		log.Debugf("Detected multiple reorgs: best_height=%v below "+
			"current_height=%v", bestHeight, currentBlock.Height)
		return nil
	}

	// We'll now keep track of all the blocks known to the *chain*, starting
	// from the best block known to us until the best block in the chain.
	// This will let us fast-forward despite any future reorgs.
	blocksToNotify := list.New()
	blocksToNotify.PushFront(reorgBlock)
	previousBlock := reorgBlock.Header.PrevBlock
	for i := bestHeight - 1; i >= currentBlock.Height; i-- {
		block, err := c.GetBlock(&previousBlock)
		if err != nil {
			return fmt.Errorf("unable to get block %v: %w",
				previousBlock, err)
		}
		blocksToNotify.PushFront(block)
		previousBlock = block.Header.PrevBlock
	}

	// Rewind back to the last common ancestor block using the previous
	// block hash from each header to avoid any race conditions. If we
	// encounter more reorgs, they'll be queued and we'll repeat the cycle.
	//
	// We'll start by retrieving the header to the best block known to us.
	currentHeader, err := c.GetBlockHeader(&currentBlock.Hash)
	if err != nil {
		return fmt.Errorf("unable to get block header for %v: %w",
			currentBlock.Hash, err)
	}

	// Then, we'll walk backwards in the chain until we find our common
	// ancestor.
	for previousBlock != currentHeader.PrevBlock {
		// Since the previous hashes don't match, the current block has
		// been reorged out of the chain, so we should send a
		// BlockDisconnected notification for it.
		log.Debugf("Disconnecting block: height=%v, hash=%v",
			currentBlock.Height, currentBlock.Hash)

		c.onBlockDisconnected(
			&currentBlock.Hash, currentBlock.Height,
			currentBlock.Timestamp,
		)

		// Our current block should now reflect the previous one to
		// continue the common ancestor search.
		prevBlock := &currentHeader.PrevBlock
		currentHeader, err = c.GetBlockHeader(prevBlock)
		if err != nil {
			return fmt.Errorf("unable to get block header for %v: %w",
				prevBlock, err)
		}

		currentBlock.Height--
		// Keep the identity of the header just loaded, not its parent.
		currentBlock.Hash = *prevBlock
		currentBlock.Timestamp = currentHeader.Timestamp

		// Store the correct block in our list in order to notify it
		// once we've found our common ancestor.
		block, err := c.GetBlock(&previousBlock)
		if err != nil {
			return fmt.Errorf("unable to get block %v: %w",
				previousBlock, err)
		}
		blocksToNotify.PushFront(block)
		previousBlock = block.Header.PrevBlock
	}

	// Disconnect the last block from the old chain. Since the previous
	// block remains the same between the old and new chains, the tip will
	// now be the last common ancestor.
	log.Debugf("Disconnecting block: height=%v, hash=%v",
		currentBlock.Height, currentBlock.Hash)

	c.onBlockDisconnected(
		&currentBlock.Hash, currentBlock.Height, currentHeader.Timestamp,
	)

	currentBlock.Height--

	// Now we fast-forward to the new block, notifying along the way.
	for blocksToNotify.Front() != nil {
		nextBlock := blocksToNotify.Front().Value.(*wire.MsgBlock)
		nextHeight := currentBlock.Height + 1
		nextHash := nextBlock.BlockHash()
		nextHeader, err := c.GetBlockHeader(&nextHash)
		if err != nil {
			return fmt.Errorf("unable to get block header for %v: %w",
				nextHash, err)
		}

		_ = c.filterBlock(nextBlock, nextHeight, true)

		currentBlock.Height = nextHeight
		currentBlock.Hash = nextHash
		currentBlock.Timestamp = nextHeader.Timestamp

		blocksToNotify.Remove(blocksToNotify.Front())
	}

	c.bestBlockMtx.Lock()
	c.bestBlock = currentBlock
	c.bestBlockMtx.Unlock()

	return nil
}

// FilterBlocks scans the blocks contained in the FilterBlocksRequest for any
// addresses of interest. Each block will be fetched and filtered sequentially,
// returning a FilterBlocksReponse for the first block containing a matching
// address. If no matches are found in the range of blocks requested, the
// returned response will be nil.
//
// NOTE: This is part of the chain.Interface interface.
func (c *BitcoindClient) FilterBlocks(
	req *FilterBlocksRequest) (*FilterBlocksResponse, error) {

	blockFilterer := NewBlockFilterer(c.chainConn.cfg.ChainParams, req)

	// Iterate over the requested blocks, fetching each from the rpc client.
	// Each block will scanned using the reverse addresses indexes generated
	// above, breaking out early if any addresses are found.
	for i, block := range req.Blocks {
		// TODO(conner): add prefetching, since we already know we'll be
		// fetching *every* block
		rawBlock, err := c.GetBlock(&block.Hash)
		if err != nil {
			return nil, err
		}

		if !blockFilterer.FilterBlock(rawBlock) {
			continue
		}

		// If any external or internal addresses were detected in this
		// block, we return them to the caller so that the rescan
		// windows can widened with subsequent addresses. The
		// `BatchIndex` is returned so that the caller can compute the
		// *next* block from which to begin again.
		resp := &FilterBlocksResponse{
			BatchIndex:         uint32(i),
			BlockMeta:          block,
			FoundExternalAddrs: blockFilterer.FoundExternal,
			FoundInternalAddrs: blockFilterer.FoundInternal,
			FoundOutPoints:     blockFilterer.FoundOutPoints,
			RelevantTxns:       blockFilterer.RelevantTxns,
		}

		return resp, nil
	}

	// No addresses were found for this range.
	return nil, nil
}

// rescan performs a rescan of the chain using a bitcoind backend, from the
// specified hash to the best known hash, while watching out for reorgs that
// happen during the rescan. It uses the addresses and outputs being tracked by
// the client in the watch list. This is called only within a queue processing
// loop. start is advanced to each block delivered, so that a caller can resume
// a failed rescan from it.
func (c *BitcoindClient) rescan(start *chainhash.Hash) error {
	// We start by getting the best already processed block. We only use
	// the height, as the hash can change during a reorganization, which we
	// catch by testing connectivity from known blocks to the previous
	// block.
	bestBlock, err := c.bestBlockStamp(nil)
	if err != nil {
		return err
	}

	// Create a list of headers sorted in forward order. We'll use this in
	// the event that we need to backtrack due to a chain reorg.
	headers := list.New()
	previousHeader, err := c.GetBlockHeaderVerbose(start)
	if err != nil {
		return err
	}
	previousHash, err := chainhash.NewHashFromStr(previousHeader.Hash)
	if err != nil {
		return err
	}
	headers.PushBack(previousHeader)

	log.Debugf("Rescanning from block height %v to %v",
		previousHeader.Height+1, bestBlock.Height)

	// Cycle through all of the blocks known to bitcoind, being mindful of
	// reorgs.
	for i := previousHeader.Height + 1; i <= bestBlock.Height; i++ {
		hash, err := c.GetBlockHash(int64(i))
		if err != nil {
			return err
		}

		// If the previous header is before the wallet birthday, fetch
		// the current header and construct a dummy block, rather than
		// fetching the whole block itself. This speeds things up as we
		// no longer have to fetch the whole block when we know it won't
		// match any of our filters.
		var block *wire.MsgBlock
		afterBirthday := previousHeader.Time >= c.birthday.Unix()
		if !afterBirthday {
			header, err := c.GetBlockHeader(hash)
			if err != nil {
				return err
			}
			block = &wire.MsgBlock{
				Header: *header,
			}

			afterBirthday = c.birthday.Before(header.Timestamp)
			if afterBirthday {
				c.onRescanProgress(
					previousHash, i,
					block.Header.Timestamp,
				)
			}
		}

		if afterBirthday {
			block, err = c.GetBlock(hash)
			if err != nil {
				return err
			}
		}

		for block.Header.PrevBlock.String() != previousHeader.Hash {
			// If we're in this for loop, it looks like we've been
			// reorganized. We now walk backwards to the common
			// ancestor between the best chain and the known chain.
			//
			// First, we signal a disconnected block to rewind the
			// rescan state.
			c.onBlockDisconnected(
				previousHash, previousHeader.Height,
				time.Unix(previousHeader.Time, 0),
			)

			// Get the previous block of the best chain.
			hash, err := c.GetBlockHash(int64(i - 1))
			if err != nil {
				return err
			}
			block, err = c.GetBlock(hash)
			if err != nil {
				return err
			}

			// Then, we'll the get the header of this previous
			// block.
			if headers.Back() != nil {
				// If it's already in the headers list, we can
				// just get it from there and remove the
				// current hash.
				headers.Remove(headers.Back())
				if headers.Back() != nil {
					previousHeader = headers.Back().
						Value.(*btcjson.GetBlockHeaderVerboseResult)
					previousHash, err = chainhash.NewHashFromStr(
						previousHeader.Hash,
					)
					if err != nil {
						return err
					}
				}
			} else {
				// Otherwise, we get it from bitcoind.
				previousHash, err = chainhash.NewHashFromStr(
					previousHeader.PreviousHash,
				)
				if err != nil {
					return err
				}
				previousHeader, err = c.GetBlockHeaderVerbose(
					previousHash,
				)
				if err != nil {
					return err
				}
			}
		}

		// Now that we've ensured we haven't come across a reorg, we'll
		// add the current block header to our list of headers.
		blockHash := block.BlockHash()
		previousHash = &blockHash
		previousHeader = &btcjson.GetBlockHeaderVerboseResult{
			Hash:         blockHash.String(),
			Height:       i,
			PreviousHash: block.Header.PrevBlock.String(),
			Time:         block.Header.Timestamp.Unix(),
		}
		headers.PushBack(previousHeader)

		// Notify the block and any of its relevant transacations.
		_ = c.filterBlock(block, i, true)
		*start = blockHash

		if i%10000 == 0 {
			c.onRescanProgress(
				previousHash, i, block.Header.Timestamp,
			)
		}

		// If we've reached the previously best known block, check to
		// make sure the underlying node hasn't synchronized additional
		// blocks. If it has, update the best known block and continue
		// to rescan to that point.
		if i == bestBlock.Height {
			bestBlock, err = c.bestBlockStamp(nil)
			if err != nil {
				return err
			}
		}
	}

	c.onRescanFinished(
		&bestBlock.Hash, bestBlock.Height, bestBlock.Timestamp,
	)

	return nil
}

// shouldFilterBlock determines whether we should filter a block based on its
// timestamp or our watch list.
func (c *BitcoindClient) shouldFilterBlock(blockTimestamp time.Time) bool {
	c.watchMtx.RLock()
	hasEmptyFilter := len(c.watchedAddresses) == 0 &&
		len(c.watchedOutPoints) == 0 && len(c.watchedTxs) == 0
	c.watchMtx.RUnlock()

	return !(blockTimestamp.Before(c.birthday) || hasEmptyFilter)
}

// filterBlock filters a block for watched outpoints and addresses, and returns
// any matching transactions, sending notifications along the way.
func (c *BitcoindClient) filterBlock(block *wire.MsgBlock, height int32,
	notify bool) []*wtxmgr.TxRecord {

	// If this block happened before the client's birthday or we have
	// nothing to filter for, then we'll skip it entirely.
	blockHash := block.BlockHash()
	if !c.shouldFilterBlock(block.Header.Timestamp) {
		if notify {
			c.onFilteredBlockConnected(height, &block.Header, nil)
			c.onBlockConnected(
				&blockHash, height, block.Header.Timestamp,
			)
		}
		return nil
	}

	if c.shouldNotifyBlocks() {
		log.Debugf("Filtering block %d (%s) with %d transactions",
			height, block.BlockHash(), len(block.Transactions))
	}

	// Create a block details template to use for all of the confirmed
	// transactions found within this block.
	blockDetails := &btcjson.BlockDetails{
		Hash:   blockHash.String(),
		Height: height,
		Time:   block.Header.Timestamp.Unix(),
	}

	// Now, we'll through all of the transactions in the block keeping track
	// of any relevant to the caller.
	var relevantTxs []*wtxmgr.TxRecord
	confirmedTxs := make(map[chainhash.Hash]struct{})
	for i, tx := range block.Transactions {
		// Update the index in the block details with the index of this
		// transaction.
		blockDetails.Index = i
		txDetails := btcutil.NewTx(tx)

		// We disable individual transaction notifications here because
		// the full set of relevant transactions will be dispatched
		// atomically via FilteredBlockConnected at the end of block
		// processing.
		isRelevant, rec, err := c.filterTx(
			txDetails, blockDetails, false,
		)
		if err != nil {
			log.Warnf("Unable to filter transaction %v: %v",
				*txDetails.Hash(), err)
			continue
		}

		if isRelevant {
			relevantTxs = append(relevantTxs, rec)
			confirmedTxs[*txDetails.Hash()] = struct{}{}
		}
	}

	// Update the expiration map by setting the block's confirmed
	// transactions and deleting any in the mempool that were confirmed
	// over 288 blocks ago.
	c.watchMtx.Lock()
	c.expiredMempool[height] = confirmedTxs
	if oldBlock, ok := c.expiredMempool[height-288]; ok {
		for txHash := range oldBlock {
			delete(c.mempool, txHash)
		}
		delete(c.expiredMempool, height-288)
	}
	c.watchMtx.Unlock()

	if notify {
		c.onFilteredBlockConnected(height, &block.Header, relevantTxs)
		c.onBlockConnected(&blockHash, height, block.Header.Timestamp)
	}

	return relevantTxs
}

// filterTx determines whether a transaction is relevant to the client by
// inspecting the client's different filters.
func (c *BitcoindClient) filterTx(txDetails *btcutil.Tx,
	blockDetails *btcjson.BlockDetails, notify bool) (bool,
	*wtxmgr.TxRecord, error) {

	if blockDetails != nil {
		txDetails.SetIndex(blockDetails.Index)
	}

	rec, err := wtxmgr.NewTxRecordFromMsgTx(txDetails.MsgTx(), time.Now())
	if err != nil {
		log.Errorf("Cannot create transaction record for relevant "+
			"tx: %v", err)
		return false, nil, err
	}
	if blockDetails != nil {
		rec.Received = time.Unix(blockDetails.Time, 0)
	}

	// We'll begin the filtering process by holding the lock to ensure we
	// match exactly against what's currently in the filters.
	c.watchMtx.Lock()
	defer c.watchMtx.Unlock()

	// If we've already seen this transaction and it's now been confirmed,
	// then we'll shortcut the filter process by immediately sending a
	// notification to the caller that the filter matches.
	if _, ok := c.mempool[*txDetails.Hash()]; ok {
		if notify && blockDetails != nil {
			c.onRelevantTx(rec, blockDetails)
			return true, rec, nil
		}
	}

	// Otherwise, this is a new transaction we have yet to see. We'll need
	// to determine if this transaction is somehow relevant to the caller.
	var isRelevant bool

	// We'll start by checking all inputs and determining whether it spends
	// an existing outpoint or a pkScript encoded as an address in our watch
	// list.
	for _, txIn := range txDetails.MsgTx().TxIn {
		// If it matches an outpoint in our watch list, we can exit our
		// loop early.
		if _, ok := c.watchedOutPoints[txIn.PreviousOutPoint]; ok {
			isRelevant = true
			break
		}

		sig := txIn.SignatureScript
		witness := txIn.Witness

		// Otherwise, we'll check whether it matches a pkScript in our
		// watch list encoded as an address. To do so, we'll re-derive
		// the pkScript of the output the input is attempting to spend.
		pkScript, err := txscript.ComputePkScript(sig, witness)
		if err != nil {
			// Non-standard outputs can be safely skipped.
			log.Warnf("Received non-standard input sig=%x, "+
				"witness=%x", sig, witness)

			continue
		}
		addr, err := pkScript.Address(c.chainConn.cfg.ChainParams)
		if err != nil {
			// Non-standard outputs can be safely skipped.
			continue
		}
		if _, ok := c.watchedAddresses[addr.String()]; ok {
			isRelevant = true
			break
		}
	}

	// We'll also cycle through its outputs to determine if it pays to
	// any of the currently watched addresses. If an output matches, we'll
	// add it to our watch list.
	for i, txOut := range txDetails.MsgTx().TxOut {
		_, addrs, _, err := txscript.ExtractPkScriptAddrs(
			txOut.PkScript, c.chainConn.cfg.ChainParams,
		)

		if err != nil {
			// Non-standard outputs can be safely skipped.
			log.Warnf("Received non-standard output script=%x",
				txOut.PkScript)

			continue
		}

		for _, addr := range addrs {
			if _, ok := c.watchedAddresses[addr.String()]; ok {
				isRelevant = true
				op := wire.OutPoint{
					Hash:  *txDetails.Hash(),
					Index: uint32(i),
				}
				c.watchedOutPoints[op] = struct{}{}
			}
		}
	}

	// If the transaction didn't pay to any of our watched addresses, we'll
	// check if we're currently watching for the hash of this transaction.
	if !isRelevant {
		if _, ok := c.watchedTxs[*txDetails.Hash()]; ok {
			isRelevant = true
		}
	}

	// If the transaction is not relevant to us, we can simply exit.
	if !isRelevant {
		return false, rec, nil
	}

	log.Tracef("Found relevant tx %v", NewLogClosure(func() string {
		return spew.Sdump(txDetails)
	}))

	// Otherwise, the transaction matched our filters, so we should dispatch
	// a notification for it. If it's still unconfirmed, we'll include it in
	// our mempool so that it can also be notified as part of
	// FilteredBlockConnected once it confirms.
	if blockDetails == nil {
		c.mempool[*txDetails.Hash()] = struct{}{}
	}

	if notify {
		c.onRelevantTx(rec, blockDetails)
	}
	return true, rec, nil
}

// LookupInputMempoolSpend returns the transaction hash and true if the given
// input is found being spent in mempool, otherwise it returns nil and false.
func (c *BitcoindClient) LookupInputMempoolSpend(op wire.OutPoint) (
	chainhash.Hash, bool) {

	return c.chainConn.events.LookupInputSpend(op)
}

// resetWatchedFilters empties the maps used to track outpoints, addresses, and
// txns.
func (c *BitcoindClient) resetWatchedFilters() {
	c.watchMtx.Lock()
	defer c.watchMtx.Unlock()

	c.watchedOutPoints = make(map[wire.OutPoint]struct{})
	c.watchedAddresses = make(map[string]struct{})
	c.watchedTxs = make(map[chainhash.Hash]struct{})
}

// updateWatchedFilters is used to update the internal maps that track the
// watched addresses, outpoints, or txns.
func (c *BitcoindClient) updateWatchedFilters(update any) {
	c.watchMtx.Lock()
	defer c.watchMtx.Unlock()

	switch update := update.(type) {
	// We're adding the addresses to our filter.
	case []address.Address:
		for _, addr := range update {
			c.watchedAddresses[addr.String()] = struct{}{}
		}

	// We're adding the outpoints to our filter.
	case []wire.OutPoint:
		for _, op := range update {
			c.watchedOutPoints[op] = struct{}{}
		}

	case []*wire.OutPoint:
		for _, op := range update {
			c.watchedOutPoints[*op] = struct{}{}
		}

	// We're adding the outpoints that map to the scripts
	// that we should scan for to our filter.
	case map[wire.OutPoint]address.Address:
		for op := range update {
			c.watchedOutPoints[op] = struct{}{}
		}

	// We're adding the transactions to our filter.
	case []chainhash.Hash:
		for _, txid := range update {
			c.watchedTxs[txid] = struct{}{}
		}

	case []*chainhash.Hash:
		for _, txid := range update {
			c.watchedTxs[*txid] = struct{}{}
		}
	}
}

// GetBlockHashes returns a slice of block hashes for the given height range.
func (c *BitcoindClient) GetBlockHashes(startHeight,
	endHeight int64) ([]chainhash.Hash, error) {

	return c.batchClients.getBlockHashes(startHeight, endHeight)
}

// decodeBitcoindCFilter decodes a raw getblockfilter JSON response into a GCS
// filter.
func decodeBitcoindCFilter(resp json.RawMessage) (*gcs.Filter, error) {
	var res struct {
		Filter string `json:"filter"`
		Header string `json:"header"`
	}

	err := json.Unmarshal(resp, &res)
	if err != nil {
		return nil, fmt.Errorf("unmarshal cfilter: %w", err)
	}

	filterBytes, err := hex.DecodeString(res.Filter)
	if err != nil {
		return nil, fmt.Errorf("decode cfilter: %w", err)
	}

	filter, err := gcs.FromNBytes(
		builder.DefaultP, builder.DefaultM, filterBytes,
	)
	if err != nil {
		return nil, fmt.Errorf("parse cfilter: %w", err)
	}

	return filter, nil
}

// GetCFilters returns a slice of filters for the given block hashes.
func (c *BitcoindClient) GetCFilters(hashes []chainhash.Hash,
	filterType wire.FilterType) ([]*gcs.Filter, error) {

	if filterType != wire.GCSFilterRegular {
		return nil, ErrOnlyBasicFilters
	}

	var filters []*gcs.Filter

	// Run the batch on an isolated client to avoid shared batchList races.
	err := c.batchClients.withClient(func(client *rpcclient.Client) error {
		filters = make([]*gcs.Filter, 0, len(hashes))
		futures := make([]rpcclient.FutureRawResult, 0, len(hashes))

		for _, hash := range hashes {
			params := []json.RawMessage{
				json.RawMessage(
					fmt.Sprintf("%q", hash.String()),
				),
				json.RawMessage(fmt.Sprintf("%q", "basic")),
			}
			futures = append(futures, client.RawRequestAsync(
				"getblockfilter", params,
			))
		}

		err := client.Send()
		if err != nil {
			return fmt.Errorf("batch send: %w", err)
		}

		for _, f := range futures {
			// Guard Receive against empty futures after shutdown.
			err = c.batchClients.checkFutureReady(f)
			if err != nil {
				return fmt.Errorf("receive cfilter: %w", err)
			}

			resp, err := f.Receive()
			if err != nil {
				return fmt.Errorf("receive cfilter: %w", err)
			}

			filter, err := decodeBitcoindCFilter(resp)
			if err != nil {
				return err
			}

			filters = append(filters, filter)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return filters, nil
}

// GetBlocks returns full blocks in hash order and bounds each Core RPC batch
// so it can consume the reply before requesting the next chunk.
func (c *BitcoindClient) GetBlocks(hashes []chainhash.Hash) (
	[]*wire.MsgBlock, error) {

	// Use the pool's ordinary path for a single batch, including empty
	// inputs, which retain the pool's existing error behavior.
	if len(hashes) <= maxGetBlocksRPCBatchSize {
		return c.getBlockBatch(hashes)
	}

	// Wait for each isolated batch before queuing the next and discard the
	// accumulated blocks if any chunk fails.
	blocks := make([]*wire.MsgBlock, 0, len(hashes))
	for chunk := range slices.Chunk(hashes, maxGetBlocksRPCBatchSize) {
		batch, err := c.getBlockBatch(chunk)
		if err != nil {
			return nil, err
		}

		blocks = append(blocks, batch...)
	}

	return blocks, nil
}

// getBlockBatch fetches one batch of full blocks in hash order. The batched
// getblock call cannot serve blocks a pruned backend has discarded, so when
// it reports one, the batch is fetched again block by block through
// BitcoindConn.GetBlock, which requests pruned blocks from the backend's peers.
func (c *BitcoindClient) getBlockBatch(hashes []chainhash.Hash) (
	[]*wire.MsgBlock, error) {

	blocks, err := c.batchClients.getBlocks(hashes)
	if err == nil || !isBlockPrunedErr(err) {
		return blocks, err
	}

	blocks = make([]*wire.MsgBlock, 0, len(hashes))
	for i := range hashes {
		block, err := c.chainConn.GetBlock(&hashes[i])
		if err != nil {
			return nil, fmt.Errorf("get block %v: %w", hashes[i],
				err)
		}

		blocks = append(blocks, block)
	}

	return blocks, nil
}

// GetBlockHeaders returns a slice of block headers for the given block hashes.
func (c *BitcoindClient) GetBlockHeaders(hashes []chainhash.Hash) (
	[]*wire.BlockHeader, error) {

	return c.batchClients.getBlockHeaders(hashes)
}
