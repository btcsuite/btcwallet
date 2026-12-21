package chain

import (
	"context"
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
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/lightninglabs/neutrino"
	"github.com/lightninglabs/neutrino/headerfs"
	"github.com/lightninglabs/neutrino/pushtx"
)

// ErrUnimplemented is returned when a certain method is not implemented for a
// given interface.
var ErrUnimplemented = errors.New("unimplemented")

// NeutrinoClient is an implementation of the btcwallet chain.Interface interface.
type NeutrinoClient struct {
	CS NeutrinoChainService

	chainParams *chaincfg.Params

	// We currently support only one rescan/notification goroutine per client.
	// Therefore there can only be one instance of the rescan object and
	// the rescanMtx synchronizes its access.  Calls to the NotifyReceived
	// and Rescan methods of the client must hold the rescan mutex lock for
	// the length of their execution to ensure that all operations that
	// affect the rescan object are atomic.
	rescan    rescanner
	newRescan newRescanFunc
	rescanMtx sync.Mutex

	enqueueNotification chan any
	dequeueNotification chan any
	eventStream         *chainEventStream

	// legacyNotificationsActive tracks whether this Start() run activated
	// unbounded legacy buffering via Notifications() or Rescan().
	legacyNotificationsActive *atomic.Bool

	startTime               time.Time
	lastProgressSent        bool
	lastFilteredBlockHeader *wire.BlockHeader
	currentBlock            chan blockStampSnapshot

	quit       chan struct{}
	rescanQuit chan struct{}
	rescanErr  <-chan error
	wg         sync.WaitGroup
	started    bool
	scanning   bool
	finished   bool
	isRescan   bool

	// stoppingRescan tracks an active rescan joined on restart.
	stoppingRescan rescanner

	// stoppedRescans holds canceled rescans until WaitForShutdown joins them.
	stoppedRescans []rescanner

	// The clientMtx synchronizes access to the state variables of the client.
	//
	// TODO(mstreet3): Currently the clientMtx synchronizes access to the
	// rescanQuit and rescanErr channels, which cancel the current rescan
	// goroutine when closed and is updated each time a new rescan goroutine
	// is created, respectively.  All state related to the rescan goroutine
	// should ideally be synchronized by the same lock or via some other
	// shared mechanism.
	clientMtx sync.Mutex
}

// A compile-time check to ensure that RPCClient satisfies the chain.Interface
// interface.
var _ Interface = (*NeutrinoClient)(nil)

// NewNeutrinoClient creates a new NeutrinoClient struct with a backing
// ChainService.
func NewNeutrinoClient(chainParams *chaincfg.Params,
	chainService *neutrino.ChainService) *NeutrinoClient {

	chainSource := &neutrino.RescanChainSource{
		ChainService: chainService,
	}

	// Adapt the neutrino.NewRescan constructor to satisfy the
	// newRescanFunc type by closing over the chainSource and
	// passing in the rescan options.
	newRescan := func(ropts ...neutrino.RescanOption) rescanner {
		return neutrino.NewRescan(chainSource, ropts...)
	}

	return &NeutrinoClient{
		CS:          chainService,
		chainParams: chainParams,
		newRescan:   newRescan,
	}
}

// BackEnd returns the name of the driver.
func (s *NeutrinoClient) BackEnd() string {
	return "neutrino"
}

// Start replicates the RPC client's Start method.
func (s *NeutrinoClient) Start(ctx context.Context) error {
	err := s.CS.Start(ctx)
	if err != nil {
		return fmt.Errorf("error starting chain service: %w", err)
	}

	s.clientMtx.Lock()
	defer s.clientMtx.Unlock()
	if !s.started {
		// Reset the client state.
		s.enqueueNotification = make(chan interface{})
		s.dequeueNotification = make(chan interface{})
		s.currentBlock = make(chan blockStampSnapshot)
		s.quit = make(chan struct{})
		s.started = true

		// Each client run owns a fresh enrollment and cancellation scope.
		s.eventStream = newChainEventStream(s.chainParams, s)

		// Start each run bounded until Notifications() or Rescan().
		s.legacyNotificationsActive = &atomic.Bool{}

		// Go launch the notification handler.
		s.wg.Add(1)
		go s.notificationHandler()
	}
	return nil
}

// cancelActiveRescanLocked cancels any active rescan. Caller must hold
// clientMtx. s.rescanQuit stays closed and non-nil until replaced so block
// callbacks selecting on it without clientMtx unblock race-free.
func (s *NeutrinoClient) cancelActiveRescanLocked() rescanner {
	if !s.scanning {
		return nil
	}

	rescan := s.rescan
	close(s.rescanQuit)
	s.scanning = false
	s.rescan = nil
	s.rescanErr = nil

	return rescan
}

// lockIfActive acquires clientMtx and returns true when runQuit still matches
// the active started run (or stayed nil for pre-Start callers). Otherwise it
// releases clientMtx before returning false so callers abort without leaking.
func (s *NeutrinoClient) lockIfActive(runQuit chan struct{}) bool {
	s.clientMtx.Lock()

	active := s.quit == runQuit && (runQuit == nil || s.started)
	if !active {
		s.clientMtx.Unlock()
	}

	return active
}

// Stop shuts down the handler and cancels any active or restarting rescan.
func (s *NeutrinoClient) Stop() {
	s.clientMtx.Lock()
	defer s.clientMtx.Unlock()
	if !s.started {
		return
	}
	close(s.quit)
	s.started = false
	if rescan := s.cancelActiveRescanLocked(); rescan != nil {
		s.stoppedRescans = append(s.stoppedRescans, rescan)
	}

	if s.stoppingRescan != nil {
		s.stoppedRescans = append(s.stoppedRescans, s.stoppingRescan)
	}
}

// WaitForShutdown waits until the handler and canceled rescans exit.
func (s *NeutrinoClient) WaitForShutdown() {
	s.wg.Wait()

	// Snapshot pending rescans before clearing so concurrent callers also
	// wait until every canceled rescan finishes exiting.
	s.clientMtx.Lock()
	rescans := slices.Clone(s.stoppedRescans)
	s.clientMtx.Unlock()

	for _, rescan := range rescans {
		rescan.WaitForShutdown()
	}

	if len(rescans) == 0 {
		return
	}

	// Prune only this joined batch so later Stop additions remain tracked.
	contains := func(r rescanner) bool { return slices.Contains(rescans, r) }

	s.clientMtx.Lock()
	s.stoppedRescans = slices.DeleteFunc(s.stoppedRescans, contains)
	s.clientMtx.Unlock()
}

// GetBlock replicates the RPC client's GetBlock command.
func (s *NeutrinoClient) GetBlock(hash *chainhash.Hash) (*wire.MsgBlock, error) {
	// TODO(roasbeef): add a block cache?
	//  * which evication strategy? depends on use case
	//  Should the block cache be INSIDE neutrino instead of in btcwallet?
	block, err := s.CS.GetBlock(*hash)
	if err != nil {
		return nil, err
	}
	return block.MsgBlock(), nil
}

// GetBlockHeight gets the height of a block by its hash. It serves as a
// replacement for the use of GetBlockVerboseTxAsync for the wallet package
// since we can't actually return a FutureGetBlockVerboseResult because the
// underlying type is private to rpcclient.
func (s *NeutrinoClient) GetBlockHeight(hash *chainhash.Hash) (int32, error) {
	return s.CS.GetBlockHeight(hash)
}

// GetBestBlock replicates the RPC client's GetBestBlock command.
func (s *NeutrinoClient) GetBestBlock() (*chainhash.Hash, int32, error) {
	chainTip, err := s.CS.BestBlock()
	if err != nil {
		return nil, 0, err
	}

	return &chainTip.Hash, chainTip.Height, nil
}

// GetBestBlockStamp returns Neutrino's best block stamp from one call.
func (s *NeutrinoClient) GetBestBlockStamp(
	ctx context.Context) (*waddrmgr.BlockStamp, error) {

	// Abort before entering the chain service since BestBlock ignores ctx.
	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	chainTip, err := s.CS.BestBlock()
	if err != nil {
		return nil, fmt.Errorf("get neutrino best block: %w", err)
	}

	// BestBlock includes the header time atomically, needing no header read.
	return &waddrmgr.BlockStamp{
		Height: chainTip.Height, Hash: chainTip.Hash,
		Timestamp: chainTip.Timestamp,
	}, nil
}

// BlockStamp returns the latest block notified by the client, or an error
// if the client has been shut down.
func (s *NeutrinoClient) BlockStamp() (*waddrmgr.BlockStamp, error) {
	select {
	case snap := <-s.currentBlock:
		return snap.current(), nil
	case <-s.quit:
		return nil, errors.New("disconnected")
	}
}

// GetBlockHash returns the block hash for the given height, or an error if the
// client has been shut down or the hash at the block height doesn't exist or
// is unknown.
func (s *NeutrinoClient) GetBlockHash(height int64) (*chainhash.Hash, error) {
	return s.CS.GetBlockHash(height)
}

// GetBlockHeader returns the block header for the given block hash, or an error
// if the client has been shut down or the hash doesn't exist or is unknown.
func (s *NeutrinoClient) GetBlockHeader(
	blockHash *chainhash.Hash) (*wire.BlockHeader, error) {
	return s.CS.GetBlockHeader(blockHash)
}

// IsCurrent returns whether the chain backend considers its view of the network
// as "current".
func (s *NeutrinoClient) IsCurrent() bool {
	return s.CS.IsCurrent()
}

// GetCFilter returns a compact filter for the given block hash and filter
// type.
//
// NOTE: This is part of the chain.Interface interface.
func (s *NeutrinoClient) GetCFilter(blockHash *chainhash.Hash,
	filterType wire.FilterType) (*gcs.Filter, error) {

	filter, err := s.CS.GetCFilter(*blockHash, filterType)
	if err != nil {
		return nil, fmt.Errorf("failed to get filter from "+
			"neutrino: %w", err)
	}

	return filter, nil
}

// SendRawTransaction replicates the RPC client's SendRawTransaction command.
func (s *NeutrinoClient) SendRawTransaction(tx *wire.MsgTx, allowHighFees bool) (
	*chainhash.Hash, error) {
	err := s.CS.SendTransaction(tx)
	if err != nil {
		return nil, s.MapRPCErr(err)
	}
	hash := tx.TxHash()
	return &hash, nil
}

// TestMempoolAcceptCmd returns result of mempool acceptance tests indicating
// if raw transaction(s) would be accepted by mempool.
//
// NOTE: This is part of the chain.Interface interface.
func (s *NeutrinoClient) TestMempoolAccept(txns []*wire.MsgTx,
	maxFeeRate float64) ([]*btcjson.TestMempoolAcceptResult, error) {

	return nil, ErrUnimplemented
}

// SubmitPackage is unimplemented for the neutrino backend, mirroring
// TestMempoolAccept: a light client has no mempool and cannot run the
// submitpackage RPC, so it can neither validate nor atomically accept a
// package, nor report whether one was accepted.
//
// A zero-fee parent paired with a fee-paying CPFP child can still reach the
// network over neutrino by broadcasting each transaction individually (parents
// first) via SendRawTransaction and relying on a peer's P2P 1p1c package
// relay. That is a best-effort propagation step with no acceptance signal,
// distinct from submitpackage's submit-for-acceptance contract, so it is left
// to the caller rather than conflated with this method.
//
// NOTE: This is part of the chain.Interface interface.
func (s *NeutrinoClient) SubmitPackage(_ []*wire.MsgTx,
	_ *float64) (*btcjson.SubmitPackageResult, error) {

	return nil, ErrUnimplemented
}

// FilterBlocks scans the blocks contained in the FilterBlocksRequest for any
// addresses of interest. For each requested block, the corresponding compact
// filter will first be checked for matches, skipping those that do not report
// anything. If the filter returns a positive match, the full block will be
// fetched and filtered. This method returns a FilterBlocksResponse for the first
// block containing a matching address. If no matches are found in the range of
// blocks requested, the returned response will be nil.
func (s *NeutrinoClient) FilterBlocks(
	req *FilterBlocksRequest) (*FilterBlocksResponse, error) {

	blockFilterer := NewBlockFilterer(s.chainParams, req)

	// Construct the watchlist using the addresses and outpoints contained
	// in the filter blocks request.
	watchList, err := buildFilterBlocksWatchList(req)
	if err != nil {
		return nil, err
	}

	// Iterate over the requested blocks, fetching the compact filter for
	// each one, and matching it against the watchlist generated above. If
	// the filter returns a positive match, the full block is then requested
	// and scanned for addresses using the block filterer.
	for i, blk := range req.Blocks {
		// TODO(wilmer): Investigate why polling it still necessary
		// here. While testing, I ran into a few instances where the
		// filter was not retrieved, leading to a panic. This should not
		// happen in most cases thanks to the query logic revamp within
		// Neutrino, but it seems there's still an uncovered edge case.
		filter, err := s.pollCFilter(&blk.Hash)
		if err != nil {
			return nil, err
		}

		// Skip any empty filters.
		if filter == nil || filter.N() == 0 {
			continue
		}

		key := builder.DeriveKey(&blk.Hash)
		matched, err := filter.MatchAny(key, watchList)
		if err != nil {
			return nil, err
		} else if !matched {
			continue
		}

		log.Infof("Fetching block height=%d hash=%v",
			blk.Height, blk.Hash)

		// TODO(conner): can optimize bandwidth by only fetching
		// stripped blocks
		rawBlock, err := s.GetBlock(&blk.Hash)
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
			BlockMeta:          blk,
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

// buildFilterBlocksWatchList constructs a watchlist used for matching against a
// cfilter from a FilterBlocksRequest. The watchlist will be populated with all
// external addresses, internal addresses, and outpoints contained in the
// request.
func buildFilterBlocksWatchList(req *FilterBlocksRequest) ([][]byte, error) {
	// Construct a watch list containing the script addresses of all
	// internal and external addresses that were requested, in addition to
	// the set of outpoints currently being watched.
	watchListSize := len(req.ExternalAddrs) +
		len(req.InternalAddrs) +
		len(req.WatchedOutPoints)

	watchList := make([][]byte, 0, watchListSize)

	for _, addr := range req.ExternalAddrs {
		p2shAddr, err := txscript.PayToAddrScript(addr)
		if err != nil {
			return nil, err
		}

		watchList = append(watchList, p2shAddr)
	}

	for _, addr := range req.InternalAddrs {
		p2shAddr, err := txscript.PayToAddrScript(addr)
		if err != nil {
			return nil, err
		}

		watchList = append(watchList, p2shAddr)
	}

	for _, addr := range req.WatchedOutPoints {
		addr, err := txscript.PayToAddrScript(addr)
		if err != nil {
			return nil, err
		}

		watchList = append(watchList, addr)
	}

	return watchList, nil
}

// pollCFilter attempts to fetch a CFilter from the neutrino client. This is
// used to get around the fact that the filter headers may lag behind the
// highest known block header.
func (s *NeutrinoClient) pollCFilter(hash *chainhash.Hash) (*gcs.Filter, error) {
	var (
		filter *gcs.Filter
		err    error
		count  int
	)

	const maxFilterRetries = 50
	for count < maxFilterRetries {
		if count > 0 {
			time.Sleep(100 * time.Millisecond)
		}

		filter, err = s.CS.GetCFilter(
			*hash, wire.GCSFilterRegular, neutrino.OptimisticBatch(),
		)
		if err != nil {
			count++
			continue
		}

		return filter, nil
	}

	return nil, err
}

// joinPreviousRescan cancels any active rescan and waits for it with clientMtx
// unlocked, tracking stoppingRescan so concurrent Stop can join it. Caller
// must hold clientMtx on entry and exit; returns true iff runQuit is active.
func (s *NeutrinoClient) joinPreviousRescan(runQuit chan struct{}) bool {
	oldRescan := s.cancelActiveRescanLocked()
	if oldRescan != nil {
		s.stoppingRescan = oldRescan
		s.clientMtx.Unlock()
		oldRescan.WaitForShutdown()
		s.clientMtx.Lock()
		s.stoppingRescan = nil
	}

	return s.quit == runQuit && s.started
}

// Rescan replicates the RPC client's Rescan command. Calling Rescan activates
// unbounded legacy Notifications() buffering for this run; drain
// Notifications() per its contract.
//
//nolint:cyclop
func (s *NeutrinoClient) Rescan(startHash *chainhash.Hash,
	addrs []address.Address,
	outPoints map[wire.OutPoint]address.Address) error {

	// Obtain and hold the rescan mutex lock for the duration of the call.
	s.rescanMtx.Lock()
	defer s.rescanMtx.Unlock()

	s.clientMtx.Lock()
	if !s.started {
		s.clientMtx.Unlock()
		return fmt.Errorf("can't do a rescan when the chain client " +
			"is not started")
	}

	runQuit := s.quit
	runEnqueue := s.enqueueNotification

	// Enable unbounded legacy buffering before rescan emits notifications.
	s.legacyNotificationsActive.Store(true)

	// Stop or a concurrent restart superseded runQuit across the join, so
	// exit silently instead of launching against a newer generation.
	if !s.joinPreviousRescan(runQuit) {
		s.clientMtx.Unlock()
		return nil
	}

	s.finished = false
	s.lastProgressSent = false
	s.lastFilteredBlockHeader = nil
	s.isRescan = true
	s.clientMtx.Unlock()

	bestBlock, err := s.CS.BestBlock()
	if err != nil {
		return fmt.Errorf("can't get chain service's best block: %w", err)
	}
	header, err := s.CS.GetBlockHeader(&bestBlock.Hash)
	if err != nil {
		return fmt.Errorf("can't get block header for hash %v: %w",
			bestBlock.Hash, err)
	}

	// If the wallet is already fully caught up, or the rescan has started
	// with state that indicates a "fresh" wallet, we'll send a
	// notification indicating the rescan has "finished".
	if header.BlockHash() == *startHash {
		if !s.lockIfActive(runQuit) {
			return nil
		}

		s.finished = true
		s.clientMtx.Unlock()

		// Wait only on runEnqueue and runQuit, omitting rescanQuit so a
		// canceled prior scan's closed channel cannot abort finish.
		select {
		case runEnqueue <- &RescanFinished{
			Hash:   startHash,
			Height: bestBlock.Height,
			Time:   header.Timestamp,
		}:
		case <-runQuit:
			return nil
		}
	}

	inputsToWatch := make([]neutrino.InputWithScript, 0, len(outPoints))
	for op, addr := range outPoints {
		addrScript, err := txscript.PayToAddrScript(addr)
		if err != nil {
			return err
		}

		inputsToWatch = append(inputsToWatch, neutrino.InputWithScript{
			OutPoint: op,
			PkScript: addrScript,
		})
	}

	if !s.lockIfActive(runQuit) {
		return nil
	}

	// Allocate s.rescanQuit and mark scanning active only after checks pass.
	s.rescanQuit = make(chan struct{})
	s.scanning = true
	newRescan := s.newRescan(
		neutrino.NotificationHandlers(rpcclient.NotificationHandlers{
			OnBlockConnected:         s.onBlockConnected,
			OnFilteredBlockConnected: s.onFilteredBlockConnected,
			OnBlockDisconnected:      s.onBlockDisconnected,
		}),
		neutrino.StartBlock(&headerfs.BlockStamp{Hash: *startHash}),
		neutrino.StartTime(s.startTime),
		neutrino.QuitChan(s.rescanQuit),
		neutrino.WatchAddrs(addrs...),
		neutrino.WatchInputs(inputsToWatch...),
	)
	s.rescan = newRescan
	s.rescanErr = s.rescan.Start()
	s.clientMtx.Unlock()

	return nil
}

// NotifyBlocks replicates the RPC client's NotifyBlocks command.
func (s *NeutrinoClient) NotifyBlocks() error {
	s.clientMtx.Lock()
	// If we're scanning, we're already notifying on blocks. Otherwise,
	// start a rescan without watching any addresses.
	if !s.scanning {
		s.clientMtx.Unlock()
		return s.NotifyReceived([]address.Address{})
	}
	s.clientMtx.Unlock()
	return nil
}

// NotifyReceived replicates the RPC client's NotifyReceived command.
func (s *NeutrinoClient) NotifyReceived(addrs []address.Address) error {
	return s.notifyRescan(addrs, nil)
}

// notifyRescan adds addresses and spend-watched inputs to the notification
// rescan, starting one from the current tip if none is active. Neutrino
// reports a transaction only if it pays a watched address or spends a
// watched input, so an output the wallet held before this rescan started is
// seen being spent only after it is added here.
func (s *NeutrinoClient) notifyRescan(addrs []address.Address,
	inputs []neutrino.InputWithScript) error {

	// Obtain and hold the rescan mutex lock for the duration of the call.
	s.rescanMtx.Lock()
	defer s.rescanMtx.Unlock()

	s.clientMtx.Lock()

	// Snapshot s.rescan under clientMtx so Stop cannot nil it before Update.
	if s.scanning {
		rescan := s.rescan
		s.clientMtx.Unlock()

		return rescan.Update(
			neutrino.AddAddrs(addrs...), neutrino.AddInputs(inputs...),
		)
	}

	runQuit := s.quit

	// Release clientMtx around the chain-service lookup while rescanMtx
	// serializes rescan startup (matching Rescan). Pinning the tip here
	// prevents ordinary forward blocks past bestBlock from being skipped
	// before the async rescan goroutine initializes, though rescan startup
	// and Subscribe(0) remain asynchronous.
	s.clientMtx.Unlock()

	bestBlock, err := s.CS.BestBlock()
	if err != nil {
		return fmt.Errorf("can't get chain service's best block: %w",
			err)
	}

	if !s.lockIfActive(runQuit) {
		return nil
	}

	s.rescanQuit = make(chan struct{})
	s.scanning = true

	// Don't need RescanFinished or RescanProgress notifications.
	s.finished = true
	s.lastProgressSent = true
	s.lastFilteredBlockHeader = nil

	// Rescan with just the specified addresses.
	newRescan := s.newRescan(
		neutrino.NotificationHandlers(rpcclient.NotificationHandlers{
			OnBlockConnected:         s.onBlockConnected,
			OnFilteredBlockConnected: s.onFilteredBlockConnected,
			OnBlockDisconnected:      s.onBlockDisconnected,
		}),
		neutrino.StartBlock(bestBlock),
		neutrino.StartTime(s.startTime),
		neutrino.QuitChan(s.rescanQuit),
		neutrino.WatchAddrs(addrs...),
		neutrino.WatchInputs(inputs...),
	)
	s.rescan = newRescan
	s.rescanErr = s.rescan.Start()
	s.clientMtx.Unlock()
	return nil
}

// NotifySpent is a no-op because SPV does not supply mempool spend events and
// Neutrino cannot watch an outpoint without its output script. Confirmed
// spends are watched through watchOutputSpends, which carries the scripts.
func (s *NeutrinoClient) NotifySpent(_ []*wire.OutPoint) error {
	return nil
}

// A compile-time check that the Neutrino client receives output scripts.
var _ outputSpendWatcher = (*NeutrinoClient)(nil)

// watchOutputSpends adds outputs to the notification rescan's input watch
// list so it reports their confirmed spends, after honoring pre-call
// cancellation. Each output needs its script, which Neutrino matches against
// block filters before it fetches a block.
func (s *NeutrinoClient) watchOutputSpends(ctx context.Context,
	outputs []WatchedOutput) error {

	err := ctx.Err()
	if err != nil {
		return err
	}

	if len(outputs) == 0 {
		return nil
	}

	inputs := make([]neutrino.InputWithScript, 0, len(outputs))
	for i, output := range outputs {
		if len(output.PkScript) == 0 {
			return fmt.Errorf("%w: output %d (%v) has no script",
				ErrInvalidParam, i, output.OutPoint)
		}

		inputs = append(inputs, neutrino.InputWithScript{
			OutPoint: output.OutPoint,
			PkScript: output.PkScript,
		})
	}

	return s.notifyRescan(nil, inputs)
}

// WatchAddrsFromTip temporarily routes address registration through the
// existing Neutrino notification rescan after honoring pre-call cancellation.
func (s *NeutrinoClient) WatchAddrsFromTip(ctx context.Context,
	addrs []address.Address) error {

	err := ctx.Err()
	if err != nil {
		return err
	}

	// TODO(yy): NotifyReceived can start a birthday-based scan or widen an
	// active historical rescan. Replace this compatibility shim after the
	// Neutrino live-watch lifecycle has a dedicated design.
	return s.NotifyReceived(addrs)
}

// Notifications replicates the RPC client's Notifications method and activates
// unbounded legacy buffering for the current run. Call Notifications after
// each successful Start and before enabling notification producers; it returns
// nil before Start and resets on restart.
func (s *NeutrinoClient) Notifications() <-chan interface{} {
	// Snapshot the current run's channel and activation flag under lock.
	s.clientMtx.Lock()
	ch := s.dequeueNotification
	active := s.legacyNotificationsActive
	s.clientMtx.Unlock()

	if active != nil {
		active.Store(true)
	}

	return ch
}

// SubscribeChainEvents enrolls a reader on the started NeutrinoClient.
func (s *NeutrinoClient) SubscribeChainEvents(
	ctx context.Context) EventSubscription {

	// Release the restart lock before enrolling with this generation.
	s.clientMtx.Lock()
	stream := s.eventStream
	s.clientMtx.Unlock()

	return stream.subscribe(ctx)
}

// SetStartTime sets the birthday used when the native rescan starts. Once a
// scan is active, later hints leave its birthday unchanged; they do not restart
// it. The client currently supports only one rescan at a time.
// TODO: When factoring out to multiple rescans per Neutrino client, add a
// birthday per client.
func (s *NeutrinoClient) SetStartTime(startTime time.Time) {
	s.clientMtx.Lock()
	defer s.clientMtx.Unlock()

	// Activation holds this same mutex before callbacks can read startTime;
	// keep startTime immutable while any rescan is active or unjoined.
	if s.scanning || s.stoppingRescan != nil || len(s.stoppedRescans) > 0 {
		return
	}

	s.startTime = startTime
}

// GetBlockHashes returns a slice of block hashes for the given height range.
func (s *NeutrinoClient) GetBlockHashes(startHeight, endHeight int64) (
	[]chainhash.Hash, error) {

	if startHeight > endHeight {
		return nil, fmt.Errorf("%w: start height %d, end height %d",
			ErrInvalidParam, startHeight, endHeight)
	}

	count := endHeight - startHeight + 1

	hashes := make([]chainhash.Hash, 0, count)

	for h := startHeight; h <= endHeight; h++ {
		hash, err := s.CS.GetBlockHash(h)
		if err != nil {
			return nil, fmt.Errorf("get block hash: %w", err)
		}

		hashes = append(hashes, *hash)
	}

	return hashes, nil
}

// GetCFilters returns a slice of filters for the given block hashes.
func (s *NeutrinoClient) GetCFilters(hashes []chainhash.Hash,
	filterType wire.FilterType) ([]*gcs.Filter, error) {

	filters := make([]*gcs.Filter, 0, len(hashes))

	for _, hash := range hashes {
		filter, err := s.CS.GetCFilter(hash, filterType)
		if err != nil {
			return nil, fmt.Errorf("get cfilter: %w", err)
		}

		filters = append(filters, filter)
	}

	return filters, nil
}

// GetBlocks returns a slice of full blocks for the given block hashes.
func (s *NeutrinoClient) GetBlocks(hashes []chainhash.Hash) (
	[]*wire.MsgBlock, error) {

	blocks := make([]*wire.MsgBlock, 0, len(hashes))

	for _, hash := range hashes {
		block, err := s.CS.GetBlock(hash)
		if err != nil {
			return nil, fmt.Errorf("get block: %w", err)
		}

		blocks = append(blocks, block.MsgBlock())
	}

	return blocks, nil
}

// GetBlockHeaders returns a slice of block headers for the given block hashes.
func (s *NeutrinoClient) GetBlockHeaders(hashes []chainhash.Hash) (
	[]*wire.BlockHeader, error) {

	headers := make([]*wire.BlockHeader, 0, len(hashes))

	for _, hash := range hashes {
		header, err := s.CS.GetBlockHeader(&hash)
		if err != nil {
			return nil, fmt.Errorf("get block header: %w", err)
		}

		headers = append(headers, header)
	}

	return headers, nil
}

// onFilteredBlockConnected sends appropriate notifications to the notification
// channel.
func (s *NeutrinoClient) onFilteredBlockConnected(height int32,
	header *wire.BlockHeader, relevantTxs []*btcutil.Tx) {
	// Preserve header.PrevBlock so subscribers can verify live parent
	// continuity without issuing a GetBlockHeader lookup that can fail on
	// discarded orphan headers.
	ntfn := FilteredBlockConnected{
		Block: &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Hash:   header.BlockHash(),
				Height: height,
			},
			Time: header.Timestamp,
		},
		PrevBlock: header.PrevBlock,
	}
	for _, tx := range relevantTxs {
		rec, err := wtxmgr.NewTxRecordFromMsgTx(tx.MsgTx(),
			header.Timestamp)
		if err != nil {
			log.Errorf("Cannot create transaction record for "+
				"relevant tx: %s", err)
			// TODO(aakselrod): Return?
			continue
		}
		ntfn.RelevantTxs = append(ntfn.RelevantTxs, rec)
	}

	select {
	case s.enqueueNotification <- ntfn:
	case <-s.quit:
		return
	case <-s.rescanQuit:
		return
	}

	s.clientMtx.Lock()
	s.lastFilteredBlockHeader = header
	s.clientMtx.Unlock()

	// Handle RescanFinished notification if required.
	s.dispatchRescanFinished()
}

// onBlockDisconnected sends appropriate notifications to the notification
// channel.
func (s *NeutrinoClient) onBlockDisconnected(hash *chainhash.Hash, height int32,
	t time.Time) {
	select {
	case s.enqueueNotification <- BlockDisconnected{
		Block: wtxmgr.Block{
			Hash:   *hash,
			Height: height,
		},
		Time: t,
	}:
	case <-s.quit:
	case <-s.rescanQuit:
	}
}

func (s *NeutrinoClient) onBlockConnected(hash *chainhash.Hash, height int32,
	time time.Time) {
	// TODO: Move this closure out and parameterize it? Is it useful
	// outside here?
	sendRescanProgress := func() {
		select {
		case s.enqueueNotification <- &RescanProgress{
			Hash:   *hash,
			Height: height,
			Time:   time,
		}:
		case <-s.quit:
		case <-s.rescanQuit:
		}
	}
	// Only send BlockConnected notification if we're processing blocks
	// before the birthday. Otherwise, we can just update using
	// RescanProgress notifications.
	if time.Before(s.startTime) {
		// Send a RescanProgress notification every 10K blocks.
		if height%10000 == 0 {
			s.clientMtx.Lock()
			shouldSend := s.isRescan && !s.finished
			s.clientMtx.Unlock()
			if shouldSend {
				sendRescanProgress()
			}
		}
	} else {
		// Send a RescanProgress notification if we're just going over
		// the boundary between pre-birthday and post-birthday blocks,
		// and note that we've sent it.
		s.clientMtx.Lock()
		if !s.lastProgressSent {
			shouldSend := s.isRescan && !s.finished
			if shouldSend {
				s.clientMtx.Unlock()
				sendRescanProgress()
				s.clientMtx.Lock()
				s.lastProgressSent = true
			}
		}
		s.clientMtx.Unlock()
		select {
		case s.enqueueNotification <- BlockConnected{
			Block: wtxmgr.Block{
				Hash:   *hash,
				Height: height,
			},
			Time: time,
		}:
		case <-s.quit:
		case <-s.rescanQuit:
		}
	}

	// Check if we're able to dispatch our final RescanFinished notification
	// after processing this block.
	s.dispatchRescanFinished()
}

// dispatchRescanFinished determines whether we're able to dispatch our final
// RescanFinished notification in order to mark the wallet as synced with the
// chain. If the notification has already been dispatched, then it won't be done
// again.
func (s *NeutrinoClient) dispatchRescanFinished() {
	bs, err := s.CS.BestBlock()
	if err != nil {
		log.Errorf("Can't get chain service's best block: %s", err)
		return
	}

	s.clientMtx.Lock()
	// Only send the RescanFinished notification once.
	if s.lastFilteredBlockHeader == nil || s.finished {
		s.clientMtx.Unlock()
		return
	}

	// Only send the RescanFinished notification once the underlying chain
	// service sees itself as current.
	if bs.Hash != s.lastFilteredBlockHeader.BlockHash() {
		s.clientMtx.Unlock()
		return
	}

	s.finished = s.CS.IsCurrent() && s.lastProgressSent
	if !s.finished {
		s.clientMtx.Unlock()
		return
	}

	header := s.lastFilteredBlockHeader
	s.clientMtx.Unlock()

	select {
	case s.enqueueNotification <- &RescanFinished{
		Hash:   &bs.Hash,
		Height: bs.Height,
		Time:   header.Timestamp,
	}:
	case <-s.quit:
		return
	case <-s.rescanQuit:
		return
	}
}

// notificationHandler queues and dequeues notifications for one Start() run.
// Before Notifications() or Rescan() activates legacy buffering for the run,
// it retains at most legacyPreActivationCap unread legacy entries and drops
// later legacy notifications; once activated, the queue is unbounded and the
// dequeue channel must be read continually to avoid running out of memory.
func (s *NeutrinoClient) notificationHandler() {
	defer s.wg.Done()

	// Capture this run's stream and legacy activation flag under clientMtx
	// so restarts cannot race with the active handler generation.
	s.clientMtx.Lock()
	stream := s.eventStream
	legacyActive := s.legacyNotificationsActive
	s.clientMtx.Unlock()

	defer stream.close()

	hash, height, err := s.GetBestBlock()
	if err != nil {
		log.Errorf("Failed to get best block from chain service: %s",
			err)
		s.Stop()
		return
	}

	bs := &waddrmgr.BlockStamp{Hash: *hash, Height: height}
	intakeBS := bs

	// TODO: Rather than leaving this as an unbounded queue for all types of
	// notifications, try dropping ones where a later enqueued notification
	// can fully invalidate one waiting to be processed.  For example,
	// blockconnected notifications for greater block heights can remove the
	// need to process earlier blockconnected notifications still waiting
	// here.

	// Seed the startup marker directly so scheduling cannot publish a
	// startup event to a live subscriber that enrolled after Start.
	next := any(ClientConnected{})
	notifications := []any{next}
	enqueue := s.enqueueNotification
	dequeue := s.dequeueNotification

out:
	for {
		s.clientMtx.Lock()
		rescanErr := s.rescanErr
		s.clientMtx.Unlock()

		select {
		case n, ok := <-enqueue:
			if !ok {
				// If no notifications are queued for handling,
				// the queue is finished.
				if len(notifications) == 0 {
					break out
				}
				// nil channel so no more reads can occur.
				enqueue = nil
				continue
			}

			// Offer live events at intake so subscribers do not wait
			// for a reader of the shared notification queue.
			if stream.hasSubscribers() {
				stream.publish(n)
			}

			// While no legacy consumer is active, advance intakeBS
			// (after scoped publication) and drop excess legacy
			// entries past legacyPreActivationCap so scoped-only
			// callers observe live tip progress without draining
			// Notifications(). Once activated, BlockStamp serves bs,
			// which advances only on dequeue to preserve the
			// legacy-delivery fence.
			if !legacyActive.Load() {
				if blk, ok := n.(BlockConnected); ok {
					intakeBS = &waddrmgr.BlockStamp{
						Height: blk.Height,
						Hash:   blk.Hash,
					}
				}

				if len(notifications) >= legacyPreActivationCap {
					continue
				}
			}
			if len(notifications) == 0 {
				next = n
				dequeue = s.dequeueNotification
			}
			notifications = append(notifications, n)

		case dequeue <- next:
			if n, ok := next.(BlockConnected); ok {
				bs = &waddrmgr.BlockStamp{
					Height: n.Height,
					Hash:   n.Hash,
				}
			}

			notifications[0] = nil
			notifications = notifications[1:]
			if len(notifications) != 0 {
				next = notifications[0]
			} else {
				// If no more notifications can be enqueued, the
				// queue is finished.
				if enqueue == nil {
					break out
				}
				dequeue = nil
			}

		case err := <-rescanErr:
			if err != nil {
				log.Errorf("Neutrino rescan ended with error: %s", err)
			}

		case s.currentBlock <- blockStampSnapshot{
			dequeued:     bs,
			intake:       intakeBS,
			legacyActive: legacyActive,
		}:

		case <-s.quit:
			break out
		}
	}

	s.Stop()
	close(s.dequeueNotification)
}

// MapRPCErr takes an error returned from calling RPC methods from various
// chain backends and maps it to an defined error here. It uses the
// `BtcdErrMap`, whose keys are btcd error strings and values are errors made
// from bitcoind error strings.
// Input diagnostics take precedence over their nested policy causes.
// A pushtx.BroadcastError is classified by its code first, and its peer
// reason text never maps it to an "already known" error.
//
// NOTE: we assume neutrino shares the same error strings as btcd.
func (s *NeutrinoClient) MapRPCErr(rpcErr error) error {
	var broadcastErr *pushtx.BroadcastError
	if errors.As(rpcErr, &broadcastErr) {
		return mapBroadcastErr(broadcastErr)
	}

	return mapNeutrinoErrStr(rpcErr)
}

// mapBroadcastErr classifies a peer reject collected by neutrino. The code is
// neutrino's verdict over the peers that replied, while the reason is free
// text chosen by a single peer. The reason may refine a rejection, but it must
// never turn it into an "already known" result: the wallet would then report
// the broadcast as a success for a transaction that no peer accepted.
func mapBroadcastErr(broadcastErr *pushtx.BroadcastError) error {
	switch broadcastErr.Code {
	case pushtx.Mempool:
		return ErrTxAlreadyInMempool

	case pushtx.Confirmed:
		return ErrTxAlreadyConfirmed

	case pushtx.Invalid, pushtx.InsufficientFee, pushtx.Unknown:
		// Rejection codes may still refine the failure via peer reason
		// text below, without turning it into an already-known result.
	}

	err := mapNeutrinoErrStr(broadcastErr)
	if errors.Is(err, ErrTxAlreadyInMempool) ||
		errors.Is(err, ErrTxAlreadyKnown) ||
		errors.Is(err, ErrTxAlreadyConfirmed) {

		return fmt.Errorf("%w: %w", ErrUndefined, broadcastErr)
	}

	return err
}

// mapNeutrinoErrStr maps an error to a defined error by matching its text
// against the btcd error tables.
func mapNeutrinoErrStr(rpcErr error) error {
	// Peer rejects carry the same nested btcd causes, so share current
	// classification before this backend's unversioned legacy fallback.
	err := mapBtcdErr(rpcErr)
	if err != nil {
		return err
	}

	// Neutrino doesn't support version check, we will try to match the
	// errors from the older version of `btcd`, which are also used by
	// neutrino.
	for btcdErr, matchedErr := range BtcdErrMapPre2402 {
		// Match it against btcd's error.
		if matchErrStr(rpcErr, btcdErr) {
			return matchedErr
		}
	}

	// If not matched, return the original error wrapped.
	return fmt.Errorf("%w: %v", ErrUndefined, rpcErr)
}
