package wallet

import (
	"context"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

var (
	// errAccountRescanTailInvalid signals an account rescan stopped before
	// applying results after a reorg, discontinuity, or tip shrink.
	errAccountRescanTailInvalid = errors.New("account rescan tail invalid")

	// errAccountRescanWatchRefresh wraps a live-watch refresh failure after
	// a committed batch so finishAccountRescanErr escalates explicitly by
	// cause rather than inferring it from Syncing readiness.
	errAccountRescanWatchRefresh = errors.New(
		"refresh account rescan watches",
	)
)

// accountRescanResult carries one off-loop account rescan batch or terminal
// worker error from the background goroutine to the syncer event loop.
type accountRescanResult struct {
	// params holds the value-only Store batch for syncer-side commit.
	params db.ScanBatchParams

	// endBlock is the endpoint block of the prepared batch.
	endBlock wtxmgr.Block

	// err reports a worker-side load, fetch, or filter failure.
	err error
}

// accountRescan tracks the sole background account rescan goroutine owned by
// syncer.
//
// TODO(yy): Support concurrent or coalesced account rescanners so multiple
// account rescans do not run strictly sequentially through the 1-slot scan
// request mailbox.
type accountRescan struct {
	// req is the accepted account rescan request retained for tail
	// extensions over mid-scan live blocks.
	req *scanReq

	// startHeight is the inclusive lower block height this run scans.
	startHeight int32

	// endHeight is the inclusive upper block height this run scans. It
	// remains immutable after launch so the background worker reads it
	// without synchronization.
	endHeight int32

	// safeHeight is the highest block height still canonically covered by
	// this pass. It is initialized to endHeight and lowered exclusively on
	// the syncer goroutine whenever applyDisconnect rewinds below it.
	safeHeight int32

	// lastCommitted records the height and hash of the last batch
	// committed by syncer for tail-pass anchoring.
	lastCommitted wtxmgr.Block

	// stopping marks a canceled worker whose in-flight RPC is draining
	// asynchronously so the live event loop never blocks on teardown.
	stopping bool

	// cancel stops the worker context on completion, error, or shutdown.
	cancel context.CancelFunc

	// results streams prepared batch payloads or a terminal worker error
	// and closes when the worker exits.
	results chan accountRescanResult

	// done closes on worker exit so teardown joins deterministically.
	done chan struct{}
}

// startAccountRescan launches one background worker scanning
// startHeight..endHeight and streaming value-only batches back to syncer. When
// prevHash is non-nil, the first fetched block must extend *prevHash.
func (s *syncer) startAccountRescan(ctx context.Context, req *scanReq,
	startHeight, endHeight int32, prevHash *chainhash.Hash) {

	scanCtx, cancel := context.WithCancel(ctx)
	scan := &accountRescan{
		req:         req,
		startHeight: startHeight,
		endHeight:   endHeight,
		safeHeight:  endHeight,
		cancel:      cancel,
		results:     make(chan accountRescanResult),
		done:        make(chan struct{}),
	}
	s.activeAccountRescan = scan

	go func() {
		// Defer close(scan.results) after close(scan.done) so LIFO
		// execution closes the result stream before unblocking any
		// joiner waiting on done.
		defer close(scan.done)
		defer close(scan.results)

		err := s.runAccountRescanLoop(scanCtx, scan, prevHash)
		if err != nil {
			sendAccountRescanResult(
				scanCtx, scan, accountRescanResult{err: err},
			)
		}
	}()
}

// stopAccountRescan cancels and joins any active account rescan worker.
func (s *syncer) stopAccountRescan() {
	if s.activeAccountRescan == nil {
		return
	}

	scan := s.activeAccountRescan
	s.activeAccountRescan = nil

	scan.cancel()
	<-scan.done
}

// dropAccountRescan stops any active account rescan when the sync loop exits.
// A targeted rescan has no caller waiting on its result, so a rescan dropped
// here, for example when the controller restarts the loop after a block
// stream overflow, is logged so the operator knows to request it again.
func (s *syncer) dropAccountRescan() {
	if s.activeAccountRescan != nil &&
		!s.activeAccountRescan.stopping {

		log.Warnf("Dropping account rescan from height %d to %d: sync "+
			"loop exiting, request it again once synced",
			s.activeAccountRescan.startHeight,
			s.activeAccountRescan.endHeight)
	}

	s.stopAccountRescan()
}

// cancelAccountRescan applies account-rescan error policy for a pre-commit
// validation failure while a next-batch RPC may be in flight: shutdown errors
// delegate to finishAccountRescanErr to join and escalate, while invalid-tail
// and ordinary pre-commit read errors cancel the worker asynchronously so live
// events keep draining until scan.results closes.
func (s *syncer) cancelAccountRescan(err error) error {
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrWalletShuttingDown) {

		return s.finishAccountRescanErr(err)
	}

	logAccountRescanLocalErr(err)

	s.activeAccountRescan.stopping = true
	s.activeAccountRescan.cancel()

	return nil
}

// runAccountRescanLoop loads account rescan state and streams validated
// value-only batches across scan.startHeight..scan.endHeight until complete or
// canceled.
func (s *syncer) runAccountRescanLoop(ctx context.Context,
	scan *accountRescan, prevHash *chainhash.Hash) error {

	scanState, err := s.loadTargetedScanState(ctx, scan.req)
	if err != nil {
		return err
	}

	startHeight := scan.startHeight
	log.Infof("Starting account rescan from height %d to %d for %d "+
		"accounts", startHeight, scan.endHeight, len(scan.req.targets))

	for startHeight <= scan.endHeight {
		ctxErr := ctx.Err()
		if ctxErr != nil {
			return ctxErr
		}

		batchRes, err := s.fetchAccountRescanBatch(
			ctx, scanState, startHeight, scan.endHeight, prevHash,
		)
		if err != nil {
			return err
		}

		if !sendAccountRescanResult(ctx, scan, batchRes) {
			return nil
		}

		prevHash = &batchRes.endBlock.Hash
		startHeight = batchRes.endBlock.Height + 1
	}

	return nil
}

// fetchAccountRescanBatch fetches one batch, verifies PrevBlock continuity and
// backend canonicality at the endpoint, and builds store batch params.
func (s *syncer) fetchAccountRescanBatch(ctx context.Context,
	scanState *RecoveryState, startHeight, chainTip int32,
	prevHash *chainhash.Hash) (accountRescanResult, error) {

	// fetchAndFilterBlocks already caps each batch to recoveryBatchSize, so
	// pass chainTip directly.
	results, err := s.fetchAndFilterBlocks(
		ctx, scanState, startHeight, chainTip,
	)
	if err != nil {
		return accountRescanResult{}, err
	}

	if len(results) == 0 {
		return accountRescanResult{}, fmt.Errorf("%w: "+
			"fetchAndFilterBlocks returned 0 results",
			ErrScanBatchEmpty)
	}

	if badHeight, ok := verifyScanBatchContinuity(results, prevHash); !ok {
		return accountRescanResult{}, fmt.Errorf("%w: broken "+
			"PrevBlock link at height %d",
			errAccountRescanTailInvalid, badHeight)
	}

	endBlock := results[len(results)-1].meta.Block

	err = s.verifyAccountRescanSourceHash(ctx, endBlock)
	if err != nil {
		return accountRescanResult{}, err
	}

	// Omit synced-block rows (includeSyncedBlocks=false) so live
	// checkpoint ownership stays exclusively with the syncer while
	// discovered history streams back for actor-serialized commits.
	params, err := s.storeScanBatchParams(scanState, results, false)
	if err != nil {
		return accountRescanResult{}, err
	}

	return accountRescanResult{params: params, endBlock: endBlock}, nil
}

// verifyAccountRescanSourceHash verifies off-loop that block is still the
// backend's canonical block at block.Height.
func (s *syncer) verifyAccountRescanSourceHash(ctx context.Context,
	block wtxmgr.Block) error {

	ctxErr := ctx.Err()
	if ctxErr != nil {
		return ctxErr
	}

	sourceHash, err := s.cfg.Chain.GetBlockHash(int64(block.Height))
	if err != nil {
		return fmt.Errorf("get account rescan block hash %d: %w",
			block.Height, err)
	}

	if *sourceHash != block.Hash {
		return fmt.Errorf("%w: source block %d changed from %v to %v",
			errAccountRescanTailInvalid, block.Height, block.Hash,
			sourceHash)
	}

	return nil
}

// sendAccountRescanResult delivers res on scan.results unless ctx is canceled.
func sendAccountRescanResult(ctx context.Context, scan *accountRescan,
	res accountRescanResult) bool {

	select {
	// Deliver this batch payload or terminal error to the syncer loop.
	case scan.results <- res:
		return true

	// Stop waiting once error or shutdown cancels ctx.
	case <-ctx.Done():
		return false
	}
}

// handleAccountRescan reads the wallet's current synced tip, marks rescanning
// readiness, and launches the background account rescan worker. If the
// requested start height is ahead of SyncedTo, it hands off to chain catch-up
// by marking Syncing while keeping the live subscription open for mempool txns.
func (s *syncer) handleAccountRescan(ctx context.Context, req *scanReq) error {
	synced, err := s.syncedTo(ctx)
	if err != nil {
		return s.finishAccountRescanErr(err)
	}

	// Keep the live subscription open so unconfirmed mempool spends buffer
	// during catch-up, while exiting live mode and marking Syncing hands
	// off to advanceChainSync before a filtered live connect can advance
	// SyncedTo past req.startBlock.
	if req.startBlock.Height > synced.Height {
		s.inLiveMode = false
		s.setState(syncStateSyncing)
		log.Warnf("Account rescan start height %d is above synced "+
			"tip %d; deferring to chain catch-up",
			req.startBlock.Height, synced.Height)

		return nil
	}

	// Mark rescanning before launching so concurrent admission closes
	// before the background worker begins.
	s.setState(syncStateRescanning)
	s.startAccountRescan(
		ctx, req, req.startBlock.Height, synced.Height, nil,
	)

	return nil
}

// handleAccountRescanResult validates and commits one worker batch or applies
// account-rescan error policy on a worker or commit failure.
func (s *syncer) handleAccountRescanResult(ctx context.Context,
	res accountRescanResult) error {

	if s.activeAccountRescan.stopping {
		return nil
	}

	if res.err != nil {
		return s.finishAccountRescanErr(res.err)
	}

	// Drain buffered live block events so queued disconnects rewind
	// SyncedTo before canonical validation and store persistence.
	err := s.drainBlockEvents(ctx)
	if err != nil {
		return err
	}

	synced, err := s.syncedTo(ctx)
	if err != nil {
		return s.cancelAccountRescan(err)
	}

	err = s.verifyAccountRescanBlockCanonical(ctx, synced, res.endBlock)
	if err != nil {
		return s.cancelAccountRescan(err)
	}

	err = s.commitAccountRescanBatch(ctx, res.params)
	if err != nil {
		return s.finishAccountRescanErr(err)
	}

	s.activeAccountRescan.lastCommitted = res.endBlock

	return nil
}

// verifyAccountRescanBlockCanonical validates block against the local synced
// tip and stored synced blocks without issuing chain RPCs on the live loop.
// Pre-birthday heights absent from ListSyncedBlocks are accepted as already
// source-verified off-loop by the worker.
func (s *syncer) verifyAccountRescanBlockCanonical(ctx context.Context,
	synced waddrmgr.BlockStamp, block wtxmgr.Block) error {

	if block.Height > synced.Height {
		return fmt.Errorf("%w: rescan block %d exceeds synced tip %d",
			errAccountRescanTailInvalid, block.Height,
			synced.Height)
	}

	if block.Height == synced.Height {
		if block.Hash != synced.Hash {
			return fmt.Errorf("%w: rescan tip %d hash %v != "+
				"synced tip %v", errAccountRescanTailInvalid,
				block.Height, block.Hash, synced.Hash)
		}

		return nil
	}

	height, err := db.Int64ToUint32(int64(block.Height))
	if err != nil {
		return err
	}

	blocks, err := s.store.ListSyncedBlocks(ctx, db.ListSyncedBlocksQuery{
		WalletID:    s.walletID,
		StartHeight: height,
		EndHeight:   height,
	})
	if errors.Is(err, db.ErrBlockNotFound) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("list synced block %d: %w", block.Height, err)
	}

	if blocks[0].Hash != block.Hash {
		return fmt.Errorf("%w: rescan block %d hash %v != stored %v",
			errAccountRescanTailInvalid, block.Height, block.Hash,
			blocks[0].Hash)
	}

	return nil
}

// recordAccountRescanReorg lowers the active account rescan's safe height to
// forkHeight after applyDisconnect commits a rollback. Keeping the minimum
// across multiple disconnects during one pass ensures completion re-scans all
// replacement blocks above the deepest invalidated fork.
func (s *syncer) recordAccountRescanReorg(forkHeight int32) {
	// applyDisconnect also runs for ordinary live disconnects, catch-up
	// rollbacks, and startup rollbacks when no account rescan is active,
	// so there is no active pass to update.
	if s.activeAccountRescan == nil {
		return
	}

	// Lower safeHeight monotonically so a shallower subsequent disconnect
	// never masks an earlier deeper fork within the same pass.
	s.activeAccountRescan.safeHeight = min(
		s.activeAccountRescan.safeHeight, forkHeight,
	)
}

// nextTailStart computes the inclusive start height for a follow-up tail pass
// given the wallet's current syncedHeight, assuming the current pass finished
// cleanly through endHeight and safeHeight reflects the lowest applied
// disconnect fork. It returns (0, false) when no requested blocks remain above
// safeHeight up to syncedHeight.
func (scan *accountRescan) nextTailStart(syncedHeight int32) (int32, bool) {
	// Clamp safeHeight+1 to the original requested start height so a deep
	// or pre-birthday fork (-1) never scans earlier than requested.
	nextStart := max(scan.req.startBlock.Height, scan.safeHeight+1)

	// Return no follow-up work whenever nextStart exceeds syncedHeight,
	// which uniformly handles canonical tip completion, shortened chains
	// already covered by the committed prefix, pending catch-up after a
	// disconnect, and replacement tips below req.startBlock.Height.
	if nextStart > syncedHeight {
		return 0, false
	}

	return nextStart, true
}

// completeAccountRescan finalizes a worker whose result channel closed
// cleanly, draining buffered live block events and launching a follow-up tail
// scan if SyncedTo advanced past safeHeight or a disconnect invalidated blocks
// at or below endHeight while the worker ran.
func (s *syncer) completeAccountRescan(ctx context.Context) error {
	ctxErr := ctx.Err()
	if ctxErr != nil {
		return ctxErr
	}

	if s.activeAccountRescan.stopping {
		s.stopAccountRescan()
		s.state.CompareAndSwap(
			uint32(syncStateRescanning), uint32(syncStateSynced),
		)

		return nil
	}

	// Drain buffered live block events so mid-scan live connects advance
	// SyncedTo and queued disconnects record their applied fork height on
	// activeAccountRescan before computing the follow-up range.
	err := s.drainBlockEvents(ctx)
	if err != nil {
		return err
	}

	synced, err := s.syncedTo(ctx)
	if err != nil {
		return s.finishAccountRescanErr(err)
	}

	// Compute the follow-up start height before stopAccountRescan clears
	// activeAccountRescan so any launched replacement pass starts with a
	// fresh safeHeight initialized to synced.Height while preserving req.
	req := s.activeAccountRescan.req
	endHeight := s.activeAccountRescan.endHeight
	safeHeight := s.activeAccountRescan.safeHeight
	lastCommitted := s.activeAccountRescan.lastCommitted
	nextStart, needsTail := s.activeAccountRescan.nextTailStart(
		synced.Height,
	)

	// Anchor any forward tail pass to lastCommitted when no disconnect
	// lowered safeHeight; when safeHeight < endHeight, nextTailStart
	// reconciles from safeHeight+1.
	var prevHash *chainhash.Hash
	if safeHeight == endHeight {
		prevHash = &lastCommitted.Hash
	}

	s.stopAccountRescan()

	if needsTail {
		s.startAccountRescan(
			ctx, req, nextStart, synced.Height, prevHash,
		)

		return nil
	}

	s.state.CompareAndSwap(
		uint32(syncStateRescanning), uint32(syncStateSynced),
	)
	log.Infof("Account rescan complete from height %d to %d for %d "+
		"accounts", req.startBlock.Height, synced.Height,
		len(req.targets))

	return nil
}

// commitAccountRescanBatch persists one account rescan batch through the store,
// queues committed tx hashes for deferred notification until synced readiness,
// and refreshes live watches before restoring entry readiness.
func (s *syncer) commitAccountRescanBatch(ctx context.Context,
	params db.ScanBatchParams) error {

	// Preserve entry readiness so a drained disconnect's Syncing revocation
	// is never overwritten by a still-canonical historical batch commit.
	prevState := s.syncState()

	// Cover the commit boundary as well as registration: Info treats an
	// ordinary rescan as live-ready even when both tips match.
	s.setState(syncStateSyncing)

	err := s.store.ApplyScanBatch(ctx, params)
	if err != nil {
		// An unknown commit outcome may have persisted new watches.
		// Keep readiness revoked so initialization rereads them; only
		// definite write failures can restore entry readiness.
		if !errors.Is(err, dbruntime.ErrAmbiguousTxCommit) {
			s.setState(prevState)
		}

		return fmt.Errorf("apply account rescan batch: %w", err)
	}

	// Retain committed account-rescan tx hashes until watch refresh and
	// ensureSyncedAtTip establish synced readiness at tip.
	s.queueTxNotifications(params.Transactions)

	// Account rescans run only while synced with an active subscription and
	// can store new addresses and outputs; register them before restoring
	// entry readiness.
	if len(params.Horizons) > 0 || len(params.Transactions) > 0 {
		err = s.refreshLiveWatches(ctx, *s.sub.Load())
		if err != nil {
			return fmt.Errorf("%w: %w",
				errAccountRescanWatchRefresh, err)
		}
	}

	s.setState(prevState)

	return nil
}

// finishAccountRescanErr stops the worker and applies account-rescan error
// policy: shutdown, indeterminate commits, and watch-refresh failures escape
// to the syncer loop while ordinary and invalid-tail errors stop locally.
func (s *syncer) finishAccountRescanErr(err error) error {
	s.stopAccountRescan()

	// Failed registration, indeterminate commits, or an earlier disconnect
	// leave state in Syncing; CAS preserves that revocation while
	// restoring Synced from Rescanning.
	s.state.CompareAndSwap(
		uint32(syncStateRescanning), uint32(syncStateSynced),
	)

	if errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrWalletShuttingDown) ||
		errors.Is(err, dbruntime.ErrAmbiguousTxCommit) ||
		errors.Is(err, errAccountRescanWatchRefresh) {

		return err
	}

	logAccountRescanLocalErr(err)

	return nil
}

// logAccountRescanLocalErr logs a locally handled account rescan failure at
// error level so abandoned rescans remain visible without escalating.
func logAccountRescanLocalErr(err error) {
	if errors.Is(err, errAccountRescanTailInvalid) {
		log.Errorf("Account rescan stopped due to invalid tail: %v",
			err)

		return
	}

	log.Errorf("Account rescan failed: %v", err)
}

// drainBlockEvents applies already-buffered BlockEvents in stream order before
// an account rescan validation or completion check. Once a disconnect revokes
// readiness to Syncing, remaining buffered events route through
// processBlockEventBeforeSync so queued disconnects still process while
// replacement connects above the rewound tip never advance SyncedTo past
// catch-up.
func (s *syncer) drainBlockEvents(ctx context.Context) error {
	for sub := *s.sub.Load(); ; {
		select {
		// Fail closed before reading buffered events if sub closed.
		case <-sub.Done():
			return s.handleSubClosed(ctx, sub)

		// Subscription is still open; check buffered block events.
		default:
		}

		select {
		// Apply buffered block events in order before validation or
		// completion checks.
		case event, ok := <-sub.BlockEvents():
			if !ok {
				return s.handleSubClosed(ctx, sub)
			}

			var err error
			if s.syncState() == syncStateSyncing {
				err = s.processBlockEventBeforeSync(ctx, event)
			} else {
				err = s.processBlockEvent(ctx, event)
			}

			if err != nil {
				return err
			}

		// All buffered block events have been applied.
		default:
			return nil
		}
	}
}
