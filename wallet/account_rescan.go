package wallet

import (
	"context"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chainhash/v2"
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

	// cancel stops the worker context on completion, error, or shutdown.
	cancel context.CancelFunc

	// results streams prepared batch payloads or a terminal worker error
	// and closes when the worker exits.
	results chan accountRescanResult

	// done closes on worker exit so teardown joins deterministically.
	done chan struct{}
}

// startAccountRescan launches one background worker scanning
// startHeight..endHeight and streaming value-only batches back to syncer.
func (s *syncer) startAccountRescan(ctx context.Context, req *scanReq,
	startHeight, endHeight int32) {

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

		err := s.runAccountRescanLoop(scanCtx, scan)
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

// runAccountRescanLoop loads account rescan state and streams validated
// value-only batches across scan.startHeight..scan.endHeight until complete or
// canceled.
func (s *syncer) runAccountRescanLoop(ctx context.Context,
	scan *accountRescan) error {

	scanState, err := s.loadTargetedScanState(ctx, scan.req.targets)
	if err != nil {
		return err
	}

	startHeight := scan.startHeight
	log.Infof("Starting account rescan from height %d to %d for %d "+
		"accounts", startHeight, scan.endHeight, len(scan.req.targets))

	var prevHash *chainhash.Hash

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
// readiness, and launches the background account rescan worker.
func (s *syncer) handleAccountRescan(ctx context.Context, req *scanReq) error {
	synced, err := s.syncedTo(ctx)
	if err != nil {
		return s.finishAccountRescanErr(err)
	}

	// Mark rescanning before launching so concurrent admission closes
	// before the background worker begins.
	s.state.Store(uint32(syncStateRescanning))
	s.startAccountRescan(
		ctx, req, req.startBlock.Height,
		max(synced.Height, req.startBlock.Height),
	)

	return nil
}

// handleAccountRescanResult commits one worker batch or applies account-rescan
// error policy on a worker or commit failure.
func (s *syncer) handleAccountRescanResult(ctx context.Context,
	res accountRescanResult) error {

	err := res.err
	if err == nil {
		err = s.commitAccountRescanBatch(ctx, res.params)
		if err == nil {
			return nil
		}
	}

	return s.finishAccountRescanErr(err)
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
	nextStart, needsTail := s.activeAccountRescan.nextTailStart(
		synced.Height,
	)
	s.stopAccountRescan()

	if needsTail {
		s.startAccountRescan(ctx, req, nextStart, synced.Height)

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
// and refreshes live watches before restoring rescanning readiness.
func (s *syncer) commitAccountRescanBatch(ctx context.Context,
	params db.ScanBatchParams) error {

	// Cover the commit boundary as well as registration: Info treats an
	// ordinary rescan as live-ready even when both tips match.
	s.state.Store(uint32(syncStateSyncing))

	err := s.store.ApplyScanBatch(ctx, params)
	if err != nil {
		// An unknown commit outcome may have persisted new watches.
		// Keep readiness revoked so initialization rereads them; only
		// definite write failures can restore readiness.
		if !errors.Is(err, dbruntime.ErrAmbiguousTxCommit) {
			s.state.Store(uint32(syncStateRescanning))
		}

		return fmt.Errorf("apply account rescan batch: %w", err)
	}

	// Retain committed account-rescan tx hashes until watch refresh and
	// ensureSyncedAtTip establish synced readiness at tip.
	s.queueTxNotifications(params.Transactions)

	// Account rescans run only while synced with an active subscription and
	// can store new addresses and outputs; register them before restoring
	// Rescanning.
	if len(params.Horizons) > 0 || len(params.Transactions) > 0 {
		err = s.refreshLiveWatches(ctx, *s.sub.Load())
		if err != nil {
			return fmt.Errorf("%w: %w",
				errAccountRescanWatchRefresh, err)
		}
	}

	s.state.Store(uint32(syncStateRescanning))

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
// an account rescan completion check so queued live connects advance SyncedTo
// before evaluating whether a tail scan is needed.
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
		// Apply buffered block events in order before completion check.
		case event, ok := <-sub.BlockEvents():
			if !ok {
				return s.handleSubClosed(ctx, sub)
			}

			err := s.processBlockEvent(ctx, event)
			if err != nil {
				return err
			}

		// All buffered block events have been applied.
		default:
			return nil
		}
	}
}
