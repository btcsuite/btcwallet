package wallet

import (
	"context"
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
)

// accountRescanResult carries one off-loop account rescan batch or terminal
// worker error from the background goroutine to the syncer event loop.
type accountRescanResult struct {
	// params holds the value-only Store batch for syncer-side commit.
	params db.ScanBatchParams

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

	// endHeight is the inclusive upper block height this run scans.
	endHeight int32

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

// runAccountRescanLoop loads account rescan state and streams value-only
// batches across scan.startHeight..scan.endHeight until complete or canceled.
func (s *syncer) runAccountRescanLoop(ctx context.Context,
	scan *accountRescan) error {

	scanState, err := s.loadTargetedScanState(ctx, scan.req.targets)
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

		// fetchAndFilterBlocks already caps each batch to
		// recoveryBatchSize, so pass scan.endHeight directly.
		results, err := s.fetchAndFilterBlocks(
			ctx, scanState, startHeight, scan.endHeight,
		)
		if err != nil {
			return err
		}

		if len(results) == 0 {
			return fmt.Errorf("%w: fetchAndFilterBlocks returned "+
				"0 results", ErrScanBatchEmpty)
		}

		// Omit synced-block rows (includeSyncedBlocks=false) so live
		// checkpoint ownership stays exclusively with the syncer while
		// discovered history streams back for actor-serialized commits.
		params, err := s.storeScanBatchParams(scanState, results, false)
		if err != nil {
			return err
		}

		if !sendAccountRescanResult(
			ctx, scan, accountRescanResult{params: params},
		) {

			return nil
		}

		// Advance the worker cursor by the actual number of fetched
		// blocks so the next batch starts immediately after results.
		for range results {
			startHeight++
		}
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

// commitAccountRescanBatch persists one account rescan batch through the store,
// announces committed txns per ADR 0016, and refreshes live watches before
// restoring rescanning readiness.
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

	// Historical observations use the same Wallet payload and queue policy,
	// announcing committed txns immediately after persistence per ADR 0016
	// so a later watch-refresh failure never drops committed notifications.
	for _, tx := range params.Transactions {
		s.txManager.notifyTx(ctx, tx.Tx.TxHash())
	}

	// Account rescans run only while synced with an active subscription and
	// can store new addresses and outputs; register them before restoring
	// Rescanning.
	if len(params.Horizons) > 0 || len(params.Transactions) > 0 {
		err = s.refreshLiveWatches(ctx, *s.sub.Load())
		if err != nil {
			return err
		}
	}

	s.state.Store(uint32(syncStateRescanning))

	return nil
}
