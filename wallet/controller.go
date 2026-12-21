package wallet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
)

const (
	// initialBackoff is the initial delay between synchronization retry
	// attempts.
	initialBackoff = 1 * time.Second

	// backoffMultiplier doubles the retry delay after an unstable run.
	backoffMultiplier = 2

	// maxBackoff is the maximum delay allowed between synchronization retry
	// attempts.
	maxBackoff = 5 * time.Minute

	// stableRunTime is the minimum amount of time the syncer must run
	// without error to be considered "stable", at which point the retry
	// backoff is reset to initialBackoff.
	stableRunTime = 10 * time.Minute
)

var (
	// errWalletAlreadyStarted reports a repeated private start attempt.
	errWalletAlreadyStarted = errors.New("wallet already started")

	// ErrStateChanged is returned when the wallet or chain state changes
	// unexpectedly during an operation, such as a rescan setup or a block
	// disconnect that invalidates an in-flight sync batch. The sync loop
	// restarts on it without growing its retry backoff.
	ErrStateChanged = errors.New("wallet state changed unexpectedly")
)

// The passphrase sentinels below are part of the wallet's public API: callers
// match on them with errors.Is. They alias the values used inside the wallet's
// key vault rather than copying them, so an error raised deep in the vault
// matches here with no translation step -- which matters because the vault
// lives under wallet/internal and external callers cannot import it.
var (

	// ErrInvalidPassphrase is returned when a supplied passphrase does not
	// match the one guarding the wallet.
	ErrInvalidPassphrase = keyvault.ErrInvalidPassphrase

	// ErrEmptyPassphrase is returned when wallet creation or a passphrase
	// change omits a required passphrase.
	ErrEmptyPassphrase = keyvault.ErrEmptyPassphrase

	// ErrVaultUnlocked is returned when Unlock is called while the wallet
	// vault is already unlocked.
	ErrVaultUnlocked = keyvault.ErrVaultUnlocked
)

// UnlockRequest contains the parameters for unlocking the wallet.
type UnlockRequest struct {
	// Passphrase is the private passphrase to unlock the wallet.
	Passphrase []byte

	// Timeout defines the auto-lock duration after a successful Unlock. If
	// zero, it defaults to the wallet's configured AutoLockDuration. If
	// negative, the wallet remains unlocked until explicitly locked or
	// stopped. A rejected repeated Unlock ignores Timeout and preserves the
	// original deadline or disabled auto-lock schedule.
	Timeout time.Duration
}

// Info describes the wallet's local metadata and state. Reading it does not
// require the chain source's current tip.
type Info struct {
	// Name is the human-readable name configured for the wallet. A reopened
	// legacy KVDB wallet can report an empty Name because KVDB does not
	// persist wallet names across restarts.
	Name string

	// Birthday is the stored timestamp used to start rescanning. A zero
	// value means the wallet has no recorded birthday.
	Birthday time.Time

	// BirthdayBlock is the block from which the wallet started scanning.
	BirthdayBlock waddrmgr.BlockStamp

	// Backend is the name of the chain backend (e.g. "neutrino",
	// "bitcoind").
	Backend string

	// ChainParams are the parameters of the chain the wallet is connected
	// to.
	ChainParams *chaincfg.Params

	// Locked indicates if the wallet is currently locked.
	Locked bool

	// SyncedTo is the block to which the wallet is currently synced.
	SyncedTo waddrmgr.BlockStamp
}

// SyncInfo reports the wallet's synchronization against the observed chain tip.
type SyncInfo struct {
	// Synced is true only when live delivery is ready and SyncedTo exactly
	// matches the observed chain tip by height and hash.
	Synced bool

	// SyncedTo is the wallet's last committed block.
	SyncedTo waddrmgr.BlockStamp

	// ChainTip is the observed tip returned by the chain backend.
	ChainTip waddrmgr.BlockStamp
}

// ChangePassphraseRequest contains the parameters for changing wallet
// passphrases.
//
// The two halves are selected independently. A SQL wallet has only the private
// passphrase; kvdb additionally protects its public metadata with a separate
// public passphrase, so a caller on that backend may rotate either half or
// both. At least one half must be selected. Private rotation requires non-empty
// old and new passphrases; legacy public passphrases may be empty.
type ChangePassphraseRequest struct {
	// ChangePublic indicates whether the public passphrase should be
	// changed.
	//
	// Deprecated: kvdb is a legacy backend and is the only one with a
	// separate public passphrase. This field will be removed with kvdb
	// support.
	ChangePublic bool

	// PublicOld and PublicNew are read only when ChangePublic is set.
	//
	// Deprecated: kvdb is a legacy backend and is the only one with a
	// separate public passphrase. These fields will be removed with kvdb
	// support.
	PublicOld []byte
	PublicNew []byte

	// ChangePrivate indicates whether the private passphrase should be
	// changed.
	ChangePrivate bool

	// PrivateOld and PrivateNew are read only when ChangePrivate is set.
	// The old passphrase is required even when the wallet is unlocked,
	// because the rotation re-derives the old master key to unwrap the
	// existing key material.
	PrivateOld []byte
	PrivateNew []byte
}

// Controller provides an interface for querying and changing Wallet state.
type Controller interface {
	// Unlock unlocks the wallet with a passphrase and applies req.Timeout's
	// auto-lock policy. While already unlocked, it returns an already-unlocked
	// error without validating the supplied passphrase. A rejected repeat
	// leaves the original auto-lock deadline or disabled schedule unchanged,
	// regardless of the requested timeout.
	Unlock(ctx context.Context, req UnlockRequest) error

	// Lock locks the wallet, clearing any cached private key material.
	Lock(ctx context.Context) error

	// ChangePassphrase changes the wallet's passphrases according to the
	// request. Keep input buffers unchanged until return; afterward they may
	// be cleared or reused, even if cancellation ends the wait early.
	// Cancellation after acceptance leaves the mutation outcome unknown and
	// does not prove rollback.
	ChangePassphrase(ctx context.Context, req ChangePassphraseRequest) error

	// Info returns local wallet metadata and state without reading the
	// chain source's current tip.
	Info(ctx context.Context) (*Info, error)

	// SyncInfo compares the wallet's last committed block with the chain
	// source's current tip and returns an error if that tip is unavailable.
	SyncInfo(ctx context.Context) (*SyncInfo, error)

	// WaitForSync blocks until the syncer is live-ready (synced or active
	// rescan), returning nil at once if already ready. It uses wallet sync
	// state as the single source of truth with no tip query, timer, or poll
	// (use SyncInfo for backend tip checks). Returns ErrStateForbidden
	// before start, ErrWalletStopped on stop, or ctx.Err() on cancel.
	WaitForSync(ctx context.Context) error

	// Resync rewinds the wallet's synchronization state to a specific
	// block height and waits until the rewind commits to storage before
	// returning. Forward catch-up scanning then continues asynchronously.
	Resync(ctx context.Context, startHeight uint32) error

	// Rescan initiates a targeted rescan of the selected accounts starting
	// from the given block height without rewinding the wallet's global
	// synchronization state. Targets are resolved before the call returns
	// and the scan runs asynchronously.
	Rescan(ctx context.Context, startHeight uint32,
		targets []AccountSelector) error
}

// start prepares runtime data and starts the Wallet's existing workers using
// its construction lifetime. Setup failure leaves the instance terminal;
// Manager publishes the candidate only after this method succeeds.
func (w *Wallet) start(startCtx context.Context) error {
	// 1. Enter Starting so setup failure makes this Wallet terminal.
	err := w.state.toStarting()
	if err != nil {
		return err
	}

	// 2. Perform runtime setup before any worker can observe partial state.
	//
	// We use startCtx here because these operations must complete
	// synchronously before the wallet is considered "started". If
	// startCtx is canceled, the startup sequence aborts.
	err = w.performRuntimeSetup(startCtx)
	if err != nil {
		// Cleanup resources.
		w.cancel()

		// Revert state if setup fails.
		stopErr := w.state.toStopped()
		if stopErr != nil {
			log.Warnf("Failed to revert state to stopped: %v",
				stopErr)
		}

		return err
	}

	// 3. Start background goroutines using the existing Wallet lifetime.
	w.wg.Add(1)

	// Startup bounds setup; each admitted request retains its own context
	// while the construction lifetime owns both background workers.
	//nolint:contextcheck // mainLoop bridges independent request contexts.
	go w.mainLoop()

	w.wg.Add(1)

	go func() {
		defer w.wg.Done()

		w.runSyncLoop()
	}()

	// 4. Mark the wallet as fully started.
	err = w.state.toStarted()
	if err != nil {
		return err
	}

	return nil
}

// runSyncLoop executes the main chain synchronization loop with automatic
// retries and exponential backoff. It ensures the wallet attempts to stay
// synced even if the backend connection is flaky.
func (w *Wallet) runSyncLoop() {
	backoff := w.initialSyncBackoff()

	for {
		startTime := time.Now()

		// Block until the syncer exits.
		err := w.sync.run(w.lifetimeCtx)

		// If the wallet is shutting down, we can exit immediately.
		if w.lifetimeCtx.Err() != nil {
			log.Info("Chain sync loop exiting due to wallet shutdown")

			return
		}

		// If the syncer exited cleanly (nil error), it generally means it was
		// requested to stop, so we shouldn't restart.
		if err == nil {
			log.Info("Chain sync loop exited normally")
			return
		}

		// Fatal subscription loss leaves this Wallet without a live
		// chain event stream. Send this Wallet to Manager's main loop
		// for single-Wallet teardown and exit immediately so w.stop()
		// can join w.wg. Selecting on w.lifetimeCtx prevents deadlock
		// if aggregate stopWallets cancels this Wallet before Manager
		// receives the signal.
		//
		// An overflowed block event buffer is not fatal: the backend
		// connected blocks faster than the syncer applied them, for
		// example when its peer reconnects after a long partition. The
		// syncer has already aborted without committing past the
		// dropped events, so retrying runs the same batch catch-up as
		// any large gap and opens a fresh subscription at the tip.
		if errors.Is(err, ErrEventSubscriptionClosed) &&
			!errors.Is(err, chain.ErrEventSubscriptionBufferFull) {

			log.Errorf("Fatal chain event subscription error, "+
				"stopping wallet: %v", err)

			select {
			case w.fatalStopChan <- w:

			case <-w.lifetimeCtx.Done():
			}

			return
		}

		var shouldContinue bool

		backoff, shouldContinue = w.waitToRestart(err, startTime, backoff)
		if !shouldContinue {
			return
		}
	}
}

// waitToRestart waits before the sync loop restarts the syncer after it exited
// with err, and returns the backoff for the next failure. A chain state
// change, such as a reorg seen mid-batch, is an expected restart rather than a
// backend failure, so it leaves the backoff unchanged and routine reorgs
// cannot push the next catch-up out by minutes. The backend answered every
// read that proved the change, so a real outage still takes the exponential
// backoff. It returns false if the wallet is shutting down.
func (w *Wallet) waitToRestart(err error, startTime time.Time,
	backoff time.Duration) (time.Duration, bool) {

	if errors.Is(err, ErrStateChanged) {
		log.Infof("Chain changed during sync, restarting: %v", err)

		// A stable run still clears backoff left by older failures,
		// as it would for a run that ended in a backend error.
		if time.Since(startTime) > stableRunTime {
			backoff = w.initialSyncBackoff()
		}

		return backoff, w.waitForStateChangeRestart(
			startTime, time.After,
		)
	}

	log.Errorf("Chain sync loop exited with error: %v", err)

	return w.waitForBackoff(startTime, backoff, time.After)
}

// initialSyncBackoff returns the Wallet-local retry policy, preserving the
// controller default for legacy or test Wallets assembled without Manager.
func (w *Wallet) initialSyncBackoff() time.Duration {
	if w.cfg.WalletSyncRetryInterval <= 0 {
		return initialBackoff
	}

	return w.cfg.WalletSyncRetryInterval
}

// waitForBackoff handles the delay between synchronization retry attempts. It
// resets the backoff if the previous run was stable, waits for the calculated
// delay, and then returns the updated backoff duration for the next attempt.
// It returns false if the wallet is shutting down.
func (w *Wallet) waitForBackoff(startTime time.Time, backoff time.Duration,
	timerFn func(time.Duration) <-chan time.Time) (time.Duration, bool) {

	// If the syncer ran for a significant amount of time, we consider it a
	// "stable" run and reset the backoff.
	if time.Since(startTime) > stableRunTime {
		backoff = w.initialSyncBackoff()
	}

	log.Infof("Restarting sync loop in %v...", backoff)

	// No live subscription is open during retry backoff, so wait directly
	// for either wallet shutdown or the retry timer.
	select {
	case <-w.lifetimeCtx.Done():
		log.Debug("Backoff interrupted by wallet shutdown")
		return 0, false

	case <-timerFn(backoff):
		return min(backoff*backoffMultiplier, maxBackoff), true
	}
}

// waitForStateChangeRestart delays a restart after a chain state change only
// as long as needed to start at most one syncer run per initial retry
// interval. A run that already lasted that long restarts at once, which is the
// common case of a reorg arriving while the wallet is synced. The delay never
// grows, but it bounds the restart rate even if a backend kept reporting
// inconsistent tips. It returns false if the wallet is shutting down.
func (w *Wallet) waitForStateChangeRestart(startTime time.Time,
	timerFn func(time.Duration) <-chan time.Time) bool {

	wait := w.initialSyncBackoff() - time.Since(startTime)
	if wait <= 0 {
		return true
	}

	select {
	case <-w.lifetimeCtx.Done():
		log.Debug("Restart delay interrupted by wallet shutdown")
		return false

	case <-timerFn(wait):
		return true
	}
}

// performRuntimeSetup executes the synchronous initialization tasks required
// before the wallet's main loops can start. This includes sanity checking the
// birthday block, fail-fast verifying that the wallet's accounts can be read
// from the store, and cleaning up expired locks.
func (w *Wallet) performRuntimeSetup(startCtx context.Context) error {
	// Perform the birthday sanity check synchronously to ensure we are
	// connected and our status is valid before starting the main loop.
	//
	// This also initializes the birthday block cache used by the Info
	// method.
	err := w.verifyBirthday(startCtx)
	if err != nil {
		return err
	}

	// Fail fast on store connectivity by reading the wallet's accounts
	// before entering the main loop. The result is intentionally discarded:
	// the read itself surfaces a broken or unreachable store as a startup
	// error rather than a mid-scan failure.
	_, err = w.cache.ListAccounts(
		startCtx, db.ListAccountsQuery{
			WalletID: w.id,
		},
	)
	if err != nil {
		return fmt.Errorf("list accounts: %w", err)
	}

	// Cleanup any expired output locks.
	err = w.store.DeleteExpiredLeases(startCtx, w.id)
	if err != nil {
		return fmt.Errorf("delete expired leases: %w", err)
	}

	return nil
}

// stop performs the Wallet's complete terminal teardown synchronously.
func (w *Wallet) stop() error {
	// A Wallet stopped before its first Start has no workers to cancel or
	// join, but it must still become terminal so a retained pointer cannot
	// start a new runtime later.
	if lifecycle(w.state.lifecycle.Load()) == lifecycleInitialized {
		return w.state.toStopped()
	}

	// Attempt to transition from Started to Stopping.
	err := w.state.toStopping()
	if err != nil {
		// If the wallet is not started, we can consider it stopped.
		log.Warnf("Wallet already stopped: %v", err)
		return nil
	}

	// Signal all background processes to stop.
	w.cancel()

	// Terminal teardown cannot be abandoned by a caller deadline. Draining
	// here ensures no accepted request or Wallet worker can retain Store or
	// key material after stop returns.
	w.wg.Wait()

	// Lock the key vault so no decrypted signing keys outlive the shutdown.
	// The background goroutines have exited, so no signer is running.
	// Unconditional rather than gated on the unlocked state bit: Lock is
	// void and idempotent, so a never-unlocked vault is a no-op, and gating
	// would only add a way to skip it.
	w.keyVault.Lock()

	// Mark the wallet as stopped.
	err = w.state.toStopped()
	if err != nil {
		return err
	}

	return nil
}

// Unlock unlocks the wallet with a passphrase.
//
// While already unlocked, it returns ErrVaultUnlocked without validating the
// supplied passphrase. Rejection preserves the original auto-lock deadline or
// disabled schedule regardless of req.Timeout; only a successful Unlock applies
// the requested auto-lock policy.
//
// This is part of the Controller interface.
func (w *Wallet) Unlock(ctx context.Context, req UnlockRequest) error {
	// Ensure the wallet is in a state that allows unlocking.
	err := w.state.canUnlock()
	if err != nil {
		return err
	}

	// Apply default timeout if none specified.
	if req.Timeout == 0 {
		req.Timeout = w.cfg.AutoLockDuration
		log.Infof("Using default auto-lock timeout of %v", req.Timeout)
	}

	r := newUnlockReq(req)

	// Submit the request.
	err = w.sendReq(ctx, r)
	if err != nil {
		return err
	}

	// Wait for the accepted request's result even if wallet shutdown begins.
	// The caller context remains the only way to stop waiting early.
	reqErr, err := waitForReq(ctx, r.resp)
	if err != nil {
		return err
	}

	return reqErr
}

// Lock locks the wallet.
//
// This is part of the Controller interface.
func (w *Wallet) Lock(ctx context.Context) error {
	// Ensure the wallet is in a state that allows locking.
	err := w.state.canLock()
	if err != nil {
		return err
	}

	r := newLockReq()

	err = w.sendReq(ctx, r)
	if err != nil {
		return err
	}

	// Wait for the accepted request's result even if wallet shutdown begins.
	// The caller context remains the only way to stop waiting early.
	reqErr, err := waitForReq(ctx, r.resp)
	if err != nil {
		return err
	}

	return reqErr
}

// ChangePassphrase changes the wallet's passphrases according to the request.
// Keep input buffers unchanged until return; afterward they may be cleared or
// reused. Caller cancellation can end the wait before an accepted change
// finishes, leaving its outcome unknown; it does not prove rollback.
//
// This is part of the Controller interface.
func (w *Wallet) ChangePassphrase(ctx context.Context,
	req ChangePassphraseRequest) error {

	// Ensure the wallet is in a state that allows changing the passphrase.
	err := w.state.canChangePassphrase()
	if err != nil {
		return err
	}

	r := newChangePassphraseReq(req)

	err = w.sendReq(ctx, r)
	if err != nil {
		// Rejected work has no handler to erase its owned secret copies.
		r.clearPassphrases()

		return err
	}

	// Wait for the accepted request's result even if wallet shutdown begins.
	// The caller context remains the only way to stop waiting early.
	reqErr, err := waitForReq(ctx, r.resp)
	if err != nil {
		return err
	}

	return reqErr
}

// infoReq keeps local and live status reads inside the Wallet's joined
// request lifetime.
type infoReq struct {
	reqCtx

	// checkSync selects the live status read instead of the local snapshot.
	checkSync bool
	respChan  chan infoResp
}

// infoResp carries the snapshot selected by the admitted request.
type infoResp struct {
	info     *Info
	syncInfo *SyncInfo
	err      error
}

// rescanReq carries the caller's selectors to admission, which resolves them
// before transferring the scan to the existing joined syncer.
type rescanReq struct {
	reqCtx

	typ         scanType
	startHeight uint32
	targets     []AccountSelector
	respChan    chan rescanResp
}

// rescanResp reports the outcome of transferring a scan request to the syncer
// and, for rewind requests, carries the channel resolved once rewind commits.
type rescanResp struct {
	done <-chan error
	err  error
}

// Info returns local wallet metadata and state without reading the chain
// source's current tip.
//
// This is part of the Controller interface.
func (w *Wallet) Info(ctx context.Context) (*Info, error) {
	result := w.requestInfo(ctx, false)

	return result.info, result.err
}

// SyncInfo compares the wallet's last committed block with the chain source's
// current tip and returns both stamps, or an error if that tip is unavailable.
func (w *Wallet) SyncInfo(ctx context.Context) (*SyncInfo, error) {
	result := w.requestInfo(ctx, true)

	return result.syncInfo, result.err
}

// WaitForSync blocks until the syncer reaches a live-ready state (synced or
// active rescan), returning nil immediately if already ready. It uses wallet
// sync state as the single source of truth without backend tip queries,
// timers, or polling; the syncer verifies tip equality and opens live
// subscriptions before marking readiness (use SyncInfo for external tip
// checks). Returns ErrStateForbidden before start, ErrWalletStopped on stop,
// or ctx.Err() on cancellation.
//
// This is part of the Controller interface.
func (w *Wallet) WaitForSync(ctx context.Context) error {
	err := w.state.validateStarted()
	if err != nil {
		return err
	}

	// sendReq may pick a ready mainLoop over a canceled ctx, which would
	// return nil on a live-ready Wallet, so reject canceled callers first.
	err = ctx.Err()
	if err != nil {
		return err
	}

	done := make(chan struct{})

	// Hand off completion-channel ownership to mainLoop so this caller parks
	// off the event loop until readiness, shutdown, or cancellation.
	err = w.sendReq(ctx, waitSyncReq{
		done:   done,
		cancel: ctx.Done(),
	})
	if err != nil {
		return err
	}

	select {
	case <-done:
		return nil

	case <-w.lifetimeCtx.Done():
		return ErrWalletStopped

	case <-ctx.Done():
		return ctx.Err()
	}
}

// waitSyncReq registers a caller-scoped readiness channel with mainLoop.
type waitSyncReq struct {
	done   chan struct{}
	cancel <-chan struct{}
}

// handleWaitSyncReq closes r.done at once if live-ready, or prunes canceled
// waiters before appending r to mainLoop's pending slice.
func (w *Wallet) handleWaitSyncReq(r waitSyncReq) {
	if w.sync.syncState().isLiveReady() {
		close(r.done)

		return
	}

	// Prune canceled waiters before appending so retries stay bounded.
	w.waitSyncReqs = slices.DeleteFunc(
		w.waitSyncReqs, func(req waitSyncReq) bool {
			select {
			case <-req.cancel:
				return true
			default:
				return false
			}
		},
	)
	w.waitSyncReqs = append(w.waitSyncReqs, r)
}

// notifySyncWaiters wakes all parked WaitForSync callers when live-ready,
// ignoring stale signals after returning to syncing.
func (w *Wallet) notifySyncWaiters() {
	if !w.sync.syncState().isLiveReady() {
		return
	}

	// mainLoop exclusively owns waitSyncReqs, so closing, clearing element
	// references, and reslicing reuses capacity without a mutex.
	for _, req := range w.waitSyncReqs {
		close(req.done)
	}

	clear(w.waitSyncReqs)
	w.waitSyncReqs = w.waitSyncReqs[:0]
}

// requestInfo admits either snapshot through the same Wallet lifetime boundary.
func (w *Wallet) requestInfo(ctx context.Context, checkSync bool) infoResp {
	err := w.state.validateStarted()
	if err != nil {
		return infoResp{err: err}
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := infoReq{
		reqCtx:    reqCtx{ctx: ctx},
		checkSync: checkSync,
		respChan:  make(chan infoResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return infoResp{err: err}
	}

	// Once admitted, wait for the result even if cancellation arrives.
	return <-r.respChan
}

// handleInfo assembles an accepted snapshot without checking admission again.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleInfo(r infoReq) {
	// The outer request owns dependency access until this snapshot completes.
	walletInfo, err := w.store.GetWallet(r.ctx, w.cfg.Name)
	if err != nil {
		r.respChan <- infoResp{err: fmt.Errorf("get wallet info: %w", err)}

		return
	}

	syncedTo, err := db.OptionalBlockStampFromBlock(walletInfo.SyncedTo)
	if err != nil {
		r.respChan <- infoResp{
			err: fmt.Errorf("decode wallet sync tip: %w", err),
		}

		return
	}

	// Only live status depends on chain availability. Both paths report
	// the same committed tip from the Store.
	if r.checkSync {
		chainTip, err := w.cfg.Chain.GetBestBlockStamp(r.ctx)
		if err != nil {
			r.respChan <- infoResp{
				err: fmt.Errorf("get chain tip: %w", err),
			}

			return
		}

		liveReady := w.sync.syncState().isLiveReady()

		synced := liveReady && syncedTo.Height == chainTip.Height &&
			syncedTo.Hash.IsEqual(&chainTip.Hash)

		r.respChan <- infoResp{
			syncInfo: &SyncInfo{
				Synced:   synced,
				SyncedTo: syncedTo,
				ChainTip: *chainTip,
			},
		}

		return
	}

	// Info is an ownership boundary, so return a fresh network snapshot
	// instead of exposing the Wallet's retained mutable configuration.
	chainParams, err := cloneChainParams(*w.cfg.ChainParams)
	if err != nil {
		r.respChan <- infoResp{
			err: fmt.Errorf("copy chain parameters: %w", err),
		}

		return
	}

	info := &Info{
		Name:          w.cfg.Name,
		Birthday:      walletInfo.Birthday,
		BirthdayBlock: w.birthdayBlock,
		Backend:       w.cfg.Chain.BackEnd(),
		ChainParams:   &chainParams,
		Locked:        !w.state.isUnlocked(),
		SyncedTo:      syncedTo,
	}

	r.respChan <- infoResp{info: info}
}

// Resync rewinds the wallet's synchronization state to a specific block
// height and waits until the syncer commits the rewound sync state (or fails,
// cancels, or stops) before returning. Forward catch-up then runs
// asynchronously.
//
// This is part of the Controller interface.
func (w *Wallet) Resync(ctx context.Context, startHeight uint32) error {
	return w.submitRescanRequest(
		ctx, scanTypeRewind, startHeight, nil,
	)
}

// Rescan initiates a targeted rescan of the selected accounts starting from
// the given block height. This operation scans for relevant transactions
// without rewinding the wallet's global synchronization state.
//
// Targets are resolved before the call returns: ByName selects a derived or
// imported XPub account, and ByNumber selects a wallet-derived account only.
// Selectors naming the same account scan it once. The call returns
// ErrAccountNotFound for a missing target, including an imported account
// selected by number and the keyless "imported" raw-import alias, and
// ErrNoChainSyncRecoveryTarget for an account stored with NoChainSync. Any
// rejected target fails the whole request before a scan starts.
//
// The scan itself runs asynchronously. Only the selected accounts derive new
// addresses, while every persisted address and watched output outside
// NoChainSync accounts stays watched, raw imports included. Raw imports cannot
// be selected, so a wallet with no selectable account recovers their history
// with Resync instead, which rewinds the wallet: pass the height before the
// first block to scan, because that height becomes the synced tip.
func (w *Wallet) Rescan(ctx context.Context, startHeight uint32,
	targets []AccountSelector) error {

	if len(targets) == 0 {
		return ErrNoScanTargets
	}

	for _, target := range targets {
		err := target.validate()
		if err != nil {
			return err
		}
	}

	// Targets are resolved before this call returns, so the scan never reads
	// the caller's slice afterwards.
	return w.submitRescanRequest(
		ctx, scanTypeTargeted, startHeight, targets,
	)
}

// submitRescanRequest admits a scan description before chain access.
func (w *Wallet) submitRescanRequest(ctx context.Context, typ scanType,
	startHeight uint32, targets []AccountSelector) error {

	// Ensure the wallet is running and synced.
	err := w.state.validateSynced()
	if err != nil {
		return err
	}

	// sendReq may still choose a ready request loop over a canceled context,
	// so reject a canceled caller before it can admit unobserved scan work.
	err = ctx.Err()
	if err != nil {
		return err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := rescanReq{
		reqCtx:      reqCtx{ctx: ctx},
		typ:         typ,
		startHeight: startHeight,
		targets:     targets,
		respChan:    make(chan rescanResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return err
	}

	// Targeted scans preserve settled admission semantics: once accepted by
	// mainLoop, wait for the transfer outcome even if caller cancellation
	// arrives so an accepted scan cannot be hidden from the caller.
	if typ == scanTypeTargeted {
		resp := <-r.respChan

		return resp.err
	}

	// Rewind scans observe caller cancellation both during mailbox handoff
	// and while waiting outside mainLoop for the syncer to commit rewind.
	resp, err := waitForReq(ctx, r.respChan)
	if err != nil {
		return err
	}

	if resp.err != nil {
		return resp.err
	}

	return w.waitForRewindCommit(ctx, resp.done)
}

// waitForRewindCommit blocks outside mainLoop until a rewind request commits
// in the syncer, the caller cancels, or the wallet stops.
func (w *Wallet) waitForRewindCommit(ctx context.Context,
	done <-chan error) error {

	select {
	case err := <-done:
		return err

	case <-ctx.Done():
		return ctx.Err()

	case <-w.lifetimeCtx.Done():
		// Check done non-blockingly first so a rewind that already
		// signaled before shutdown reports its true outcome. If
		// shutdown races in the narrow window after the database
		// commits the rewind and before handleScanReq writes done,
		// returning ErrWalletStopped is acceptable because the wallet
		// is actively shutting down and the committed height will be
		// resynced cleanly on the next startup.
		select {
		case err := <-done:
			return err
		default:
			return ErrWalletStopped
		}
	}
}

// handleRescanReq validates an accepted scan and transfers it to the syncer.
// Targeted scans acknowledge transfer immediately; rewind scans also return
// the completion channel resolved when the rewind commits.
func (w *Wallet) handleRescanReq(r rescanReq) {
	startHeight := r.startHeight

	// BlockStamp.Height is int32, so we need to ensure the requested
	// startHeight does not exceed math.MaxInt32.
	if startHeight > math.MaxInt32 {
		r.respChan <- rescanResp{
			err: fmt.Errorf(
				"%w: %d", ErrStartHeightTooLarge, startHeight,
			),
		}

		return
	}

	startHeightInt32 := int32(startHeight)

	// Resolve targeted accounts before any chain access so a bad target
	// fails the call instead of the background scan. Admission is settled
	// once mainLoop accepts the request, so read under the Wallet lifetime
	// rather than the caller context (ADR 0015 §3.2).
	var (
		targets []scanTarget
		err     error
	)
	if r.typ == scanTypeTargeted {
		targets, err = w.resolveRescanTargets(w.lifetimeCtx, r.targets)
		if err != nil {
			r.respChan <- rescanResp{err: err}

			return
		}
	}

	// Fetch the current best block to ensure we don't resync past the tip.
	_, bestHeightInt32, err := w.cfg.Chain.GetBestBlock()
	if err != nil {
		r.respChan <- rescanResp{
			err: fmt.Errorf("unable to get chain tip: %w", err),
		}

		return
	}

	if startHeightInt32 > bestHeightInt32 {
		r.respChan <- rescanResp{
			err: fmt.Errorf("%w: start height %d is greater than "+
				"current chain tip %d", ErrStartHeightTooHigh,
				startHeight, bestHeightInt32),
		}

		return
	}

	// Submit the rescan request to the syncer.
	req := &scanReq{
		typ: r.typ,
		startBlock: waddrmgr.BlockStamp{
			Height: startHeightInt32,
		},
		targets: targets,
	}

	// Targeted scans stay bound strictly to Wallet lifetime once admitted
	// (ADR 0015 §3.2). Rewind scans additionally observe caller
	// cancellation during mailbox handoff and carry a 1-buffered done
	// channel resolved when the syncer commits the rewind.
	scanCtx := w.lifetimeCtx
	if r.typ == scanTypeRewind {
		req.done = make(chan error, 1)

		var cancel context.CancelFunc

		scanCtx, cancel = context.WithCancel(r.ctx)

		stopAfter := context.AfterFunc(w.lifetimeCtx, cancel)
		defer func() {
			stopAfter()
			cancel()
		}()
	}

	err = w.sync.requestScan(scanCtx, req)
	if err != nil {
		r.respChan <- rescanResp{err: err}

		return
	}

	r.respChan <- rescanResp{done: req.done}
}

// mainLoop is the central event loop for the wallet, responsible for
// coordinating and serializing all lifecycle and authentication requests. It
// manages the transition between locked and unlocked states and handles the
// automatic locking of the wallet after a specified duration.
func (w *Wallet) mainLoop() {
	defer w.wg.Done()

	// Capture the readiness channel once on loop entry so mainLoop selects
	// on coalesced live-ready notifications without locking.
	syncReady := w.sync.syncReadyChan()

	for {
		select {
		case req := <-w.requestChan:
			w.handleControlReq(req)

		// A coalesced readiness signal from the syncer wakes all
		// parked WaitForSync callers when live-ready.
		case <-syncReady:
			w.notifySyncWaiters()

		// The auto-lock timer has expired. We trigger a lock with a
		// dummy response channel to avoid nil checks in the handler.
		case <-w.lockTimer.C:
			log.Infof("Auto-lock timeout fired, locking wallet")
			w.handleLockReq(newLockReq())

		// The wallet is shutting down. We exit the main loop.
		case <-w.lifetimeCtx.Done():
			w.lockTimer.Stop()

			// Parked callers select on lifetimeCtx.Done directly, so
			// dropping the slice lets GC reclaim waiter channels.
			w.waitSyncReqs = nil

			return
		}
	}
}

// handleControlReq dispatches one incoming request either inline on mainLoop
// or in a tracked worker goroutine.
func (w *Wallet) handleControlReq(req any) {
	switch r := req.(type) {
	// Perform the unlock.
	case unlockReq:
		w.handleUnlockReq(r)

	// Perform an explicit lock and stop the timer.
	case lockReq:
		w.handleLockReq(r)

	// Rotate wallet passphrases.
	case changePassphraseReq:
		w.handleChangePassphraseReq(r)

	// Cleanup is a control request; acknowledge it inline without
	// launching another handler to close the same channels.
	case cancelTxSubscriptionReq:
		w.cancelTxSubscription(r.sub)

	// Register WaitForSync inline so waitSyncReqs stays owned exclusively
	// by mainLoop without locking.
	case waitSyncReq:
		w.handleWaitSyncReq(r)

	default:
		// Non-control requests run concurrently. Register the handler
		// before launch so Stop drains every accepted request.
		w.wg.Add(1)

		go w.handleReq(req)
	}
}

// reqCtx carries caller cancellation and values across the Wallet request
// boundary. Keeping the context in one embedded type centralizes the bounded
// retention contract and its lint exemption for every routed request.
type reqCtx struct {
	//nolint:containedctx // Store calls must inherit the caller context.
	ctx context.Context
}

// handleReq owns completion bookkeeping for requests accepted by mainLoop. Its
// type switch is the single routing table for concurrent public method work.
// Component responses have capacity one and each handler sends exactly once,
// so delivery cannot block even before the admitted caller receives its result.
//
//nolint:cyclop,gocyclo,funlen // Enumerate all request routes in one table.
func (w *Wallet) handleReq(req any) {
	defer w.wg.Done()

	switch r := req.(type) {
	// Subscription handlers remain joined until their stream closes.
	case subscribeTxnsReq:
		w.handleSubscribeTxns(r)

	case infoReq:
		w.handleInfo(r)

	case rescanReq:
		w.handleRescanReq(r)

	case newBulkAddressesReq:
		w.handleNewBulkAddresses(r)

	case allocateNextKeyReq:
		// Keep key allocation joined to the same shutdown drain as receiving.
		w.handleAllocateNextKey(r)

	case newAddressReq:
		w.handleNewAddress(r)

	case getAddressInfoReq:
		w.handleGetAddressInfo(r)

	case listAddressesReq:
		w.handleListAddresses(r)

	case importPublicKeyReq:
		w.handleImportPublicKey(r)

	case importTaprootScriptReq:
		w.handleImportTaprootScript(r)

	case scriptForOutputReq:
		w.handleScriptForOutput(r)

	case getDerivationInfoReq:
		w.handleGetDerivationInfo(r)

	case listUnspentReq:
		w.handleListUnspent(r)

	case getUtxoReq:
		w.handleGetUtxo(r)

	case leaseOutputReq:
		w.handleLeaseOutput(r)

	case releaseOutputReq:
		w.handleReleaseOutput(r)

	case listLeasedOutputsReq:
		w.handleListLeasedOutputs(r)

	case getTxReq:
		w.handleGetTx(r)

	case listTxnsReq:
		w.handleListTxns(r)

	case labelTxReq:
		w.handleLabelTx(r)

	case deleteUnconfirmedTxReq:
		w.handleDeleteUnconfirmedTx(r)

	case createTransactionReq:
		w.handleCreateTransaction(r)

	case checkMempoolAcceptanceReq:
		w.handleCheckMempoolAcceptance(r)

	case broadcastReq:
		w.handleBroadcast(r)

	// Background retries cannot acquire explicit submission authority.
	case rebroadcastReq:
		w.handleRebroadcast(r)

	case derivePubKeyReq:
		w.handleDerivePubKey(r)

	case ecdhReq:
		w.handleECDH(r)

	case signDigestReq:
		w.handleSignDigest(r)

	case unlockingScriptReq:
		w.handleComputeUnlockingScript(r)

	case rawSigReq:
		w.handleComputeRawSig(r)

	case derivePrivKeyReq:
		w.handleDerivePrivKey(r)

	case privKeyForAddressReq:
		w.handleGetPrivKeyForAddress(r)

	case decorateInputsReq:
		w.handleDecorateInputs(r)

	case fundPsbtReq:
		w.handleFundPsbt(r)

	case signPsbtReq:
		w.handleSignPsbt(r)

	case finalizePsbtReq:
		w.handleFinalizePsbt(r)

	case newAccountReq:
		w.handleNewAccount(r)
	case newBatchAccountsReq:
		w.handleNewBatchAccounts(r)
	case renameAccountReq:
		w.handleRenameAccount(r)
	case importAccountReq:
		w.handleImportAccount(r)
	case getAccountReq:
		w.handleGetAccount(r)
	case listAccountsReq:
		w.handleListAccounts(r)
	default:
		log.Errorf("Wallet received unknown request type: %T", req)
	}
}

// verifyBirthday performs a sanity check on the wallet's birthday block to
// ensure it is set and valid, and prepares the native scan's birthday hint.
//
// Logical Steps:
//  1. Fetch the current birthday block from the database.
//  2. If the block is already verified, initialize the memory cache and
//     return.
//  3. If the block is missing or unverified, fetch the wallet's birthday
//     timestamp.
//  4. Use the chain backend to locate a suitable block matching the
//     birthday timestamp.
//  5. Persist the new birthday block, mark it as verified, and update the
//     wallet's sync tip to this point to ensure a clean rescan range.
//  6. Update the memory cache.
func (w *Wallet) verifyBirthday(ctx context.Context) error {
	walletInfo, err := w.store.GetWallet(ctx, w.cfg.Name)
	if err != nil {
		log.Errorf("Unable to sanity check wallet birthday block: %v", err)

		return fmt.Errorf("get wallet birthday: %w", err)
	}

	// Address requests can activate Neutrino as soon as we publish Started.
	// Reuse this startup read before either background loop can start, even
	// when the birthday block below is already verified.
	if client, ok := w.cfg.Chain.(*chain.NeutrinoClient); ok {
		client.SetStartTime(walletInfo.Birthday)
	}

	// If the birthday block has already been verified, we initialize the
	// cache and exit our sanity check to avoid redundant lookups.
	if walletInfo.BirthdayBlock != nil {
		birthdayBlock, err := db.BlockStampFromBlock(
			walletInfo.BirthdayBlock,
		)
		if err != nil {
			return fmt.Errorf("decode birthday block: %w", err)
		}

		log.Infof("Birthday block verified: height=%d, hash=%v",
			birthdayBlock.Height, birthdayBlock.Hash)
		w.birthdayBlock = birthdayBlock

		return nil
	}
	// Otherwise, we'll attempt to locate a better one now that we have
	// access to the chain.
	timestamp := walletInfo.Birthday

	newBirthdayBlock, err := locateBirthdayBlock(w.cfg.Chain, timestamp)
	if err != nil {
		log.Errorf("Unable to sanity check wallet birthday "+
			"block: %v", err)

		return fmt.Errorf("locate birthday block: %w", err)
	}

	storeBlock, err := db.BlockFromBlockStamp(*newBirthdayBlock)
	if err != nil {
		return fmt.Errorf("block from stamp: %w", err)
	}

	// Persist the located birthday and sync origin together so the next
	// startup can reuse the verified block without another chain search.
	err = w.store.UpdateWallet(
		ctx, db.UpdateWalletParams{
			WalletID:      walletInfo.ID,
			BirthdayBlock: storeBlock,
			SyncedTo:      storeBlock,
		},
	)
	if err != nil {
		log.Errorf("Unable to sanity check wallet birthday "+
			"block: %v", err)

		return fmt.Errorf("update birthday block: %w", err)
	}

	w.birthdayBlock = *newBirthdayBlock

	return nil
}

// resultChan is a generic channel for returning errors to callers.
type resultChan chan error

// unlockReq requests the wallet to be unlocked.
type unlockReq struct {
	req  UnlockRequest
	resp resultChan
}

// lockReq requests the wallet to be locked.
type lockReq struct {
	resp resultChan
}

// changePassphraseReq owns selected passphrase copies until rejection or
// handler completion, independently of the caller's wait lifetime.
type changePassphraseReq struct {
	req  ChangePassphraseRequest
	resp resultChan
}

// newUnlockReq creates a new unlock request with a buffered response channel.
// We use this constructor to ensure that the response channel is always
// correctly initialized and buffered, preventing the main loop from blocking
// when reporting the result.
func newUnlockReq(req UnlockRequest) unlockReq {
	return unlockReq{
		req:  req,
		resp: make(resultChan, 1),
	}
}

// newLockReq creates a new lock request with a buffered response channel.
func newLockReq() lockReq {
	return lockReq{
		resp: make(resultChan, 1),
	}
}

// newChangePassphraseReq owns selected inputs and buffers the handler's result
// so caller cancellation cannot change its credentials or block completion.
func newChangePassphraseReq(req ChangePassphraseRequest) changePassphraseReq {
	// Retain only selected halves. Clone preserves nil versus empty values
	// while isolating secrets from caller reuse after cancellation.
	owned := ChangePassphraseRequest{
		ChangePublic:  req.ChangePublic,
		ChangePrivate: req.ChangePrivate,
	}
	if req.ChangePublic {
		owned.PublicOld = bytes.Clone(req.PublicOld)
		owned.PublicNew = bytes.Clone(req.PublicNew)
	}

	if req.ChangePrivate {
		owned.PrivateOld = bytes.Clone(req.PrivateOld)
		owned.PrivateNew = bytes.Clone(req.PrivateNew)
	}

	return changePassphraseReq{
		req:  owned,
		resp: make(resultChan, 1),
	}
}

// clearPassphrases erases the request's secret copies after its owner finishes.
func (r changePassphraseReq) clearPassphrases() {
	// The constructor excludes caller-backed slices, so erasure cannot alter
	// caller buffers, including any ignored passphrase half.
	clear(r.req.PublicOld)
	clear(r.req.PublicNew)
	clear(r.req.PrivateOld)
	clear(r.req.PrivateNew)
}

// handleUnlockReq processes an incoming request to unlock the wallet. It
// authenticates the provided passphrase against the database and, on success,
// transitions the wallet to the unlocked state.
func (w *Wallet) handleUnlockReq(req unlockReq) {
	// First, validate that the wallet is in a state that allows unlocking.
	err := w.state.canUnlock()
	if err != nil {
		req.resp <- err
		return
	}

	// Attempt to unlock the key vault. The vault has no auto-lock of its
	// own; the controller keeps owning the auto-lock schedule through its
	// lockTimer below.
	err = w.keyVault.Unlock(w.lifetimeCtx, req.req.Passphrase)
	if err != nil {
		req.resp <- err
		return
	}

	// On success, update the atomic wallet state to reflect that we are
	// now unlocked.
	w.state.toUnlocked()

	// Handle auto-lock timer. If a timeout is specified, we reset the
	// timer to fire in the future. Otherwise, we stop the timer to disable
	// auto-locking.
	duration := req.req.Timeout
	if duration > 0 {
		w.lockTimer.Reset(duration)
	} else if !w.lockTimer.Stop() {
		// If the timer has already fired, we drain its channel to
		// prevent a stale signal from being processed by the main
		// loop, which would cause an immediate, unexpected lock.
		select {
		case <-w.lockTimer.C:
		default:
		}
	}

	// Always report the result back to the caller.
	req.resp <- nil
}

// handleLockReq processes an incoming request to lock the wallet. It clears
// any cached private key material from memory and transitions the wallet to
// the locked state.
func (w *Wallet) handleLockReq(req lockReq) {
	// First, validate that the wallet is in a state that allows locking.
	err := w.state.canLock()
	if err != nil {
		req.resp <- err
		return
	}

	// Stop the auto-lock timer since the wallet is now explicitly locked.
	if !w.lockTimer.Stop() {
		// Drain the channel if the timer has already fired to ensure
		// we don't process a stale lock signal in the next iteration.
		select {
		case <-w.lockTimer.C:
		default:
		}
	}

	// Signal the key vault to lock, clearing sensitive data. Lock is void
	// and idempotent: the vault swallows an already-locked condition and
	// logs any other failure internally.
	w.keyVault.Lock()

	// Synchronize the wallet's high-level state to 'locked'.
	w.state.toLocked()

	// Report the result back to the caller.
	req.resp <- nil
}

// handleChangePassphraseReq processes a request to rotate the wallet's
// passphrase, re-wrapping the persisted key material under the new one.
//
//nolint:staticcheck // Bridges the legacy kvdb public-passphrase fields.
func (w *Wallet) handleChangePassphraseReq(req changePassphraseReq) {
	// The handler owns erasure after admission, including every error exit
	// and completion after the caller has stopped waiting.
	defer req.clearPassphrases()

	// First, validate that the wallet is in a state that allows changing
	// the passphrase.
	err := w.state.canChangePassphrase()
	if err != nil {
		req.resp <- err
		return
	}

	// The vault owns the encryption boundary, so it performs the rotation.
	// Both halves travel together: kvdb applies them in one transaction,
	// and SQL refuses a request naming the public half before touching
	// anything.
	params := keyvault.ChangePassphraseParams{}
	if req.req.ChangePublic {
		params.PublicOld = req.req.PublicOld
		if params.PublicOld == nil {
			params.PublicOld = []byte{}
		}

		params.PublicNew = req.req.PublicNew
	}

	if req.req.ChangePrivate {
		params.PrivateOld = req.req.PrivateOld
		if params.PrivateOld == nil {
			params.PrivateOld = []byte{}
		}

		params.PrivateNew = req.req.PrivateNew
	}

	// Preserve runtime values without letting caller or runtime cancellation
	// abort accepted rotation. The one-minute budget is cooperative; stop
	// still joins this synchronous handler without a hard completion bound.
	ctx, cancel := context.WithTimeout(
		context.WithoutCancel(w.lifetimeCtx), time.Minute,
	)
	defer cancel()

	err = w.keyVault.ChangePassphrase(ctx, params)
	if err != nil {
		req.resp <- err
		return
	}

	// Report the result back to the caller.
	req.resp <- err
}

// sendReq transfers an operation request to mainLoop, which makes receipt the
// Wallet-owned admission point. A successful send means shutdown must drain
// the accepted handler; cancellation before receipt leaves no admitted work.
func (w *Wallet) sendReq(ctx context.Context, req any) error {
	select {
	case w.requestChan <- req:
		return nil

	case <-w.lifetimeCtx.Done():
		return ErrWalletStopped

	case <-ctx.Done():
		return ctx.Err()
	}
}

// waitForReq waits for a typed result after sendReq has transferred ownership
// to mainLoop. It intentionally observes only caller cancellation: Wallet
// shutdown must continue draining the accepted handler, whose response channel
// is buffered so completion never depends on the caller remaining present.
func waitForReq[T any](ctx context.Context, respChan <-chan T) (T, error) {
	select {
	case result := <-respChan:
		return result, nil

	case <-ctx.Done():
		var zero T

		return zero, ctx.Err()
	}
}
