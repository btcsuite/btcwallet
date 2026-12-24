package wallet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/btcutil/v2/gcs/builder"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

var (
	// ErrCFiltersUnavailable is returned when the chain backend cannot
	// serve compact filters.
	ErrCFiltersUnavailable = errors.New("cfilters unavailable")

	// ErrUnknownSyncMethod is returned when an unknown synchronization
	// method is specified.
	ErrUnknownSyncMethod = errors.New("unknown sync method")

	// ErrScanBatchEmpty is returned when a scan batch contains no blocks.
	ErrScanBatchEmpty = errors.New("scan batch empty")

	// ErrUnknownRescanJobType is returned when an unknown rescan job type
	// is encountered.
	ErrUnknownRescanJobType = errors.New("unknown rescan job type")

	// ErrInvalidStartHeight is returned when a resync or rescan is
	// requested with an invalid start height (e.g., zero if not allowed).
	ErrInvalidStartHeight = errors.New("invalid start height")

	// ErrStartHeightTooHigh is returned when a resync or rescan is
	// requested with a start height that is greater than the current
	// chain tip.
	ErrStartHeightTooHigh = errors.New("start height is greater than " +
		"current chain tip")

	// ErrStartHeightTooLarge is returned when a resync or rescan is
	// requested with a start height that exceeds the maximum value of
	// an int32, which is the underlying type for block heights.
	ErrStartHeightTooLarge = errors.New("start height too large, exceeds " +
		"maximum int32 value")

	// ErrNoScanTargets is returned when a targeted rescan is requested with
	// no targets.
	ErrNoScanTargets = errors.New("at least one target must be specified")

	// ErrEventSubscriptionClosed is returned when the active chain event
	// subscription closes unexpectedly or overflows its block event buffer,
	// leaving the wallet unable to process chain events. The controller
	// stops the Wallet for a source closure, but retries the sync loop when
	// the wrapped cause is chain.ErrEventSubscriptionBufferFull.
	ErrEventSubscriptionClosed = errors.New(
		"chain event subscription closed",
	)

	// errShortBlocksReply is returned when a chain backend returns a
	// different number of blocks than requested by GetBlocks.
	errShortBlocksReply = errors.New("short blocks reply")
)

const (
	// syncStateSwitchThreshold is the number of blocks behind the chain
	// tip at which the wallet switches to the "Syncing" state. Gaps
	// smaller than this are handled silently (blocking DB lock) to avoid
	// disrupting UX with "Wallet Busy" errors for minor lags.
	//
	// Value 6 (approx 1 hour) is chosen based on a balance of two factors:
	//
	// 1. Database Contention: Synchronization requires a database write
	//    lock. Processing 6 blocks typically takes less than 1 second,
	//    which is an acceptable duration for other operations (like
	//    CreateTx) to block (wait) on the database lock. Gaps larger than
	//    this would result in noticeable UI hangs, so we switch to the
	//    explicit "Syncing" state which allows the wallet to return an
	//    immediate error instead of blocking.
	//
	// 2. Data Integrity vs. UX: While in a silent sync, the wallet might
	//    allow the user to initiate actions based on slightly outdated
	//    data (e.g., spending an output that was actually spent in one of
	//    the missing blocks). For a 6-block gap, the risk is minimal, and
	//    such transactions would be rejected by the network mempool or
	//    miners. However, for large gaps, the risk of false "Insufficient
	//    Funds" errors or extremely inaccurate fee estimates increases,
	//    making the explicit "Syncing" state a necessary safeguard.
	syncStateSwitchThreshold = 6

	// scanAddressPageLimit is the store page size used when loading recovery
	// scan addresses.
	scanAddressPageLimit = 1000
)

// syncState represents the synchronization status of the wallet with the
// blockchain.
type syncState uint32

const (
	// syncStateBackendSyncing indicates the wallet is waiting for the
	// chain backend to finish syncing.
	syncStateBackendSyncing syncState = iota

	// syncStateSyncing indicates live processing is not ready while the
	// wallet catches up, rewinds, or waits to retry a failed sync worker.
	syncStateSyncing

	// syncStateSynced indicates the wallet is running and synced to the
	// chain tip.
	syncStateSynced

	// syncStateRescanning indicates a historical scan of user-provided
	// targets without rewinding the Wallet's live synchronization tip.
	syncStateRescanning

	// syncStateLiveSyncing indicates an already-synced wallet with an open
	// live subscription is committing a catch-up batch (starting from its
	// prior committed tip within the catch-up window) and refreshing live
	// watches before ensureSyncedAtTip restores syncStateSynced. Live
	// readiness stays revoked, while tx creation stays admitted through
	// both commit and watch registration.
	syncStateLiveSyncing
)

// String returns the string representation of a syncState.
func (s syncState) String() string {
	switch s {
	case syncStateBackendSyncing:
		return "backend-syncing"

	case syncStateSyncing:
		return "syncing"

	case syncStateSynced:
		return "synced"

	case syncStateRescanning:
		return "rescanning"

	case syncStateLiveSyncing:
		return "live-syncing"

	default:
		return "unknown sync state"
	}
}

// isLiveReady reports whether live chain delivery is active at the tip.
func (s syncState) isLiveReady() bool {
	return s == syncStateSynced || s == syncStateRescanning
}

// admitsTxCreation reports whether the Store reflects the chain tip closely
// enough for coin selection. An already-synced wallet keeps admitting tx
// creation from its prior committed tip across a watch-adding catch-up batch
// commit and its live watch registration.
func (s syncState) admitsTxCreation() bool {
	return s == syncStateSynced || s == syncStateLiveSyncing
}

// scanType represents the type of rescan being requested.
type scanType uint8

const (
	// scanTypeRewind represents a full rescan which rewinds the wallet's
	// state to a specific point and scans forward.
	scanTypeRewind scanType = iota

	// scanTypeTargeted represents a targeted rescan for specific addresses
	// or accounts without altering the global sync state.
	scanTypeTargeted
)

// scanReq is an internal request to perform a rescan.
type scanReq struct {
	// typ specifies the type of rescan to perform.
	typ scanType

	// startBlock specifies the block height and hash to start the rescan
	// from.
	startBlock waddrmgr.BlockStamp

	// targets specifies the caller-selected accounts for targeted rescans.
	targets []AccountSelector

	// resolvedTargets caches the Pass-1 resolved immutable identities so
	// follow-up tail passes never re-resolve mutable names or numbers. A
	// single Pass-1 worker writes it before <-scan.done releases tail passes.
	resolvedTargets []scanTarget

	// done, when non-nil, is a 1-buffered channel resolved once by
	// handleScanReq after a rewind commits or fails. Targeted rescans
	// leave done nil.
	done chan error
}

// finish reports the terminal rewind commit outcome to a waiting caller when
// the request carries a completion channel.
func (r *scanReq) finish(err error) {
	if r.done != nil {
		r.done <- err
	}
}

// scanTarget is the internal, identity-aware form of a targeted-rescan
// account resolved once on Pass 1 from a single account snapshot. Carrying
// immutable (Scope, AccountID) prevents tail passes from drifting on renames.
type scanTarget struct {
	// Scope is the key scope of the targeted account.
	Scope waddrmgr.KeyScope

	// AccountID is the durable store row ID resolved for the account, or
	// nil when Keyless is true.
	AccountID *uint32

	// Keyless identifies the legacy raw-import bucket (or any account
	// without an HD xpub), which contributes no recovery horizon.
	Keyless bool
}

// scanAccountIDKey indexes accounts by scope and immutable store row ID.
type scanAccountIDKey struct {
	scope waddrmgr.KeyScope
	id    uint32
}

// scanAccountNameKey indexes accounts by scope and unique account name.
type scanAccountNameKey struct {
	scope waddrmgr.KeyScope
	name  string
}

// storeScanAccount is one recovery account snapshot loaded through the Store.
// It carries the two identities waddrmgr.AccountProperties cannot: the durable
// store row ID stamped onto every horizon the scan emits, and the real BIP44
// account number a store-native deriver records in its derivation params.
type storeScanAccount struct {
	// props is the horizon snapshot recovery state consumes. Its
	// AccountNumber is keyed by the account's durable store row ID
	// (*info.AccountID) for both full and targeted scans so an imported
	// account never collides with a derived account owning the same BIP44
	// number.
	props *waddrmgr.AccountProperties

	// accountID is the durable store row identity of the account, or nil
	// when the backend exposes none. It is stamped onto emitted horizons so
	// a later account rename cannot break horizon extension.
	accountID *uint32

	// derivedAccountNumber is the known BIP44 component, nil only for a
	// numberless import. A known imported number does not mean the wallet
	// derived the account key; lookahead still uses the account's own xpub.
	derivedAccountNumber *uint32
}

// scanResult holds the result of processing a single block during a batch
// scan.
type scanResult struct {
	// BlockProcessResult embeds the results of filtering the block.
	*BlockProcessResult

	// meta contains block metadata (hash, height, time).
	meta *wtxmgr.BlockMeta

	// parentHash preserves fetched ancestry until the live commit boundary.
	parentHash chainhash.Hash
}

// chainProcessor abstracts Wallet event processing and recovery, allowing
// Wallet and controller tests to replace the existing worker.
type chainProcessor interface {
	// run executes the main synchronization loop.
	run(ctx context.Context) error

	// requestScan submits a rescan job to the syncer.
	requestScan(ctx context.Context, req *scanReq) error

	// syncState returns the current synchronization state.
	syncState() syncState

	// syncedTo reads the processed wallet tip with the caller's context so
	// eligibility decisions use committed wallet state.
	syncedTo(ctx context.Context) (waddrmgr.BlockStamp, error)

	// watchAddrs must be called after addrs are persisted. For any
	// non-empty set, it signals an in-flight catch-up scanBatch to
	// reconcile persisted addresses before advancing SyncedTo, and
	// forwards them to the active subscription when one is attached.
	watchAddrs(ctx context.Context, addrs []address.Address) error

	// syncReadyChan returns a 1-buffered channel that receives a coalesced
	// notification whenever the syncer enters a live-ready state.
	syncReadyChan() <-chan struct{}
}

// txManager combines the Wallet capabilities used by the syncer for
// publication and notification after successful commits.
type txManager interface {
	txRebroadcaster
	txNotifier
}

// Wallet supplies both capabilities through the same private dependency.
var _ txManager = (*Wallet)(nil)

// syncer is a stateless blocking worker responsible for synchronizing the
// wallet with the blockchain. It operates within the lifecycle provided by the
// caller via context and manages the chain loop, scanning, and reorg handling.
type syncer struct {
	// cfg holds the configuration parameters for the syncer.
	cfg Config

	// addrStore is the address and key manager.
	addrStore waddrmgr.AddrStore

	// txStore is the transaction manager.
	txStore wtxmgr.TxStore

	// store is the transitional database store used by migrated runtime paths.
	store db.Store

	// walletID is the database wallet identifier used by store-backed paths.
	walletID uint32

	// state tracks the chain synchronization status.
	state atomic.Uint32

	// scanReqChan is the internal mailbox used to receive scan requests
	// from the controller. It is buffered to ensure that submitting a
	// request does not unnecessarily block the calling goroutine.
	scanReqChan chan *scanReq

	// txManager rebroadcasts unmined transactions and announces committed
	// observations while Wallet retains subscriber state and lifecycle.
	txManager txManager

	// sub holds the active per-Wallet chain event subscription while
	// synced, or nil while catching up, rewinding, or waiting for retry.
	sub atomic.Pointer[chain.EventSubscription]

	// pendingTxNotifications retains committed block tx hashes in FIFO
	// order (capped at TxSubscriptionQueueLimit) until ensureSyncedAtTip.
	pendingTxNotifications []chainhash.Hash

	// activeAccountRescan tracks the sole background account rescan worker,
	// or nil when no account rescan is running.
	activeAccountRescan *accountRescan

	// inLiveMode tracks whether the syncer is currently serving
	// steady-state live events so runSyncStep skips redundant
	// advanceChainSync and broadcastUnminedTxns calls. Owned exclusively by
	// syncer.run.
	inLiveMode bool

	// liveOutPoints holds the outpoints already registered on the active
	// subscription by refreshLiveWatches or watchTxInputs, so a redelivered
	// unconfirmed transaction does not register its inputs again. Cleared
	// when the subscription is retired. Owned exclusively by syncer.run.
	liveOutPoints map[wire.OutPoint]struct{}

	// watchGen counts non-empty watchAddrs calls so an in-flight scanBatch
	// reconciles newly persisted addresses before advancing SyncedTo.
	watchGen atomic.Uint64

	// syncReady receives non-blocking coalesced readiness notifications
	// whenever the syncer transitions into a live-ready state.
	syncReady chan struct{}
}

// A compile-time assertion to ensure that syncer implements chainProcessor.
var _ chainProcessor = (*syncer)(nil)

// closeSubscription retires any active chain event subscription so live
// notifications stop arriving while the syncer catches up, rewinds, or exits.
func (s *syncer) closeSubscription() {
	// Retiring the subscription always exits live mode so the next sync
	// step runs advanceChainSync before reading live events, even when sub
	// was already nil on worker exit.
	s.inLiveMode = false
	s.liveOutPoints = nil

	sub := s.sub.Swap(nil)
	if sub == nil {
		return
	}

	(*sub).Cancel()
}

// openSubscription enrolls a fresh chain event subscription, publishes it for
// concurrent watchAddrs callers, installs the persisted watch set, and enables
// block notifications. On error, the subscription is closed before returning.
func (s *syncer) openSubscription(ctx context.Context) error {
	sub := s.cfg.Chain.SubscribeChainEvents(ctx)

	// Publish the subscription before reading the persisted watch set so a
	// concurrent NewAddress or Broadcast registers directly on sub instead
	// of landing between LoadWatchSet and publication.
	s.sub.Store(&sub)

	err := s.refreshLiveWatches(ctx, sub)
	if err != nil {
		select {
		case <-sub.Done():
			return s.handleSubClosed(ctx, sub)
		default:
		}

		s.closeSubscription()

		return err
	}

	// Explicitly request connected/disconnected block notifications. Only
	// the bitcoind and neutrino wrappers enable block notifications as a
	// side effect of WatchAddrsFromTip; btcd's NotifyReceived registers
	// only address notifications, so without this call a btcd-backed wallet
	// would stop receiving live block connect/disconnect events. The call
	// is idempotent on wrappers that already enabled notifications.
	err = s.cfg.Chain.NotifyBlocks()
	if err != nil {
		s.closeSubscription()

		return fmt.Errorf("unable to start block notifications: %w",
			err)
	}

	return nil
}

// watchAddrs increments watchGen for any non-empty watch set so an in-flight
// scanBatch reconciles newly persisted addresses before advancing SyncedTo,
// and forwards watches to the active subscription when one is attached.
func (s *syncer) watchAddrs(ctx context.Context,
	addrs []address.Address) error {

	// Signal any in-flight catch-up batch, including small-gap ones.
	if len(addrs) > 0 {
		s.watchGen.Add(1)
	}

	sub := s.sub.Load()
	if sub == nil {
		return nil
	}

	// Propagate all subscription errors directly, including
	// context.Canceled if closeSubscription concurrently retires sub
	// during a large-gap transition, rewind, or transient sync exit.
	// Failing that narrow race window is safe: persisted addresses remain
	// intact (and SQL reuses the unused child on retry), and broadcast
	// aborts before sending the raw tx rather than suppressing
	// subscription errors to nil.
	return (*sub).WatchAddrs(ctx, addrs)
}

// refreshLiveWatches registers stored addresses and outpoints on the given
// subscription. The Store selects the addresses and outputs to watch.
func (s *syncer) refreshLiveWatches(ctx context.Context,
	sub chain.EventSubscription) error {

	// Read both interest groups together so retries cannot combine address
	// and output selections from separately timed storage snapshots.
	watches, err := s.store.LoadWatchSet(ctx, s.walletID)
	if err != nil {
		return fmt.Errorf("read watch set: %w", err)
	}

	var addrs []address.Address
	// Preserve the existing nil-address registration for empty snapshots.
	if len(watches.AddressScripts) > 0 {
		addrs = make([]address.Address, len(watches.AddressScripts))
	}

	for i, script := range watches.AddressScripts {
		addr, err := s.watchAddress(script)
		if err != nil {
			return fmt.Errorf("watch address script: %w", err)
		}

		addrs[i] = addr
	}

	// Wallet shutdown must still cancel registration. A later sync
	// initialization reads the persisted watch set again.
	err = sub.WatchAddrs(ctx, addrs)
	if err != nil {
		return fmt.Errorf("register addresses: %w", err)
	}

	if len(watches.Outputs) == 0 {
		return nil
	}

	// Pass each output's script along with its outpoint: Neutrino cannot
	// watch a spend without it.
	outputs := make([]chain.WatchedOutput, 0, len(watches.Outputs))
	for _, output := range watches.Outputs {
		outputs = append(outputs, chain.WatchedOutput{
			OutPoint: output.OutPoint,
			PkScript: output.PkScript,
		})
	}

	err = sub.WatchOutputs(ctx, outputs)
	if err != nil {
		return err
	}

	s.markLiveOutPoints(outputs)

	return nil
}

// watchTxInputs registers the foreign inputs of newly recorded unconfirmed
// transactions that the wallet owns, meaning they create or spend a credit,
// and of the recorded unmined transactions they descend from. A confirmed
// competitor that spends one of them is then delivered, and the store replaces
// the unconfirmed claimant without waiting for the next watch set load. This
// mirrors the owned branch rule of LoadWatchSet.
//
// A transaction recorded only because it spends a watched foreign input is not
// owned, so its inputs are not watched unless one of its outputs is already
// watched by an owned descendant that arrived earlier out of order. Outpoints
// already registered on the subscription are skipped. Bitcoin Core answers
// each new outpoint watch by redelivering its mempool spender, which is the
// transaction just recorded, so registering its inputs again on every delivery
// would never settle.
func (s *syncer) watchTxInputs(ctx context.Context,
	txns []db.CreateTxParams) error {

	sub := s.sub.Load()
	if sub == nil {
		return nil
	}

	var (
		outputs []chain.WatchedOutput
		visited = make(map[chainhash.Hash]struct{})
		queued  = make(map[wire.OutPoint]struct{})
	)
	for _, tx := range txns {
		txHash := tx.Tx.TxHash()

		detail, ok, err := s.unminedTxDetail(ctx, txHash)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		start, err := s.startsOwnedBranch(
			ctx, tx.Tx, txHash, detail, queued,
		)
		if err != nil {
			return err
		}

		if !start {
			continue
		}

		inputs, err := s.branchInputs(
			ctx, tx.Tx, detail, visited, queued,
		)
		if err != nil {
			return err
		}

		outputs = append(outputs, inputs...)
	}

	if len(outputs) == 0 {
		return nil
	}

	err := (*sub).WatchOutputs(ctx, outputs)
	if err != nil {
		return fmt.Errorf("watch unconfirmed tx inputs: %w", err)
	}

	s.markLiveOutPoints(outputs)

	return nil
}

// startsOwnedBranch reports whether tx should start a foreign-input watch
// walk: either the wallet owns an input or output of tx, or one of tx's
// outputs is still watched in the store's current watch set by a live owned
// descendant that arrived earlier out of order.
func (s *syncer) startsOwnedBranch(ctx context.Context, tx *wire.MsgTx,
	txHash chainhash.Hash, detail *db.TxDetailInfo,
	queued map[wire.OutPoint]struct{}) (bool, error) {

	if len(detail.OwnedInputs) > 0 || len(detail.OwnedOutputs) > 0 {
		return true, nil
	}

	var matched bool
	for i := range tx.TxOut {
		op := wire.OutPoint{Hash: txHash, Index: uint32(i)}
		if s.isWatchedOutPoint(op, queued) {
			matched = true

			break
		}
	}

	if !matched {
		return false, nil
	}

	// Confirm against the persisted watch set so an already-invalidated
	// child's stale liveOutPoints entry does not pull a non-owned parent's
	// inputs into live watches.
	watches, err := s.store.LoadWatchSet(ctx, s.walletID)
	if err != nil {
		return false, fmt.Errorf("verify watched parent %v: %w",
			txHash, err)
	}

	for i := range tx.TxOut {
		op := wire.OutPoint{Hash: txHash, Index: uint32(i)}
		if slices.ContainsFunc(watches.Outputs,
			func(o db.WatchedOutput) bool {
				return o.OutPoint == op
			}) {

			return true, nil
		}
	}

	return false, nil
}

// isWatchedOutPoint reports whether op is already registered on the active
// subscription or queued in the current batch.
func (s *syncer) isWatchedOutPoint(op wire.OutPoint,
	queued map[wire.OutPoint]struct{}) bool {

	if _, ok := s.liveOutPoints[op]; ok {
		return true
	}

	_, ok := queued[op]

	return ok
}

// branchInputs returns the foreign inputs of tx and of its recorded unmined
// ancestors that are not yet registered on the subscription or queued in the
// current batch. Visited transactions are skipped, so a shared ancestor is
// walked once per call.
func (s *syncer) branchInputs(ctx context.Context, tx *wire.MsgTx,
	detail *db.TxDetailInfo, visited map[chainhash.Hash]struct{},
	queued map[wire.OutPoint]struct{}) ([]chain.WatchedOutput, error) {

	var outputs []chain.WatchedOutput

	type branchTx struct {
		tx     *wire.MsgTx
		detail *db.TxDetailInfo
	}

	stack := []branchTx{{tx: tx, detail: detail}}
	for len(stack) > 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if _, ok := visited[next.detail.Hash]; ok {
			continue
		}

		visited[next.detail.Hash] = struct{}{}

		credits := make(map[uint32]struct{}, len(next.detail.OwnedInputs))
		for _, in := range next.detail.OwnedInputs {
			credits[in.Index] = struct{}{}
		}

		for i, txIn := range next.tx.TxIn {
			prevOut := txIn.PreviousOutPoint

			// Inputs that spend a credit are watched as credits,
			// but their unmined parent is still walked so any
			// foreign inputs on an ancestor stay covered.
			_, isCredit := credits[uint32(i)]
			if !isCredit && !s.isWatchedOutPoint(prevOut, queued) {
				queued[prevOut] = struct{}{}
				outputs = append(
					outputs, chain.WatchedOutput{
						OutPoint: prevOut,
					},
				)
			}

			parent, ok, err := s.unminedTxDetail(ctx, prevOut.Hash)
			if err != nil {
				return nil, err
			}

			if !ok {
				continue
			}

			parentTx, err := detailMsgTx(parent)
			if err != nil {
				return nil, err
			}

			stack = append(
				stack, branchTx{tx: parentTx, detail: parent},
			)
		}
	}

	return outputs, nil
}

// detailMsgTx returns the wire transaction of a recorded transaction detail,
// decoding it when the backend did not.
func detailMsgTx(detail *db.TxDetailInfo) (*wire.MsgTx, error) {
	if detail.MsgTx != nil {
		return detail.MsgTx, nil
	}

	tx := &wire.MsgTx{}

	err := tx.Deserialize(bytes.NewReader(detail.SerializedTx))
	if err != nil {
		return nil, fmt.Errorf("decode recorded tx %v: %w", detail.Hash,
			err)
	}

	return tx, nil
}

// unminedTxDetail reads a recorded transaction that is still unmined and live.
// It reports false when the store does not hold the transaction or it is
// mined, replaced or failed.
func (s *syncer) unminedTxDetail(ctx context.Context,
	hash chainhash.Hash) (*db.TxDetailInfo, bool, error) {

	detail, err := s.store.GetTxDetail(ctx, db.GetTxDetailQuery{
		WalletID: s.walletID,
		Txid:     hash,
	})
	if errors.Is(err, db.ErrTxNotFound) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, fmt.Errorf("read recorded tx %v: %w", hash,
			err)
	}

	if detail.Block != nil || !db.IsUnminedStatus(detail.Status) {
		return nil, false, nil
	}

	return detail, true, nil
}

// markLiveOutPoints records outpoints as registered on the active
// subscription.
func (s *syncer) markLiveOutPoints(outputs []chain.WatchedOutput) {
	if s.liveOutPoints == nil {
		s.liveOutPoints = make(
			map[wire.OutPoint]struct{}, len(outputs),
		)
	}

	for _, output := range outputs {
		s.liveOutPoints[output.OutPoint] = struct{}{}
	}
}

// watchAddress selects the first address in a stored watch script using the
// wallet's network. Native KVDB recovery loads addresses directly.
func (s *syncer) watchAddress(script []byte) (address.Address, error) {
	_, addrs, _, err := txscript.ExtractPkScriptAddrs(script, s.cfg.ChainParams)
	if err != nil {
		return nil, err
	}

	// Imported rows can contain non-address scripts. Reject these rather
	// than indexing an empty decoded address list in either watch loader.
	if len(addrs) == 0 {
		return nil, db.ErrAddressNotFound
	}

	return addrs[0], nil
}

// newSyncer creates a new syncer instance. The Store and its wallet ID are
// mandatory: every migrated runtime path reads and writes through the Store,
// so there is no nil-store fallback. The notifier observes successful commits
// without owning persistence or scan lifecycle.
func newSyncer(cfg Config, addrStore waddrmgr.AddrStore,
	txStore wtxmgr.TxStore, txManager txManager, store db.Store,
	walletID uint32) *syncer {

	return &syncer{
		cfg:         cfg,
		addrStore:   addrStore,
		txStore:     txStore,
		scanReqChan: make(chan *scanReq, 1),
		txManager:   txManager,
		store:       store,
		walletID:    walletID,
		syncReady:   make(chan struct{}, 1),
	}
}

// syncState returns the current synchronization state of the wallet.
func (s *syncer) syncState() syncState {
	return syncState(s.state.Load())
}

// syncReadyChan returns the syncer's readiness notification channel.
func (s *syncer) syncReadyChan() <-chan struct{} {
	return s.syncReady
}

// notifyReady emits a non-blocking coalesced readiness signal so repeated
// live-ready transitions fold into a single pending notification.
func (s *syncer) notifyReady() {
	// A non-blocking send on a nil syncReady safely hits the default branch.
	select {
	case s.syncReady <- struct{}{}:
	default:
	}
}

// setState stores next as the syncer's current state and emits a coalesced
// readiness notification whenever next is live-ready.
func (s *syncer) setState(next syncState) {
	// Store the atomic state before signaling so woken waiters observe the
	// updated live-ready state without racing setState.
	s.state.Store(uint32(next))

	if next.isLiveReady() {
		s.notifyReady()
	}
}

// initChainSync performs the initial setup for the chain synchronization loop.
// This includes waiting for the backend to sync and checking for rollbacks.
// Live subscriptions and watches are opened only once catch-up reaches the
// chain tip.
func (s *syncer) initChainSync(ctx context.Context) error {
	// Wait for the backend to be synced to the network. We require the
	// backend to be synced before we start scanning to ensure we have a
	// consistent view of the chain and can perform recovery correctly.
	s.setState(syncStateBackendSyncing)

	err := s.waitUntilBackendSynced(ctx)
	if err != nil {
		return fmt.Errorf("unable to wait for backend sync: %w", err)
	}

	// Check for any reorgs that happened while we were down.
	err = s.checkRollback(ctx)
	if err != nil {
		return fmt.Errorf("unable to check for rollback: %w", err)
	}

	return nil
}

// waitUntilBackendSynced blocks until the chain backend considers itself
// "current".
func (s *syncer) waitUntilBackendSynced(ctx context.Context) error {
	// Check immediately if the backend is already synced.
	if s.cfg.Chain.IsCurrent() {
		return nil
	}

	// We'll poll every second to determine if our chain considers itself
	// "current".
	t := time.NewTicker(time.Second)
	defer t.Stop()

	for {
		select {
		case <-t.C:
			if s.cfg.Chain.IsCurrent() {
				return nil
			}

		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// checkRollback ensures the wallet is synchronized with the current chain tip.
// It checks if the wallet's synced tip is still on the main chain, and if not,
// rewinds the wallet state to the common ancestor.
// If no recorded ancestor is found for a non-genesis tip, it returns
// db.ErrBlockNotFound without rewinding. An orphaned pre-birthday checkpoint
// is intentionally not handled here: wallet creation backs non-zero birthdays
// off by waddrmgr.BirthdaySafetyMargin (48 hours, ~288 mainnet blocks) and
// anchors a zero birthday at genesis, so a 48-hour mainnet reorg is outside
// the wallet's finality assumptions and threat model.
func (s *syncer) checkRollback(ctx context.Context) error {
	// Keep traversal tied to the committed Wallet tip; individual batches
	// retain their existing Store reads and atomic Store rewind boundary.
	syncedTo, err := s.syncedTo(ctx)
	if err != nil {
		return err
	}

	syncedHeight := syncedTo.Height

	// A saved non-genesis tip must also search genesis for an ancestor.
	for syncedTo.Height > 0 && syncedHeight >= 0 {
		var done bool

		syncedHeight, done, err = s.checkRollbackBatch(
			ctx, syncedTo, syncedHeight,
		)
		if done {
			return err
		}
	}

	// A non-genesis tip needs a proven ancestor before Store can rewind.
	// Fail an exhausted search instead of accepting an abandoned branch;
	// a genesis tip has no earlier history to compare.
	if syncedTo.Height > 0 {
		return fmt.Errorf("no recorded common ancestor: %w",
			db.ErrBlockNotFound)
	}

	return nil
}

// checkRollbackBatch compares one recorded range within the remote tip;
// a common ancestor is rewound synchronously through the existing Store.
// With done false, it returns the next end height and a nil error; -1 marks
// exhausted history. With done true, the error is the final outcome: nil for
// a confirmed tip or successful rewind, otherwise the read or rewind failure.
func (s *syncer) checkRollbackBatch(ctx context.Context,
	syncedTo waddrmgr.BlockStamp, endHeight int32) (int32, bool, error) {

	// Bound backward RPC batches while searching for a recorded ancestor.
	const batchSize = 10

	startHeight := max(0, endHeight-batchSize+1)

	localHashes, startHeight, err := s.syncedBlockHashes(
		ctx, startHeight, endHeight,
	)
	if err != nil {
		return 0, true, s.resolveMissingHistoricalBlock(err, syncedTo)
	}

	// A shorter current branch cannot serve hashes above its own tip.
	// Preserve local-read order; a higher batch retries from that tip.
	bestHash, bestHeight, err := s.cfg.Chain.GetBestBlock()
	if err != nil {
		return 0, true, fmt.Errorf("get rollback chain tip: %w", err)
	}

	if startHeight > bestHeight {
		return bestHeight, false, nil
	}

	remoteHashes, err := s.cfg.Chain.GetBlockHashes(
		int64(startHeight), int64(min(endHeight, bestHeight)),
	)
	if err != nil {
		return 0, true, fmt.Errorf("remote get block hashes: %w", err)
	}

	matchIndex := s.findForkPoint(localHashes, remoteHashes)

	// Only a match at the saved tip avoids rewind; a shorter current branch
	// cannot confirm that tip.
	if endHeight == syncedTo.Height && bestHeight >= syncedTo.Height &&
		matchIndex == len(localHashes)-1 {

		return 0, true, nil
	}

	// The common ancestor lies deeper, so continue below this entire batch.
	if matchIndex == -1 {
		return startHeight - 1, false, nil
	}

	// Resolve the matching ancestor before entering persistence or the
	// Store rollback, so backend I/O never holds a storage transaction.
	// matchIndex < batchSize (10).
	forkHeight := startHeight + int32(matchIndex)
	forkHash := localHashes[matchIndex]
	log.Infof("Rollback detected! Rewinding to height %d (%v)",
		forkHeight, forkHash)

	header, err := s.cfg.Chain.GetBlockHeader(forkHash)
	if err != nil {
		return 0, true, fmt.Errorf("get fork header: %w", err)
	}

	observed := db.OptionalBlockFromBlockStamp(syncedTo)
	fork := waddrmgr.BlockStamp{
		Height:    forkHeight,
		Hash:      *forkHash,
		Timestamp: header.Timestamp,
	}
	source := waddrmgr.BlockStamp{Hash: *bestHash, Height: bestHeight}

	return 0, true, s.applyDisconnect(
		ctx, *observed, syncedTo.Height, fork, source,
	)
}

// resolveMissingHistoricalBlock accepts a missing historical block when the
// persisted synced tip matches the chain backend.
func (s *syncer) resolveMissingHistoricalBlock(listErr error,
	syncedTo waddrmgr.BlockStamp) error {

	if !errors.Is(listErr, db.ErrBlockNotFound) {
		return listErr
	}

	remoteHash, err := s.cfg.Chain.GetBlockHash(int64(syncedTo.Height))
	if err != nil {
		return fmt.Errorf("get synced block hash: %w", err)
	}

	if syncedTo.Hash.IsEqual(remoteHash) {
		return nil
	}

	return listErr
}

// rewindWallet rewinds this wallet's sync and transaction state for a manual
// rescan without requiring a DB-wide block rollback.
func (s *syncer) rewindWallet(ctx context.Context,
	block waddrmgr.BlockStamp) error {

	storeBlock, err := s.resolveRewindBlock(block)
	if err != nil {
		return fmt.Errorf("rewind wallet block: %w", err)
	}

	err = s.store.RewindWallet(ctx, db.RewindWalletParams{
		WalletID: s.walletID,
		Block:    *storeBlock,
	})
	if err != nil {
		return fmt.Errorf("rewind wallet: %w", err)
	}

	return nil
}

// resolveRewindBlock resolves the requested manual-rewind height into the
// canonical block metadata recorded as the wallet's new synced tip.
func (s *syncer) resolveRewindBlock(
	block waddrmgr.BlockStamp) (*db.Block, error) {

	if block.Hash != (chainhash.Hash{}) && !block.Timestamp.IsZero() {
		storeBlock, err := db.BlockFromBlockStamp(block)
		if err != nil {
			return nil, fmt.Errorf("convert rewind block: %w", err)
		}

		return storeBlock, nil
	}

	hash, err := s.cfg.Chain.GetBlockHash(int64(block.Height))
	if err != nil {
		return nil, fmt.Errorf("get rewind block hash: %w", err)
	}

	header, err := s.cfg.Chain.GetBlockHeader(hash)
	if err != nil {
		return nil, fmt.Errorf("get rewind block header: %w", err)
	}

	storeBlock, err := db.BlockFromBlockStamp(waddrmgr.BlockStamp{
		Height:    block.Height,
		Hash:      *hash,
		Timestamp: header.Timestamp,
	})
	if err != nil {
		return nil, fmt.Errorf("convert resolved rewind block: %w", err)
	}

	return storeBlock, nil
}

// syncedBlockHashes returns the wallet's synced block hashes for the inclusive
// height range and its actual start. Retry only the end row when
// pre-birthday history is absent, keeping remote comparison aligned with it.
func (s *syncer) syncedBlockHashes(ctx context.Context, startHeight,
	endHeight int32) ([]*chainhash.Hash, int32, error) {

	start, err := db.Int64ToUint32(int64(startHeight))
	if err != nil {
		return nil, startHeight, fmt.Errorf("start height %d: %w",
			startHeight, err)
	}

	end, err := db.Int64ToUint32(int64(endHeight))
	if err != nil {
		return nil, startHeight, fmt.Errorf("end height %d: %w", endHeight,
			err)
	}

	blocks, err := s.store.ListSyncedBlocks(
		ctx, db.ListSyncedBlocksQuery{
			WalletID:    s.walletID,
			StartHeight: start,
			EndHeight:   end,
		},
	)
	if startHeight < endHeight &&
		errors.Is(err, db.ErrBlockNotFound) {

		// One singleton retry preserves the stored endpoint without
		// requiring missing pre-birthday rows; it cannot recurse again.
		return s.syncedBlockHashes(ctx, endHeight, endHeight)
	}

	if err != nil {
		return nil, startHeight, fmt.Errorf("list synced blocks: %w", err)
	}

	hashes := make([]*chainhash.Hash, len(blocks))
	for i := range blocks {
		hashes[i] = &blocks[i].Hash
	}

	return hashes, startHeight, nil
}

// syncedTo returns the wallet's current synced-to block from the Store.
func (s *syncer) syncedTo(ctx context.Context) (waddrmgr.BlockStamp, error) {
	walletInfo, err := s.store.GetWallet(ctx, s.cfg.Name)
	if err != nil {
		return waddrmgr.BlockStamp{}, fmt.Errorf("get wallet sync tip: %w",
			err)
	}

	syncedTo, err := db.OptionalBlockStampFromBlock(walletInfo.SyncedTo)
	if err != nil {
		return waddrmgr.BlockStamp{}, fmt.Errorf("decode wallet sync tip: %w",
			err)
	}

	return syncedTo, nil
}

// findForkPoint compares local and remote block hashes to find the last
// matching block (fork point). It returns the index of the last match in the
// slices, or -1 if no match is found.
func (s *syncer) findForkPoint(localHashes []*chainhash.Hash,
	remoteHashes []chainhash.Hash) int {

	// Compare up to the length of the shortest slice to avoid
	// out-of-bounds panics if the chain backend returns fewer hashes than
	// expected.
	minLen := min(len(localHashes), len(remoteHashes))

	for i := minLen - 1; i >= 0; i-- {
		if localHashes[i].IsEqual(&remoteHashes[i]) {
			return i
		}
	}

	return -1
}

// run executes the main synchronization loop.
func (s *syncer) run(ctx context.Context) error {
	// Always retire any active live subscription when this worker exits so
	// no subscription outlives the syncer run or leaks during backoff.
	defer s.closeSubscription()

	// Cancel and join any active background account rescan on exit.
	defer s.dropAccountRescan()

	// Initialize the chain sync state.
	err := s.initChainSync(ctx)
	if err != nil {
		if isShutdownErr(ctx, err) {
			return nil
		}

		return fmt.Errorf("initialize chain sync: %w", err)
	}

	for {
		err := s.runSyncStep(ctx)
		if err != nil {
			if isShutdownErr(ctx, err) {
				return nil
			}

			if sub := s.sub.Load(); sub != nil {
				select {
				case <-(*sub).Done():
					return s.handleSubClosed(ctx, *sub)
				default:
				}
			}

			s.setState(syncStateSyncing)

			return err
		}
	}
}

// isShutdownErr reports whether err represents a clean worker shutdown rather
// than a transient dependency or subscription cancellation.
func isShutdownErr(ctx context.Context, err error) bool {
	if errors.Is(err, ErrWalletShuttingDown) {
		return true
	}

	return ctx.Err() != nil && errors.Is(err, context.Canceled)
}

// runSyncStep performs a single iteration of the synchronization loop. When not
// already in live mode, or when committed block tx notifications are ready to
// flush outside an active async account rescan, it advances chain sync to the
// tip, rebroadcasts unmined transactions once, and enters persistent live mode
// before waiting for the next event. Steady-state events remain in live mode
// across iterations until a catch-up trigger, pending notification flush,
// subscription retirement, or error clears inLiveMode.
func (s *syncer) runSyncStep(ctx context.Context) error {
	// Run catch-up and unmined-tx rebroadcast when entering live mode from
	// startup, catch-up, disconnect, or rewind, or when committed block tx
	// notifications are waiting for ensureSyncedAtTip to verify tip
	// readiness and flush once no async account rescan is active.
	needsNotificationFlush := len(s.pendingTxNotifications) > 0 &&
		s.activeAccountRescan == nil
	if !s.inLiveMode || needsNotificationFlush {
		s.inLiveMode = false

		// Attempt to advance the wallet's sync state.
		syncFinished, err := s.advanceChainSync(ctx)
		if err != nil {
			return fmt.Errorf("advance chain sync: %w", err)
		}

		if !syncFinished {
			return nil
		}

		// Rebroadcast unmined transactions once upon entering live
		// mode.
		err = s.broadcastUnminedTxns(ctx)
		if err != nil {
			return fmt.Errorf("broadcast unmined txns: %w", err)
		}

		s.inLiveMode = true
	}

	// Process one live event. Any returned error exits syncer.run, whose
	// deferred closeSubscription unconditionally clears inLiveMode.
	return s.waitForEvent(ctx)
}

// requestScan submits a rescan job to the syncer.
func (s *syncer) requestScan(ctx context.Context, req *scanReq) error {
	// Reject an already-canceled context before selecting so a ready
	// scanReqChan cannot admit work for a canceled caller.
	err := ctx.Err()
	if err != nil {
		return err
	}

	select {
	case s.scanReqChan <- req:
		return nil

	case <-ctx.Done():
		return ctx.Err()
	}
}

// broadcastUnminedTxns retrieves all unmined transactions from the wallet and
// retries their publication without recreating history deleted after the read.
func (s *syncer) broadcastUnminedTxns(ctx context.Context) error {
	// The sync loop owns this error: it ignores cancellation at shutdown and
	// logs every other failure, so logging it here too would report a
	// normal shutdown as an error.
	txs, err := s.unminedTxns(ctx)
	if err != nil {
		return fmt.Errorf("failed to retrieve unconfirmed txs: %w", err)
	}

	for _, tx := range txs {
		err := s.txManager.rebroadcast(ctx, tx)
		if err != nil {
			log.Warnf("Unable to rebroadcast tx %v: %v",
				tx.TxHash(), err)
		}
	}

	return nil
}

// unminedTxns returns transactions that are still active in the wallet's
// unmined set.
func (s *syncer) unminedTxns(ctx context.Context) ([]*wire.MsgTx, error) {
	infos, err := s.store.ListTxns(
		ctx, db.ListTxnsQuery{
			WalletID:    s.walletID,
			UnminedOnly: true,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("list unmined txns: %w", err)
	}

	txSet := make(map[chainhash.Hash]*wire.MsgTx, len(infos))
	for i := range infos {
		info := infos[i]
		if info.Status != db.TxStatusPublished {
			continue
		}

		var tx wire.MsgTx

		err := tx.Deserialize(bytes.NewReader(info.SerializedTx))
		if err != nil {
			return nil, fmt.Errorf("deserialize unmined tx %v: %w",
				info.Hash, err)
		}

		txHash := tx.TxHash()
		txSet[txHash] = &tx
	}

	return wtxmgr.DependencySort(txSet), nil
}

// prepareTxMatches decodes each transaction's output addresses and indices for
// Wallet Store application.
func prepareTxMatches(recs []*wtxmgr.TxRecord,
	params *chaincfg.Params) TxEntries {

	matches := make(TxEntries, 0, len(recs))
	for _, rec := range recs {
		matches = append(matches, TxEntry{
			Rec:     rec,
			Entries: extractAddrEntries(rec.MsgTx.TxOut, params),
		})
	}

	return matches
}

// extractAddrEntries collects all addresses from transaction outputs and
// creates initial AddrEntry objects with output indices.
func extractAddrEntries(txOuts []*wire.TxOut,
	params *chaincfg.Params) []AddrEntry {

	var entries []AddrEntry
	for i, output := range txOuts {
		_, addrs, _, err := txscript.ExtractPkScriptAddrs(
			output.PkScript, params,
		)
		if err != nil {
			log.Warnf("Cannot extract non-std pkScript=%x",
				output.PkScript)

			continue
		}

		for _, addr := range addrs {
			entries = append(entries, AddrEntry{
				Address: addr,
				Credit: wtxmgr.CreditEntry{
					// Output index fits in uint32.
					Index: uint32(i),
				},
			})
		}
	}

	return entries
}

// putTxNotifications records relevant transaction notifications through the
// store.
func (s *syncer) putTxNotifications(ctx context.Context,
	matches TxEntries, blockMeta *wtxmgr.BlockMeta) error {

	var block *db.Block
	if blockMeta != nil {
		var err error

		block, err = storeBlockFromBlockMeta(*blockMeta)
		if err != nil {
			return err
		}
	}

	return s.applyStoreTxBatch(ctx, matches, block, nil)
}

// putBlockNotifications records filtered block notifications through the store,
// advancing SyncedTo only when a next-height block directly extends the
// committed tip hash.
func (s *syncer) putBlockNotifications(ctx context.Context,
	matches TxEntries, blockMeta *wtxmgr.BlockMeta,
	parentHash chainhash.Hash) error {

	if blockMeta == nil {
		return fmt.Errorf("filtered block is missing metadata: %w",
			db.ErrInvalidParam)
	}

	current, err := s.syncedTo(ctx)
	if err != nil {
		return err
	}

	// Only the exact next block may advance the checkpoint. Exit live mode
	// on a forward height gap so advanceChainSync fills missing blocks,
	// while later representations may supplement committed payloads.
	if blockMeta.Height > current.Height+1 {
		s.inLiveMode = false

		return nil
	}

	block, err := storeBlockFromBlockMeta(*blockMeta)
	if err != nil {
		return err
	}

	if blockMeta.Height == current.Height+1 {
		// Advance SyncedTo only when the live block directly extends
		// the committed tip. A competing-branch block leaves SyncedTo
		// unchanged and exits live mode so advanceChainSync or a later
		// disconnect reconciles the fork.
		if parentHash != current.Hash {
			s.inLiveMode = false

			return nil
		}

		return s.applyStoreTxBatch(ctx, matches, block, block)
	}

	// A different hash at the exact committed tip height indicates tip
	// divergence; exit live mode so advanceChainSync reconciles the fork
	// instead of waiting for a later height.
	if blockMeta.Height == current.Height && blockMeta.Hash != current.Hash {
		s.inLiveMode = false

		return nil
	}

	return s.putSupplementalBlockMatches(ctx, matches, block, current)
}

// putSupplementalBlockMatches records matched transactions for an already
// synced height on the committed branch without advancing SyncedTo.
func (s *syncer) putSupplementalBlockMatches(ctx context.Context,
	matches TxEntries, block *db.Block,
	current waddrmgr.BlockStamp) error {

	// Empty supplemental payloads cannot add effects, so they need no
	// historical lookup after the checkpoint has already passed them.
	if len(matches) == 0 {
		return nil
	}

	// Supplemental payloads may add effects only on the committed branch.
	onBranch, err := s.blockMatchesCheckpoint(ctx, *block, current)
	if err != nil || !onBranch {
		return err
	}

	return s.applyStoreTxBatch(ctx, matches, block, nil)
}

// blockMatchesCheckpoint checks a queued live block against this Wallet's
// checkpoint or stored history before recording its payments.
func (s *syncer) blockMatchesCheckpoint(ctx context.Context, block db.Block,
	current waddrmgr.BlockStamp) (bool, error) {

	committedHash := current.Hash
	// The tip hash identifies only its own height; older payloads must match
	// the recorded hash at their height before adding confirmed effects.
	if int64(block.Height) < int64(current.Height) {
		blocks, err := s.store.ListSyncedBlocks(
			ctx, db.ListSyncedBlocksQuery{
				WalletID:    s.walletID,
				StartHeight: block.Height,
				EndHeight:   block.Height,
			},
		)
		// Missing history cannot authorize effects, whether the Store uses
		// the SQL sentinel or wraps the legacy address manager's error.
		var managerErr waddrmgr.ManagerError
		if errors.Is(err, db.ErrBlockNotFound) ||
			errors.As(err, &managerErr) &&
				managerErr.ErrorCode == waddrmgr.ErrBlockNotFound {

			return false, nil
		}

		if err != nil {
			return false, fmt.Errorf("list committed block %d: %w",
				block.Height, err)
		}

		// An empty successful read likewise supplies no committed identity.
		if len(blocks) == 0 {
			return false, nil
		}

		committedHash = blocks[0].Hash
	}

	return block.Hash == committedHash, nil
}

// applyStoreTxBatch writes transaction matches through the store batch API.
func (s *syncer) applyStoreTxBatch(ctx context.Context,
	matches TxEntries, block *db.Block, syncedTo *db.Block) error {

	transactions := make([]db.CreateTxParams, 0, len(matches))
	for i := range matches {
		match := matches[i]
		creditCandidates := make(
			map[uint32][]address.Address, len(match.Entries),
		)

		for _, entry := range match.Entries {
			index := entry.Credit.Index
			if uint64(index) >= uint64(len(match.Rec.MsgTx.TxOut)) {
				return fmt.Errorf("credit output %d: %w", index,
					db.ErrInvalidParam)
			}

			creditCandidates[index] = append(
				creditCandidates[index], entry.Address,
			)
		}

		// Observation labels are omitted so the batch reconciles current
		// user metadata atomically instead of validating a stale snapshot.

		transactions = append(transactions, db.CreateTxParams{
			WalletID:         s.walletID,
			Tx:               &match.Rec.MsgTx,
			Received:         match.Rec.Received,
			Block:            block,
			Status:           db.TxStatusPublished,
			CreditCandidates: creditCandidates,
		})
	}

	err := s.store.ApplyTxBatch(
		ctx, db.TxBatchParams{
			WalletID:     s.walletID,
			Transactions: transactions,
			SyncedTo:     syncedTo,
		},
	)
	if err != nil {
		return fmt.Errorf("apply tx batch: %w", err)
	}

	// Defer block-confirmed observations until ensureSyncedAtTip verifies
	// tip readiness and synced state; unconfirmed mempool writes emit now.
	if block != nil {
		s.queueTxNotifications(transactions)

		return nil
	}

	// Announce only successful commits; delivery cannot replace a write error
	// or make this batch depend on subscribers consuming their queues.
	for _, tx := range transactions {
		s.txManager.notifyTx(ctx, tx.Tx.TxHash())
	}

	// The store now holds these unconfirmed claims, so watch their inputs
	// for a confirmed competitor. A later watch set load covers them too.
	return s.watchTxInputs(ctx, transactions)
}

// queueTxNotifications retains committed block tx hashes in drop-oldest FIFO
// order capped at TxSubscriptionQueueLimit so long scans bound memory.
func (s *syncer) queueTxNotifications(txns []db.CreateTxParams) {
	// Only the newest TxSubscriptionQueueLimit hashes survive drop-oldest
	// eviction; shift once in place before appending this batch.
	if len(txns) >= TxSubscriptionQueueLimit {
		txns = txns[len(txns)-TxSubscriptionQueueLimit:]
		s.pendingTxNotifications = s.pendingTxNotifications[:0]
	}

	total := len(s.pendingTxNotifications) + len(txns)
	if total > TxSubscriptionQueueLimit {
		pending := s.pendingTxNotifications
		n := copy(pending, pending[total-TxSubscriptionQueueLimit:])
		s.pendingTxNotifications = pending[:n]
	}

	// Preserve commit order so flushTxNotifications delivers FIFO.
	for _, tx := range txns {
		s.pendingTxNotifications = append(
			s.pendingTxNotifications, tx.Tx.TxHash(),
		)
	}
}

// flushTxNotifications delivers and clears queued block tx notifications after
// ensureSyncedAtTip enters synced readiness at tip.
func (s *syncer) flushTxNotifications(ctx context.Context) {
	pending := s.pendingTxNotifications
	s.pendingTxNotifications = nil

	// Stop early on shutdown cancellation so remaining hashes do not
	// trigger redundant failing tip reads inside notifyTx.
	for _, hash := range pending {
		if ctx.Err() != nil {
			return
		}

		s.txManager.notifyTx(ctx, hash)
	}
}

// putSyncBatch records recovery scan results and synced blocks through the
// store.
func (s *syncer) putSyncBatch(ctx context.Context, scanState *RecoveryState,
	results []scanResult) (resultErr error) {

	// Rollback invalidates fetched facts before persistence. Ordinary work
	// stays behind this attempt, including conversion or Store failures.
	pending, err := s.checkForRollbackBeforeCommit(ctx)
	if err != nil {
		return err
	}

	// Retained observations must not checkpoint an unfetched next block:
	// live matches can omit recovery addresses until historical scanning.
	defer func() {
		if pending.Type != chain.EventUnknown {
			resultErr = errors.Join(
				resultErr,
				s.processBlockEventBeforeSync(ctx, pending),
			)
		}

		// A failed commit or watch registration leaves the live watch
		// set incomplete, so drop the tx admission that
		// syncStateLiveSyncing grants. This runs last so it also sees a
		// failure from the retained block event above.
		if resultErr != nil {
			s.state.CompareAndSwap(
				uint32(syncStateLiveSyncing),
				uint32(syncStateSyncing),
			)
		}
	}()

	params, err := s.storeScanBatchParams(scanState, results, true)
	if err != nil {
		return err
	}

	sub := s.sub.Load()

	refreshWatches := sub != nil &&
		(len(params.Horizons) > 0 || len(params.Transactions) > 0)
	if refreshWatches {
		// Clear live readiness before publishing the tip. Normal
		// catch-up restores it only after watch registration succeeds.
		s.revokeReadinessForWatches()
	}

	// ApplyScanBatch persists the batch's synced blocks and advances the
	// wallet's synced tip. advanceChainSync reads the next batch's start
	// height back through s.syncedTo, which is Store-backed here, so the
	// loop makes forward progress regardless of whether a given backend
	// also mirrors the tip into the legacy addrStore.
	err = s.store.ApplyScanBatch(ctx, params)
	if err != nil {
		return fmt.Errorf("apply sync scan batch: %w", err)
	}

	// Retain committed catch-up tx hashes until ensureSyncedAtTip verifies
	// the tip snapshot, live watch installation, and synced readiness.
	s.queueTxNotifications(params.Transactions)

	// A committed horizon or credit can introduce watches while a live
	// subscription is open; finish registration before catch-up reports
	// this batch complete. When no subscription is open, openSubscription
	// installs the full persisted watch set before entering Synced.
	if refreshWatches {
		return s.refreshLiveWatches(ctx, *sub)
	}

	return nil
}

// revokeReadinessForWatches clears live readiness before a catch-up batch that
// adds watches commits. A wallet that already admits tx creation moves to
// syncStateLiveSyncing so admission spans both ApplyScanBatch and
// refreshLiveWatches across single or back-to-back batches. Any other state
// falls back to syncStateSyncing so a wallet that was not synced gains no
// admission. Only the syncer goroutine writes state.
func (s *syncer) revokeReadinessForWatches() {
	if s.syncState().admitsTxCreation() {
		s.setState(syncStateLiveSyncing)

		return
	}

	s.setState(syncStateSyncing)
}

// mergeScanHorizons records the highest discovered child index per branch scope
// into the running horizon map.
func mergeScanHorizons(horizons map[waddrmgr.BranchScope]uint32,
	found map[waddrmgr.BranchScope]uint32) {

	for bs, index := range found {
		if current, ok := horizons[bs]; !ok || index > current {
			horizons[bs] = index
		}
	}
}

// scanHorizonParams flattens the merged horizon map into store scan horizon
// params, stamping every horizon with the account identity resolved into the
// recovery state.
//
// AccountID is the stable Store row identity that SQL backends use to resolve
// the horizon's owning account. AccountName is retained as metadata and as a
// compatibility fallback for backends that do not expose AccountID.
//
// Fail-safe: if the recovery state has no name for a branch's account, we
// leave AccountName empty and let the backend fall back to its number-based
// behavior. The recovery state derives the horizon map from the same account
// properties that seed accountNames, so a miss is not expected in practice;
// emitting a wrong name would be worse than the number fallback.
func scanHorizonParams(scanState *RecoveryState,
	horizons map[waddrmgr.BranchScope]uint32) []db.ScanHorizon {

	params := make([]db.ScanHorizon, 0, len(horizons))
	for bs, index := range horizons {
		name, _ := scanState.AccountName(bs.Scope, bs.Account)
		accountID, _ := scanState.AccountID(bs.Scope, bs.Account)

		params = append(params, db.ScanHorizon{
			Scope:       db.KeyScope(bs.Scope),
			AccountID:   accountID,
			Account:     bs.Account,
			AccountName: name,
			Branch:      bs.Branch,
			Index:       index,
		})
	}

	return params
}

// appendScanTxParams appends store transaction params for every relevant output
// in the scan result, attaching the resolved store block. It validates that
// each credit index is within the transaction's output range. Candidates let
// the Store apply receiving policy after persisting the scan horizons.
func (s *syncer) appendScanTxParams(params *db.ScanBatchParams,
	result scanResult, block *db.Block) error {

	for _, match := range result.RelevantOutputs {
		candidates := make(
			map[uint32][]address.Address, len(match.Entries),
		)
		for _, entry := range match.Entries {
			index := entry.Credit.Index
			if uint64(index) >= uint64(len(match.Rec.MsgTx.TxOut)) {
				return fmt.Errorf("credit output %d: %w", index,
					db.ErrInvalidParam)
			}

			candidates[index] = append(candidates[index], entry.Address)
		}

		params.Transactions = append(
			params.Transactions, db.CreateTxParams{
				WalletID:         s.walletID,
				Tx:               &match.Rec.MsgTx,
				Received:         result.meta.Time,
				Block:            block,
				Status:           db.TxStatusPublished,
				CreditCandidates: candidates,
			},
		)
	}

	return nil
}

// storeScanBatchParams converts recovery scan results into store batch params.
// scanState is the recovery state that produced the results; it carries the
// account identity snapshot used to stamp every emitted horizon with the stable
// AccountID SQL backends require for horizon extension.
func (s *syncer) storeScanBatchParams(scanState *RecoveryState,
	results []scanResult, includeSyncedBlocks bool) (db.ScanBatchParams,
	error) {

	params := db.ScanBatchParams{WalletID: s.walletID}
	horizons := make(map[waddrmgr.BranchScope]uint32)

	for _, result := range results {
		blockNeeded := includeSyncedBlocks
		if result.BlockProcessResult != nil &&
			len(result.RelevantOutputs) > 0 {

			blockNeeded = true
		}

		var block *db.Block
		if blockNeeded {
			var err error

			block, err = storeBlockFromScanResult(result)
			if err != nil {
				return db.ScanBatchParams{}, err
			}
		}

		if includeSyncedBlocks {
			params.SyncedBlocks = append(params.SyncedBlocks, *block)
		}

		if result.BlockProcessResult == nil {
			continue
		}

		mergeScanHorizons(horizons, result.FoundHorizons)

		err := s.appendScanTxParams(&params, result, block)
		if err != nil {
			return db.ScanBatchParams{}, err
		}
	}

	params.Horizons = scanHorizonParams(scanState, horizons)

	return params, nil
}

// storeBlockFromBlockMeta converts chain notification block metadata into the
// store block shape.
func storeBlockFromBlockMeta(block wtxmgr.BlockMeta) (*db.Block, error) {
	height, err := db.Int64ToUint32(int64(block.Height))
	if err != nil {
		return nil, fmt.Errorf("block height %d: %w", block.Height, err)
	}

	return &db.Block{
		Hash:      block.Hash,
		Height:    height,
		Timestamp: block.Time,
	}, nil
}

// storeBlockFromScanResult converts scan result block metadata into the store
// block shape.
func storeBlockFromScanResult(result scanResult) (*db.Block, error) {
	if result.meta == nil {
		return nil, fmt.Errorf("scan result is missing block metadata: %w",
			db.ErrInvalidParam)
	}

	return storeBlockFromBlockMeta(*result.meta)
}

// scanBatchHeadersOnly performs a lightweight scan by only fetching block
// headers. This is used when the wallet has no addresses or outpoints to
// watch, allowing it to fast-forward its sync state.
func (s *syncer) scanBatchHeadersOnly(_ context.Context,
	startHeight, endHeight int32) ([]scanResult, error) {

	// Batch 1: Fetch Block Hashes.
	hashes, err := s.cfg.Chain.GetBlockHashes(
		int64(startHeight), int64(endHeight),
	)
	if err != nil {
		return nil, fmt.Errorf("batch get block hashes: %w", err)
	}

	// Batch 2: Fetch Block Headers (for timestamps).
	headers, err := s.cfg.Chain.GetBlockHeaders(hashes)
	if err != nil {
		return nil, fmt.Errorf("batch get block headers: %w", err)
	}

	results := make([]scanResult, 0, len(hashes))
	for i := range hashes {
		hash := hashes[i]
		header := headers[i]

		// i is bounded by batch size (2000), so addition to startHeight
		// won't overflow int32.
		height := startHeight + int32(i)

		meta := &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Hash: hash, Height: height},
			Time:  header.Timestamp,
		}

		results = append(results, scanResult{
			meta:       meta,
			parentHash: header.PrevBlock,
			// We provide an empty BlockProcessResult to avoid nil
			// pointer dereferences when accessing embedded fields
			// (like RelevantTxs) in commitSyncBatch. This
			// effectively acts as a "no-op" result.
			BlockProcessResult: &BlockProcessResult{},
		})
	}

	return results, nil
}

// loadFullScanState initializes a fresh recovery state for a new batch scan.
// It loads active data, syncs horizons from DB, and prepares the initial
// lookahead window.
func (s *syncer) loadFullScanState(
	ctx context.Context) (*RecoveryState, error) {

	accounts, initialAddrs, initialUnspent, err := s.loadWalletScanData(ctx)
	if err != nil {
		return nil, err
	}

	return s.newStoreScanState(accounts, initialAddrs, initialUnspent)
}

// newStoreScanState builds a fresh recovery state for accounts loaded through
// the Store. Each account's store identities are registered before the batch
// snapshot is initialized, because initialization derives the lookahead window
// and therefore needs the store-native deriver already in place.
func (s *syncer) newStoreScanState(accounts []storeScanAccount,
	initialAddrs []address.Address,
	initialUnspent []wtxmgr.Credit) (*RecoveryState, error) {

	// Use a fresh recovery state for this batch to ensure no stale state
	// leaks between batches.
	scanState := NewRecoveryState(
		s.cfg.RecoveryWindow, s.cfg.ChainParams, s.addrStore,
	)

	// Existing child counts also cause horizon initialization to derive.
	// Omit horizons entirely at zero; persisted targets need no deriver.
	if s.cfg.RecoveryWindow == 0 {
		accounts = nil
	}

	props := make([]*waddrmgr.AccountProperties, 0, len(accounts))
	for _, account := range accounts {
		err := scanState.setStoreAccount(
			account.props, account.accountID,
			account.derivedAccountNumber,
		)
		if err != nil {
			return nil, err
		}

		props = append(props, account.props)
	}

	// Initialize Batch State (History + Lookahead).
	err := scanState.Initialize(props, initialAddrs, initialUnspent)
	if err != nil {
		return nil, fmt.Errorf("init scan state: %w", err)
	}

	return scanState, nil
}

// blockChunkBytes bounds the serialized size of the blocks the syncer asks the
// chain backend for in one GetBlocks call. A scan holds at most two chunks at
// once, so this sets the block memory of a catch-up independent of the
// 2000-block batch size and of how many blocks a compact filter scan matches.
//
// A chunk costs several times its serialized size while it's in flight: the
// bitcoind backend reads each reply whole as hex-encoded JSON before decoding
// it, and the decoded blocks come on top. At 16 MB, a catch-up over typical
// mainnet blocks keeps its block memory under 100 MiB, while each request
// still carries a few megabytes to amortize its round trip.
const blockChunkBytes = 16_000_000

// blockChunkLen is the number of blocks requested per GetBlocks call: as many
// maximum-size blocks as fit in blockChunkBytes. Block sizes aren't known
// before the fetch, so sizing the chunk for the largest block a chain can carry
// keeps every chunk within the budget whatever the blocks' actual sizes.
const blockChunkLen = blockChunkBytes / wire.MaxBlockPayload

// blockChunk is one fetched run of consecutive batch blocks.
type blockChunk struct {
	// hashes holds the requested block hashes in height order.
	hashes []chainhash.Hash

	// blocks holds one fetched block per hash, in the same order, as the
	// chain backend's GetBlocks contract guarantees.
	blocks []*wire.MsgBlock

	// err is the fetch error. A chunk with an error ends the stream.
	err error
}

// fetchBlockChunks fetches hashes in blockChunkLen runs on a separate
// goroutine, delivering them in order on the returned channel. The goroutine
// fetches at most one chunk ahead of the consumer and requests no chunk once
// ctx is done. The stop function ends the fetch early and waits for the
// goroutine to exit; the caller must call it once it stops receiving.
func (s *syncer) fetchBlockChunks(ctx context.Context,
	hashes []chainhash.Hash) (<-chan blockChunk, func()) {

	ctx, cancel := context.WithCancel(ctx)
	chunks := make(chan blockChunk)
	done := make(chan struct{})

	go func() {
		defer close(done)
		defer close(chunks)

		for chunk := range slices.Chunk(hashes, blockChunkLen) {
			// GetBlocks takes no context, so check before each
			// request rather than fetch blocks nobody will scan.
			if ctx.Err() != nil {
				return
			}

			blocks, err := s.cfg.Chain.GetBlocks(chunk)

			// The unbuffered send holds this chunk until the
			// consumer finishes the previous one, which bounds the
			// prefetch to a single chunk.
			select {
			case chunks <- blockChunk{
				hashes: chunk, blocks: blocks, err: err,
			}:
			case <-ctx.Done():
				return
			}

			if err != nil {
				return
			}
		}
	}()

	stop := func() {
		cancel()
		<-done
	}

	return chunks, stop
}

// scanBatchWithFullBlocks implements the fallback scanning by downloading and
// checking every block in the batch.
//
// Blocks arrive in blockChunkLen chunks with one chunk prefetched, so the
// backend serializes and transfers the next chunk while this one is scanned,
// and each block is released once scanned. Blocks are still processed one at
// a time in height order, so a horizon expansion in one block applies to every
// later block of the batch.
func (s *syncer) scanBatchWithFullBlocks(ctx context.Context,
	scanState *RecoveryState, startHeight int32,
	hashes []chainhash.Hash) ([]scanResult, error) {

	if ctx.Err() != nil {
		return nil, fmt.Errorf("context done: %w", ctx.Err())
	}

	results := make([]scanResult, 0, len(hashes))

	chunks, stop := s.fetchBlockChunks(ctx, hashes)
	defer stop()

	for len(results) < len(hashes) {
		// Check cancellation first, since select picks randomly when
		// a chunk is also ready.
		if ctx.Err() != nil {
			return nil, fmt.Errorf("context done: %w", ctx.Err())
		}

		var (
			chunk blockChunk
			ok    bool
		)

		select {
		case chunk, ok = <-chunks:
		case <-ctx.Done():
			return nil, fmt.Errorf("context done: %w", ctx.Err())
		}

		if !ok {
			return nil, fmt.Errorf("block fetch ended after %d of %d "+
				"blocks: %w", len(results), len(hashes),
				context.Cause(ctx))
		}

		if chunk.err != nil {
			return nil, fmt.Errorf("batch get blocks (fallback): %w",
				chunk.err)
		}

		for j, hash := range chunk.hashes {
			block := chunk.blocks[j]

			// The result count is bounded by batch size (2000), so
			// addition to startHeight won't overflow int32.
			height := startHeight + int32(len(results))

			meta := &wtxmgr.BlockMeta{
				Block: wtxmgr.Block{Hash: hash, Height: height},
				Time:  block.Header.Timestamp,
			}

			// Process the block using the recovery state. This
			// involves:
			// 1. Filtering the block for relevant transactions.
			// 2. Expanding the address lookahead horizons if new
			//    addresses are found.
			// 3. Re-filtering if horizons were expanded to ensure we
			//    catch all transactions relevant to the newly
			//    derived addresses.
			res, err := scanState.ProcessBlock(block)
			if err != nil {
				return nil, fmt.Errorf("process block %d (%s): %w",
					height, hash, err)
			}

			results = append(results, scanResult{
				meta:               meta,
				parentHash:         block.Header.PrevBlock,
				BlockProcessResult: res,
			})

			// The result keeps only the relevant transactions, so
			// release the rest of the block before the next one.
			chunk.blocks[j] = nil
		}
	}

	return results, nil
}

// initResultsForCFilterScan fetches block headers for the given hashes and
// initializes a slice of scanResult with basic metadata (hash, height, time).
// This is a preparatory step specifically for CFilter-based scans.
func (s *syncer) initResultsForCFilterScan(_ context.Context,
	startHeight int32, hashes []chainhash.Hash) ([]scanResult, error) {

	headers, err := s.cfg.Chain.GetBlockHeaders(hashes)
	if err != nil {
		return nil, fmt.Errorf("batch get block headers: %w", err)
	}

	results := make([]scanResult, len(hashes))
	for i := range hashes {
		results[i] = scanResult{
			parentHash: headers[i].PrevBlock,
			meta: &wtxmgr.BlockMeta{
				Block: wtxmgr.Block{
					Hash: hashes[i],

					// i is bounded by batch size (2000),
					// so addition to startHeight won't
					// overflow int32.
					Height: startHeight + int32(i),
				},
				Time: headers[i].Timestamp,
			},
			// Initialize with empty result to avoid nil
			// dereference if block is not processed.
			BlockProcessResult: &BlockProcessResult{},
		}
	}

	return results, nil
}

// filterBatch iterates over the scan results and matches them against the
// provided filters using the watchlist. It returns the hashes of the blocks
// that matched, skipping those already in matched.
func (s *syncer) filterBatch(ctx context.Context, results []scanResult,
	filters []*gcs.Filter, matched map[chainhash.Hash]struct{},
	watchList [][]byte) ([]chainhash.Hash, error) {

	var matchedHashes []chainhash.Hash
	for i := range results {
		// Check context cancellation.
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("context done: %w", ctx.Err())
		default:
		}

		// Skip if this block already matched.
		if _, ok := matched[results[i].meta.Hash]; ok {
			continue
		}

		filter := filters[i]

		// If the filter is nil or has no elements (N=0), it indicates
		// a potential issue with the chain backend (e.g., filter not
		// available, corrupted, or for an invalid block). While N=0 is
		// theoretically impossible for valid Bitcoin blocks with
		// regular filters (due to coinbase transactions), we
		// conservatively treat both cases as a match to ensure no
		// relevant transactions are missed. This prioritizes safety
		// over strict filter efficiency, forcing the download of the
		// full block for later processing.
		if filter == nil || filter.N() == 0 {
			var n uint32
			if filter != nil {
				n = filter.N()
			}

			log.Errorf("Filter missing or empty for block %v "+
				"(nil=%v, N=%d), forcing download",
				results[i].meta.Hash, filter == nil, n)

			matchedHashes = append(
				matchedHashes, results[i].meta.Hash,
			)

			continue
		}

		key := builder.DeriveKey(&results[i].meta.Hash)

		matched, err := filter.MatchAny(key, watchList)
		if err != nil {
			return nil, fmt.Errorf("filter match failed: %w", err)
		}

		if matched {
			matchedHashes = append(
				matchedHashes, results[i].meta.Hash,
			)
		}
	}

	return matchedHashes, nil
}

// matchBatch matches the CFilters of results against the wallet's current
// watchlist and adds the hash of every block that matches to matched. It
// fetches no blocks, so a whole batch can be matched up front while its blocks
// are fetched in bounded chunks as the scan reaches them.
func (s *syncer) matchBatch(ctx context.Context, state *RecoveryState,
	results []scanResult, filters []*gcs.Filter,
	matched map[chainhash.Hash]struct{}) error {

	// Generate the watchlist for CFilter matching.
	watchList, err := state.BuildCFilterData()
	if err != nil {
		return fmt.Errorf("build cfilter data: %w", err)
	}

	hashes, err := s.filterBatch(ctx, results, filters, matched, watchList)
	if err != nil {
		return err
	}

	for _, hash := range hashes {
		matched[hash] = struct{}{}
	}

	return nil
}

// fetchMatchedBlocks fetches the next chunk of matched blocks, in height
// order, starting with the first result. Blocks already in blocks are skipped,
// and the chunk is sized so that blocks holds at most blockChunkLen blocks,
// which bounds what a compact filter scan keeps in memory however many blocks
// of the batch match. The first result is always fetched, and the caller
// takes it right away, so blocks holds fewer than blockChunkLen blocks
// whenever a fetch starts.
func (s *syncer) fetchMatchedBlocks(results []scanResult,
	matched map[chainhash.Hash]struct{},
	blocks map[chainhash.Hash]*wire.MsgBlock) error {

	limit := blockChunkLen - len(blocks)

	hashes := make([]chainhash.Hash, 0, limit)
	for i := range results {
		if len(hashes) == limit {
			break
		}

		hash := results[i].meta.Hash
		if _, ok := matched[hash]; !ok {
			continue
		}

		if _, ok := blocks[hash]; ok {
			continue
		}

		hashes = append(hashes, hash)
	}

	fetched, err := s.cfg.Chain.GetBlocks(hashes)
	if err != nil {
		return fmt.Errorf("batch get blocks: %w", err)
	}

	// Reject mismatched block counts with a typed sentinel so callers and
	// tests do not rely on error message text.
	if len(fetched) != len(hashes) {
		return fmt.Errorf("batch get blocks: %w: got %d blocks for "+
			"%d hashes", errShortBlocksReply, len(fetched),
			len(hashes))
	}

	for i, block := range fetched {
		blocks[hashes[i]] = block
	}

	return nil
}

// takeMatchedBlock returns the block of the first result, whose filter must
// have matched. It fetches the next chunk of matched blocks once the scan
// reaches one that isn't held yet, and removes the returned block from blocks,
// since the scan result keeps only its relevant transactions.
func (s *syncer) takeMatchedBlock(ctx context.Context,
	results []scanResult, matched map[chainhash.Hash]struct{},
	blocks map[chainhash.Hash]*wire.MsgBlock) (*wire.MsgBlock, error) {

	// GetBlocks takes no context, so check cancellation before taking or
	// fetching the next matched block rather than continuing to download
	// chunks after the caller cancels.
	if ctx.Err() != nil {
		return nil, fmt.Errorf("context done: %w", ctx.Err())
	}

	hash := results[0].meta.Hash
	if _, ok := blocks[hash]; !ok {
		err := s.fetchMatchedBlocks(results, matched, blocks)
		if err != nil {
			return nil, err
		}
	}

	block := blocks[hash]
	delete(blocks, hash)

	return block, nil
}

// cfilterScanBlock returns the block at results[0] for a compact filter scan
// and reports whether the block should be processed. Matched blocks use
// takeMatchedBlock so bounded chunk fetching is preserved. While any scriptless
// outpoint remains watched, unmatched blocks are fetched one at a time and
// returned directly without caching in blocks so memory stays bounded by
// blockChunkLen and fallback stops on the spending block.
func (s *syncer) cfilterScanBlock(ctx context.Context,
	scanState *RecoveryState, results []scanResult,
	matched map[chainhash.Hash]struct{},
	blocks map[chainhash.Hash]*wire.MsgBlock) (*wire.MsgBlock, bool,
	error) {

	hash := results[0].meta.Hash
	if _, ok := matched[hash]; ok {
		block, err := s.takeMatchedBlock(ctx, results, matched, blocks)
		if err != nil {
			return nil, false, err
		}

		return block, true, nil
	}

	if !scanState.watchesUnscripted() {
		return nil, false, nil
	}

	// GetBlocks takes no context, so check cancellation before each
	// per-block fallback fetch over a potentially large batch.
	if ctx.Err() != nil {
		return nil, false, fmt.Errorf("context done: %w", ctx.Err())
	}

	fetched, err := s.cfg.Chain.GetBlocks([]chainhash.Hash{hash})
	if err != nil {
		return nil, false, fmt.Errorf("get block %v: %w", hash, err)
	}

	if len(fetched) != 1 {
		return nil, false, fmt.Errorf("get block %v: %w: got %d "+
			"blocks", hash, errShortBlocksReply, len(fetched))
	}

	return fetched[0], true, nil
}

// scanBatchWithCFilters implements the fast-path scanning using Compact
// Filters. It fetches filters, matches them locally, fetches only matched
// blocks, and handles horizon expansion with an in-place resume logic.
//
// The whole batch is matched up front, but the matched blocks are fetched in
// chunks of at most blockChunkLen as the scan reaches them, and each block is
// released once processed. Blocks are processed one at a time in height
// order, so a horizon expansion in one block applies to every later block.
func (s *syncer) scanBatchWithCFilters(ctx context.Context,
	scanState *RecoveryState, startHeight int32,
	hashes []chainhash.Hash) ([]scanResult, error) {

	// Fetch CFilters for the batch.
	filters, err := s.cfg.Chain.GetCFilters(
		hashes, wire.GCSFilterRegular,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCFiltersUnavailable, err)
	}

	// Fetch headers and initialize results with metadata.
	results, err := s.initResultsForCFilterScan(ctx, startHeight, hashes)
	if err != nil {
		return nil, err
	}

	// matched holds the hashes of the batch blocks whose filter matched
	// the watchlist, and blocks holds the matched blocks fetched but not
	// yet processed.
	var (
		matched = make(map[chainhash.Hash]struct{})
		blocks  = make(map[chainhash.Hash]*wire.MsgBlock, blockChunkLen)
	)

	// Initial Match: Optimistically match the entire batch of filters
	// against the current watchlist.
	err = s.matchBatch(ctx, scanState, results, filters, matched)
	if err != nil {
		return nil, err
	}

	// Process Blocks: Iterate through the results and process any blocks
	// that were matched or required by a scriptless outpoint.
	for i := range results {
		res := &results[i]

		block, ok, err := s.cfilterScanBlock(
			ctx, scanState, results[i:], matched, blocks,
		)
		if err != nil {
			return nil, err
		}

		// If block was neither filter-matched nor needed for a
		// scriptless outpoint, skip processing.
		if !ok {
			continue
		}

		processRes, err := scanState.ProcessBlock(block)
		if err != nil {
			return nil, fmt.Errorf("process block %d (%s): %w",
				res.meta.Height, res.meta.Hash, err)
		}

		// Attach the real result to the pre-allocated scanResult.
		res.BlockProcessResult = processRes

		// Move to the next if the horizon is not expanded.
		if !processRes.Expanded {
			continue
		}

		log.Debugf("Horizon expanded at height %d, updating filters",
			res.meta.Height)

		// If the horizon expanded, our watchlist has changed. We must
		// re-evaluate the remaining filters in the batch (i+1 onwards)
		// against the new addresses or outpoints to ensure we don't
		// miss any relevant transactions that were previously skipped.
		// Newly matched blocks are fetched as the scan reaches them.
		err = s.matchBatch(
			ctx, scanState, results[i+1:], filters[i+1:], matched,
		)
		if err != nil {
			return nil, err
		}
	}

	return results, nil
}

// fetchAndFilterBlocks retrieves and processes a batch of blocks from the
// chain backend. It handles CFilter matching, block fetching, local filtering,
// and dynamic address discovery (expanding horizons in memory/read-only DB).
func (s *syncer) fetchAndFilterBlocks(ctx context.Context,
	scanState *RecoveryState, startHeight, chainTip int32) (
	[]scanResult, error) {

	// Cap the batch size to recoveryBatchSize to manage memory usage.
	endHeight := min(startHeight+int32(recoveryBatchSize)-1, chainTip)

	// Optimization: If we have nothing to watch, performing a
	// "header-only" scan to advance the wallet's sync state without
	// downloading full blocks or filters.
	//
	// NOTE: A targeted rescan can also be empty when neither eligible
	// horizons nor persisted addresses or outputs remain.
	if scanState.Empty() {
		log.Debugf("Performing header-only scan for %d blocks",
			endHeight-startHeight+1)

		return s.scanBatchHeadersOnly(ctx, startHeight, endHeight)
	}

	log.Debugf("Scanning %d blocks (height %d to %d) with %s",
		endHeight-startHeight+1, startHeight, endHeight, scanState)

	// Batch 1: Fetch all Block Hashes.
	// TODO: Pass ctx when chainClient supports it.
	hashes, err := s.cfg.Chain.GetBlockHashes(
		int64(startHeight), int64(endHeight),
	)
	if err != nil {
		return nil, fmt.Errorf("batch get block hashes: %w", err)
	}

	return s.dispatchScanStrategy(ctx, scanState, startHeight, hashes)
}

// defaultMaxCFilterItems is the heuristic threshold for the number of items
// (addresses + outpoints) in the watchlist at which the cost of client-side
// GCS filter matching exceeds the cost of downloading and parsing full blocks.
//
// Calculation:
//   - CFilter Match: ~50ns per item (SIP hash). 100k items = 5ms per block.
//   - Full Block: ~10ms transfer (local) + ~10ms parse. Total ~20ms per block.
//
// While 100k items suggests ~5ms matching time, this is for a single filter.
// In a batch of 200 blocks, total matching time is 1 second. However, if the
// match rate is non-zero, we incur additional block download costs.
//
// At >100k items, the CPU load of matching becomes significant enough that
// bypassing filters and streaming full blocks (especially from a local node)
// is often more performant and uses less CPU time overall. This threshold is
// conservative to favor CFilters for typical wallet sizes (<10k items).
const defaultMaxCFilterItems uint32 = 100000

// dispatchScanStrategy chooses and executes the appropriate scanning strategy
// based on the wallet's configuration and heuristics.
func (s *syncer) dispatchScanStrategy(ctx context.Context,
	scanState *RecoveryState, startHeight int32,
	hashes []chainhash.Hash) ([]scanResult, error) {

	switch s.cfg.SyncMethod {
	case SyncMethodFullBlocks:
		return s.scanBatchWithFullBlocks(
			ctx, scanState, startHeight, hashes,
		)

	// Attempt to use CFilters. If this fails (e.g. not supported by
	// backend), we return the error directly as the user explicitly
	// requested this method.
	case SyncMethodCFilters:
		return s.scanBatchWithCFilters(
			ctx, scanState, startHeight, hashes,
		)

	case SyncMethodAuto:
		// Check address/UTXO count heuristic. If we have > 100k items
		// to watch, full block scanning is likely faster due to
		// client-side filter matching CPU bottleneck.
		threshold := s.cfg.MaxCFilterItems
		if threshold == 0 {
			threshold = defaultMaxCFilterItems
		}

		watchListSize := scanState.WatchListSize()
		if int64(watchListSize) > int64(threshold) {
			log.Infof("Auto sync: Watchlist size %d > %d, "+
				"switching to full blocks for performance",
				watchListSize, threshold)

			return s.scanBatchWithFullBlocks(
				ctx, scanState, startHeight, hashes,
			)
		}

		// Try CFilters (Fast Path).
		results, err := s.scanBatchWithCFilters(
			ctx, scanState, startHeight, hashes,
		)
		if err == nil {
			return results, nil
		}

		// If CFilters are unavailable (e.g. backend doesn't support
		// them), fall back to full block scanning.
		if errors.Is(err, ErrCFiltersUnavailable) {
			log.Warnf("Batch GetCFilters unavailable: %v. "+
				"Falling back to full block download.", err)

			return s.scanBatchWithFullBlocks(
				ctx, scanState, startHeight, hashes,
			)
		}

		// If scanBatchWithCFilters failed for another reason, return
		// the error.
		return nil, err

	default:
		return nil, fmt.Errorf("%w: %v", ErrUnknownSyncMethod,
			s.cfg.SyncMethod)
	}
}

// advanceChainSync checks if the wallet is behind the chain tip and processes
// a batch of blocks if necessary. It returns (syncFinished, error) where
// syncFinished is true if the wallet is caught up to the best known tip with
// an active live subscription, and false if a sync operation or subscription
// setup was performed indicating that the caller should continue polling.
func (s *syncer) advanceChainSync(ctx context.Context) (bool, error) {
	// Check the chain tip.
	bestHash, bestHeight, err := s.cfg.Chain.GetBestBlock()
	if err != nil {
		// An error getting best block height means we couldn't
		// determine sync status. We are NOT finished, and an error
		// occurred. Caller should retry.
		return false, fmt.Errorf("unable to get best block height: %w",
			err)
	}

	// Determine our current sync state. This reads the synced tip from the
	// Store rather than the legacy addrStore, so the next batch's start
	// height no longer depends on ApplyScanBatch having mirrored the tip
	// back into the legacy addrStore.
	syncedTo, err := s.syncedTo(ctx)
	if err != nil {
		return false, err
	}

	if syncedTo.Height >= bestHeight {
		return s.ensureSyncedAtTip(ctx, syncedTo, bestHash, bestHeight)
	}

	// Calculate the gap.
	gap := bestHeight - syncedTo.Height

	// If the gap is large (> 6 blocks), retire any active subscription and
	// switch to explicit Syncing state so catch-up runs without bounded
	// live delivery pressure.
	if gap > syncStateSwitchThreshold {
		s.closeSubscription()
		s.setState(syncStateSyncing)
	}

	// Wallet is behind, log the sync range and attempt to scan a batch.
	log.Infof("Wallet is in syncing mode: from height %d to %d (gap=%d)",
		syncedTo.Height+1, bestHeight, gap)

	err = s.scanBatch(ctx, syncedTo, bestHeight)
	if err != nil {
		// Scan failed. Sync operation was attempted but not finished
		// due to error.
		return false, fmt.Errorf("failed to process batch: %w", err)
	}

	// Scan successful, but wallet might still be behind. Synchronization
	// is NOT finished. Caller should continue looping to process the next
	// batch.
	return false, nil
}

// ensureSyncedAtTip verifies exact tip equality, opens a live subscription if
// none is active (returning false so one final tip check closes any 0-1 block
// window during watch installation), and transitions the syncer to Synced.
func (s *syncer) ensureSyncedAtTip(ctx context.Context,
	syncedTo waddrmgr.BlockStamp, bestHash *chainhash.Hash,
	bestHeight int32) (bool, error) {

	if syncedTo.Height != bestHeight || syncedTo.Hash != *bestHash {
		return false, fmt.Errorf("wallet tip %d (%v) diverges from "+
			"chain tip %d (%v): %w", syncedTo.Height,
			syncedTo.Hash, bestHeight, bestHash, ErrStateChanged)
	}

	sub := s.sub.Load()
	if sub == nil {
		err := s.openSubscription(ctx)
		if err != nil {
			return false, err
		}

		return false, nil
	}

	// Reconcile a subscription that retired after publication before
	// marking Synced.
	select {
	case <-(*sub).Done():
		return false, s.handleSubClosed(ctx, *sub)
	default:
	}

	// Keep syncStateRescanning active while an async account rescan runs
	// so transaction creation (canCreateTx) and concurrent scan admission
	// (validateSynced) stay gated even after live catch-up reaches the
	// chain tip.
	if s.activeAccountRescan != nil {
		s.setState(syncStateRescanning)
	} else {
		s.setState(syncStateSynced)

		// The tip and subscription checks above establish watch
		// readiness, and storing Synced first lets callbacks pass
		// synced-only wallet gates.
		s.flushTxNotifications(ctx)
	}

	log.Infof("Wallet is synced to chain tip: height=%d", syncedTo.Height)

	return true, nil
}

// verifyScanBatchContinuity reports whether results form an unbroken parent
// hash chain. When prevHash is non-nil, the first block must also extend
// *prevHash. On discontinuity, it returns the offending block height and false.
func verifyScanBatchContinuity(results []scanResult,
	prevHash *chainhash.Hash) (int32, bool) {

	expectedParent := prevHash
	for i := range results {
		if expectedParent != nil &&
			results[i].parentHash != *expectedParent {

			return results[i].meta.Height, false
		}

		expectedParent = &results[i].meta.Hash
	}

	return 0, true
}

// scanBatch fetches and processes a batch of blocks from the chain backend. It
// handles fetching, CFilter matching, and DB updates.
func (s *syncer) scanBatch(ctx context.Context, syncedTo waddrmgr.BlockStamp,
	bestHeight int32) error {

	// Load watchGen before loadFullScanState; callers persist to Store
	// before incrementing watchGen, so any concurrent watch is either in
	// the snapshot or observed as a generation change below.
	watchGen := s.watchGen.Load()

	// Prepare the full recovery state for syncing.
	scanState, err := s.loadFullScanState(ctx)
	if err != nil {
		return err
	}

	// Fetch and Filter Blocks. The `fetchAndFilterBlocks` method is
	// responsible for fetching a batch of blocks from the chain backend,
	// filtering them for relevant transactions, and expanding address
	// horizons. This phase primarily involves network I/O and in-memory
	// processing. While it internally performs brief read-only database
	// accesses (e.g., in `loadFullScanState`), it avoids holding
	// long-lived write locks during potentially extensive network
	// operations.
	results, err := s.fetchAndFilterBlocks(
		ctx, scanState, syncedTo.Height+1, bestHeight,
	)
	if err != nil {
		return err
	}
	// Batch might be empty if:
	// 1. We were interrupted by a quit signal or rescan job (handled
	//    above).
	// 2. We encountered a backend error fetching the first block
	//    hash or filter (loop broke early).
	// In either case, we return an error to let the chain loop sleep and
	// retry.
	if len(results) == 0 {
		return fmt.Errorf("%w: scan batch empty", ErrScanBatchEmpty)
	}

	// A reorg can overtake a disconnect or occur between hash lookups. Commit
	// only a batch that extends the wallet tip block by block; otherwise let
	// rollback find any fork and retry with freshly fetched hashes.
	if _, ok := verifyScanBatchContinuity(results, &syncedTo.Hash); !ok {
		return s.checkRollback(ctx)
	}

	// This post-fetch read bounds the watches reconciled for this batch's
	// blocks to one delta pass: every block in results was already mined
	// and hashed before this read, so addresses freshly derived afterward
	// receive normal txns only above SyncedTo. Pre-existing or imported
	// addresses with historical payments require an explicit rescan, and a
	// single pass avoids starvation under continuous address creation and
	// avoids lock-coupling watchAddrs to batch DB commits.
	if s.watchGen.Load() != watchGen {
		err = s.scanInFlightWatchAddrs(ctx, scanState, results)
		if err != nil {
			return err
		}
	}

	// Process Batch (Update). We do this in a single DB transaction.
	err = s.putSyncBatch(ctx, scanState, results)
	if errors.Is(err, db.ErrBlockMismatch) {
		return s.purgeMismatchedBatchBlocks(ctx, results, err)
	}

	return err
}

// scanInFlightWatchAddrs reloads eligible persisted scan addresses, scans any
// uncovered addresses across results' verified hashes, and merges matches.
func (s *syncer) scanInFlightWatchAddrs(ctx context.Context,
	scanState *RecoveryState, results []scanResult) error {

	// Reuse storeScanAddresses so delta coverage and retries share the
	// same scan-address eligibility rules across KVDB and SQL.
	addrs, err := s.storeScanAddresses(ctx)
	if err != nil {
		return err
	}

	extraAddrs := filterUnscannedWatchAddrs(scanState, results, addrs)
	if len(extraAddrs) == 0 {
		return nil
	}

	// Scan uncovered addresses with zero lookahead over results' hashes.
	extraState := NewRecoveryState(0, s.cfg.ChainParams, s.addrStore)

	err = extraState.Initialize(nil, extraAddrs, nil)
	if err != nil {
		return fmt.Errorf("init in-flight address scan: %w", err)
	}

	hashes := make([]chainhash.Hash, len(results))
	for i := range results {
		hashes[i] = results[i].meta.Hash
	}

	extraResults, err := s.dispatchScanStrategy(
		ctx, extraState, results[0].meta.Height, hashes,
	)
	if err != nil {
		return fmt.Errorf("scan in-flight watched addresses: %w", err)
	}

	mergeInFlightScanResults(results, extraResults)

	return nil
}

// filterUnscannedWatchAddrs omits persisted addresses already guaranteed to be
// in scanState before block 0 of results was filtered.
func filterUnscannedWatchAddrs(scanState *RecoveryState,
	results []scanResult, addrs []address.Address) []address.Address {

	// Mid-batch horizon expansion adds IsLookahead entries only after an
	// earlier block matches, so they did not cover preceding blocks.
	expanded := false
	for i := range results {
		if results[i].Expanded {
			expanded = true
			break
		}
	}

	extra := make([]address.Address, 0, len(addrs))
	for _, addr := range addrs {
		entry, ok := scanState.addrFilters[scanState.addrFilterKey(addr)]
		if ok && (!entry.IsLookahead || !expanded) {
			continue
		}

		extra = append(extra, addr)
	}

	return extra
}

// mergeInFlightScanResults merges delta matches from extra into dst by block
// index and tx hash so shared transactions emit one Store write entry.
func mergeInFlightScanResults(dst, extra []scanResult) {
	for i := range dst {
		if len(extra[i].RelevantOutputs) == 0 {
			continue
		}

		// Index existing block matches by tx hash so shared
		// transactions combine their credit entries into one TxEntry.
		out := dst[i].RelevantOutputs

		existing := make(map[chainhash.Hash]int, len(out))
		for idx, entry := range out {
			existing[entry.Rec.Hash] = idx
		}

		for _, entry := range extra[i].RelevantOutputs {
			if idx, ok := existing[entry.Rec.Hash]; ok {
				out[idx].Entries = append(
					out[idx].Entries, entry.Entries...,
				)

				continue
			}

			out = append(out, entry)
		}

		dst[i].RelevantOutputs = out
	}
}

// purgeMismatchedBatchBlocks disconnects any stored block rows colliding with
// results (such as SQL wallet_blocks rows preserved above SyncedTo after
// RewindWallet) so forward catch-up can retry cleanly. If no colliding block
// row was found, it returns mismatchErr unchanged.
func (s *syncer) purgeMismatchedBatchBlocks(ctx context.Context,
	results []scanResult, mismatchErr error) error {

	var purged bool

	for i := range results {
		res := results[i]

		height, err := db.Int64ToUint32(int64(res.meta.Height))
		if err != nil {
			return err
		}

		blocks, err := s.store.ListSyncedBlocks(
			ctx, db.ListSyncedBlocksQuery{
				WalletID:    s.walletID,
				StartHeight: height,
				EndHeight:   height,
			},
		)
		if errors.Is(err, db.ErrBlockNotFound) {
			continue
		}

		if err != nil {
			return err
		}

		stored := blocks[0]
		if stored.Hash == res.meta.Hash {
			continue
		}

		storedHeight, err := db.Uint32ToInt32(stored.Height)
		if err != nil {
			return err
		}

		meta := wtxmgr.BlockMeta{
			Block: wtxmgr.Block{
				Hash:   stored.Hash,
				Height: storedHeight,
			},
			Time: stored.Timestamp,
		}

		err = s.disconnectBlock(ctx, meta)
		if err != nil {
			return err
		}

		purged = true
	}

	if purged {
		return nil
	}

	return mismatchErr
}

// processBlockEventBeforeSync handles scan-time block observations without
// checkpointing past payments omitted by live watches or persisting blocks
// above the synced tip or on a detached branch.
func (s *syncer) processBlockEventBeforeSync(ctx context.Context,
	event chain.Event) error {

	if event.Type != chain.EventBlockConnected || event.Block == nil {
		return s.processBlockEvent(ctx, event)
	}

	if len(event.RelevantTxs) == 0 {
		return nil
	}

	current, err := s.syncedTo(ctx)
	if err != nil {
		return err
	}

	// Leave heights above SyncedTo for advanceChainSync so a disconnected
	// uncheckpointed block row can never linger above the tip if the
	// subscription is later retired.
	if event.Block.Height > current.Height {
		return nil
	}

	block, err := storeBlockFromBlockMeta(*event.Block)
	if err != nil {
		return err
	}

	matches := prepareTxMatches(event.RelevantTxs, s.cfg.ChainParams)

	return s.putSupplementalBlockMatches(ctx, matches, block, current)
}

// processBlockEvent orders a Wallet rewind with the same worker's payment
// and historical writes for one strictly-ordered block lifecycle event.
func (s *syncer) processBlockEvent(ctx context.Context,
	event chain.Event) error {

	switch event.Type {
	case chain.EventBlockDisconnected:
		return s.disconnectBlock(ctx, *event.Block)

	case chain.EventBlockConnected:
		matches := prepareTxMatches(
			event.RelevantTxs, s.cfg.ChainParams,
		)

		return s.putBlockNotifications(
			ctx, matches, event.Block, event.PrevBlock,
		)

	case chain.EventUnknown:
		return nil

	default:
		return nil
	}
}

// processMempoolTx records one best-effort unconfirmed transaction from the
// active subscription. Because MempoolTxns is delivered independently of
// BlockEvents, a late mempool notification for an already-confirmed or
// superseded transaction is ignored rather than restarting the sync loop.
func (s *syncer) processMempoolTx(ctx context.Context,
	rec *wtxmgr.TxRecord) error {

	// A coinbase exists only inside its block, but bitcoind's raw
	// transaction stream also carries block transactions. Drop such an
	// unconfirmed coinbase: the Store rejects it, which would abort the sync
	// loop, while its block event still records it as confirmed.
	if blockchain.IsCoinBaseTx(&rec.MsgTx) {
		log.Debugf("Ignoring unconfirmed coinbase %v", rec.Hash)

		return nil
	}

	matches := prepareTxMatches([]*wtxmgr.TxRecord{rec}, s.cfg.ChainParams)

	err := s.putTxNotifications(ctx, matches, nil)
	if isStaleMempoolTxErr(err) {
		log.Debugf("Ignoring stale mempool tx %v: %v", rec.Hash, err)

		return nil
	}

	return err
}

// isStaleMempoolTxErr reports whether a mempool write failed because confirmed
// chain state has already recorded, conflicted with, or invalidated the tx.
func isStaleMempoolTxErr(err error) bool {
	return errors.Is(err, db.ErrTxAlreadyExists) ||
		errors.Is(err, db.ErrTxInputConflict) ||
		errors.Is(err, db.ErrTxInputInvalidParent)
}

// handleSubClosed closes any active subscription reference and returns
// ErrEventSubscriptionClosed (wrapping the subscription's terminal error when
// present) so the syncer never continues without chain events. The controller
// retries the sync loop when the cause is a block event buffer overflow and
// otherwise routes the affected Wallet to Manager for a fatal stop.
func (s *syncer) handleSubClosed(ctx context.Context,
	sub chain.EventSubscription) error {

	s.closeSubscription()
	s.setState(syncStateSyncing)

	select {
	case <-sub.Done():
	case <-ctx.Done():
		return ctx.Err()
	}

	subErr := sub.Err()
	if subErr != nil {
		return fmt.Errorf("%w: %w", ErrEventSubscriptionClosed, subErr)
	}

	return ErrEventSubscriptionClosed
}

// handleScanReq processes a user-initiated rescan request.
func (s *syncer) handleScanReq(ctx context.Context,
	req *scanReq) error {

	// Existing sync or scan work must finish before another scan can run.
	state := s.syncState()
	if state == syncStateSyncing || state == syncStateRescanning {
		err := fmt.Errorf(
			"%w: wallet is currently %s", ErrStateForbidden, state,
		)
		req.finish(err)

		return err
	}

	if req.typ == scanTypeTargeted {
		return s.handleAccountRescan(ctx, req)
	}

	err := s.scanWithRewind(ctx, req)
	req.finish(err)

	return err
}

// checkForRollbackBeforeCommit handles a queued disconnect before a scan
// commits. It returns an ordinary queued connected block event unprocessed so
// callers can apply it after the batch attempt without advancing SyncedTo.
func (s *syncer) checkForRollbackBeforeCommit(ctx context.Context) (
	chain.Event, error) {

	sub := s.sub.Load()
	if sub == nil {
		return chain.Event{}, nil
	}

	// Check subscription closure before reading BlockEvents so a closed or
	// overflowed subscription with older buffered events still fails
	// immediately instead of committing past dropped disconnects.
	select {
	case <-(*sub).Done():
		return chain.Event{}, s.handleSubClosed(ctx, *sub)
	default:
	}

	select {
	case event, ok := <-(*sub).BlockEvents():
		if !ok {
			return chain.Event{}, s.handleSubClosed(ctx, *sub)
		}

		if event.Type != chain.EventBlockDisconnected {
			return event, nil
		}

		err := s.processBlockEvent(ctx, event)
		if err != nil {
			return chain.Event{}, err
		}

		// Rollback has completed, invalidating this batch's fetched
		// history. ErrStateChanged makes targeted scans reload and
		// refetch their range; normal catch-up exits the syncer, and
		// the sync loop restarts it without growing its backoff.
		return chain.Event{}, ErrStateChanged

	default:
		return chain.Event{}, nil
	}
}

// waitForEvent fails closed if the active subscription has already retired,
// then blocks until one block event, mempool transaction, account rescan
// result, rescan job, or context cancellation occurs.
func (s *syncer) waitForEvent(ctx context.Context) error {
	sub := *s.sub.Load()

	// Fail closed before reading buffered events if the subscription has
	// already retired or overflowed, restoring the per-event retirement
	// check previously performed in ensureSyncedAtTip.
	select {
	case <-sub.Done():
		return s.handleSubClosed(ctx, sub)

	default:
	}

	return s.waitForNextEvent(ctx, sub)
}

// waitForNextEvent blocks on the active subscription and scan channels to
// process a single live event, account rescan result, rescan request, or
// context cancellation.
func (s *syncer) waitForNextEvent(ctx context.Context,
	sub chain.EventSubscription) error {

	var (
		rescanResults <-chan accountRescanResult
		scanReqs      <-chan *scanReq
	)

	// Select rescan results while a worker is active and leave scanReqs
	// nil so any queued scan request stays buffered in scanReqChan until
	// the active account rescan completes.
	if s.activeAccountRescan != nil {
		rescanResults = s.activeAccountRescan.results
	} else {
		scanReqs = s.scanReqChan
	}

	select {
	case event, ok := <-sub.BlockEvents():
		if !ok {
			return s.handleSubClosed(ctx, sub)
		}

		return s.processBlockEvent(ctx, event)

	case rec, ok := <-sub.MempoolTxns():
		if !ok {
			return s.handleSubClosed(ctx, sub)
		}

		return s.processMempoolTx(ctx, rec)

	// Commit one async account rescan batch or finalize when the worker
	// closes its result channel.
	case res, ok := <-rescanResults:
		if !ok {
			return s.completeAccountRescan(ctx)
		}

		return s.handleAccountRescanResult(ctx, res)

	// Handle rescan or resync requests submitted via the controller.
	case job := <-scanReqs:
		return s.handleScanReq(ctx, job)

	// Exit gracefully if the context is canceled or the wallet is shutting
	// down.
	case <-ctx.Done():
		return ctx.Err()
	}
}

// scanWithRewind rewinds the wallet's sync status to the requested start
// block.
func (s *syncer) scanWithRewind(ctx context.Context, req *scanReq) error {
	// Read the synced tip through syncedTo so a Store-backed backend uses
	// the Store's tip rather than the legacy addrStore tip. A backend that
	// does not mirror ApplyScanBatch/RewindWallet into the legacy manager
	// would otherwise compare against a stale legacy height and could
	// wrongly conclude there is nothing to rewind for a full rescan.
	current, err := s.syncedTo(ctx)
	if err != nil {
		return err
	}

	if req.startBlock.Height >= current.Height {
		// Requested start is ahead of or equal to current sync.
		// Nothing to do (we are already synced past it).
		return nil
	}

	log.Infof("Rewinding sync status from %d to %d for rescan",
		current.Height, req.startBlock.Height)

	// Retire the live subscription and mark the wallet syncing before
	// rewinding so full historical catch-up runs without bounded live
	// delivery pressure.
	s.closeSubscription()
	s.setState(syncStateSyncing)

	// Like the other sync-loop failures, the rewind error is logged once by
	// the loop's owner, which ignores cancellation at shutdown.
	err = s.rewindWallet(ctx, req.startBlock)
	if err != nil {
		return err
	}

	return nil
}

// storeScanHorizons dispatches full horizon loading when targets is empty, or
// refreshes previously resolved immutable (Scope, AccountID) scan targets (and
// skips explicit keyless entries) from Pass 1 so renames or shared BIP44
// account numbers cannot redirect tail passes.
func (s *syncer) storeScanHorizons(ctx context.Context,
	targets []scanTarget) ([]storeScanAccount, error) {

	if len(targets) == 0 {
		return s.storeFullScanHorizons(ctx)
	}

	return s.storeTargetedScanHorizons(ctx, targets)
}

// storeFullScanHorizons loads eligible recovery accounts from the Store,
// skipping the keyless raw-import bucket. The scan selects no account by
// number here, so each one is keyed on its durable store row ID and an imported
// account cannot overwrite a derived account owning the same BIP44 number in
// the same scope.
func (s *syncer) storeFullScanHorizons(
	ctx context.Context) ([]storeScanAccount, error) {

	// Select eligible accounts in SQL before building recovery horizons;
	// key-only accounts must never seed lookahead derivation.
	accounts, err := s.store.ListAccounts(ctx, db.ListAccountsQuery{
		WalletID:      s.walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	})
	if err != nil {
		return nil, fmt.Errorf("list scan accounts: %w", err)
	}

	scanAccounts := make([]storeScanAccount, 0, len(accounts))
	for i := range accounts {
		// The keyless imported-address bucket has no xpub to derive
		// lookahead addresses from. Its materialized addresses are still
		// watched by storeScanAddresses.
		if keylessImportedAccount(accounts[i]) {
			continue
		}

		if accounts[i].AccountID == nil {
			return nil, fmt.Errorf("scan account %q has no store "+
				"account id", accounts[i].AccountName)
		}

		scanAccount, err := s.storeScanAccount(accounts[i])
		if err != nil {
			return nil, err
		}

		scanAccounts = append(scanAccounts, scanAccount)
	}

	return scanAccounts, nil
}

// storeTargetedScanHorizons refreshes recovery horizons for previously
// resolved scan targets by matching immutable (Scope, AccountID) pairs from a
// single eligible account snapshot.
func (s *syncer) storeTargetedScanHorizons(ctx context.Context,
	targets []scanTarget) ([]storeScanAccount, error) {

	if !hasKeyedScanTarget(targets) {
		return nil, nil
	}

	accounts, err := s.store.ListAccounts(ctx, db.ListAccountsQuery{
		WalletID:      s.walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	})
	if err != nil {
		return nil, fmt.Errorf("list scan accounts: %w", err)
	}

	byID := indexScanAccountsByID(accounts)

	scanAccounts := make([]storeScanAccount, 0, len(targets))
	for _, target := range targets {
		if target.Keyless {
			continue
		}

		info, ok := byID[scanAccountIDKey{
			scope: target.Scope,
			id:    *target.AccountID,
		}]
		if !ok {
			return nil, fmt.Errorf("get scan account %d: %w",
				*target.AccountID, db.ErrAccountNotFound)
		}

		scanAccount, err := s.storeScanAccount(info)
		if err != nil {
			return nil, err
		}

		scanAccounts = append(scanAccounts, scanAccount)
	}

	return scanAccounts, nil
}

// hasKeyedScanTarget reports whether targets includes at least one keyed
// account selector requiring a persisted scan horizon.
func hasKeyedScanTarget(targets []scanTarget) bool {
	for _, target := range targets {
		if !target.Keyless {
			return true
		}
	}

	return false
}

// indexScanAccountsByID indexes account metadata rows by their immutable
// (Scope, AccountID) pair.
func indexScanAccountsByID(
	accounts []db.AccountInfo) map[scanAccountIDKey]db.AccountInfo {

	byID := make(map[scanAccountIDKey]db.AccountInfo, len(accounts))
	for i := range accounts {
		key := scanAccountIDKey{
			scope: waddrmgr.KeyScope(accounts[i].KeyScope),
			id:    *accounts[i].AccountID,
		}
		byID[key] = accounts[i]
	}

	return byID
}

// storeScanAccount converts store account metadata into the recovery state
// horizon shape, keying props.AccountNumber by the account's store row ID
// (*info.AccountID) while carrying the durable row ID and real BIP44 account
// number alongside for horizon persistence and derivation.
func (s *syncer) storeScanAccount(
	info db.AccountInfo) (storeScanAccount, error) {

	accountPubKey, err := storeAccountPubKey(info)
	if err != nil {
		return storeScanAccount{}, err
	}

	addrSchema, err := storeAccountAddrSchema(info.AddrSchema)
	if err != nil {
		return storeScanAccount{}, err
	}

	var masterFingerprint uint32
	if info.MasterKeyFingerprint != nil {
		masterFingerprint = *info.MasterKeyFingerprint
	}

	return storeScanAccount{
		props: &waddrmgr.AccountProperties{
			AccountNumber:        *info.AccountID,
			AccountName:          info.AccountName,
			ExternalKeyCount:     info.ExternalKeyCount,
			InternalKeyCount:     info.InternalKeyCount,
			ImportedKeyCount:     info.ImportedKeyCount,
			MasterKeyFingerprint: masterFingerprint,
			KeyScope:             waddrmgr.KeyScope(info.KeyScope),
			IsWatchOnly:          info.IsWatchOnly,
			AccountPubKey:        accountPubKey,
			AddrSchema:           addrSchema,
		},
		accountID:            info.AccountID,
		derivedAccountNumber: info.AccountNumber,
	}, nil
}

// storeAccountPubKey parses the account public key loaded from the store into
// the legacy AccountProperties shape recovery still uses as its snapshot type.
func storeAccountPubKey(
	info db.AccountInfo) (*hdkeychain.ExtendedKey, error) {

	if len(info.PublicKey) == 0 {
		return nil, nil //nolint:nilnil
	}

	key, err := hdkeychain.NewKeyFromString(string(info.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("parse account public key: %w", err)
	}

	return key, nil
}

// storeAccountAddrSchema converts the db-native account address schema into the
// AccountProperties schema recovery consumes.
func storeAccountAddrSchema(
	schema db.ScopeAddrSchema) (*waddrmgr.ScopeAddrSchema, error) {

	external, err := addresstype.ToWallet(schema.ExternalAddrType, false)
	if err != nil {
		return nil, fmt.Errorf("external address type: %w", err)
	}

	internal, err := addresstype.ToWallet(schema.InternalAddrType, false)
	if err != nil {
		return nil, fmt.Errorf("internal address type: %w", err)
	}

	return &waddrmgr.ScopeAddrSchema{
		ExternalAddrType: external,
		InternalAddrType: internal,
	}, nil
}

// keylessImportedAccount reports whether an account is the reserved raw-import
// alias. The bucket has no account xpub, so it cannot seed recovery horizons;
// its materialized addresses are loaded separately by storeScanAddresses.
func keylessImportedAccount(info db.AccountInfo) bool {
	return info.IsImported && len(info.PublicKey) == 0
}

// recoveryAddressLister is implemented by a Store that can return its
// recovery addresses in one native read, without listing account metadata.
// The KVDB Store implements it; SQL stores use the account traversal in
// storeScanAddresses instead.
type recoveryAddressLister interface {
	// ListRecoveryAddresses returns every persisted receiving address that
	// recovery must watch, using the same selection as live watches.
	ListRecoveryAddresses(ctx context.Context) ([]address.Address, error)
}

// storeScanAddresses loads persisted receiving addresses eligible for recovery.
// A recoveryAddressLister answers from its native watch selection. Other
// stores watch both branches in every eligible account.
func (s *syncer) storeScanAddresses(
	ctx context.Context) ([]address.Address, error) {

	if store, ok := s.store.(recoveryAddressLister); ok {
		return store.ListRecoveryAddresses(ctx)
	}

	// Apply the account policy before paging addresses so key-only scripts
	// never become scan watches, even when the recovery window is zero.
	accounts, err := s.store.ListAccounts(ctx, db.ListAccountsQuery{
		WalletID:      s.walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	})
	if err != nil {
		return nil, fmt.Errorf("list scan accounts: %w", err)
	}

	var addrs []address.Address
	for i := range accounts {
		if keylessImportedAccount(accounts[i]) {
			continue
		}

		accountAddrs, err := s.storeAccountScanAddresses(
			ctx, accounts[i],
		)
		if err != nil {
			return nil, err
		}

		addrs = append(addrs, accountAddrs...)
	}

	importedAddrs, err := s.storeImportedScanAddresses(ctx)
	if err != nil {
		return nil, err
	}

	addrs = append(addrs, importedAddrs...)

	return addrs, nil
}

// storeImportedScanAddresses loads raw imported addresses through the
// accountless query shape that ListAccounts intentionally omits.
func (s *syncer) storeImportedScanAddresses(
	ctx context.Context) ([]address.Address, error) {

	return s.storeAccountScanAddresses(ctx, db.AccountInfo{
		AccountName: db.DefaultImportedAccountName,
		IsImported:  true,
	})
}

// storeAccountScanAddresses traverses a single account's addresses,
// converting each stored script into its wallet address.
func (s *syncer) storeAccountScanAddresses(ctx context.Context,
	account db.AccountInfo) ([]address.Address, error) {

	pageReq, err := page.NewRequest[uint32](scanAddressPageLimit)
	if err != nil {
		return nil, err
	}

	query := db.ListAddressesQuery{
		WalletID: s.walletID,
		Page:     pageReq,
	}
	if !keylessImportedAccount(account) {
		scope := account.KeyScope
		accountName := account.AccountName

		query.Scope = &scope
		query.AccountName = &accountName
	}

	var addrs []address.Address //nolint:prealloc // No count in the iterator.
	for info, err := range s.store.IterAddresses(ctx, query) {
		if err != nil {
			return nil, fmt.Errorf("list scan addresses: %w", err)
		}

		addr, err := s.watchAddress(info.ScriptPubKey)
		if err != nil {
			return nil, fmt.Errorf("scan address script: %w", err)
		}

		addrs = append(addrs, addr)
	}

	return addrs, nil
}

// storeScanUnspent loads UTXOs that recovery scans should watch through the
// store.
func (s *syncer) storeScanUnspent(ctx context.Context) (
	[]wtxmgr.Credit, error) {

	utxos, err := s.store.ListOutputsToWatch(ctx, s.walletID)
	if err != nil {
		return nil, fmt.Errorf("list outputs to watch: %w", err)
	}

	credits := make([]wtxmgr.Credit, 0, len(utxos))
	for i := range utxos {
		credit, err := storeScanCredit(utxos[i])
		if err != nil {
			return nil, err
		}

		credits = append(credits, credit)
	}

	return credits, nil
}

// storeScanCredit converts one store UTXO row into the recovery scan credit
// shape.
func storeScanCredit(utxo db.UtxoInfo) (wtxmgr.Credit, error) {
	height := int32(-1)
	if utxo.Height != db.UnminedHeight {
		var err error

		height, err = db.Uint32ToInt32(utxo.Height)
		if err != nil {
			return wtxmgr.Credit{}, fmt.Errorf("utxo height: %w", err)
		}
	}

	return wtxmgr.Credit{
		OutPoint: utxo.OutPoint,
		BlockMeta: wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Height: height},
		},
		Amount:       utxo.Amount,
		PkScript:     utxo.PkScript,
		Received:     utxo.Received,
		FromCoinBase: utxo.FromCoinBase,
	}, nil
}

// loadStoreScanData retrieves recovery scan initialization data through the
// store. Targets are the identity-aware scanTargets resolved up front; an
// empty slice loads horizons for every account (the untargeted path).
func (s *syncer) loadStoreScanData(ctx context.Context,
	targets []scanTarget) ([]storeScanAccount, []address.Address,
	[]wtxmgr.Credit, error) {

	horizons, err := s.storeScanHorizons(ctx, targets)
	if err != nil {
		return nil, nil, nil, err
	}

	addrs, err := s.storeScanAddresses(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	unspent, err := s.storeScanUnspent(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	return horizons, addrs, unspent, nil
}

// loadTargetedScanState initializes a recovery state for a targeted rescan of
// specific accounts. Pass 1 caches resolved immutable targets on req.
func (s *syncer) loadTargetedScanState(ctx context.Context,
	req *scanReq) (*RecoveryState, error) {

	accounts, initialAddrs, initialUnspent, err := s.loadTargetedScanData(
		ctx, req,
	)
	if err != nil {
		return nil, err
	}

	return s.newStoreScanState(accounts, initialAddrs, initialUnspent)
}

// loadTargetedScanData retrieves all necessary data from the database to
// initialize the recovery state for a targeted rescan.
//
// Pass 1 resolves targets once and builds initial scan horizons directly from
// that single ListAccounts snapshot. Tail passes reload horizons by the cached
// immutable (Scope, AccountID) targets so account renames cannot drift.
func (s *syncer) loadTargetedScanData(ctx context.Context,
	req *scanReq) ([]storeScanAccount, []address.Address, []wtxmgr.Credit,
	error) {

	if len(req.resolvedTargets) > 0 {
		return s.loadStoreScanData(ctx, req.resolvedTargets)
	}

	resolved, horizons, err := s.resolveScanTargets(ctx, req.targets)
	if err != nil {
		return nil, nil, nil, err
	}

	req.resolvedTargets = resolved

	addrs, err := s.storeScanAddresses(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	unspent, err := s.storeScanUnspent(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	return horizons, addrs, unspent, nil
}

// resolveScanTargets converts AccountSelector targets into immutable
// scanTargets and builds their initial recovery horizons from one eligible
// ListAccounts snapshot.
func (s *syncer) resolveScanTargets(ctx context.Context,
	targets []AccountSelector) ([]scanTarget, []storeScanAccount, error) {

	if len(targets) == 0 {
		return nil, nil, nil
	}

	accounts, err := s.store.ListAccounts(ctx, db.ListAccountsQuery{
		WalletID:      s.walletID,
		SkipBalance:   true,
		ChainSyncOnly: true,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("list scan accounts: %w", err)
	}

	byNumber := indexScanAccountsByNumber(accounts)
	byName := indexScanAccountsByName(accounts)

	resolved := make([]scanTarget, 0, len(targets))
	horizons := make([]storeScanAccount, 0, len(targets))

	for _, target := range targets {
		info, keyless, err := selectScanTargetRow(
			target, byNumber, byName,
		)
		if err != nil {
			return nil, nil, err
		}

		if keyless || keylessImportedAccount(info) {
			resolved = append(resolved, scanTarget{
				Scope:   target.keyScope,
				Keyless: true,
			})

			continue
		}

		accountID := *info.AccountID

		scanAccount, err := s.storeScanAccount(info)
		if err != nil {
			return nil, nil, err
		}

		resolved = append(resolved, scanTarget{
			Scope:     target.keyScope,
			AccountID: &accountID,
		})
		horizons = append(horizons, scanAccount)
	}

	return resolved, horizons, nil
}

// selectScanTargetRow resolves target against derived-only numeric and name
// account indexes.
func selectScanTargetRow(target AccountSelector,
	byNumber map[waddrmgr.AccountScope]db.AccountInfo,
	byName map[scanAccountNameKey]db.AccountInfo) (db.AccountInfo, bool,
	error) {

	if target.accountNumber != nil {
		accountNum := uint32(*target.accountNumber)
		if accountNum == waddrmgr.ImportedAddrAccount {
			return db.AccountInfo{}, true, nil
		}

		info, ok := byNumber[waddrmgr.AccountScope{
			Scope:   target.keyScope,
			Account: accountNum,
		}]
		if !ok {
			return db.AccountInfo{}, false, fmt.Errorf(
				"resolve scan target account %d: %w",
				accountNum, db.ErrAccountNotFound,
			)
		}

		return info, false, nil
	}

	info, ok := byName[scanAccountNameKey{
		scope: target.keyScope,
		name:  *target.accountName,
	}]
	if !ok {
		return db.AccountInfo{}, false, fmt.Errorf(
			"resolve scan target account %q: %w",
			*target.accountName, db.ErrAccountNotFound,
		)
	}

	return info, false, nil
}

// indexScanAccountsByNumber builds the numeric lookup map for targeted rescans
// across derived accounts only.
func indexScanAccountsByNumber(
	accounts []db.AccountInfo) map[waddrmgr.AccountScope]db.AccountInfo {

	byNumber := make(map[waddrmgr.AccountScope]db.AccountInfo, len(accounts))
	for i := range accounts {
		info := accounts[i]
		if info.IsImported || info.AccountNumber == nil {
			continue
		}

		key := waddrmgr.AccountScope{
			Scope:   waddrmgr.KeyScope(info.KeyScope),
			Account: *info.AccountNumber,
		}
		byNumber[key] = info
	}

	return byNumber
}

// indexScanAccountsByName indexes accounts by their scope-unique name.
func indexScanAccountsByName(
	accounts []db.AccountInfo) map[scanAccountNameKey]db.AccountInfo {

	byName := make(map[scanAccountNameKey]db.AccountInfo, len(accounts))
	for i := range accounts {
		key := scanAccountNameKey{
			scope: waddrmgr.KeyScope(accounts[i].KeyScope),
			name:  accounts[i].AccountName,
		}
		byName[key] = accounts[i]
	}

	return byName
}

// loadWalletScanData retrieves all necessary data from the database to
// initialize the recovery state. This includes account horizons, active
// addresses, and unspent outputs to watch.
func (s *syncer) loadWalletScanData(ctx context.Context) ([]storeScanAccount,
	[]address.Address, []wtxmgr.Credit, error) {

	return s.loadStoreScanData(ctx, nil)
}

// findDisconnectFork finds the latest retained Wallet block on the current
// chain at or below forkHeight. Higher blocks cannot be the rewind point.
// Sparse history falls back to single reads within each bounded window.
func (s *syncer) findDisconnectFork(ctx context.Context,
	forkHeight, sourceHeight int32, synced waddrmgr.BlockStamp) (
	waddrmgr.BlockStamp, error) {

	const batchSize = 10

	height := min(forkHeight, synced.Height, sourceHeight)

	for height >= 0 {
		// Revisit no part of a failed window: overlapping range retries
		// would multiply Store reads while descending through pruned rows.
		end := uint32(height)
		start := end - min(end, batchSize-1)
		blocks, err := s.store.ListSyncedBlocks(
			ctx, db.ListSyncedBlocksQuery{
				WalletID:    s.walletID,
				StartHeight: start,
				EndHeight:   end,
			},
		)

		sparse := errors.Is(err, db.ErrBlockNotFound)
		for offset := range end - start + 1 {
			h := end - offset
			index := h - start

			if sparse {
				// A missing range can still contain retained rows. Probe
				// only its current height and preserve real read failures.
				blocks, err = s.store.ListSyncedBlocks(
					ctx, db.ListSyncedBlocksQuery{
						WalletID:    s.walletID,
						StartHeight: h, EndHeight: h,
					},
				)
				if errors.Is(err, db.ErrBlockNotFound) {
					continue
				}

				index = 0
			}

			if err != nil {
				return waddrmgr.BlockStamp{}, err
			}

			// Prove membership before fetching a header: Neutrino may
			// already have discarded headers from the abandoned branch.
			hash, err := s.cfg.Chain.GetBlockHash(int64(h))
			if err != nil {
				return waddrmgr.BlockStamp{}, s.classifyForkHashErr(
					h, err,
				)
			}

			if *hash == blocks[index].Hash {
				return s.resolveDisconnectFork(blocks[index], synced)
			}
		}

		height = max(0, height-batchSize+1) - 1
	}

	return waddrmgr.BlockStamp{Height: -1}, nil
}

// classifyForkHashErr wraps a failed fork hash lookup at height. A backend
// mid-reorg can briefly serve a tip below a height it reported moments ago,
// so the lookup fails as out of range. The error is marked as ErrStateChanged
// only when a fresh tip read succeeds and proves the chain is now shorter than
// height. Any other failure, including a backend that is down, stays a plain
// error so the sync loop keeps its backoff.
func (s *syncer) classifyForkHashErr(height uint32, lookupErr error) error {
	_, tipHeight, err := s.cfg.Chain.GetBestBlock()
	if err == nil && int64(tipHeight) < int64(height) {
		return fmt.Errorf("disconnect fork hash at %d above chain tip "+
			"%d: %w: %w", height, tipHeight, lookupErr,
			ErrStateChanged)
	}

	return fmt.Errorf("disconnect fork hash: %w", lookupErr)
}

// resolveDisconnectFork restores the already-proven matching block's stamp.
// Keep the cached tip intact; older KVDB rows need their native header time.
func (s *syncer) resolveDisconnectFork(block db.Block,
	synced waddrmgr.BlockStamp) (waddrmgr.BlockStamp, error) {

	if int64(block.Height) == int64(synced.Height) {
		return synced, nil
	}

	header, err := s.cfg.Chain.GetBlockHeader(&block.Hash)
	if err != nil {
		return waddrmgr.BlockStamp{}, fmt.Errorf("disconnect fork header: %w",
			err)
	}

	block.Timestamp = header.Timestamp

	return db.BlockStampFromBlock(&block)
}

// findCanonicalBlockHashes binds the affected Wallet heights and candidate
// fork to one source tip. Hashes read by height can span different branches.
// On success, a present nil entry proves absence above the captured tip. On
// error, callers must discard the map because it may contain partial proof.
func (s *syncer) findCanonicalBlockHashes(ctx context.Context,
	observed uint32, committedHeight int32,
	fork, source waddrmgr.BlockStamp) (map[uint32]*chainhash.Hash, error) {

	// Widen before adding one so a fork at MaxInt32 cannot overflow.
	start, err := db.Int64ToUint32(int64(fork.Height) + 1)
	if err != nil {
		return nil, fmt.Errorf("disconnect history start: %w", err)
	}

	tip, err := db.Int64ToUint32(int64(source.Height))
	if err != nil {
		return nil, fmt.Errorf("disconnect history tip: %w", err)
	}

	history, err := s.store.ListTxns(ctx, db.ListTxnsQuery{
		WalletID: s.walletID, StartHeight: start, EndHeight: math.MaxInt32,
	})
	if err != nil {
		return nil, fmt.Errorf("disconnect history: %w", err)
	}

	// Include empty committed blocks and confirmations that were learned
	// before a scan reached them. Above-tip entries stay explicitly absent.
	canonical := map[uint32]*chainhash.Hash{observed: nil}
	for h := start; int64(h) <= int64(committedHeight); h++ {
		canonical[h] = nil
	}

	for _, tx := range history {
		canonical[tx.Block.Height] = nil
	}

	// The fork anchors the destination of the rewind as well as the
	// branch whose higher blocks the Store may invalidate.
	lowest := tip
	if fork.Height >= 0 {
		lowest = start - 1
	}

	for h := range canonical {
		lowest = min(lowest, h)
	}

	return canonical, s.verifyDisconnectAncestry(
		ctx, lowest, tip, fork, source, canonical,
	)
}

// verifyDisconnectAncestry reads every header from the captured tip back to
// the fork before writing. A Wallet catching up after a long outage pays
// for the full gap, checking cancellation between recoveryBatchSize batches.
// Rechecking its tip also validates absent heights above a shortened chain.
func (s *syncer) verifyDisconnectAncestry(ctx context.Context,
	lowest, tip uint32, fork, source waddrmgr.BlockStamp,
	canonical map[uint32]*chainhash.Hash) error {

	parent := source.Hash
	for high := tip; high > lowest; {
		low := high - min(high-lowest, uint32(recoveryBatchSize)) + 1

		next, err := s.readDisconnectWindow(
			ctx, low, high, parent, canonical,
		)
		if err != nil {
			return err
		}

		parent, high = next, low-1
	}

	// The last parent identifies the lowest block without fetching a
	// redundant header. A different destination invalidates the whole proof.
	if fork.Height >= 0 && parent != fork.Hash {
		return fmt.Errorf("disconnect fork %d changed: %w", fork.Height,
			ErrStateChanged)
	}

	if _, needed := canonical[lowest]; needed {
		canonical[lowest] = &parent
	}

	// A current source can reorganize during proof collection. Even a tip
	// extension can invalidate evidence that an observed height was absent.
	tipHash, tipHeight, err := s.cfg.Chain.GetBestBlock()
	if err != nil {
		return fmt.Errorf("recheck disconnect source tip: %w", err)
	}

	if tipHeight != source.Height || *tipHash != source.Hash {
		return fmt.Errorf("disconnect source tip changed from %s at %d "+
			"to %s at %d: %w", source.Hash, source.Height, tipHash,
			tipHeight, ErrStateChanged)
	}

	return nil
}

// readDisconnectWindow verifies one bounded range against its expected high
// hash. Its return value anchors the next range to this one's lowest header.
func (s *syncer) readDisconnectWindow(ctx context.Context, low, high uint32,
	parent chainhash.Hash,
	canonical map[uint32]*chainhash.Hash) (chainhash.Hash, error) {

	// Stop between batches so a deep fork does not hold Wallet shutdown.
	err := ctx.Err()
	if err != nil {
		return parent, err
	}

	// The reverse walk indexes both results by height. It needs one
	// hash per height and one header at the same index for each hash.
	hashes, err := s.cfg.Chain.GetBlockHashes(int64(low), int64(high))
	if err != nil {
		return parent, fmt.Errorf("disconnect block hashes: %w", err)
	}

	if int64(len(hashes)) != int64(high-low+1) {
		return parent, fmt.Errorf("incomplete disconnect hashes at %d", low)
	}

	headers, err := s.cfg.Chain.GetBlockHeaders(hashes)
	if err != nil {
		return parent, fmt.Errorf("disconnect block headers: %w", err)
	}

	if len(headers) != len(hashes) {
		return parent, fmt.Errorf("incomplete disconnect headers at %d", low)
	}

	// Point lookup and bulk lookup can straddle a reorg. A key is usable
	// only when the higher, already anchored header names that exact hash.
	for i := len(hashes) - 1; i >= 0; i-- {
		if hashes[i] != parent {
			return parent, fmt.Errorf(
				"disconnect ancestry changed at %d: %w", high,
				ErrStateChanged,
			)
		}

		if _, needed := canonical[high]; needed {
			hash := parent
			canonical[high] = &hash
		}

		parent = headers[i].PrevBlock
		high--
	}

	return parent, nil
}

// disconnectBlock resolves canonical evidence before atomically rewinding this
// Wallet. Its single worker orders this operation with live and scanned writes.
func (s *syncer) disconnectBlock(ctx context.Context,
	event wtxmgr.BlockMeta) error {

	// Any block disconnect exits live mode so the next sync step catches up
	// replacement blocks, restores sync readiness, and rebroadcasts txns
	// unmined by the detach.
	s.inLiveMode = false

	source, err := s.reconcileDisconnect(ctx, event)
	if err != nil {
		s.setState(syncStateSyncing)

		return err
	}

	if !s.syncState().isLiveReady() {
		return nil
	}

	tip, err := s.syncedTo(ctx)
	if err != nil || tip.Height != source.Height || tip.Hash != source.Hash {
		s.setState(syncStateSyncing)
	}

	return err
}

// reconcileDisconnect verifies the stored history against the captured chain
// tip and applies the rewind. Its caller uses that tip to check readiness.
func (s *syncer) reconcileDisconnect(ctx context.Context,
	event wtxmgr.BlockMeta) (waddrmgr.BlockStamp, error) {

	var source waddrmgr.BlockStamp

	if !s.cfg.Chain.IsCurrent() {
		return source, errors.New("disconnect source is not current")
	}

	block, err := storeBlockFromBlockMeta(event)
	if err != nil {
		return source, fmt.Errorf("disconnect block: %w", err)
	}

	synced, err := s.syncedTo(ctx)
	if err != nil {
		return source, err
	}

	sourceHash, sourceHeight, err := s.cfg.Chain.GetBestBlock()
	if err != nil {
		return source, fmt.Errorf("disconnect source tip: %w", err)
	}

	if synced.Height != sourceHeight || synced.Hash != *sourceHash {
		s.setState(syncStateSyncing)
	}

	fork, err := s.findDisconnectFork(
		ctx, event.Height-1, sourceHeight, synced,
	)
	if err != nil {
		return source, err
	}

	source = waddrmgr.BlockStamp{Hash: *sourceHash, Height: sourceHeight}
	err = s.applyDisconnect(ctx, *block, synced.Height, fork, source)

	return source, err
}

// applyDisconnect verifies the collected fork against the captured source
// before a live notification or divergent startup changes Wallet history.
func (s *syncer) applyDisconnect(ctx context.Context, block db.Block,
	committedHeight int32, fork, source waddrmgr.BlockStamp) error {

	canonical, err := s.findCanonicalBlockHashes(
		ctx, block.Height, committedHeight, fork, source,
	)
	if err != nil {
		return err
	}

	if block.Hash.IsEqual(canonical[block.Height]) {
		return nil
	}

	err = s.store.DisconnectBlock(
		ctx, s.walletID, block, db.OptionalBlockFromBlockStamp(fork),
		canonical,
	)
	if err != nil {
		return fmt.Errorf("disconnect Wallet history: %w", err)
	}

	// Record the applied fork height on any active account rescan so its
	// completion check re-scans replacement blocks above fork without
	// re-scanning earlier canonical batches.
	s.recordAccountRescanReorg(fork.Height)

	// The rewind moves the disconnected txns back to unmined, so outputs
	// they spent become watch candidates again. A live subscription only
	// learns about them if we register them now: a backend that filters
	// for us, such as Neutrino, reports nothing it wasn't told about, so a
	// re-confirmation of such a spend in a later block would otherwise
	// never reach the wallet. Without a subscription, openSubscription
	// installs the full watch set before going live.
	if sub := s.sub.Load(); sub != nil {
		err = s.refreshLiveWatches(ctx, *sub)
		if err != nil {
			return fmt.Errorf("refresh watches after disconnect: %w",
				err)
		}
	}

	return nil
}
