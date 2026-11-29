// Copyright (c) 2013-2017 The btcsuite developers
// Copyright (c) 2015-2016 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package wallet provides a bitcoin wallet that is capable of fulfilling all
// the duties of a typical bitcoin wallet such as creating and managing keys,
// creating and signing transactions, and customizing of transaction fees.
//
// TODO(yy): bring wrapcheck back when implementing the `Store` interface.
//
//nolint:wrapcheck
package wallet

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

const (
	// InsecurePubPassphrase is the default outer encryption passphrase used
	// for public data (everything but private keys).  Using a non-default
	// public passphrase can prevent an attacker without the public
	// passphrase from discovering all past and future wallet addresses if
	// they gain access to the wallet database.
	//
	// NOTE: at time of writing, public encryption only applies to public
	// data in the waddrmgr namespace.  Transactions are not yet encrypted.
	//
	// Deprecated: this passphrase exists only for the legacy kvdb format and
	// will be removed with kvdb support.
	InsecurePubPassphrase = "public"

	// recoveryBatchSize is the default number of blocks that will be
	// scanned successively by the recovery manager, in the event that the
	// wallet is started in recovery mode.
	recoveryBatchSize = 2000

	// defaultSyncRetryInterval is the default amount of time to wait
	// between re-tries on errors during initial sync.
	defaultSyncRetryInterval = 5 * time.Second

	// birthdayBlockDelta is the maximum time delta allowed between our
	// birthday timestamp and our birthday block's timestamp when searching
	// for a better birthday block candidate (if possible).
	birthdayBlockDelta = 2 * time.Hour

	// defaultLockDuration is the default duration for automatic wallet
	// locking.
	defaultLockDuration = 10 * time.Minute

	// MaxRecoveryWindow is the largest accepted value for the
	// RecoveryWindow configuration parameter. The bound is public so a
	// caller can reject an expensive request on its own, before the wallet
	// reaches its Store or the chain backend to serve it.
	MaxRecoveryWindow = 100_000
)

var (
	// ErrWalletShuttingDown is an error returned when we attempt to make a
	// request to the wallet but it is in the process of or has already shut
	// down.
	ErrWalletShuttingDown = errors.New("wallet shutting down")

	// ErrUnknownTransaction is returned when an attempt is made to label
	// a transaction that is not known to the wallet.
	ErrUnknownTransaction = errors.New("cannot label transaction not " +
		"known to wallet")

	// ErrTxLabelExists is returned when a transaction already has a label
	// and an attempt has been made to label it without setting overwrite
	// to true.
	ErrTxLabelExists = errors.New("transaction already labelled")

	// ErrNoTx is returned when a transaction can not be found.
	ErrNoTx = errors.New("can not find transaction")

	// ErrTxUnsigned is returned when a transaction is created in the
	// watch-only mode where we can select coins but not sign any inputs.
	ErrTxUnsigned = errors.New("watch-only wallet, transaction not signed")

	// ErrNoAssocPrivateKey is returned when a private key is requested for
	// an address that has no associated private key.
	ErrNoAssocPrivateKey = errors.New("address does not have an " +
		"associated private key")

	// ErrInvalidAccountKey is returned when the provided extended public key
	// does not meet the requirements for an account key (e.g., wrong depth
	// or not hardened).
	ErrInvalidAccountKey = errors.New("invalid account key")

	// ErrMissingParam is returned when a required parameter is missing from
	// the configuration.
	ErrMissingParam = errors.New("missing config parameter")

	// ErrInvalidParam is returned when a parameter is invalid.
	ErrInvalidParam = errors.New("invalid config parameter")

	// ErrIndeterminateCommit is returned when a durable mutation receives an
	// ambiguous commit response and the wallet's public boundary cannot prove
	// whether the mutation persisted. Callers should use errors.Is to match
	// this identity through operation-specific context.
	ErrIndeterminateCommit = errors.New("indeterminate commit")

	// Namespace bucket keys.
	waddrmgrNamespaceKey = []byte("waddrmgr")
	wtxmgrNamespaceKey   = []byte("wtxmgr")
)

// SyncMethod determines the strategy used to synchronize the wallet with the
// blockchain.
type SyncMethod uint8

const (
	// SyncMethodAuto defaults to CFilters if available (Neutrino/Bitcoind),
	// falling back to Full Block scan if not.
	//
	// Use Case: Default for most users.
	//
	// Logic:
	// 1. Checks if the number of watched items (Addresses + UTXOs) exceeds
	//    a heuristic threshold (100,000). If so, switches to Full Block
	//    scanning to avoid the CPU bottleneck of client-side filter
	//    matching.
	// 2. Attempts to fetch CFilters. If successful, uses CFilters.
	// 3. If CFilters are unavailable, falls back to Full Block scanning.
	SyncMethodAuto SyncMethod = iota

	// SyncMethodCFilters forces the use of Compact Filters (BIP 157/158).
	// The sync process will fail if the backend does not support filters.
	//
	// Use Case: Bandwidth-constrained environments (mobile) or when privacy
	// is paramount (Neutrino P2P).
	//
	// Pros:
	// - Minimal Bandwidth: Only downloads headers and filters (approx 4MB
	//   per 200 blocks) plus relevant blocks. Ideal for sparse wallets.
	//
	// Cons:
	// - CPU Intensive: Client-side matching is O(N*M) where N=Blocks,
	//   M=Addresses. Can be slow for massive wallets (>100k addresses).
	// - Slower if Match Rate is High: If the wallet has transactions in
	//   nearly every block, it downloads filters AND blocks, resulting in
	//   higher overhead than full block scanning.
	SyncMethodCFilters

	// SyncMethodFullBlocks forces the use of full block downloading and
	// scanning, bypassing filters entirely.
	//
	// Use Case: High-bandwidth/Local environments (Bitcoind on localhost)
	// or massive wallets (exchanges, heavy users).
	//
	// Pros:
	// - Low CPU: Block parsing and map lookup is extremely fast compared
	//   to filter matching. Scaling is O(1) or O(TxOutputs) for address
	//   lookups, independent of watchlist size.
	// - Faster for High Match Rates: Avoids the overhead of
	//   fetching/matching filters when most blocks are going to be
	//   downloaded anyway.
	//
	// Cons:
	// - High Bandwidth: Downloads all block data (approx 200MB per 200
	//   blocks). Slow on limited connections.
	SyncMethodFullBlocks
)

// Config holds Wallet-local runtime policy assembled internally by Manager or
// supplied to deprecated constructors. Maintained Manager callers configure
// runtime policy through ManagerConfig instead.
type Config struct {
	// DB is the underlying database for the wallet.
	//
	// Deprecated: the Manager owns its database, configured once through
	// ManagerConfig. This field serves the deprecated
	// constructors only and is ignored by Manager.Create.
	DB walletdb.DB

	// Chain is the interface to the blockchain (e.g. bitcoind,
	// neutrino). If set, the wallet will automatically synchronize with
	// the chain when its Manager starts it.
	Chain chain.Interface

	// ChainParams defines the network parameters (e.g. mainnet, testnet).
	ChainParams *chaincfg.Params

	// RecoveryWindow specifies the address lookahead used when this wallet
	// scans for its own history. Any value from zero through
	// MaxRecoveryWindow is accepted.
	//
	// The value is used exactly as supplied: the wallet applies no default
	// and rounds nothing up, so an unset field means a window of zero
	// rather than an unspecified one. A caller that wants a default — for
	// example the twenty this field once required — passes it here.
	//
	// A zero window derives no lookahead addresses at all. The scan itself
	// still runs: the addresses and unspent outputs already persisted for
	// this wallet are watched and synchronized as they always are, so only
	// the discovery of unused gaps is given up.
	RecoveryWindow uint32

	// WalletSyncRetryInterval is the interval at which the wallet should
	// retry syncing to the chain if it encounters an error.
	WalletSyncRetryInterval time.Duration

	// SyncMethod specifies the synchronization strategy to use.
	SyncMethod SyncMethod

	// AutoLockDuration is the default duration after which the wallet will
	// automatically lock itself if no specific duration is provided during
	// unlock. If zero or negative, the wallet will default to a hardcoded
	// safe duration (e.g. 10m) unless explicitly overridden by the unlock
	// request.
	AutoLockDuration time.Duration

	// Name is the durable identity attached during internal Wallet assembly.
	// Maintained callers supply it through CreateWalletParams or Manager
	// startup.
	Name string

	// MaxCFilterItems is the threshold of watched items (addresses +
	// outpoints) above which the wallet will fallback to full block
	// scanning when SyncMethodAuto is used. This avoids the CPU bottleneck
	// of client-side filter matching for large watchlists. If 0, a default
	// of 100,000 is used.
	MaxCFilterItems uint32
}

// locateBirthdayBlock returns a block that meets the given birthday timestamp
// by a margin of +/-2 hours. This is safe to do as the timestamp is already 2
// days in the past of the actual timestamp.
func locateBirthdayBlock(chainClient chainConn,
	birthday time.Time) (*waddrmgr.BlockStamp, error) {

	// Retrieve the lookup range for our block.
	startHeight := int32(0)

	_, bestHeight, err := chainClient.GetBestBlock()
	if err != nil {
		return nil, err
	}

	log.Debugf("Locating suitable block for birthday %v between blocks "+
		"%v-%v", birthday, startHeight, bestHeight)

	var (
		birthdayBlock *waddrmgr.BlockStamp
		left, right   = startHeight, bestHeight
	)

	// Binary search for a block that meets the birthday timestamp by a
	// margin of +/-2 hours.
	for {
		// Retrieve the timestamp for the block halfway through our
		// range.
		//
		//nolint:mnd // Division by 2 is standard for binary search.
		mid := left + (right-left)/2

		hash, err := chainClient.GetBlockHash(int64(mid))
		if err != nil {
			return nil, err
		}

		header, err := chainClient.GetBlockHeader(hash)
		if err != nil {
			return nil, err
		}

		log.Debugf("Checking candidate block: height=%v, hash=%v, "+
			"timestamp=%v", mid, hash, header.Timestamp)

		// If the search happened to reach either of our range extremes,
		// then we'll just use that as there's nothing left to search.
		if mid == startHeight || mid == bestHeight || mid == left {
			birthdayBlock = &waddrmgr.BlockStamp{
				Hash:      *hash,
				Height:    mid,
				Timestamp: header.Timestamp,
			}

			break
		}

		// The block's timestamp is more than 2 hours after the
		// birthday, so look for a lower block.
		if header.Timestamp.Sub(birthday) > birthdayBlockDelta {
			right = mid
			continue
		}

		// The birthday is more than 2 hours before the block's
		// timestamp, so look for a higher block.
		if header.Timestamp.Sub(birthday) < -birthdayBlockDelta {
			left = mid
			continue
		}

		birthdayBlock = &waddrmgr.BlockStamp{
			Hash:      *hash,
			Height:    mid,
			Timestamp: header.Timestamp,
		}

		break
	}

	log.Debugf("Found birthday block: height=%d, hash=%v, timestamp=%v",
		birthdayBlock.Height, birthdayBlock.Hash,
		birthdayBlock.Timestamp)

	return birthdayBlock, nil
}

// Wallet is a structure containing all the components for a complete wallet.
// It manages the cryptographic keys, transaction history, and synchronization
// with the blockchain.
type Wallet struct {
	// walletDeprecated embeds the legacy state and channels. Access to
	// these should be phased out as refactoring progresses.
	*walletDeprecated

	// addrStore is the address and key manager responsible for hierarchical
	// deterministic (HD) derivation and storage of cryptographic keys.
	addrStore waddrmgr.AddrStore

	// txStore is the transaction manager responsible for storing and
	// querying the wallet's transaction history and unspent outputs.
	txStore wtxmgr.TxStore

	// keyVault serves the vault operations that keep plaintext secrets
	// inside the vault, plus the lock lifecycle.
	keyVault keyvault.Vault

	// unsafeVault is the same vault as keyVault, seen through its raw
	// Decrypt. Only callers that still take plaintext secrets out of the
	// vault use it, so each of them is visible at its call site.
	//
	// TODO(gus): remove this field once no Wallet code calls Decrypt.
	unsafeVault keyvault.UnsafeVault

	// store provides access to database operations used by wallet managers.
	//
	// TODO(yy): Migrate UTXO-related callers behind db.UTXOStore.
	store db.Store

	// cache is the wallet-private runtime seam between wallet managers and
	// the durable db.Store. It exposes pass-through reads and absorbs
	// legacy walks the wallet managers used to perform inline through
	// walletdb. Real caching lands in a later change.
	cache runtimeCache

	// NtfnServer handles the delivery of wallet-related events (e.g., new
	// transactions, block connections) to connected clients.
	//
	// TODO(yy): Deprecate.
	NtfnServer *NotificationServer

	// wg is a wait group used to track and wait for all long-running
	// background goroutines to finish during a graceful shutdown.
	wg sync.WaitGroup

	// stopMu serializes terminal stop transitions between Manager.Stop and
	// internal worker-initiated shutdown so every caller waits until all
	// workers exit and the wallet reaches the Stopped state.
	stopMu sync.Mutex

	// cfg holds the static configuration parameters provided when the
	// wallet was created or loaded.
	cfg Config

	// id is the runtime wallet identifier used by wallet-scoped DB calls.
	//
	// NOTE: Until the wallet store is wired into the manager load path, this
	// field may remain the legacy zero-value for single-wallet setups.
	id uint32

	// sync is the dedicated synchronization component that manages the
	// chain loop, scanning, and reorganization handling.
	sync chainProcessor

	// chainSyncer is the Manager's required routing owner for every backend.
	// The Wallet and its processor share it and the bounded event inbox.
	chainSyncer    chainRouter
	chainEventChan chan chainEvent

	// state maintains the wallet's atomic, three-dimensional status:
	// Lifecycle (System), Synchronization (Chain), and Authentication
	// (Security).
	state walletState

	// lifetimeCtx defines the runtime scope of the wallet. It is created
	// during construction and reused when the Wallet starts, so one cancel
	// signals every context-aware background routine.
	//
	// Storing a context in a struct is generally considered an
	// anti-pattern because contexts are usually request-scoped. However,
	// for long-lived service objects that manage their own background
	// goroutines, maintaining a parent context for those routines is a
	// valid exception.
	//
	//nolint:containedctx
	lifetimeCtx context.Context

	// cancel is the cancellation function for lifetimeCtx.
	cancel context.CancelFunc

	// requestChan is the central communication channel for incoming
	// lifecycle and authentication requests.
	requestChan chan any

	// txSubscribersMu coordinates registration, delivery and closure because
	// producer and subscription lifetime handlers run concurrently.
	txSubscribersMu sync.Mutex

	// txSubscribers contains this Wallet's active streams. Access requires
	// txSubscribersMu so sending cannot race with channel closure.
	txSubscribers map[*txSubscription]struct{}

	// lockTimer is the timer used to automatically lock the wallet after a
	// timeout.
	lockTimer *time.Timer

	// birthdayBlock is the block from which the wallet started scanning.
	// It is loaded on startup and cached to avoid database lookups.
	birthdayBlock waddrmgr.BlockStamp

	// masterFingerprint is the cached BIP32 master-key fingerprint for
	// this wallet, computed from the wallet's master HD pubkey at
	// Manager startup. The value is the canonical source for derived-
	// account fingerprints exposed via AccountProperties — the db
	// layer's per-row value for derived rows is ignored in favor of
	// this cache. Shell / watch-only wallets that lack a stored master
	// HD pubkey leave this at zero, matching their existing behavior.
	masterFingerprint uint32

	// isWatchOnly is the cached wallet-level watch-only flag from ADR
	// 0012. The value is sourced from waddrmgr.Manager.WatchOnly() on
	// kvdb backends and from wallets.is_watch_only on SQL backends, then
	// normalized to a single immutable bool at Wallet construction.
	// Callers read it through IsWatchOnly(); the read-side joins against
	// account_secrets are obsolete now that the value is wallet-level.
	isWatchOnly bool
}

// IsWatchOnly reports whether this wallet was created without private-key
// material. This immutable root mode does not describe imported account
// custody: a signing wallet can track external XPub accounts. Use
// AccountInfo.IsWatchOnly for account custody and Utxo.Spendable for outputs.
func (w *Wallet) IsWatchOnly() bool {
	return w.isWatchOnly
}

// ID returns the runtime wallet identifier for the wallet.
func (w *Wallet) ID() uint32 {
	return w.id
}

// SyncedTo returns the wallet's current synced-to block.
func (w *Wallet) SyncedTo() waddrmgr.BlockStamp {
	if w.addrStore == nil {
		info, err := w.store.GetWallet(context.Background(), w.cfg.Name)
		if err != nil {
			return waddrmgr.BlockStamp{Height: -1}
		}

		stamp, err := db.OptionalBlockStampFromBlock(info.SyncedTo)
		if err != nil {
			return waddrmgr.BlockStamp{Height: -1}
		}

		return stamp
	}

	return w.addrStore.SyncedTo()
}

// hasMinConfs checks whether a transaction at height txHeight has met minconf
// confirmations for a blockchain at height curHeight.
func hasMinConfs(minconf uint32, txHeight, curHeight int32) bool {
	confs := calcConf(txHeight, curHeight)
	if confs < 0 {
		return false
	}

	return uint32(confs) >= minconf
}

// calcConf returns the number of confirmations for a transaction given its
// containing block height and the current best block height. Unconfirmed
// transactions have a height of -1 and are considered to have 0 confirmations.
func calcConf(txHeight, curHeight int32) int32 {
	switch {
	// Unconfirmed transactions have 0 confirmations.
	case txHeight == -1:
		return 0

	// A transaction in a block after the current best block is considered
	// unconfirmed. This can happen during a chain reorg.
	case txHeight > curHeight:
		return 0

	// Confirmed transactions have at least one confirmation.
	default:
		return curHeight - txHeight + 1
	}
}
