package chain

import (
	"context"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

// isCurrentDelta is the delta duration we'll use from the present time to
// determine if a backend is considered "current", i.e. synced to the tip of
// the chain.
const isCurrentDelta = 2 * time.Hour

// legacyPreActivationCap bounds unread legacy Notifications() entries retained
// before Notifications() or Rescan() activates unbounded legacy buffering.
const legacyPreActivationCap = 20

// BackEnds returns a list of the available back ends.
// TODO: Refactor each into a driver and use dynamic registration.
func BackEnds() []string {
	return []string{
		"bitcoind",
		"btcd",
		"neutrino",
		"bitcoind-rpc-polling",
	}
}

// Interface allows more than one backing blockchain source, such as a
// btcd RPC chain server, or an SPV library, as long as we write a driver for
// it.
//
//nolint:inamedparam
type Interface interface {
	Start(ctx context.Context) error
	Stop()
	WaitForShutdown()
	GetBestBlock() (*chainhash.Hash, int32, error)

	// GetBestBlockStamp returns a non-nil BlockStamp on success with the
	// best block hash, height, and header time. bitcoind v23+ and Neutrino
	// answer atomically; btcd and pre-v23 bitcoind read the header. ctx
	// cancels before each call; in-flight reads still finish after cancel.
	GetBestBlockStamp(ctx context.Context) (*waddrmgr.BlockStamp, error)

	GetBlock(*chainhash.Hash) (*wire.MsgBlock, error)
	GetBlockHash(int64) (*chainhash.Hash, error)
	GetBlockHeader(*chainhash.Hash) (*wire.BlockHeader, error)
	IsCurrent() bool
	GetCFilter(hash *chainhash.Hash,
		filterType wire.FilterType) (*gcs.Filter, error)
	FilterBlocks(*FilterBlocksRequest) (*FilterBlocksResponse, error)
	BlockStamp() (*waddrmgr.BlockStamp, error)
	SendRawTransaction(*wire.MsgTx, bool) (*chainhash.Hash, error)
	// Rescan initiates a legacy historical rescan. Calling Rescan activates
	// unbounded legacy Notifications() buffering for the current run; drain
	// Notifications() continually per its contract.
	Rescan(*chainhash.Hash, []address.Address,
		map[wire.OutPoint]address.Address) error
	NotifyReceived([]address.Address) error

	// NotifySpent adds outpoints to the full-node transaction watch set.
	// Notifications may describe unmined or confirmed spends; this does not
	// promise a complete mempool snapshot. Neutrino treats this as a no-op;
	// its confirmed spends are discovered by block scanning.
	NotifySpent([]*wire.OutPoint) error

	// WatchAddrsFromTip requests address notification registration after a
	// context cancellation preflight. Btcd and bitcoind add only live filter
	// entries. Neutrino temporarily retains NotifyReceived's legacy historical
	// behavior until its live-watch lifecycle receives a dedicated design.
	WatchAddrsFromTip(context.Context, []address.Address) error
	NotifyBlocks() error

	// Notifications returns the client's shared legacy notification queue.
	// Before Notifications() or Rescan() is called for the current run,
	// backends retain at most 20 startup notifications (preserving the
	// initial ClientConnected marker), permanently drop later legacy
	// notifications, and advance BlockStamp on BlockConnected intake (on
	// btcd and Neutrino). Calling Notifications() or Rescan() activates
	// unbounded FIFO buffering; drain continually once activated, and on
	// btcd and Neutrino BlockStamp advances on legacy BlockConnected
	// dequeue. Backends allocating a fresh stream in Start (e.g.
	// NeutrinoClient, nil before Start and reset on restart) require
	// calling Notifications() after each Start and before enabling
	// notification producers for lossless delivery.
	//
	// Deprecated: Use [Interface.SubscribeChainEvents] for independent
	// subscriptions.
	Notifications() <-chan interface{}

	// SubscribeChainEvents enrolls an independent reader on a started
	// client, delivering strictly ordered block [Event] values on
	// [EventSubscription.BlockEvents] and best-effort unconfirmed matching
	// txns on [EventSubscription.MempoolTxns]. Call NotifyBlocks for block
	// events and block-confirmed output spend tracking. Use
	// [EventSubscription.WatchAddrs] and [EventSubscription.WatchOutputs]
	// for scoped tx watches; local watch routing is retained until
	// retirement, while backend-wide filter resets (LoadTxFilter) or
	// Neutrino Rescan replacements clear native coverage unless watches are
	// re-registered. Overflowing BlockEvents closes both delivery channels
	// and ends the subscription with [ErrEventSubscriptionBufferFull],
	// whereas a full MempoolTxns buffer drops incoming mempool txns without
	// retiring the subscription. Check [EventSubscription.Err] after
	// [EventSubscription.Done] closes (Cancel and ctx cancellation report
	// the context error; source shutdown reports nil), and call
	// [EventSubscription.Cancel] or cancel ctx when finished.
	SubscribeChainEvents(ctx context.Context) EventSubscription

	BackEnd() string
	TestMempoolAccept([]*wire.MsgTx, float64) ([]*btcjson.TestMempoolAcceptResult, error)
	SubmitPackage(txns []*wire.MsgTx,
		maxFeeRate *float64) (*btcjson.SubmitPackageResult, error)
	MapRPCErr(err error) error

	// Batching methods for optimized scanning.
	//
	// GetBlockHashes returns a slice of block hashes for the given height
	// range (inclusive).
	//
	// NOTE: This is a batching method, designed for optimized scanning.
	GetBlockHashes(startHeight, endHeight int64) ([]chainhash.Hash, error)

	// GetCFilters returns a slice of compact filters for the given block
	// hashes and filter type.
	//
	// NOTE: This is a batching method, designed for optimized scanning.
	GetCFilters(hashes []chainhash.Hash,
		filterType wire.FilterType) ([]*gcs.Filter, error)

	// GetBlocks returns a slice of full blocks for the given block hashes.
	//
	// NOTE: This is a batching method, designed for optimized scanning.
	GetBlocks(hashes []chainhash.Hash) ([]*wire.MsgBlock, error)

	// GetBlockHeaders returns a slice of block headers for the given block
	// hashes.
	//
	// NOTE: This is a batching method, designed for optimized scanning.
	GetBlockHeaders(hashes []chainhash.Hash) ([]*wire.BlockHeader, error)
}

// Notification types.  These are defined here and processed from from reading
// a notificationChan to avoid handling these notifications directly in
// rpcclient callbacks, which isn't very Go-like and doesn't allow
// blocking client calls.
type (
	// ClientConnected is a notification for when a client connection is
	// opened or reestablished to the chain server.
	ClientConnected struct{}

	// BlockConnected is a notification for a newly-attached block to the
	// best chain.
	BlockConnected wtxmgr.BlockMeta

	// FilteredBlockConnected is an alternate notification that contains
	// both block and relevant transaction information in one struct, which
	// allows atomic updates.
	FilteredBlockConnected struct {
		Block *wtxmgr.BlockMeta

		// PrevBlock carries the connected block header's parent hash so
		// subscribers can verify continuity without an extra header RPC.
		PrevBlock chainhash.Hash

		RelevantTxs []*wtxmgr.TxRecord
	}

	// FilterBlocksRequest specifies a range of blocks and the set of
	// internal and external addresses of interest, indexed by corresponding
	// scoped-index of the child address. A global set of watched outpoints
	// is also included to monitor for spends.
	FilterBlocksRequest struct {
		Blocks           []wtxmgr.BlockMeta
		ExternalAddrs    map[waddrmgr.ScopedIndex]address.Address
		InternalAddrs    map[waddrmgr.ScopedIndex]address.Address
		WatchedOutPoints map[wire.OutPoint]address.Address
	}

	// FilterBlocksResponse reports the set of all internal and external
	// addresses found in response to a FilterBlockRequest, any outpoints
	// found that correspond to those addresses, as well as the relevant
	// transactions that can modify the wallet's balance. The index of the
	// block within the FilterBlocksRequest is returned, such that the
	// caller can reinitiate a request for the subsequent block after
	// updating the addresses of interest.
	FilterBlocksResponse struct {
		BatchIndex         uint32
		BlockMeta          wtxmgr.BlockMeta
		FoundExternalAddrs map[waddrmgr.KeyScope]map[uint32]struct{}
		FoundInternalAddrs map[waddrmgr.KeyScope]map[uint32]struct{}
		FoundOutPoints     map[wire.OutPoint]address.Address
		RelevantTxns       []*wire.MsgTx
	}

	// BlockDisconnected is a notifcation that the block described by the
	// BlockStamp was reorganized out of the best chain.
	BlockDisconnected wtxmgr.BlockMeta

	// RelevantTx is a notification for a transaction which spends wallet
	// inputs or pays to a watched address.
	RelevantTx struct {
		TxRecord *wtxmgr.TxRecord
		Block    *wtxmgr.BlockMeta // nil if unmined
	}

	// RescanProgress is a notification describing the current status
	// of an in-progress rescan.
	RescanProgress struct {
		Hash   chainhash.Hash
		Height int32
		Time   time.Time
	}

	// RescanFinished is a notification that a previous rescan request
	// has finished.
	RescanFinished struct {
		Hash   *chainhash.Hash
		Height int32
		Time   time.Time
	}
)

// batchClient defines an interface that is used to interact with the RPC
// client.
//
// NOTE: the client returned from `rpcclient.NewBatch` will implement this
// interface. Unlike the client from `rpcclient.New`, calling `GetRawMempool`
// on this client will block and won't return.
//
// TODO(yy): create a new type BatchClient in `rpcclient`.
type batchClient interface {
	// GetRawMempoolAsync returns an instance of a type that can be used to
	// get the result of the RPC at some future time by invoking the
	// Receive function on the returned instance.
	GetRawMempoolAsync() rpcclient.FutureGetRawMempoolResult

	// GetRawTransactionAsync returns an instance of a type that can be
	// used to get the result of the RPC at some future time by invoking
	// the Receive function on the returned instance.
	GetRawTransactionAsync(
		txHash *chainhash.Hash) rpcclient.FutureGetRawTransactionResult

	// Send marshalls bulk requests and sends to the server creates a
	// response channel to receive the response
	Send() error
}

// getRawTxReceiver defines an interface that's used to receive response from
// `GetRawTransactionAsync`.
type getRawTxReceiver interface {
	// Receive waits for the Response promised by the future and returns a
	// transaction given its hash.
	Receive() (*btcutil.Tx, error)
}
