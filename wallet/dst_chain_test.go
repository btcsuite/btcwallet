package wallet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/btcutil/v2/gcs/builder"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

// The simulated chain source mirrors the bounded per-subscription buffers of
// chain/chain_events.go so the DST exercises the same overflow and drop rules.
const (
	// simBlockBufferSize matches chainEventSubscriberBufferSize.
	simBlockBufferSize = 100

	// simMempoolBufferSize matches chainMempoolSubscriberBufferSize.
	simMempoolBufferSize = 1000
)

var (
	// errSimRPC is the transient backend failure the fault layer injects
	// into chain RPCs.
	errSimRPC = errors.New("dst: simulated rpc failure")

	// errSimAmbiguousSend is returned by SendRawTransaction when the
	// harness models a lost reply: the transaction may or may not have
	// reached the backend mempool.
	errSimAmbiguousSend = errors.New("dst: send reply lost")

	// errSimPeerFetch is the error a pruned backend's per-block fallback
	// returns when no peer serves a pruned block.
	errSimPeerFetch = errors.New("dst: no peer served the pruned block")
)

// simBlock is one block of the simulated block tree.
type simBlock struct {
	// hash is the block header hash.
	hash chainhash.Hash

	// height is the block height.
	height int32

	// msg is the full block.
	msg *wire.MsgBlock

	// filter is the lazily built BIP 158 basic filter.
	filter *gcs.Filter
}

// meta returns the block's wtxmgr metadata.
func (b *simBlock) meta() *wtxmgr.BlockMeta {
	return &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{Hash: b.hash, Height: b.height},
		Time:  b.msg.Header.Timestamp,
	}
}

// sendFault selects how the next SendRawTransaction behaves.
type sendFault uint8

const (
	// sendHonest accepts or rejects the tx by mempool rules.
	sendHonest sendFault = iota

	// sendLandedErr adds the tx to the mempool and returns an error.
	sendLandedErr

	// sendOkDropped returns success but never adds the tx.
	sendOkDropped
)

// simChain is a scripted chain.Interface. All of its state changes happen in
// harness steps, while every bubble goroutine is durably blocked, or in
// SendRawTransaction and the subscription watch calls the wallet makes.
type simChain struct {
	params *chaincfg.Params

	mu sync.Mutex

	// blocks indexes every block ever mined, on any branch.
	blocks map[chainhash.Hash]*simBlock

	// canon is the canonical chain, indexed by height.
	canon []*simBlock

	// mempool holds unconfirmed txns in arrival order.
	mempool []*wire.MsgTx

	// txns indexes every tx ever mined or sent to the mempool.
	txns map[chainhash.Hash]*wire.MsgTx

	// prevScripts maps every output ever created (and every faucet
	// outpoint) to its pkScript, for filters and input matching.
	prevScripts map[wire.OutPoint][]byte

	// subs holds active subscriptions in creation order.
	subs []*simSub

	// bestLag makes GetBestBlock report a tip this many blocks behind.
	bestLag int32

	// laggedSincePublish records whether any GetBestBlock answer since
	// the last block publish was behind the canonical tip, so heal can
	// tell a wallet that trusted a lagging backend from one that missed
	// a block event. A block published without lag reveals the real tip,
	// so each publish clears it. A later truthful answer doesn't clear
	// it: the controller's info and rescan paths also call GetBestBlock,
	// and their answer never reaches the syncer.
	laggedSincePublish bool

	// rpcFailures makes the next n read RPCs fail.
	rpcFailures int

	// nextSend is the fault applied to the next SendRawTransaction.
	nextSend sendFault

	// rawTxForBlocks also publishes each connected block's txns on the
	// mempool stream, as bitcoind's ZMQ rawtx topic does.
	rawTxForBlocks bool

	// sends records every SendRawTransaction outcome for the trace.
	sends []string

	// pendingRaw holds block txns whose rawtx copies await publication.
	pendingRaw []*wire.MsgTx

	// stall, when set, blocks the first matching read RPC until the
	// harness releases it, modeling a slow backend reply during which
	// other events happen.
	stall *simStall

	// pruneDepth, when positive, makes the backend a pruned node that
	// keeps only blocks fewer than pruneDepth below the canonical tip.
	// Block fetches of older blocks take the per-block peer fallback of
	// BitcoindClient.GetBlocks (btcwallet#1624).
	pruneDepth int32

	// peerFailures makes the next n per-block peer fetches of pruned
	// blocks fail.
	peerFailures int

	// peerFetches counts pruned blocks served through the peer fallback.
	peerFetches int

	// seq numbers block connections and mempool deliveries in the order
	// the backend made them.
	seq int

	// connectedAt maps each block to the seq at which it joined the
	// canonical chain, the last time it did.
	connectedAt map[chainhash.Hash]int

	// deliveredAt maps each tx to the seq of its last mempool delivery to
	// a subscription, so the checker can tell a late notification from
	// one the wallet got before a block made it stale.
	deliveredAt map[chainhash.Hash]int

	// refusedAt maps each tx to the seq of the last acceptance check that
	// refused it for missing inputs and whose reply was delivered, the
	// verdict the wallet's rebroadcast cleanup acts on (btcwallet#1631).
	refusedAt map[chainhash.Hash]int

	// epoch numbers harness steps, and addedIn maps each mempool tx to
	// the epoch it arrived in. The wallet rebroadcasts its unmined set in
	// map order, so when two of its txns conflict, which one reaches the
	// mempool first is not a function of the seed. Within one epoch a
	// conflict therefore goes to the lower txid, whatever the arrival
	// order, as if it paid the higher fee.
	epoch   int
	addedIn map[chainhash.Hash]int
}

// simStall is a one-shot gate on a chain RPC.
type simStall struct {
	// method is the RPC name to stall, or "*" for any read RPC.
	method string

	// refusals limits a TestMempoolAccept gate to a call whose verdict
	// refuses a tx for missing inputs.
	refusals bool

	// hit is set once a caller is blocked on the gate.
	hit bool

	// release unblocks the stalled caller when closed.
	release chan struct{}
}

// stallPoint blocks the caller if the armed gate matches method. It must be
// called without c.mu held.
func (c *simChain) stallPoint(method string) {
	c.mu.Lock()

	g := c.stall
	if g == nil || g.hit || (g.method != "*" && g.method != method) {
		c.mu.Unlock()

		return
	}

	g.hit = true

	c.mu.Unlock()

	<-g.release
}

// stallReply blocks the caller if the armed gate names method exactly and, for
// a refusals gate, the reply refuses a tx. It models a reply the backend
// computed and then delivered late, so the caller acts on a verdict that may
// be stale by the time it arrives. A "*" gate does not match. It must be
// called without c.mu held.
func (c *simChain) stallReply(method string, refuses bool) {
	c.mu.Lock()

	g := c.stall
	if g == nil || g.hit || g.method != method || (g.refusals && !refuses) {
		c.mu.Unlock()

		return
	}

	g.hit = true

	c.mu.Unlock()

	<-g.release
}

// releaseStall opens and clears any armed gate. It reports whether a caller
// was blocked on it.
func (c *simChain) releaseStall() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	g := c.stall
	if g == nil {
		return false
	}

	c.stall = nil

	close(g.release)

	return g.hit
}

// A compile-time assertion that simChain implements chain.Interface.
var _ chain.Interface = (*simChain)(nil)

// newSimChain returns a simulated chain holding only the genesis block.
func newSimChain(params *chaincfg.Params) *simChain {
	genesis := &simBlock{
		hash:   *params.GenesisHash,
		height: 0,
		msg:    params.GenesisBlock,
	}

	return &simChain{
		params:      params,
		blocks:      map[chainhash.Hash]*simBlock{genesis.hash: genesis},
		canon:       []*simBlock{genesis},
		prevScripts: make(map[wire.OutPoint][]byte),
		txns:        make(map[chainhash.Hash]*wire.MsgTx),
		connectedAt: make(map[chainhash.Hash]int),
		deliveredAt: make(map[chainhash.Hash]int),
		refusedAt:   make(map[chainhash.Hash]int),
		addedIn:     make(map[chainhash.Hash]int),
	}
}

// tip returns the canonical tip. Caller holds c.mu.
func (c *simChain) tip() *simBlock {
	return c.canon[len(c.canon)-1]
}

// failRPC consumes one injected read failure. Caller holds c.mu.
func (c *simChain) failRPC() error {
	if c.rpcFailures > 0 {
		c.rpcFailures--

		return errSimRPC
	}

	return nil
}

// Start implements chain.Interface.
func (c *simChain) Start(context.Context) error { return nil }

// Stop implements chain.Interface.
func (c *simChain) Stop() {}

// WaitForShutdown implements chain.Interface.
func (c *simChain) WaitForShutdown() {}

// GetBestBlock implements chain.Interface. A lagging backend reports an
// ancestor of the canonical tip.
func (c *simChain) GetBestBlock() (*chainhash.Hash, int32, error) {
	c.stallPoint("GetBestBlock")

	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, 0, err
	}

	idx := max(0, len(c.canon)-1-int(c.bestLag))
	b := c.canon[idx]
	hash := b.hash

	if idx < len(c.canon)-1 {
		c.laggedSincePublish = true
	}

	return &hash, b.height, nil
}

// lookup returns a block by hash. Caller holds c.mu.
func (c *simChain) lookup(hash *chainhash.Hash) (*simBlock, error) {
	b, ok := c.blocks[*hash]
	if !ok {
		return nil, fmt.Errorf("dst: unknown block %v", hash)
	}

	return b, nil
}

// GetBlock implements chain.Interface.
func (c *simChain) GetBlock(hash *chainhash.Hash) (*wire.MsgBlock, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, err
	}

	b, err := c.lookup(hash)
	if err != nil {
		return nil, err
	}

	err = c.fetchPruned(b)
	if err != nil {
		return nil, err
	}

	return b.msg, nil
}

// pruned reports whether a pruned backend has discarded b. Caller holds c.mu.
func (c *simChain) pruned(b *simBlock) bool {
	return c.pruneDepth > 0 && c.tip().height-b.height >= c.pruneDepth
}

// fetchPruned models the per-block peer fetch a pruned backend falls back to
// for a block it discarded: BitcoindConn.GetBlock asks the node's peers, which
// can fail. A block the node still holds needs no fetch. Caller holds c.mu.
func (c *simChain) fetchPruned(b *simBlock) error {
	if !c.pruned(b) {
		return nil
	}

	if c.peerFailures > 0 {
		c.peerFailures--

		return fmt.Errorf("get block %v: %w", b.hash, errSimPeerFetch)
	}

	c.peerFetches++

	return nil
}

// GetBlockHash implements chain.Interface.
func (c *simChain) GetBlockHash(height int64) (*chainhash.Hash, error) {
	c.stallPoint("GetBlockHash")

	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, err
	}

	if height < 0 || height >= int64(len(c.canon)) {
		return nil, fmt.Errorf("dst: height %d out of range", height)
	}

	hash := c.canon[height].hash

	return &hash, nil
}

// GetBlockHeader implements chain.Interface.
func (c *simChain) GetBlockHeader(
	hash *chainhash.Hash) (*wire.BlockHeader, error) {

	c.stallPoint("GetBlockHeader")

	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, err
	}

	b, err := c.lookup(hash)
	if err != nil {
		return nil, err
	}

	header := b.msg.Header

	return &header, nil
}

// IsCurrent implements chain.Interface.
func (c *simChain) IsCurrent() bool { return true }

// filterFor builds or returns the block's basic filter. Caller holds c.mu.
func (c *simChain) filterFor(b *simBlock) (*gcs.Filter, error) {
	if b.filter != nil {
		return b.filter, nil
	}

	var prev [][]byte
	for _, tx := range b.msg.Transactions[1:] {
		for _, in := range tx.TxIn {
			if script, ok := c.prevScripts[in.PreviousOutPoint]; ok {
				prev = append(prev, script)
			}
		}
	}

	f, err := builder.BuildBasicFilter(b.msg, prev)
	if err != nil {
		return nil, err
	}

	b.filter = f

	return f, nil
}

// GetCFilter implements chain.Interface.
func (c *simChain) GetCFilter(hash *chainhash.Hash,
	_ wire.FilterType) (*gcs.Filter, error) {

	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, err
	}

	b, err := c.lookup(hash)
	if err != nil {
		return nil, err
	}

	return c.filterFor(b)
}

// FilterBlocks implements chain.Interface. The maintained syncer does not
// call it.
func (c *simChain) FilterBlocks(
	*chain.FilterBlocksRequest) (*chain.FilterBlocksResponse, error) {

	return nil, chain.ErrUnimplemented
}

// BlockStamp implements chain.Interface.
func (c *simChain) BlockStamp() (*waddrmgr.BlockStamp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	t := c.tip()

	return &waddrmgr.BlockStamp{
		Height:    t.height,
		Hash:      t.hash,
		Timestamp: t.msg.Header.Timestamp,
	}, nil
}

// canonicalSpends maps each outpoint spent on the canonical chain to its
// spender. Caller holds c.mu.
func (c *simChain) canonicalSpends() map[wire.OutPoint]chainhash.Hash {
	spends := make(map[wire.OutPoint]chainhash.Hash)
	for _, b := range c.canon[1:] {
		for _, tx := range b.msg.Transactions[1:] {
			txid := tx.TxHash()
			for _, in := range tx.TxIn {
				spends[in.PreviousOutPoint] = txid
			}
		}
	}

	return spends
}

// canonicalTxns returns the set of txids confirmed on the canonical chain.
// Caller holds c.mu.
func (c *simChain) canonicalTxns() map[chainhash.Hash]int32 {
	txns := make(map[chainhash.Hash]int32)
	for _, b := range c.canon[1:] {
		for _, tx := range b.msg.Transactions {
			txns[tx.TxHash()] = b.height
		}
	}

	return txns
}

// mempoolIndex returns the index of txid in the mempool or -1. Caller holds
// c.mu.
func (c *simChain) mempoolIndex(txid chainhash.Hash) int {
	for i, tx := range c.mempool {
		if tx.TxHash() == txid {
			return i
		}
	}

	return -1
}

// knownOutput reports whether op is a faucet outpoint or an output of a
// canonical or mempool tx. Caller holds c.mu.
func (c *simChain) knownOutput(op wire.OutPoint,
	confirmed map[chainhash.Hash]int32) bool {

	if _, ok := c.prevScripts[op]; !ok {
		return false
	}

	// Faucet outpoints have no parent tx in the simulation.
	if op.Hash[0] == simFaucetTag && op.Hash[1] == simFaucetTag {
		return true
	}

	if _, ok := confirmed[op.Hash]; ok {
		return true
	}

	return c.mempoolIndex(op.Hash) >= 0
}

// acceptReason returns the bitcoind reject reason for tx, or "" when the
// mempool would accept it. Caller holds c.mu.
func (c *simChain) acceptReason(tx *wire.MsgTx) string {
	txid := tx.TxHash()
	confirmed := c.canonicalTxns()

	if _, ok := confirmed[txid]; ok {
		return chain.ErrTxAlreadyConfirmed.Error()
	}

	if c.mempoolIndex(txid) >= 0 {
		return chain.ErrTxAlreadyInMempool.Error()
	}

	spends := c.canonicalSpends()
	for _, in := range tx.TxIn {
		if !c.knownOutput(in.PreviousOutPoint, confirmed) {
			return chain.ErrMissingInputs.Error()
		}

		if _, ok := spends[in.PreviousOutPoint]; ok {
			return chain.ErrMissingInputs.Error()
		}

		for _, m := range c.mempool {
			if c.replaceable(m, txid) {
				continue
			}

			for _, mIn := range m.TxIn {
				if mIn.PreviousOutPoint == in.PreviousOutPoint {
					return chain.ErrMempoolConflict.Error()
				}
			}
		}
	}

	return ""
}

// replaceable reports whether a newcomer with txid displaces mempool tx m on
// a conflict: m arrived in the current epoch and has the higher txid. Caller
// holds c.mu.
func (c *simChain) replaceable(m *wire.MsgTx, txid chainhash.Hash) bool {
	mid := m.TxHash()

	return c.addedIn[mid] == c.epoch && bytes.Compare(txid[:], mid[:]) < 0
}

// addMempool records tx as unconfirmed, evicting any mempool txns it
// conflicts with and their descendants, and publishes it to subscribers.
// Callers check acceptReason first unless tx replaces by design. Caller holds
// c.mu.
func (c *simChain) addMempool(tx *wire.MsgTx) {
	c.evict([]*wire.MsgTx{tx})
	c.addedIn[tx.TxHash()] = c.epoch
	c.mempool = append(c.mempool, tx)
	c.recordOutputs(tx)

	for _, s := range c.subs {
		s.publishMempool(tx)
	}
}

// recordOutputs indexes tx's outputs for filters and input matching. Caller
// holds c.mu.
func (c *simChain) recordOutputs(tx *wire.MsgTx) {
	txid := tx.TxHash()
	c.txns[txid] = tx

	for i, out := range tx.TxOut {
		c.prevScripts[wire.OutPoint{Hash: txid, Index: uint32(i)}] =
			out.PkScript
	}
}

// SendRawTransaction implements chain.Interface.
func (c *simChain) SendRawTransaction(tx *wire.MsgTx,
	_ bool) (*chainhash.Hash, error) {

	c.mu.Lock()
	defer c.mu.Unlock()

	txid := tx.TxHash()
	fault := c.nextSend
	c.nextSend = sendHonest

	reason := c.acceptReason(tx)
	c.sends = append(c.sends, fmt.Sprintf("send %v fault=%d reason=%q",
		txid, fault, reason))

	switch fault {
	case sendOkDropped:
		return &txid, nil

	case sendLandedErr:
		if reason == "" {
			c.addMempool(tx)
		}

		return nil, errSimAmbiguousSend

	case sendHonest:
	}

	if reason != "" {
		return nil, c.MapRPCErr(errors.New(reason))
	}

	c.addMempool(tx)

	return &txid, nil
}

// Rescan implements chain.Interface. The maintained syncer does not call it.
func (c *simChain) Rescan(*chainhash.Hash, []address.Address,
	map[wire.OutPoint]address.Address) error {

	return chain.ErrUnimplemented
}

// NotifyReceived implements chain.Interface.
func (c *simChain) NotifyReceived([]address.Address) error { return nil }

// NotifySpent implements chain.Interface.
func (c *simChain) NotifySpent([]*wire.OutPoint) error { return nil }

// WatchAddrsFromTip implements chain.Interface.
func (c *simChain) WatchAddrsFromTip(context.Context,
	[]address.Address) error {

	return nil
}

// NotifyBlocks implements chain.Interface.
func (c *simChain) NotifyBlocks() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.failRPC()
}

// Notifications implements chain.Interface. Managed wallets never read it.
func (c *simChain) Notifications() <-chan interface{} { return nil }

// BackEnd implements chain.Interface.
func (c *simChain) BackEnd() string { return "bitcoind" }

// TestMempoolAccept implements chain.Interface.
func (c *simChain) TestMempoolAccept(txns []*wire.MsgTx,
	_ float64) ([]*btcjson.TestMempoolAcceptResult, error) {

	c.mu.Lock()

	c.seq++
	verdictSeq := c.seq

	var refused []chainhash.Hash

	results := make([]*btcjson.TestMempoolAcceptResult, len(txns))
	for i, tx := range txns {
		reason := c.acceptReason(tx)
		if reason == chain.ErrMissingInputs.Error() {
			refused = append(refused, tx.TxHash())
		}

		results[i] = &btcjson.TestMempoolAcceptResult{
			Txid:         tx.TxHash().String(),
			Allowed:      reason == "",
			RejectReason: reason,
		}
	}

	c.mu.Unlock()

	// The verdict is fixed now; a stalled reply delivers it after the
	// chain may have moved, as a slow RPC round trip can.
	c.stallReply("TestMempoolAccept", len(refused) > 0)

	// Record a refusal once its reply is delivered, stamped with the seq
	// the verdict was computed at. A mempool record of the refused tx
	// still unread now can be applied after the wallet acts on the
	// verdict, so it counts as delivered after it, as markUnread does for
	// a block.
	c.mu.Lock()

	c.seq++

	for _, txid := range refused {
		c.refusedAt[txid] = verdictSeq

		if c.unread(txid) {
			c.deliveredAt[txid] = c.seq
		}
	}

	c.mu.Unlock()

	return results, nil
}

// refusedAfter reports whether a missing-inputs verdict on tx, computed after
// block joined the canonical chain, has been delivered. Caller holds c.mu.
func (c *simChain) refusedAfter(tx, block chainhash.Hash) bool {
	refused, ok := c.refusedAt[tx]

	return ok && refused > c.connectedAt[block]
}

// SubmitPackage implements chain.Interface.
func (c *simChain) SubmitPackage([]*wire.MsgTx,
	*float64) (*btcjson.SubmitPackageResult, error) {

	return nil, chain.ErrUnimplemented
}

// MapRPCErr implements chain.Interface by matching bitcoind reject strings,
// as BitcoindClient.MapRPCErr does.
func (c *simChain) MapRPCErr(rpcErr error) error {
	for _, known := range []chain.RPCErr{
		chain.ErrTxAlreadyConfirmed, chain.ErrTxAlreadyInMempool,
		chain.ErrTxAlreadyKnown, chain.ErrMissingInputs,
		chain.ErrMempoolConflict,
	} {
		if rpcErr.Error() == known.Error() {
			return known
		}
	}

	return fmt.Errorf("%w: %w", chain.ErrUndefined, rpcErr)
}

// GetBlockHashes implements chain.Interface.
func (c *simChain) GetBlockHashes(startHeight,
	endHeight int64) ([]chainhash.Hash, error) {

	c.stallPoint("GetBlockHashes")

	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, err
	}

	if startHeight < 0 || endHeight < startHeight ||
		endHeight >= int64(len(c.canon)) {

		return nil, fmt.Errorf("dst: hash range %d-%d out of range",
			startHeight, endHeight)
	}

	hashes := make([]chainhash.Hash, 0, endHeight-startHeight+1)
	for h := startHeight; h <= endHeight; h++ {
		hashes = append(hashes, c.canon[h].hash)
	}

	return hashes, nil
}

// GetCFilters implements chain.Interface.
func (c *simChain) GetCFilters(hashes []chainhash.Hash,
	_ wire.FilterType) ([]*gcs.Filter, error) {

	c.stallPoint("GetCFilters")

	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, err
	}

	filters := make([]*gcs.Filter, len(hashes))
	for i := range hashes {
		b, err := c.lookup(&hashes[i])
		if err != nil {
			return nil, err
		}

		filters[i], err = c.filterFor(b)
		if err != nil {
			return nil, err
		}
	}

	return filters, nil
}

// GetBlocks implements chain.Interface.
func (c *simChain) GetBlocks(hashes []chainhash.Hash) ([]*wire.MsgBlock,
	error) {

	c.stallPoint("GetBlocks")

	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, err
	}

	blocks := make([]*wire.MsgBlock, len(hashes))
	for i := range hashes {
		b, err := c.lookup(&hashes[i])
		if err != nil {
			return nil, err
		}

		// The fixed client fetches a batch that holds a pruned block
		// again block by block, and fails the whole call if any peer
		// fetch fails.
		err = c.fetchPruned(b)
		if err != nil {
			return nil, err
		}

		blocks[i] = b.msg
	}

	return blocks, nil
}

// GetBlockHeaders implements chain.Interface.
func (c *simChain) GetBlockHeaders(
	hashes []chainhash.Hash) ([]*wire.BlockHeader, error) {

	c.stallPoint("GetBlockHeaders")

	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.failRPC()
	if err != nil {
		return nil, err
	}

	headers := make([]*wire.BlockHeader, len(hashes))
	for i := range hashes {
		b, err := c.lookup(&hashes[i])
		if err != nil {
			return nil, err
		}

		header := b.msg.Header
		headers[i] = &header
	}

	return headers, nil
}

// SubscribeChainEvents implements chain.Interface.
func (c *simChain) SubscribeChainEvents(
	ctx context.Context) chain.EventSubscription {

	s := &simSub{
		chain:   c,
		blocks:  make(chan chain.Event, simBlockBufferSize),
		mempool: make(chan *wtxmgr.TxRecord, simMempoolBufferSize),
		done:    make(chan struct{}),
		scripts: make(map[string]struct{}),
		points:  make(map[wire.OutPoint]struct{}),
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	err := ctx.Err()
	if err != nil {
		s.close(err)

		return s
	}

	c.subs = append(c.subs, s)
	s.stop = context.AfterFunc(ctx, func() {
		c.mu.Lock()
		defer c.mu.Unlock()

		c.removeSub(s, ctx.Err())
	})

	return s
}

// removeSub retires s with err. Caller holds c.mu.
func (c *simChain) removeSub(s *simSub, err error) {
	idx := slices.Index(c.subs, s)
	if idx < 0 {
		return
	}

	c.subs = slices.Delete(c.subs, idx, idx+1)

	if s.stop != nil {
		s.stop()
	}

	s.close(err)
}

// closeAllSubs retires every subscription as a source shutdown does: Err
// returns nil.
func (c *simChain) closeAllSubs() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for len(c.subs) > 0 {
		c.removeSub(c.subs[0], nil)
	}
}

// simSub is a scripted chain.EventSubscription with the production buffer
// sizes, overflow retirement and best-effort mempool delivery.
type simSub struct {
	chain *simChain

	blocks  chan chain.Event
	mempool chan *wtxmgr.TxRecord
	done    chan struct{}
	err     error
	closed  bool

	// stop unregisters the context callback.
	stop func() bool

	// scripts and points are the watched pkScripts and outpoints, the
	// latter including outputs auto-indexed on delivery.
	scripts map[string]struct{}
	points  map[wire.OutPoint]struct{}

	// held holds matched mempool records whose delivery the harness
	// delays, modeling a mempool notification that loses the select race
	// to later block events.
	held []*wtxmgr.TxRecord

	// holdMempool makes new mempool matches wait in held.
	holdMempool bool

	// queued counts the block events treated as unread in the current
	// publication step.
	queued int

	// sent holds the hashes of the mempool records sent, oldest first,
	// trimmed to the buffer size. The last len(mempool) of them are
	// still unread.
	sent []chainhash.Hash
}

// A compile-time assertion that simSub implements chain.EventSubscription.
var _ chain.EventSubscription = (*simSub)(nil)

// close publishes the terminal result. Caller holds chain.mu.
func (s *simSub) close(err error) {
	if s.closed {
		return
	}

	s.closed = true
	s.err = err
	close(s.blocks)
	close(s.mempool)
	close(s.done)
}

// BlockEvents implements chain.EventSubscription.
func (s *simSub) BlockEvents() <-chan chain.Event { return s.blocks }

// MempoolTxns implements chain.EventSubscription.
func (s *simSub) MempoolTxns() <-chan *wtxmgr.TxRecord { return s.mempool }

// Done implements chain.EventSubscription.
func (s *simSub) Done() <-chan struct{} { return s.done }

// Err implements chain.EventSubscription.
func (s *simSub) Err() error {
	select {
	case <-s.done:
		s.chain.mu.Lock()
		defer s.chain.mu.Unlock()

		return s.err
	default:
		return nil
	}
}

// Cancel implements chain.EventSubscription.
func (s *simSub) Cancel() {
	s.chain.mu.Lock()
	defer s.chain.mu.Unlock()

	s.chain.removeSub(s, context.Canceled)
}

// WatchAddrs implements chain.EventSubscription.
func (s *simSub) WatchAddrs(ctx context.Context,
	addrs []address.Address) error {

	err := ctx.Err()
	if err != nil {
		return err
	}

	s.chain.mu.Lock()
	defer s.chain.mu.Unlock()

	if s.closed {
		return chain.ErrEventSubscriptionBufferFull
	}

	// Registration delegates to the backend's WatchAddrsFromTip RPC.
	err = s.chain.failRPC()
	if err != nil {
		return fmt.Errorf("register address watches: %w", err)
	}

	for _, addr := range addrs {
		script, err := txscript.PayToAddrScript(addr)
		if err != nil {
			return err
		}

		s.scripts[string(script)] = struct{}{}
	}

	return nil
}

// WatchOutputs implements chain.EventSubscription.
func (s *simSub) WatchOutputs(ctx context.Context,
	outputs []chain.WatchedOutput) error {

	err := ctx.Err()
	if err != nil {
		return err
	}

	s.chain.mu.Lock()
	defer s.chain.mu.Unlock()

	if s.closed {
		return chain.ErrEventSubscriptionBufferFull
	}

	for _, output := range outputs {
		s.points[output.OutPoint] = struct{}{}
	}

	return nil
}

// match reports whether tx is relevant to this subscription and auto-indexes
// matched outputs, as chainEventStream.matchTx does. Caller holds chain.mu.
func (s *simSub) match(tx *wire.MsgTx) bool {
	matched := false
	for _, in := range tx.TxIn {
		if _, ok := s.points[in.PreviousOutPoint]; ok {
			matched = true
		}

		script := s.chain.prevScripts[in.PreviousOutPoint]
		if _, ok := s.scripts[string(script)]; ok && script != nil {
			matched = true
		}
	}

	txid := tx.TxHash()
	for i, out := range tx.TxOut {
		if _, ok := s.scripts[string(out.PkScript)]; ok {
			matched = true
			s.points[wire.OutPoint{Hash: txid, Index: uint32(i)}] =
				struct{}{}
		}
	}

	return matched
}

// record builds a tx record for delivery.
func simRecord(tx *wire.MsgTx) *wtxmgr.TxRecord {
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Now())
	if err != nil {
		panic(err)
	}

	return rec
}

// publishMempool matches tx and delivers it best effort. Caller holds
// chain.mu.
func (s *simSub) publishMempool(tx *wire.MsgTx) {
	if s.closed || !s.match(tx) {
		return
	}

	rec := simRecord(tx)
	if s.holdMempool {
		s.held = append(s.held, rec)

		return
	}

	s.sendMempool(rec)
}

// sendMempool performs the non-blocking best-effort send. Caller holds
// chain.mu.
func (s *simSub) sendMempool(rec *wtxmgr.TxRecord) {
	select {
	case s.mempool <- rec:
		s.chain.seq++
		s.chain.deliveredAt[rec.Hash] = s.chain.seq

		s.sent = append(s.sent, rec.Hash)
		if len(s.sent) > cap(s.mempool) {
			s.sent = s.sent[1:]
		}

	default:
	}
}

// markUnread treats every mempool record still buffered on a subscription as
// delivered at the current seq. The syncer selects over its block and mempool
// channels at random, so a record that is unread when a block arrives can be
// applied after it. Caller holds c.mu and every bubble goroutine is idle.
func (c *simChain) markUnread() {
	for _, s := range c.subs {
		unread := min(len(s.mempool), len(s.sent))
		for _, h := range s.sent[len(s.sent)-unread:] {
			c.deliveredAt[h] = c.seq
		}
	}
}

// unread reports whether a mempool record of tx is still buffered unread on a
// subscription. Caller holds c.mu.
func (c *simChain) unread(tx chainhash.Hash) bool {
	for _, s := range c.subs {
		unread := min(len(s.mempool), len(s.sent))
		if slices.Contains(s.sent[len(s.sent)-unread:], tx) {
			return true
		}
	}

	return false
}

// lateDelivery reports whether the wallet may have applied tx from the mempool
// stream after block: its record was sent, or still unread, once the block
// joined the canonical chain. A missing-inputs verdict on tx after that
// delivery ends it, since the wallet's rebroadcast cleanup should then have
// failed the tx. Caller holds c.mu.
func (c *simChain) lateDelivery(tx, block chainhash.Hash) bool {
	delivered, ok := c.deliveredAt[tx]
	if !ok || delivered < c.connectedAt[block] {
		return false
	}

	return c.refusedAt[tx] < delivered
}

// releaseHeld delivers the oldest held mempool record, if any. Caller holds
// chain.mu.
func (s *simSub) releaseHeld() bool {
	if s.closed || len(s.held) == 0 {
		return false
	}

	rec := s.held[0]
	s.held = s.held[1:]
	s.sendMempool(rec)

	return true
}

// sendBlock delivers a block event or retires the subscription on overflow.
// Caller holds chain.mu.
//
// The overflow decision counts the events buffered when the harness began
// publishing plus those it has sent since, as if the syncer read nothing in
// between. The syncer runs concurrently with a long burst, and under host
// load the scheduler can preempt the publisher, so counting the live channel
// length would make the overflow point depend on wall-clock scheduling.
func (s *simSub) sendBlock(ev chain.Event) {
	if s.closed {
		return
	}

	s.queued++
	if s.queued > cap(s.blocks) {
		s.chain.removeSub(s, chain.ErrEventSubscriptionBufferFull)

		return
	}

	select {
	case s.blocks <- ev:
	default:
		panic("dst: block buffer full below the counted depth")
	}
}

// beginPublish starts a publication step: each subscription's counted depth
// restarts from the events still buffered. Caller holds c.mu and every
// bubble goroutine is idle.
func (c *simChain) beginPublish() {
	c.laggedSincePublish = false

	for _, s := range c.subs {
		s.queued = len(s.blocks)
	}
}

// publishConnected delivers a connected block. Caller holds chain.mu.
func (s *simSub) publishConnected(b *simBlock) {
	if s.closed {
		return
	}

	var relevant []*wtxmgr.TxRecord
	for _, tx := range b.msg.Transactions {
		if s.match(tx) {
			relevant = append(relevant, simRecord(tx))
		}
	}

	s.sendBlock(chain.Event{
		Type:        chain.EventBlockConnected,
		Block:       b.meta(),
		PrevBlock:   b.msg.Header.PrevBlock,
		RelevantTxs: relevant,
	})
}

// publishDisconnected delivers a disconnected block. Caller holds chain.mu.
func (s *simSub) publishDisconnected(b *simBlock) {
	s.sendBlock(chain.Event{
		Type:  chain.EventBlockDisconnected,
		Block: b.meta(),
	})
}
