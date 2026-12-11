package wallet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// leanOracleEnv names the environment variable holding the path to the Lean
// model's wallet-oracle executable. TestLeanWalletOracle is skipped when it
// is unset, so a build without Lean stays green. To run it:
//
//	cd formal/lean   # on branch formal-models
//	lake build wallet-oracle
//	LEAN_WALLET_ORACLE=$PWD/.lake/build/bin/wallet-oracle \
//	    go test ./wallet -run TestLeanWalletOracle -rapid.checks=10000
//
// LEAN_PG_DSN adds the postgres backend, as for the vector tests.
const leanOracleEnv = "LEAN_WALLET_ORACLE"

// leanOracleRecycle is how many cases share one wallet before the test
// opens a fresh one. Sharing amortizes wallet creation; recycling keeps the
// tables, and so the per-step queries, small.
const leanOracleRecycle = 100

// leanOracleMaxSteps bounds the length of a generated trace.
const leanOracleMaxSteps = 14

// leanOracleExit2 is the oracle's exit status for an event outside the
// model's alphabet.
const leanOracleExit2 = 2

// errLeanOracleInvalid reports an event the oracle refused (exit status 2).
var errLeanOracleInvalid = errors.New("oracle refused an event")

// MarshalJSON writes an event with exactly the fields its kind has, in the
// vector format the oracle reads.
func (e leanWEvent) MarshalJSON() ([]byte, error) {
	obj := map[string]any{"kind": e.Kind}

	switch e.Kind {
	case leanEvMempool, leanEvAuthor, leanEvSendOk:
		obj["tx"] = e.Tx

	case leanEvSendFail:
		obj["tx"] = e.Tx
		obj["why"] = e.Why

	case leanEvBlock:
		txs := e.Txs
		if txs == nil {
			txs = []leanWTx{}
		}

		obj["txs"] = txs

	case leanEvDrop, leanEvRebroadcast, leanEvRemove:
		obj["id"] = e.ID

	case leanEvApplyVerdict:
		obj["id"] = e.ID
		obj["missing"] = e.Missing
	}

	return json.Marshal(obj)
}

// runLeanOracle runs the model on a rule and an event list and returns its
// trace. An event the model refuses returns errLeanOracleInvalid.
func runLeanOracle(path, rule string, events []leanWEvent) (leanWTrace,
	error) {

	input, err := json.Marshal(map[string]any{
		"rule": rule, "events": events,
	})
	if err != nil {
		return leanWTrace{}, err
	}

	var stdout, stderr bytes.Buffer

	cmd := exec.Command(path) //nolint:noctx // Test-only oracle.
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == leanOracleExit2 {
		return leanWTrace{}, fmt.Errorf("%w: %s", errLeanOracleInvalid,
			strings.TrimSpace(stderr.String()))
	}

	if err != nil {
		return leanWTrace{}, fmt.Errorf("oracle: %w: %s", err,
			stderr.String())
	}

	var trace leanWTrace

	err = json.Unmarshal(stdout.Bytes(), &trace)

	return trace, err
}

// leanGenWorld mirrors the model's World (Formal/Wallet/Spec.lean) just far
// enough to generate events the model accepts. It is the generator's own
// bookkeeping; every expected value still comes from the oracle.
type leanGenWorld struct {
	// txs holds every transaction the world knows (chain and seen).
	txs map[uint32]leanWTx

	// chain is the confirmed ids in block order, blocks the block sizes,
	// seen the mempool history and pool the current mempool.
	chain  []uint32
	blocks []int
	seen   []uint32
	pool   []uint32

	// authored are the wallet's own transactions not yet in the world,
	// and stored every id the store may hold.
	authored map[uint32]leanWTx
	stored   map[uint32]bool

	// next is the next fresh id; ids grow, so inputs refer to smaller ids.
	next uint32
}

// newLeanGenWorld returns the empty world.
func newLeanGenWorld() *leanGenWorld {
	return &leanGenWorld{
		txs:      make(map[uint32]leanWTx),
		authored: make(map[uint32]leanWTx),
		stored:   make(map[uint32]bool),
		next:     1,
	}
}

// confirmed reports whether id is on the chain.
func (w *leanGenWorld) confirmed(id uint32) bool {
	return slices.Contains(w.chain, id)
}

// spends reports whether t has an input spending op.
func leanSpends(t leanWTx, op leanWOutPoint) bool {
	return slices.Contains(t.Ins, op)
}

// chainSpends reports whether a confirmed transaction spends op.
func (w *leanGenWorld) chainSpends(op leanWOutPoint) bool {
	for _, id := range w.chain {
		if leanSpends(w.txs[id], op) {
			return true
		}
	}

	return false
}

// chainConflict reports whether another confirmed transaction spends one of
// t's inputs.
func (w *leanGenWorld) chainConflict(t leanWTx) bool {
	for _, id := range w.chain {
		if id == t.ID {
			continue
		}

		for _, op := range t.Ins {
			if leanSpends(w.txs[id], op) {
				return true
			}
		}
	}

	return false
}

// live mirrors World.live: confirmed, or no chain conflict and every parent
// known and live.
func (w *leanGenWorld) live(t leanWTx) bool {
	if w.confirmed(t.ID) {
		return true
	}

	if w.chainConflict(t) {
		return false
	}

	for _, op := range t.Ins {
		parent, ok := w.txs[op.Txid]
		if !ok || int(op.Idx) >= len(parent.Outs) || !w.live(parent) {
			return false
		}
	}

	return true
}

// refsOk mirrors World.refsOk.
func (w *leanGenWorld) refsOk(t leanWTx) bool {
	for _, op := range t.Ins {
		parent, ok := w.txs[op.Txid]
		if op.Txid >= t.ID || !ok || int(op.Idx) >= len(parent.Outs) {
			return false
		}
	}

	return true
}

// acceptsMempool mirrors World.acceptsMempool.
func (w *leanGenWorld) acceptsMempool(t leanWTx) bool {
	_, known := w.txs[t.ID]

	return len(t.Ins) > 0 && !known && w.refsOk(t) && w.live(t)
}

// acceptsBlockTx mirrors World.acceptsBlockTx.
func (w *leanGenWorld) acceptsBlockTx(t leanWTx) bool {
	if w.confirmed(t.ID) || !w.refsOk(t) {
		return false
	}

	if seen, ok := w.txs[t.ID]; ok && !leanTxEqual(seen, t) {
		return false
	}

	for _, op := range t.Ins {
		if !w.confirmed(op.Txid) || w.chainSpends(op) {
			return false
		}
	}

	return true
}

// leanTxEqual compares two model transactions.
func leanTxEqual(a, b leanWTx) bool {
	return a.ID == b.ID && slices.Equal(a.Ins, b.Ins) &&
		slices.Equal(a.Outs, b.Outs)
}

// leanConflicts mirrors Tx.conflicts.
func leanConflicts(a, b leanWTx) bool {
	if a.ID == b.ID {
		return false
	}

	return slices.ContainsFunc(a.Ins, func(op leanWOutPoint) bool {
		return leanSpends(b, op)
	})
}

// evict mirrors World.evictF: drop matching pool members and, transitively,
// their pool descendants.
func (w *leanGenWorld) evict(bad func(leanWTx) bool) {
	for {
		var gone []uint32

		keep := w.pool[:0:0]
		for _, id := range w.pool {
			if bad(w.txs[id]) {
				gone = append(gone, id)
			} else {
				keep = append(keep, id)
			}
		}

		w.pool = keep

		if len(gone) == 0 {
			return
		}

		bad = func(t leanWTx) bool {
			return slices.ContainsFunc(t.Ins, func(op leanWOutPoint) bool {
				return slices.Contains(gone, op.Txid)
			})
		}
	}
}

// acceptMempool applies an accepted mempool transaction.
func (w *leanGenWorld) acceptMempool(t leanWTx) {
	w.txs[t.ID] = t
	w.seen = append(w.seen, t.ID)
	w.evict(func(p leanWTx) bool { return leanConflicts(p, t) })
	w.pool = append(w.pool, t.ID)
	delete(w.authored, t.ID)
}

// confirmTx applies one accepted block transaction.
func (w *leanGenWorld) confirmTx(t leanWTx) {
	w.txs[t.ID] = t
	w.chain = append(w.chain, t.ID)
	w.evict(func(p leanWTx) bool {
		return p.ID == t.ID || leanConflicts(p, t)
	})
	delete(w.authored, t.ID)
}

// disconnect mirrors Sys.disconnectStep on the world.
func (w *leanGenWorld) disconnect() {
	k := w.blocks[len(w.blocks)-1]
	gone := w.chain[len(w.chain)-k:]
	w.chain = slices.Clone(w.chain[:len(w.chain)-k])
	w.blocks = w.blocks[:len(w.blocks)-1]

	for _, id := range gone {
		if !slices.Contains(w.seen, id) {
			w.seen = append(w.seen, id)
		}

		if len(w.txs[id].Ins) > 0 {
			w.pool = append(w.pool, id)
		}
	}
}

// outputs lists the outpoints of the given transactions that no confirmed
// transaction spends.
func (w *leanGenWorld) outputs(ids []uint32) []leanWOutPoint {
	var ops []leanWOutPoint
	for _, id := range ids {
		for i := range w.txs[id].Outs {
			op := leanWOutPoint{Txid: id, Idx: uint32(i)}
			if !w.chainSpends(op) {
				ops = append(ops, op)
			}
		}
	}

	return ops
}

// liveOutputs are the outputs a new mempool transaction may spend: outputs
// of live transactions that no confirmed transaction spends.
func (w *leanGenWorld) liveOutputs() []leanWOutPoint {
	var ids []uint32
	for id, t := range w.txs {
		if w.live(t) {
			ids = append(ids, id)
		}
	}

	slices.Sort(ids)

	return w.outputs(ids)
}

// knownIDs are the ids an id-carrying event may name: the world's and the
// ones the store may hold.
func (w *leanGenWorld) knownIDs() []uint32 {
	ids := make([]uint32, 0, len(w.txs)+len(w.stored))
	for id := range w.txs {
		ids = append(ids, id)
	}

	for id := range w.stored {
		if _, ok := w.txs[id]; !ok {
			ids = append(ids, id)
		}
	}

	slices.Sort(ids)

	return ids
}

// leanGen draws one trace. It keeps the world mirror current so every
// event is in the model's alphabet when it is drawn.
type leanGen struct {
	t      *rapid.T
	w      *leanGenWorld
	events []leanWEvent
}

// newTx draws a fresh transaction spending ins, with one or two outputs
// that pay the wallet (script 1) or someone else (2 or 3).
func (g *leanGen) newTx(ins []leanWOutPoint, label string) leanWTx {
	id := g.w.next
	g.w.next++

	n := rapid.IntRange(1, 2).Draw(g.t, label+"Outs")
	outs := make([]leanWOut, 0, n)

	for i := range n {
		outs = append(outs, leanWOut{
			Script: uint32(rapid.IntRange(1, 3).Draw(
				g.t, fmt.Sprintf("%sScript%d", label, i),
			)),
			Value: int64(rapid.IntRange(1, 9).Draw(
				g.t, fmt.Sprintf("%sValue%d", label, i),
			)) * 100,
		})
	}

	if ins == nil {
		ins = []leanWOutPoint{}
	}

	return leanWTx{ID: id, Ins: ins, Outs: outs}
}

// drawInputs draws one or two distinct outpoints from candidates. It
// favors outpoints some known transaction already spends, so that double
// spends and replacements are common.
func (g *leanGen) drawInputs(candidates []leanWOutPoint,
	label string) []leanWOutPoint {

	if len(candidates) == 0 {
		return nil
	}

	var contested []leanWOutPoint
	for _, op := range candidates {
		for _, t := range g.w.txs {
			if leanSpends(t, op) {
				contested = append(contested, op)
				break
			}
		}
	}

	pickFrom := candidates
	if len(contested) > 0 && rapid.Bool().Draw(g.t, label+"Contest") {
		pickFrom = contested
	}

	first := rapid.SampledFrom(pickFrom).Draw(g.t, label+"In0")
	ins := []leanWOutPoint{first}

	if len(candidates) > 1 && rapid.IntRange(0, 3).Draw(g.t, label+"Two") == 0 {
		second := rapid.SampledFrom(candidates).Draw(g.t, label+"In1")
		if second != first {
			ins = append(ins, second)
		}
	}

	slices.SortFunc(ins, func(a, b leanWOutPoint) int {
		return int(a.Txid) - int(b.Txid)
	})

	return ins
}

// emit appends an event and applies it to the world mirror.
func (g *leanGen) emit(ev leanWEvent) {
	g.events = append(g.events, ev)

	switch ev.Kind {
	case leanEvMempool, leanEvSendOk:
		g.w.acceptMempool(*ev.Tx)
		g.w.stored[ev.Tx.ID] = true

	case leanEvBlock:
		for _, t := range ev.Txs {
			g.w.confirmTx(t)
			g.w.stored[t.ID] = true
		}

		g.w.blocks = append(g.w.blocks, len(ev.Txs))

	case leanEvDisconnect, leanMissedDisconnect:
		g.w.disconnect()

	case leanEvDrop:
		id := ev.ID
		g.w.evict(func(t leanWTx) bool { return t.ID == id })

	case leanEvAuthor:
		g.w.authored[ev.Tx.ID] = *ev.Tx
		g.w.stored[ev.Tx.ID] = true
	}
}

// fundBlock confirms one or two new funding transactions.
func (g *leanGen) fundBlock() {
	n := rapid.IntRange(1, 2).Draw(g.t, "fundTxs")

	txs := make([]leanWTx, 0, n)
	for range n {
		txs = append(txs, g.newTx(nil, "fund"))
	}

	g.emit(leanWEvent{Kind: leanEvBlock, Txs: txs})
}

// mempoolTx sends a new transaction over live outputs to the mempool.
func (g *leanGen) mempoolTx(kind string) bool {
	ins := g.drawInputs(g.w.liveOutputs(), "mem")
	if ins == nil {
		return false
	}

	t := g.newTx(ins, "mem")
	if !g.w.acceptsMempool(t) {
		return false
	}

	g.emit(leanWEvent{Kind: kind, Tx: &t})

	return true
}

// mineBlock draws a block: unconfirmed seen transactions that can confirm,
// in id order so parents come first, and sometimes a fresh transaction the
// mempool never saw (an unseen double spend).
func (g *leanGen) mineBlock() {
	sim := g.w.clone()

	var txs []leanWTx

	ids := slices.Clone(g.w.seen)
	slices.Sort(ids)

	for _, id := range ids {
		t := g.w.txs[id]
		if !sim.acceptsBlockTx(t) {
			continue
		}

		if rapid.Bool().Draw(g.t, fmt.Sprintf("mine%d", id)) {
			sim.confirmTx(t)
			txs = append(txs, t)
		}
	}

	if rapid.IntRange(0, 2).Draw(g.t, "unseen") == 0 {
		ins := g.drawInputs(sim.outputs(sim.chain), "unseen")
		if ins != nil {
			t := g.newTx(ins, "unseen")
			if sim.acceptsBlockTx(t) {
				txs = append(txs, t)
			}
		}
	}

	g.emit(leanWEvent{Kind: leanEvBlock, Txs: txs})
}

// clone copies the world mirror for a block's sequential validity check.
func (w *leanGenWorld) clone() *leanGenWorld {
	c := &leanGenWorld{
		txs:      make(map[uint32]leanWTx, len(w.txs)),
		chain:    slices.Clone(w.chain),
		blocks:   slices.Clone(w.blocks),
		seen:     slices.Clone(w.seen),
		pool:     slices.Clone(w.pool),
		authored: w.authored,
		stored:   w.stored,
		next:     w.next,
	}

	for id, t := range w.txs {
		c.txs[id] = t
	}

	return c
}

// author draws a wallet-authored transaction over existing outputs,
// favoring the wallet's own.
func (g *leanGen) author() bool {
	var all []leanWOutPoint

	ids := make([]uint32, 0, len(g.w.txs))
	for id := range g.w.txs {
		ids = append(ids, id)
	}

	slices.Sort(ids)

	for _, id := range ids {
		for i := range g.w.txs[id].Outs {
			all = append(all, leanWOutPoint{Txid: id, Idx: uint32(i)})
		}
	}

	owned := slices.DeleteFunc(slices.Clone(all), func(op leanWOutPoint) bool {
		return g.w.txs[op.Txid].Outs[op.Idx].Script != 1
	})

	pick := all
	if len(owned) > 0 && rapid.IntRange(0, 3).Draw(g.t, "authorOwned") > 0 {
		pick = owned
	}

	ins := g.drawInputs(pick, leanEvAuthor)
	if ins == nil {
		return false
	}

	t := g.newTx(ins, leanEvAuthor)
	g.emit(leanWEvent{Kind: leanEvAuthor, Tx: &t})

	return true
}

// authoredTx draws one of the wallet's transactions that is not yet in the
// world.
func (g *leanGen) authoredTx() (leanWTx, bool) {
	ids := make([]uint32, 0, len(g.w.authored))
	for id := range g.w.authored {
		ids = append(ids, id)
	}

	if len(ids) == 0 {
		return leanWTx{}, false
	}

	slices.Sort(ids)

	return g.w.authored[rapid.SampledFrom(ids).Draw(g.t, "authored")], true
}

// leanOracleActions are the generator's moves with their weights. The
// shapes come first: the hand traces found bugs in replacement then
// disconnect, a parent dying under a child, and a verdict applied across a
// disconnect.
var leanOracleActions = []struct {
	name   string
	weight int
}{
	{"replaceThenDisconnect", 3}, {"parentDiesWithChild", 3},
	{"staleVerdict", 3}, {"fund", 2}, {leanEvMempool, 8}, {leanEvBlock, 5},
	{"emptyBlock", 1}, {leanEvDisconnect, 3}, {leanMissedDisconnect, 1},
	{leanEvDrop, 2}, {leanEvRebroadcast, 3}, {leanEvApplyVerdict, 2},
	{leanEvAuthor, 4}, {leanEvSendOk, 4}, {leanEvSendFail, 3},
	{leanEvRemove, 2},
}

// drawAction draws one move by weight.
func (g *leanGen) drawAction() string {
	total := 0
	for _, a := range leanOracleActions {
		total += a.weight
	}

	n := rapid.IntRange(0, total-1).Draw(g.t, "action")
	for _, a := range leanOracleActions {
		if n < a.weight {
			return a.name
		}

		n -= a.weight
	}

	return leanEvMempool
}

// step draws and emits one move. A move that has nothing to act on emits
// nothing.
func (g *leanGen) step() {
	switch action := g.drawAction(); action {
	case "replaceThenDisconnect", "parentDiesWithChild", "staleVerdict":
		g.shape(action)

	case "fund":
		g.fundBlock()

	case leanEvMempool:
		g.mempoolTx(leanEvMempool)

	case leanEvBlock:
		g.mineBlock()

	case "emptyBlock":
		g.emit(leanWEvent{Kind: leanEvBlock, Txs: []leanWTx{}})

	case leanEvDisconnect, leanMissedDisconnect, leanEvDrop:
		g.unwindStep(action)

	default:
		g.walletStep(action)
	}
}

// unwindStep draws a move that takes something away from the chain or the
// mempool: a disconnect, a missed disconnect, or a dropped transaction.
func (g *leanGen) unwindStep(action string) {
	switch action {
	case leanEvDisconnect, leanMissedDisconnect:
		if len(g.w.blocks) > 0 {
			g.emit(leanWEvent{Kind: action})
		}

	case leanEvDrop:
		if len(g.w.pool) > 0 {
			id := rapid.SampledFrom(g.w.pool).Draw(g.t, leanEvDrop)
			g.emit(leanWEvent{Kind: leanEvDrop, ID: id})
		}
	}
}

// walletStep draws one of the wallet's own moves.
func (g *leanGen) walletStep(action string) {
	ids := g.w.knownIDs()

	switch action {
	case leanEvRebroadcast, leanEvRemove, leanEvApplyVerdict:
		if len(ids) == 0 {
			return
		}

		ev := leanWEvent{
			Kind: action, ID: rapid.SampledFrom(ids).Draw(g.t, action),
		}
		if action == leanEvApplyVerdict {
			ev.Missing = rapid.IntRange(0, 3).Draw(g.t, "missing") > 0
		}

		g.emit(ev)

	case leanEvAuthor:
		g.author()

	case leanEvSendOk:
		t, ok := g.authoredTx()
		if ok && g.w.acceptsMempool(t) {
			g.emit(leanWEvent{Kind: leanEvSendOk, Tx: &t})
		}

	case leanEvSendFail:
		t, ok := g.authoredTx()
		if ok {
			why := rapid.SampledFrom([]string{"invalid", "retained"}).
				Draw(g.t, "why")
			g.emit(leanWEvent{Kind: leanEvSendFail, Tx: &t, Why: why})
		}
	}
}

// shape emits one of the bug-finding shapes over a fresh foreign coin A:
// a payment to the wallet from A, then a competing spend of A, in the
// mempool or straight into a block, then a disconnect or a stale verdict.
func (g *leanGen) shape(name string) {
	fund := g.newTx(nil, "shapeFund")
	fund.Outs = []leanWOut{{Script: 2, Value: 1000}}
	g.emit(leanWEvent{Kind: leanEvBlock, Txs: []leanWTx{fund}})

	a := leanWOutPoint{Txid: fund.ID}
	pay := g.newTx([]leanWOutPoint{a}, "shapePay")
	pay.Outs = []leanWOut{{Script: 1, Value: 900}}
	g.emit(leanWEvent{Kind: leanEvMempool, Tx: &pay})

	switch name {
	case "replaceThenDisconnect":
		rival := g.newTx([]leanWOutPoint{a}, "shapeRival")
		g.emit(leanWEvent{Kind: leanEvMempool, Tx: &rival})
		g.emit(leanWEvent{Kind: leanEvBlock, Txs: []leanWTx{rival}})
		g.emit(leanWEvent{Kind: leanEvDisconnect})

	case "parentDiesWithChild":
		child := g.newTx(
			[]leanWOutPoint{{Txid: pay.ID}}, "shapeChild",
		)
		g.emit(leanWEvent{Kind: leanEvMempool, Tx: &child})

		killer := g.newTx([]leanWOutPoint{a}, "shapeKiller")
		g.emit(leanWEvent{Kind: leanEvBlock, Txs: []leanWTx{killer}})

	case "staleVerdict":
		killer := g.newTx([]leanWOutPoint{a}, "shapeKiller")
		g.emit(leanWEvent{Kind: leanEvBlock, Txs: []leanWTx{killer}})
		g.emit(leanWEvent{Kind: leanEvDisconnect})
		g.emit(leanWEvent{Kind: leanEvApplyVerdict, ID: pay.ID, Missing: true})
	}
}

// drawLeanTrace draws a whole trace.
func drawLeanTrace(t *rapid.T) []leanWEvent {
	g := &leanGen{t: t, w: newLeanGenWorld(), events: []leanWEvent{}}

	n := rapid.IntRange(1, leanOracleMaxSteps).Draw(t, "steps")
	for range n {
		g.step()
	}

	return g.events
}

// leanOracleHarness hands out a harness per case, sharing one wallet across
// leanOracleRecycle cases.
type leanOracleHarness struct {
	t       *testing.T
	backend string
	h       *leanHarness
	cases   int
}

// next returns a harness reset for a new case.
func (p *leanOracleHarness) next() *leanHarness {
	if p.h == nil || p.cases%leanOracleRecycle == 0 {
		if p.h != nil {
			require.NoError(p.t, stopManagerForTest(p.t, p.h.manager))
		}

		p.h = newLeanHarness(p.t, p.backend, []uint32{1})
		p.h.quiet = true
	}

	p.cases++
	p.h.resetCase()

	return p.h
}

// resetCase starts a new case on the same wallet: fresh transaction maps
// and nonce, a base block above every height used so far, and a baseline
// of the views earlier cases left behind.
func (h *leanHarness) resetCase() {
	h.nonce++
	h.txs = make(map[uint32]*wire.MsgTx)
	h.ids = make(map[chainhash.Hash]uint32)
	h.model = make(map[uint32]leanWTx)
	h.fundOps = make(map[wire.OutPoint]bool)
	h.blocks = nil
	h.orphans = nil

	h.base = h.newBlock(h.top + 1)
	require.NoError(h.t, h.store.ApplyTxBatch(
		h.t.Context(), db.TxBatchParams{
			WalletID: h.walletID,
			SyncedTo: &h.base,
		},
	))

	h.baseline = make(map[wire.OutPoint]bool)
	h.baseBalance = 0

	infos, err := h.store.ListUTXOs(h.t.Context(), db.ListUtxosQuery{
		WalletID: h.walletID,
	})
	require.NoError(h.t, err)

	for _, info := range infos {
		h.baseline[info.OutPoint] = true
	}

	set, err := h.store.LoadWatchSet(h.t.Context(), h.walletID)
	require.NoError(h.t, err)

	for _, out := range set.Outputs {
		h.baseline[out.OutPoint] = true
	}

	balance, err := h.store.Balance(h.t.Context(), db.BalanceParams{
		WalletID: h.walletID,
	})
	require.NoError(h.t, err)

	h.baseBalance = int64(balance.Total)
}

// leanVerdict is the outcome of replaying one generated trace.
type leanVerdict struct {
	// stop names the known shape that ended the comparison early, or is
	// empty when every step was compared.
	stop string

	// history counts kvdb steps that differ only in its missing Replaced
	// and Failed rows.
	history int

	// finding describes a divergence no known shape explains.
	finding string
}

// leanShapeStall, leanShapeK1, leanShapeK2 and leanShapeK3 name the known
// divergence shapes that end a replay. The stall is the missed-disconnect
// regime: the store holds a block the chain lost and the block path fails,
// which the model's plain step does not represent (Sys.blockErr,
// Scenarios.lean missed_disconnect_stalls_block_path). K1
// (leanKvdbOrphanChild) is kvdb recording a child whose parent it deleted as
// Replaced or Failed. K2 (leanKvdbForeignConflict) is kvdb recording a
// transaction that conflicts a confirmed row on a foreign input, which it
// cannot see. K3 (leanKvdbAuthorConflict) is kvdb's CreateTx recording an
// authored spend of a credit a confirmed row already spends.
const (
	leanShapeStall = "missed-disconnect stall"
	leanShapeK1    = "kvdb K1: child of a deleted parent"
	leanShapeK2    = "kvdb K2: foreign confirmed conflict"
	leanShapeK3    = "kvdb K3: authored spend of a spent credit"
)

// replayOracle replays a trace from the oracle and classifies each step
// that differs from the model.
func (h *leanHarness) replayOracle(trace leanWTrace) leanVerdict {
	var (
		verdict leanVerdict
		prev    []leanWRow
	)

	for i, ev := range trace.Events {
		step := trace.Steps[i]
		stalled := len(h.orphans) > 0

		mm := h.runStep(ev, prev, step, true)
		if len(mm) == 0 {
			prev = step.Rows

			continue
		}

		if _, ok := mm["apply"]; ok && stalled {
			verdict.stop = leanShapeStall

			return verdict
		}

		if leanBackendClass(h.backend) == leanKvdbClass {
			rows := h.rows()

			if leanHistoryOnly(mm, step.Rows, rows) {
				verdict.history++
				prev = step.Rows

				continue
			}

			if shape := h.kvdbShape(step.Rows, rows); shape != "" {
				verdict.stop = shape

				return verdict
			}
		}

		verdict.finding = fmt.Sprintf("step %d (%s): %v", i, ev.Kind, mm)

		return verdict
	}

	return verdict
}

// leanHistoryOnly reports whether a kvdb step differs only in rows, and
// only by the Replaced and Failed rows kvdb deletes.
func leanHistoryOnly(mm leanMismatches, model, store []leanWRow) bool {
	if len(mm) != 1 || mm["rows"] == "" {
		return false
	}

	var want []leanWRow
	for _, r := range model {
		if liveStatus(r.Status) {
			want = append(want, r)
		}
	}

	return leanSetString(want) == leanSetString(store)
}

// kvdbShape classifies a kvdb step by a row kvdb holds as live that the
// model lacks or holds as Replaced or Failed: K1 when a parent of it is
// Replaced or Failed in the model (kvdb deleted it, so a later delivery of
// the child records it afresh), and K2 or K3 when it spends an input a
// confirmed model row spends, K2 for a foreign input and K3 for a wallet
// credit.
func (h *leanHarness) kvdbShape(model, store []leanWRow) string {
	for _, r := range store {
		mr, ok := modelRow(model, r.ID)
		if ok && liveStatus(mr.Status) {
			continue
		}

		tx := h.model[r.ID]
		for _, in := range tx.Ins {
			parent, ok := modelRow(model, in.Txid)
			if ok && !liveStatus(parent.Status) {
				return leanShapeK1
			}
		}

		if shape := h.confirmedConflict(model, tx); shape != "" {
			return shape
		}
	}

	return ""
}

// confirmedConflict returns K2 or K3 when tx spends an input that a
// confirmed model row spends, by whether that input is a wallet credit.
func (h *leanHarness) confirmedConflict(model []leanWRow, tx leanWTx) string {
	for _, other := range model {
		if other.Block == nil {
			continue
		}

		for _, in := range h.model[other.ID].Ins {
			if !leanSpends(tx, in) {
				continue
			}

			parent := h.model[in.Txid]
			if int(in.Idx) < len(parent.Outs) &&
				h.owned[parent.Outs[in.Idx].Script] {

				return leanShapeK3
			}

			return leanShapeK2
		}
	}

	return ""
}

// TestLeanWalletOracle is a property test with the Lean model as the
// oracle. rapid draws traces over the model's whole event alphabet; the
// oracle (LEAN_WALLET_ORACLE) computes the model's record of each step; the
// test replays the trace against the real store with the same step
// comparison as TestLeanWalletConformance. kvdb steps that differ only by
// its missing Replaced and Failed history pass, and the known shapes (the
// missed-disconnect stall, kvdb K1 and K2) end a case early. Any other
// divergence fails, and rapid shrinks it.
func TestLeanWalletOracle(t *testing.T) {
	t.Parallel()

	path := os.Getenv(leanOracleEnv)
	if path == "" {
		t.Skipf("%s not set", leanOracleEnv)
	}

	for _, backend := range leanWalletBackends {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()

			runLeanOracleProperty(t, path, backend)
		})
	}
}

// runLeanOracleProperty runs the property on one backend and logs how the
// cases ended.
func runLeanOracleProperty(t *testing.T, path, backend string) {
	t.Helper()

	if DBBackend(backend) == DBBackendPostgres &&
		os.Getenv("LEAN_PG_DSN") == "" {

		t.Skip("LEAN_PG_DSN not set")
	}

	pool := &leanOracleHarness{t: t, backend: backend}
	stats := make(map[string]int)

	rapid.Check(t, func(rt *rapid.T) {
		events := drawLeanTrace(rt)

		trace, err := runLeanOracle(path, leanStoreWatchRule, events)
		if errors.Is(err, errLeanOracleInvalid) {
			stats["refused by the oracle"]++

			rt.Skip(err.Error())
		}

		if err != nil {
			rt.Fatalf("oracle: %v", err)
		}

		h := pool.next()
		h.registerTxs(events)

		verdict := h.replayOracle(trace)
		if verdict.finding != "" {
			raw, _ := json.Marshal(events)
			rt.Fatalf("%s divergence %s\nevents: %s", backend,
				verdict.finding, raw)
		}

		stats["cases"]++
		stats["steps"] += len(events)
		stats["kvdb history steps"] += verdict.history

		if verdict.stop != "" {
			stats["stopped: "+verdict.stop]++
		}
	})

	t.Logf("%s: %v", backend, stats)
}
