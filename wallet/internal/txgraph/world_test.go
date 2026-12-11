package txgraph

// This file transcribes Lean's World (Spec.lean) for the tests. The world is
// not part of the core: the wallet sees it only through events. The tests
// need it to generate valid event sequences, to decide what a backend would
// deliver and what its rebroadcast verdict would be, and to state the
// invariants that relate the store to the spec.

// world is Lean's World.
type world struct {
	// chain is the canonical chain, flattened in block order.
	chain []Tx

	// seen is every transaction the backend ever accepted to its mempool.
	seen []Tx

	// pool is the backend's current mempool.
	pool []Tx

	// blocks holds the number of transactions in each connected block.
	blocks []int
}

// clone returns a deep enough copy of w: the slices are fresh, the
// transactions are shared and never mutated.
func (w world) clone() world {
	return world{
		chain:  append([]Tx(nil), w.chain...),
		seen:   append([]Tx(nil), w.seen...),
		pool:   append([]Tx(nil), w.pool...),
		blocks: append([]int(nil), w.blocks...),
	}
}

// confirmed is Lean's World.confirmed.
func (w world) confirmed(id TxID) bool {
	for _, t := range w.chain {
		if t.ID == id {
			return true
		}
	}

	return false
}

// unconf is Lean's World.unconf.
func (w world) unconf() []Tx {
	var out []Tx
	for _, t := range w.seen {
		if !w.confirmed(t.ID) {
			out = append(out, t)
		}
	}

	return out
}

// all is Lean's World.all: the chain, then seen.
func (w world) all() []Tx {
	out := append([]Tx(nil), w.chain...)

	return append(out, w.seen...)
}

// find is Lean's World.find.
func (w world) find(id TxID) (Tx, bool) {
	for _, t := range w.all() {
		if t.ID == id {
			return t, true
		}
	}

	return Tx{}, false
}

// chainConflict is Lean's World.chainConflict.
func (w world) chainConflict(t Tx) bool {
	for _, c := range w.chain {
		if c.Conflicts(t) {
			return true
		}
	}

	return false
}

// liveF is Lean's World.liveF.
func (w world) liveF(fuel uint64, t Tx) bool {
	if fuel == 0 {
		return false
	}

	if w.confirmed(t.ID) {
		return true
	}

	if w.chainConflict(t) {
		return false
	}

	for _, op := range t.Ins {
		p, ok := w.find(op.TxID)
		if !ok || op.Index >= uint64(len(p.Outs)) ||
			!w.liveF(fuel-1, p) {

			return false
		}
	}

	return true
}

// live is Lean's World.live.
func (w world) live(t Tx) bool {
	return w.liveF(uint64(t.ID)+1, t)
}

// liveUnconf is Lean's World.liveUnconf.
func (w world) liveUnconf() []Tx {
	var out []Tx
	for _, t := range w.unconf() {
		if w.live(t) {
			out = append(out, t)
		}
	}

	return out
}

// spent is Lean's World.spent.
func (w world) spent(op OutPoint) bool {
	for _, t := range w.chain {
		if t.Spends(op) {
			return true
		}
	}

	for _, t := range w.liveUnconf() {
		if t.Spends(op) {
			return true
		}
	}

	return false
}

// unconfAncF is Lean's World.unconfAncF.
func (w world) unconfAncF(fuel uint64, t Tx) []Tx {
	out := []Tx{t}
	if fuel == 0 {
		return out
	}

	unconf := w.unconf()
	for _, op := range t.Ins {
		for _, p := range unconf {
			if p.ID == op.TxID {
				out = append(out, w.unconfAncF(fuel-1, p)...)

				break
			}
		}
	}

	return out
}

// contested is Lean's World.contested.
func (w world) contested(t Tx) bool {
	if w.confirmed(t.ID) {
		return false
	}

	live := w.liveUnconf()
	for _, a := range w.unconfAncF(uint64(t.ID)+1, t) {
		for _, l := range live {
			if l.Conflicts(a) {
				return true
			}
		}
	}

	return false
}

// txs is Lean's World.txs.
func (w world) txs() []Tx {
	out := append([]Tx(nil), w.chain...)

	return append(out, w.unconf()...)
}

// specView is Lean's World.specUtxos (contest false) and
// World.specSpendable (contest true).
func (w world) specView(owned []Script, contest bool) []OutPoint {
	var ops []OutPoint
	for _, t := range w.txs() {
		if !w.live(t) || (contest && w.contested(t)) {
			continue
		}

		for _, op := range t.OwnedOutPoints(owned) {
			if !w.spent(op) {
				ops = append(ops, op)
			}
		}
	}

	return ops
}

// valueOf is Lean's World.valueOf.
func (w world) valueOf(op OutPoint) uint64 {
	t, ok := w.find(op.TxID)
	if !ok || op.Index >= uint64(len(t.Outs)) {
		return 0
	}

	return t.Outs[op.Index].Value
}

// specBalance is Lean's World.specBalance.
func (w world) specBalance(owned []Script) uint64 {
	var total uint64
	for _, op := range w.specView(owned, true) {
		total += w.valueOf(op)
	}

	return total
}

// fresh is Lean's World.fresh.
func (w world) fresh(id TxID) bool {
	_, ok := w.find(id)

	return !ok
}

// refsOk is Lean's World.refsOk.
func (w world) refsOk(t Tx) bool {
	for _, op := range t.Ins {
		if op.TxID >= t.ID {
			return false
		}

		p, ok := w.find(op.TxID)
		if !ok || op.Index >= uint64(len(p.Outs)) {
			return false
		}
	}

	return true
}

// acceptsMempool is Lean's World.acceptsMempool.
func (w world) acceptsMempool(t Tx) bool {
	return len(t.Ins) > 0 && w.fresh(t.ID) && w.refsOk(t) && w.live(t)
}

// acceptsBlockTx is Lean's World.acceptsBlockTx.
func (w world) acceptsBlockTx(c Tx) bool {
	if w.confirmed(c.ID) || !w.refsOk(c) {
		return false
	}

	for _, x := range w.seen {
		if x.ID == c.ID && !txEqual(x, c) {
			return false
		}
	}

	for _, op := range c.Ins {
		if !w.confirmed(op.TxID) {
			return false
		}

		for _, t := range w.chain {
			if t.Spends(op) {
				return false
			}
		}
	}

	return true
}

// evict is Lean's World.evictF: remove pool transactions matching bad and,
// transitively, their pool descendants.
func evict(fuel int, pool []Tx, bad func(Tx) bool) []Tx {
	var keep, gone []Tx
	for _, t := range pool {
		if bad(t) {
			gone = append(gone, t)
		} else {
			keep = append(keep, t)
		}
	}

	if fuel == 0 {
		return keep
	}

	if len(gone) == 0 {
		return pool
	}

	return evict(fuel-1, keep, func(t Tx) bool {
		for _, op := range t.Ins {
			for _, g := range gone {
				if g.ID == op.TxID {
					return true
				}
			}
		}

		return false
	})
}

// poolAccept is Lean's World.poolAccept.
func (w world) poolAccept(t Tx) []Tx {
	kept := evict(len(w.pool), w.pool, func(p Tx) bool {
		return p.Conflicts(t)
	})

	return append(append([]Tx(nil), kept...), t)
}

// poolConfirm is Lean's World.poolConfirm.
func (w world) poolConfirm(c Tx) []Tx {
	return evict(len(w.pool), w.pool, func(p Tx) bool {
		return p.ID == c.ID || p.Conflicts(c)
	})
}

// poolDrop is Lean's World.poolDrop.
func (w world) poolDrop(id TxID) []Tx {
	return evict(len(w.pool), w.pool, func(p Tx) bool {
		return p.ID == id
	})
}

// available is Lean's World.available.
//
//nolint:cyclop // A literal transcription of the Lean disjunction.
func (w world) available(op OutPoint) bool {
	onChain := false
	for _, c := range w.chain {
		if c.ID == op.TxID && op.Index < uint64(len(c.Outs)) {
			onChain = true
		}
	}

	if onChain {
		spent := false
		for _, c := range w.chain {
			if c.Spends(op) {
				spent = true
			}
		}

		if !spent {
			return true
		}
	}

	for _, p := range w.pool {
		if p.ID == op.TxID && op.Index < uint64(len(p.Outs)) {
			return true
		}
	}

	return false
}

// missingInputs is Lean's World.missingInputs: the testmempoolaccept
// verdict.
func (w world) missingInputs(t Tx) bool {
	for _, op := range t.Ins {
		if !w.available(op) {
			return true
		}
	}

	return false
}

// knows is Lean's Sys.knows: the backend has t in its pool or on chain.
func (w world) knows(t Tx) bool {
	for _, p := range w.pool {
		if p.ID == t.ID {
			return true
		}
	}

	return w.confirmed(t.ID)
}

// txEqual is Lean's derived equality on Tx.
func txEqual(a, b Tx) bool {
	if a.ID != b.ID || len(a.Ins) != len(b.Ins) ||
		len(a.Outs) != len(b.Outs) {

		return false
	}

	for i := range a.Ins {
		if a.Ins[i] != b.Ins[i] {
			return false
		}
	}

	for i := range a.Outs {
		if a.Outs[i] != b.Outs[i] {
			return false
		}
	}

	return true
}
