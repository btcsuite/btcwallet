package txgraph

import (
	"math/rand"

	"pgregory.net/rapid"
)

// drawer is the source of choices for the event generator, so the same
// generator runs under rapid (shrinking) and under a seeded math/rand loop
// (volume).
type drawer interface {
	// intn returns a choice in [0, n).
	intn(n int, label string) int
}

// rapidDrawer draws from a rapid.T.
type rapidDrawer struct {
	t *rapid.T
}

// intn draws a labelled choice.
func (d rapidDrawer) intn(n int, label string) int {
	return rapid.IntRange(0, n-1).Draw(d.t, label)
}

// randDrawer draws from a seeded math/rand source.
type randDrawer struct {
	r *rand.Rand
}

// intn draws a choice.
func (d randDrawer) intn(n int, _ string) int {
	return d.r.Intn(n)
}

// alphabet selects which model events the generator emits.
type alphabet int

const (
	// alphaBasic is mempool, block and drop: the events Lean's runD_inv
	// covers.
	alphaBasic alphabet = iota

	// alphaFull is every event of Lean's Event.
	alphaFull
)

// gen builds a valid model trace event by event, applying each event to its
// own simulator so the next choice sees the state the oracle will reach.
// Every event it returns is inside the oracle's alphabet (WalletOracle.lean,
// eventWhy).
type gen struct {
	d      drawer
	x      *sim
	alpha  alphabet
	nextID TxID

	// authored are the wallet's own transactions, for sendOk, sendFail
	// and re-authoring.
	authored []Tx
}

// newGen returns a generator under a rule.
func newGen(d drawer, rule WatchRule, a alphabet) *gen {
	return &gen{d: d, x: newSim(rule), alpha: a, nextID: 1}
}

// trace generates n events and applies each to the generator's simulator.
func (g *gen) trace(n int) ([]modelEvent, error) {
	evs := make([]modelEvent, 0, n)
	for len(evs) < n {
		me, ok := g.event()
		if !ok {
			continue
		}

		_, _, err := g.x.apply(me)
		if err != nil {
			return nil, err
		}

		evs = append(evs, me)
	}

	return evs, nil
}

// outs draws one or two outputs, owned or foreign.
func (g *gen) outs() []TxOut {
	n := 1 + g.d.intn(2, "nouts")

	outs := make([]TxOut, n)
	for i := range outs {
		outs[i] = TxOut{
			Script: Script(1 + g.d.intn(2, "script")),
			Value:  uint64(1 + g.d.intn(5, "value")),
		}
	}

	return outs
}

// outPoints lists every existing output of a world transaction, once,
// filtered by keep.
func (g *gen) outPoints(keep func(t Tx, op OutPoint) bool) []OutPoint {
	all := g.x.w.all()

	var ops []OutPoint

	seen := make([]TxID, 0, len(all))
	for _, t := range all {
		if containsID(seen, t.ID) {
			continue
		}

		seen = append(seen, t.ID)

		for i := range t.Outs {
			op := OutPoint{TxID: t.ID, Index: uint64(i)}
			if keep(t, op) {
				ops = append(ops, op)
			}
		}
	}

	return ops
}

// pick draws one or two distinct outpoints from ops.
func (g *gen) pick(ops []OutPoint) []OutPoint {
	if len(ops) == 0 {
		return nil
	}

	first := ops[g.d.intn(len(ops), "in")]

	ins := []OutPoint{first}
	if len(ops) > 1 && g.d.intn(3, "two-ins") == 0 {
		second := ops[g.d.intn(len(ops), "in2")]
		if second != first {
			ins = append(ins, second)
		}
	}

	return ins
}

// freshTx builds a transaction with a fresh id spending ins.
func (g *gen) freshTx(ins []OutPoint) Tx {
	t := Tx{ID: g.nextID, Ins: ins, Outs: g.outs()}
	g.nextID++

	return t
}

// spendable lists outputs of live transactions that no chain transaction
// spends: inputs a mempool transaction may use, conflicts with the pool
// included.
func (g *gen) liveOutputs() []OutPoint {
	w := g.x.w

	return g.outPoints(func(t Tx, op OutPoint) bool {
		if !w.live(t) {
			return false
		}

		for _, c := range w.chain {
			if c.Spends(op) {
				return false
			}
		}

		return true
	})
}

// event draws one candidate event; ok is false when the draw is outside the
// alphabet in the current state and must be discarded.
//
//nolint:cyclop // One case per Lean event keeps the alphabet reviewable.
func (g *gen) event() (modelEvent, bool) {
	kinds := []string{kindMempool, kindMempool, kindBlock, kindBlock, "drop"}
	if g.alpha == alphaFull {
		kinds = append(kinds, kindDisconnect, kindRebroadcast,
			kindRebroadcast, kindAuthor, kindAuthor, kindSendOk, kindSendFail,
			kindRemove, kindApplyVerdict, kindApplyVerdict,
			kindMissedDisconnect, kindMissedDisconnect)
	}

	switch kind := kinds[g.d.intn(len(kinds), "kind")]; kind {
	case kindMempool:
		t := g.freshTx(g.pick(g.liveOutputs()))
		if !g.x.w.acceptsMempool(t) {
			return modelEvent{}, false
		}

		jt := fromTx(t)

		return modelEvent{Kind: kind, Tx: &jt}, true

	case kindBlock:
		return g.block()

	case kindDrop:
		if len(g.x.w.pool) == 0 {
			return modelEvent{}, false
		}

		p := g.x.w.pool[g.d.intn(len(g.x.w.pool), kindDrop)]

		return idEvent(kind, p.ID), true

	case kindDisconnect, kindMissedDisconnect:
		if len(g.x.w.blocks) == 0 {
			return modelEvent{}, false
		}

		return modelEvent{Kind: kind}, true

	case kindRebroadcast, kindRemove, kindApplyVerdict:
		id, ok := g.knownID()
		if !ok {
			return modelEvent{}, false
		}

		me := idEvent(kind, id)
		if kind == kindApplyVerdict {
			missing := g.d.intn(2, "missing") == 1
			me.Missing = &missing
		}

		return me, true

	case kindAuthor:
		var t Tx
		switch {
		case len(g.authored) > 0 && g.d.intn(4, "re-author") == 0:
			t = g.authored[g.d.intn(len(g.authored), "authored")]

		// A transaction the backend already has, which the wallet
		// must neither record nor send (Sys.knows).
		case len(g.x.w.pool) > 0 && g.d.intn(4, "author-known") == 0:
			t = g.x.w.pool[g.d.intn(len(g.x.w.pool), "known")]

		default:
			all := g.outPoints(func(Tx, OutPoint) bool { return true })

			t = g.freshTx(g.pick(all))
			if len(t.Ins) == 0 {
				return modelEvent{}, false
			}

			g.authored = append(g.authored, t)
		}

		jt := fromTx(t)

		return modelEvent{Kind: kind, Tx: &jt}, true

	case kindSendOk, kindSendFail:
		if len(g.authored) == 0 {
			return modelEvent{}, false
		}

		t := g.authored[g.d.intn(len(g.authored), "sent")]
		if kind == kindSendOk && !g.x.w.acceptsMempool(t) {
			return modelEvent{}, false
		}

		jt := fromTx(t)

		me := modelEvent{Kind: kind, Tx: &jt}
		if kind == kindSendFail {
			me.Why = "retained"
			if g.d.intn(2, "why") == 0 {
				me.Why = "invalid"
			}
		}

		return me, true
	}

	return modelEvent{}, false
}

// idEvent builds an event that names a row.
func idEvent(kind string, id TxID) modelEvent {
	v := int64(id)

	return modelEvent{Kind: kind, ID: &v}
}

// knownID draws an id the world or the store knows.
func (g *gen) knownID() (TxID, bool) {
	var ids []TxID
	for _, t := range g.x.w.all() {
		if !containsID(ids, t.ID) {
			ids = append(ids, t.ID)
		}
	}

	for _, r := range g.x.s.Rows {
		if !containsID(ids, r.Tx.ID) {
			ids = append(ids, r.Tx.ID)
		}
	}

	if len(ids) == 0 {
		return 0, false
	}

	return ids[g.d.intn(len(ids), "id")], true
}

// block draws a block of up to three transactions, each valid on the chain
// the previous ones built: a funding transaction with no inputs, a pool
// transaction whose inputs are confirmed, or a fresh spend of confirmed
// unspent outputs.
//
//nolint:cyclop // Each draw mirrors one clause of acceptsBlockTx.
func (g *gen) block() (modelEvent, bool) {
	w := g.x.w.clone()
	n := g.d.intn(4, "block-size")

	txs := make([]jTx, 0, n)
	for range n {
		var c Tx
		switch g.d.intn(3, "block-tx") {
		case 0:
			c = g.freshTx(nil)

		case 1:
			if len(w.pool) == 0 {
				continue
			}

			c = w.pool[g.d.intn(len(w.pool), "pool-tx")]

		default:
			confirmed := g.outPoints(func(t Tx, op OutPoint) bool {
				if !w.confirmed(t.ID) {
					return false
				}

				for _, s := range w.chain {
					if s.Spends(op) {
						return false
					}
				}

				return true
			})

			c = g.freshTx(g.pick(confirmed))
			if len(c.Ins) == 0 {
				continue
			}
		}

		if !w.acceptsBlockTx(c) {
			continue
		}

		w.chain = append(w.chain, c)
		w.pool = w.poolConfirm(c)
		txs = append(txs, fromTx(c))
	}

	return modelEvent{Kind: kindBlock, Txs: txs}, true
}
