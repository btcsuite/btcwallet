package txgraph

import (
	"errors"
	"fmt"
	"reflect"
)

// This file is the pure simulator: Lean's Sys (Run.lean) with the world on
// the test side and the store driven only through Step. It turns one event
// of the Lean model's alphabet into the world update plus the core events a
// shell would feed Step, and records what the Lean vectors record after each
// step, so a run can be compared with the wallet-oracle or a vector trace.

// The event kinds of the vector JSON, one per constructor of Lean's Event.
const (
	kindMempool          = "mempool"
	kindBlock            = "block"
	kindDisconnect       = "disconnect"
	kindMissedDisconnect = "missedDisconnect"
	kindDrop             = "drop"
	kindRebroadcast      = "rebroadcast"
	kindApplyVerdict     = "applyVerdict"
	kindAuthor           = "author"
	kindSendOk           = "sendOk"
	kindSendFail         = "sendFail"
	kindRemove           = "remove"
)

// ownedScript is the model's only owned script, as in the Lean vectors.
const ownedScript Script = 1

// jOutPoint is the vector JSON form of an OutPoint.
type jOutPoint struct {
	TxID  uint64 `json:"txid"`
	Index uint64 `json:"idx"`
}

// jTxOut is the vector JSON form of a TxOut.
type jTxOut struct {
	Script uint64 `json:"script"`
	Value  uint64 `json:"value"`
}

// jTx is the vector JSON form of a Tx.
type jTx struct {
	ID   uint64      `json:"id"`
	Ins  []jOutPoint `json:"ins"`
	Outs []jTxOut    `json:"outs"`
}

// modelEvent is one event of Lean's Event, in the vector JSON form.
type modelEvent struct {
	Kind    string `json:"kind"`
	Tx      *jTx   `json:"tx,omitempty"`
	Txs     []jTx  `json:"txs"`
	ID      *int64 `json:"id,omitempty"`
	Why     string `json:"why,omitempty"`
	Missing *bool  `json:"missing,omitempty"`
}

// jRow is the vector JSON form of a row.
type jRow struct {
	ID     uint64  `json:"id"`
	Status string  `json:"status"`
	Block  *uint64 `json:"block"`
}

// stepRecord is one entry of a vector trace's steps.
type stepRecord struct {
	Event         int         `json:"event"`
	Watch         []jOutPoint `json:"watch"`
	Delivered     []uint64    `json:"delivered"`
	Rows          []jRow      `json:"rows"`
	Utxos         []jOutPoint `json:"utxos"`
	Spendable     []jOutPoint `json:"spendable"`
	Balance       uint64      `json:"balance"`
	SpecUtxos     []jOutPoint `json:"specUtxos"`
	SpecSpendable []jOutPoint `json:"specSpendable"`
	SpecBalance   uint64      `json:"specBalance"`
}

// toTx converts a vector transaction.
func (j jTx) toTx() Tx {
	t := Tx{ID: TxID(j.ID)}
	for _, op := range j.Ins {
		t.Ins = append(t.Ins, OutPoint{TxID: TxID(op.TxID), Index: op.Index})
	}

	for _, o := range j.Outs {
		t.Outs = append(t.Outs, TxOut{Script: Script(o.Script), Value: o.Value})
	}

	return t
}

// fromTx converts a transaction to its vector form.
func fromTx(t Tx) jTx {
	j := jTx{ID: uint64(t.ID), Ins: []jOutPoint{}, Outs: []jTxOut{}}
	for _, op := range t.Ins {
		j.Ins = append(j.Ins, jOutPoint{uint64(op.TxID), op.Index})
	}

	for _, o := range t.Outs {
		j.Outs = append(j.Outs, jTxOut{uint64(o.Script), o.Value})
	}

	return j
}

// jOps converts outpoints to their vector form, never nil.
func jOps(ops []OutPoint) []jOutPoint {
	out := []jOutPoint{}
	for _, op := range ops {
		out = append(out, jOutPoint{uint64(op.TxID), op.Index})
	}

	return out
}

// eraseDups is Lean's List.eraseDups: the first occurrence of each.
func eraseDups(ops []OutPoint) []OutPoint {
	var out []OutPoint
	for _, op := range ops {
		if !containsOutPoint(out, op) {
			out = append(out, op)
		}
	}

	return out
}

// statusName is the vector name of a status.
func statusName(st Status) string {
	switch st {
	case StatusPending:
		return "pending"
	case StatusPublished:
		return "published"
	case StatusReplaced:
		return "replaced"
	case StatusFailed:
		return "failed"
	default:
		return fmt.Sprintf("status(%d)", st)
	}
}

// ruleName is the vector name of a watch rule.
func ruleName(r WatchRule) string {
	return [...]string{
		"creditsOnly", "allUnmined", "ownedOnly", "ownedBranch",
		"ownedBranchConflicts",
	}[r]
}

// ruleByName parses a vector rule name.
func ruleByName(name string) (WatchRule, error) {
	for r := RuleCreditsOnly; r <= RuleOwnedBranchConflicts; r++ {
		if ruleName(r) == name {
			return r, nil
		}
	}

	return 0, fmt.Errorf("unknown rule %q", name)
}

// sim is Lean's Sys: the world plus the core state, together with the
// backend's live watch set, which only grows through EffWatch.
type sim struct {
	w world
	s State

	// liveWatch is the union of every EffWatch the core emitted.
	liveWatch []OutPoint

	// coreEvents counts the Step calls, for throughput reports.
	coreEvents int
}

// newSim returns the empty system under a rule.
func newSim(rule WatchRule) *sim {
	return &sim{s: State{Owned: []Script{ownedScript}, Rule: rule}}
}

// stepObs is what one model event did to the core, for the invariant
// checks: every Step call with its input state, event, output state and
// effects.
type stepObs struct {
	prev State
	ev   Event
	next State
	effs []Effect
}

// feed runs Step and keeps the live watch set current.
func (x *sim) feed(ev Event, obs *[]stepObs) {
	prev := x.s
	next, effs := Step(prev, ev)
	x.coreEvents++

	for _, e := range effs {
		if e.Kind != EffWatch {
			continue
		}

		for _, op := range e.OutPoints {
			if !containsOutPoint(x.liveWatch, op) {
				x.liveWatch = append(x.liveWatch, op)
			}
		}
	}

	x.s = next
	*obs = append(*obs, stepObs{prev: prev, ev: ev, next: next, effs: effs})
}

// delivers is Lean's ruleDelivery: the backend delivers t when it is
// relevant to the store's watch set under the rule.
func (x *sim) delivers(t Tx) bool {
	return Relevant(x.s.Owned, x.s.WatchSet(), t)
}

// apply is Lean's Sys.stepD under ruleDelivery for one model event. It
// returns the ids it delivered and the Step calls it made.
//
//nolint:cyclop // One case per Lean event, as in Sys.stepMB.
func (x *sim) apply(me modelEvent) ([]uint64, []stepObs, error) {
	var (
		delivered []uint64
		obs       []stepObs
	)

	switch me.Kind {
	case kindMempool, kindSendOk:
		t := me.Tx.toTx()
		if !x.w.acceptsMempool(t) {
			return nil, nil, nil
		}

		deliver := x.delivers(t)
		x.w.seen = append(x.w.seen, t)
		x.w.pool = x.w.poolAccept(t)

		if me.Kind == kindSendOk {
			x.feed(Event{Kind: EvSendResult, Tx: t, Send: SendAccepted},
				&obs)
		}

		if deliver {
			delivered = append(delivered, uint64(t.ID))
			x.feed(Event{Kind: EvMempoolTx, Tx: t}, &obs)
		}

	case kindBlock:
		// The backend filters each transaction against the store the
		// previous one produced, so the delivered list is built against
		// a scratch copy of the core state.
		h := uint64(len(x.w.blocks))
		before := len(x.w.chain)
		scratch := x.s

		var txs []Tx
		for _, jt := range me.Txs {
			c := jt.toTx()
			if !x.w.acceptsBlockTx(c) {
				continue
			}

			if Relevant(scratch.Owned, scratch.WatchSet(), c) {
				delivered = append(delivered, uint64(c.ID))
				txs = append(txs, c)
				scratch = scratch.RecordMined(c, h)
			}

			x.w.chain = append(x.w.chain, c)
			x.w.pool = x.w.poolConfirm(c)
		}

		x.w.blocks = append(x.w.blocks, len(x.w.chain)-before)
		x.feed(Event{Kind: EvBlockConnected, Height: h, Txs: txs}, &obs)

		if !reflect.DeepEqual(scratch.Rows, x.s.Rows) {
			return nil, nil, errors.New("block step differs from " +
				"its per-transaction fold")
		}

	case kindDisconnect, kindMissedDisconnect:
		if len(x.w.blocks) == 0 {
			return nil, nil, nil
		}

		x.disconnectWorld()

		if me.Kind == kindDisconnect {
			h := uint64(len(x.w.blocks))
			x.feed(Event{Kind: EvBlockDisconnected, Height: h}, &obs)
		}

	case kindDrop:
		x.w.pool = x.w.poolDrop(TxID(*me.ID))

	case kindRebroadcast:
		id := TxID(*me.ID)

		v := VerdictAccept
		if r, ok := x.s.Find(id); ok && x.w.missingInputs(r.Tx) {
			v = VerdictMissingInputs
		}

		x.feed(Event{Kind: EvRebroadcastVerdict, ID: id, Verdict: v},
			&obs)

	case kindApplyVerdict:
		v := VerdictAccept
		if *me.Missing {
			v = VerdictMissingInputs
		}

		x.feed(Event{
			Kind: EvRebroadcastVerdict, ID: TxID(*me.ID), Verdict: v,
		}, &obs)

	case kindAuthor:
		t := me.Tx.toTx()
		x.feed(Event{Kind: EvAuthorTx, Tx: t, Known: x.w.knows(t)},
			&obs)

	case kindSendFail:
		send := SendRetained
		if me.Why == "invalid" {
			send = SendInvalid
		}

		x.feed(Event{Kind: EvSendResult, Tx: me.Tx.toTx(), Send: send},
			&obs)

	case kindRemove:
		x.feed(Event{Kind: EvRemoveTx, ID: TxID(*me.ID)}, &obs)

	default:
		return nil, nil, fmt.Errorf("unknown event kind %q", me.Kind)
	}

	return delivered, obs, nil
}

// disconnectWorld is the world half of Lean's Sys.disconnectStep.
func (x *sim) disconnectWorld() {
	w := x.w
	k := w.blocks[len(w.blocks)-1]
	keep := len(w.chain) - k
	gone := w.chain[keep:]

	next := world{
		chain:  append([]Tx(nil), w.chain[:keep]...),
		seen:   append([]Tx(nil), w.seen...),
		pool:   append([]Tx(nil), w.pool...),
		blocks: append([]int(nil), w.blocks[:len(w.blocks)-1]...),
	}

	for _, t := range gone {
		seen := false
		for _, s := range w.seen {
			if s.ID == t.ID {
				seen = true
			}
		}

		if !seen {
			next.seen = append(next.seen, t)
		}
	}

	for _, t := range gone {
		if len(t.Ins) > 0 {
			next.pool = append(next.pool, t)
		}
	}

	x.w = next
}

// record is the vector step entry after event i.
func (x *sim) record(i int, watch []OutPoint, delivered []uint64) stepRecord {
	rows := []jRow{}
	for _, r := range x.s.Rows {
		row := jRow{ID: uint64(r.Tx.ID), Status: statusName(r.Status)}
		if r.Mined {
			h := r.Height
			row.Block = &h
		}

		rows = append(rows, row)
	}

	if delivered == nil {
		delivered = []uint64{}
	}

	owned := x.s.Owned

	return stepRecord{
		Event:         i,
		Watch:         jOps(eraseDups(watch)),
		Delivered:     delivered,
		Rows:          rows,
		Utxos:         jOps(x.s.Utxos()),
		Spendable:     jOps(x.s.Spendable()),
		Balance:       x.s.Balance(),
		SpecUtxos:     jOps(x.w.specView(owned, false)),
		SpecSpendable: jOps(x.w.specView(owned, true)),
		SpecBalance:   x.w.specBalance(owned),
	}
}

// runTrace runs model events from the empty system and returns the vector
// steps, calling check after every model event with the Step calls it made.
func runTrace(rule WatchRule, evs []modelEvent,
	check func(x *sim, i int, obs []stepObs) error) ([]stepRecord, error) {

	x := newSim(rule)

	steps := make([]stepRecord, 0, len(evs))
	for i, me := range evs {
		watch := x.s.WatchSet()

		delivered, obs, err := x.apply(me)
		if err != nil {
			return nil, fmt.Errorf("event %d (%s): %w", i, me.Kind, err)
		}

		if check != nil {
			err := check(x, i, obs)
			if err != nil {
				return steps, fmt.Errorf("event %d (%s): %w", i,
					me.Kind, err)
			}
		}

		steps = append(steps, x.record(i, watch, delivered))
	}

	return steps, nil
}

// diffSteps reports the first step where two vector traces differ.
func diffSteps(got, want []stepRecord) error {
	if len(got) != len(want) {
		return fmt.Errorf("step count: got %d, want %d", len(got),
			len(want))
	}

	for i := range got {
		if reflect.DeepEqual(got[i], want[i]) {
			continue
		}

		return fmt.Errorf("step %d differs:\n got: %+v\nwant: %+v", i,
			got[i], want[i])
	}

	return nil
}
