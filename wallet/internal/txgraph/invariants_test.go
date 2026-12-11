package txgraph

import (
	"fmt"
	"reflect"
)

// This file holds the invariant checker the pure harness runs after every
// event. Two groups exist. The store checks hold after any event of the full
// alphabet; they are what the core promises the shell. The Lean checks are
// Lean's Inv0 and Inv (StoreInv.lean) and the no-phantom theorem
// (Safety.lean), which the model proves for traces of mempool, block and drop
// events under a delivery that covers the owned-branch watch set.

// checkStore runs the store checks on every Step call of one model event.
// strictReplay requires that replaying the effects never hits a store error;
// Lean's Errors.lean proves that for the basic alphabet only. Without it, the
// one tolerated error is Lean's blockErr: after a missed disconnect, a block
// can confirm an unmined row that a confirmed row conflicts, which Step does
// in place while the store-shaped RecordMinedE refuses it.
func checkStore(x *sim, obs []stepObs, strictReplay bool) error {
	for _, o := range obs {
		err := checkRows(o.next)
		if err != nil {
			return err
		}

		err = checkTable(o.ev.Kind, o.effs)
		if err != nil {
			return err
		}

		err = checkReplay(o, strictReplay)
		if err != nil {
			return err
		}
	}

	for _, op := range x.s.WatchSet() {
		if !containsOutPoint(x.liveWatch, op) {
			return fmt.Errorf("watch set outpoint %v was never "+
				"emitted as EffWatch", op)
		}
	}

	return nil
}

// checkReplay checks that replaying one Step call's write effects with the
// store-shaped writes reproduces its next state. Outside strict mode it
// tolerates Lean's blockErr, as checkStore describes.
func checkReplay(o stepObs, strictReplay bool) error {
	replayed, serr := replay(o.prev, o.effs)
	if serr != ErrNone {
		blockErr := serr == ErrInputConflict &&
			o.ev.Kind == EvBlockConnected
		if strictReplay || !blockErr {
			return fmt.Errorf("effect replay of event kind %d hit "+
				"store error %d", o.ev.Kind, serr)
		}

		return nil
	}

	if !reflect.DeepEqual(replayed.Rows, o.next.Rows) {
		return fmt.Errorf("effects do not reproduce the next state:"+
			"\nreplayed %+v\n    step %+v", replayed.Rows,
			o.next.Rows)
	}

	return nil
}

// checkRows checks the per-row facts every write keeps: one row per id, a
// confirmed row is Published, an unmined row has no height, and ids are
// topological (the fuel of the ancestor walks).
func checkRows(s State) error {
	for i, r := range s.Rows {
		for _, q := range s.Rows[i+1:] {
			if q.Tx.ID == r.Tx.ID {
				return fmt.Errorf("two rows for tx %d", r.Tx.ID)
			}
		}

		if r.Mined && r.Status != StatusPublished {
			return fmt.Errorf("confirmed row %d has status %s",
				r.Tx.ID, statusName(r.Status))
		}

		if !r.Mined && r.Height != 0 {
			return fmt.Errorf("unmined row %d has height %d",
				r.Tx.ID, r.Height)
		}

		for _, op := range r.Tx.Ins {
			if op.TxID >= r.Tx.ID {
				return fmt.Errorf("row %d spends larger id %d",
					r.Tx.ID, op.TxID)
			}
		}
	}

	return nil
}

// checkTable checks that the effects follow the event's row in Transitions:
// every kind is in the row, in the row's order, and a kind may repeat (one
// EffRecordTx per block transaction).
func checkTable(k EventKind, effs []Effect) error {
	for _, tr := range Transitions() {
		if tr.Event != k {
			continue
		}

		j := 0
		for _, e := range effs {
			for j < len(tr.Effects) && tr.Effects[j] != e.Kind {
				j++
			}

			if j == len(tr.Effects) {
				return fmt.Errorf("event %d emitted effect %d "+
					"outside its table row", k, e.Kind)
			}
		}

		return nil
	}

	return fmt.Errorf("event %d has no table row", k)
}

// replay is the reference shell: it applies write effects to a state using
// the store-shaped writes, the way the SQL store executes them. The result
// must equal Step's next state; that is the conformance contract every real
// store is held to.
func replay(s State, effs []Effect) (State, StoreErr) {
	cur := s
	for _, e := range effs {
		var err StoreErr
		switch e.Kind {
		case EffRecordTx:
			if e.Mined {
				cur, err = cur.RecordMinedE(e.Tx, e.Height)
			} else {
				cur, err = cur.RecordUnminedE(e.Tx)
			}

		case EffInvalidate:
			cur = cur.Invalidate(e.ID)

		case EffRemove:
			cur, err = cur.RemoveE(e.ID)

		case EffDisconnect:
			cur = cur.Disconnect(e.Height)

		// Watches, publishes and rejections write nothing.
		case EffWatch, EffPublish, EffReject:
		}

		if err != ErrNone {
			return s, err
		}
	}

	return cur, ErrNone
}

// checkLean checks Lean's Inv0 and Inv fields and the no-phantom theorem on
// the system. It applies to basic traces under a rule that covers owned
// branches (allUnmined, ownedBranch, ownedBranchConflicts).
//
// kept in Lean's order so each can be read against StoreInv.lean.
//
//nolint:cyclop,gocognit,gocyclo // One check per field of Inv0 and Inv,
func checkLean(x *sim) error {
	w, s := x.w, x.s
	all := w.all()

	inWorld := func(t Tx) bool {
		for _, u := range all {
			if txEqual(u, t) {
				return true
			}
		}

		return false
	}
	onChain := func(t Tx) bool {
		for _, c := range w.chain {
			if txEqual(c, t) {
				return true
			}
		}

		return false
	}
	minedRow := func(id TxID) bool {
		r, ok := s.Find(id)

		return ok && r.Mined
	}
	isWalletCredit := func(op OutPoint) bool {
		for _, r := range s.Rows {
			if containsOutPoint(r.Tx.OwnedOutPoints(s.Owned), op) {
				return true
			}
		}

		return false
	}

	for _, r := range s.Rows {
		// Inv0.rows: the rows are world transactions.
		if !inWorld(r.Tx) {
			return fmt.Errorf("Inv0.rows: row %d is not a world tx",
				r.Tx.ID)
		}

		// Inv0.conf: confirmed rows are on the chain.
		if r.Mined && !onChain(r.Tx) {
			return fmt.Errorf("Inv0.conf: row %d is not on chain",
				r.Tx.ID)
		}

		// Inv0.dead: a terminal row is dead in the spec.
		if !r.Status.IsLive() && w.live(r.Tx) {
			return fmt.Errorf("Inv0.dead: %s row %d is live",
				statusName(r.Status), r.Tx.ID)
		}

		// Inv.main: no eligible unmined row on an owned branch has a
		// confirmed competitor.
		if !r.Mined && s.Eligible(r) && s.onOwnedBranch(r) &&
			w.chainConflict(r.Tx) {

			return fmt.Errorf("Inv.main: owned-branch row %d has a "+
				"confirmed competitor", r.Tx.ID)
		}
	}

	// Inv0.recorded: every live seen payment to the wallet is a row.
	for _, t := range w.seen {
		if t.PaysOwned(s.Owned) && w.live(t) {
			if _, ok := s.Find(t.ID); !ok {
				return fmt.Errorf("Inv0.recorded: payment %d has "+
					"no row", t.ID)
			}
		}
	}

	for _, d := range w.chain {
		// Inv0.ccPay: a confirmed payment is a confirmed row.
		if d.PaysOwned(s.Owned) && !minedRow(d.ID) {
			return fmt.Errorf("Inv0.ccPay: payment %d is not a "+
				"confirmed row", d.ID)
		}

		// Inv0.ccSpend: a confirmed spend of a wallet coin is a
		// confirmed row.
		for _, op := range d.Ins {
			if isWalletCredit(op) && !minedRow(d.ID) {
				return fmt.Errorf("Inv0.ccSpend: spend %d is not "+
					"a confirmed row", d.ID)
			}
		}
	}

	// Inv0.mpSpend: a live unconfirmed spend of a wallet coin is a row.
	for _, u := range w.seen {
		if !w.live(u) {
			continue
		}

		for _, op := range u.Ins {
			if !isWalletCredit(op) {
				continue
			}

			if _, ok := s.Find(u.ID); !ok {
				return fmt.Errorf("Inv0.mpSpend: spend %d has no "+
					"row", u.ID)
			}
		}
	}

	// Safety.runD_safe: under Closed, every listed coin is a spec coin.
	if closed(w, s) {
		spec := w.specView(s.Owned, false)
		for _, op := range s.Utxos() {
			if !containsOutPoint(spec, op) {
				return fmt.Errorf("phantom coin %v", op)
			}
		}
	}

	return nil
}

// closed is Lean's Closed (Safety.lean): every unconfirmed parent of an
// eligible unmined row is itself a row.
func closed(w world, s State) bool {
	for _, r := range s.Rows {
		if r.Mined || !s.Eligible(r) {
			continue
		}

		for _, op := range r.Tx.Ins {
			if w.confirmed(op.TxID) {
				continue
			}

			if _, ok := s.Find(op.TxID); !ok {
				return false
			}
		}
	}

	return true
}
