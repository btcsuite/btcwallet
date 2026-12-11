package txgraph

// Step is the wallet's transaction state machine: Lean's Sys.stepMB
// (Run.lean) restricted to the store, with the world's part replaced by what
// the event carries. It returns the next state and the effects the shell must
// perform, in order. Write effects of one Step belong in one database
// transaction; EffWatch and EffPublish follow the commit.
//
// The correspondence with Lean's events is:
//
//   - mempool t, sendOk t (delivered): EvMempoolTx, Store.recordUnmined.
//   - block txs (delivered): EvBlockConnected, Store.recordMined per tx.
//   - disconnect: EvBlockDisconnected, Store.disconnect.
//   - rebroadcast id, applyVerdict id missing: EvRebroadcastVerdict,
//     Store.rebroadcast.
//   - author t: EvAuthorTx, Store.swallow of Store.recordUnminedE unless the
//     backend knows t (Sys.knows).
//   - sendFail t why: EvSendResult, Store.remove for SendFail.invalid.
//   - remove id: EvRemoveTx, Store.remove.
//
// Lean's drop and missedDisconnect change only the world, so they have no
// event here. An unknown event kind leaves the state unchanged and emits
// nothing.
func Step(s State, ev Event) (State, []Effect) {
	var (
		next State
		effs []Effect
	)

	switch ev.Kind {
	case EvMempoolTx:
		next, effs = stepMempool(s, ev.Tx)

	case EvBlockConnected:
		next, effs = stepBlock(s, ev.Height, ev.Txs)

	case EvBlockDisconnected:
		next = s.Disconnect(ev.Height)
		effs = []Effect{{Kind: EffDisconnect, Height: ev.Height}}

	case EvRebroadcastVerdict:
		next, effs = stepRebroadcast(s, ev.ID, ev.Verdict)

	case EvAuthorTx:
		next, effs = stepAuthor(s, ev.Tx, ev.Known)

	case EvSendResult:
		next, effs = stepSendResult(s, ev.Tx, ev.Send)

	case EvRemoveTx:
		next, effs = stepRemove(s, ev.ID)

	default:
		return s, nil
	}

	return next, appendWatch(effs, s, next)
}

// stepMempool records one delivered unconfirmed transaction. The store write
// is emitted only when the core inserts a row: a refused or duplicate notice
// is the swallowed error of processMempoolTx (isStaleMempoolTxErr).
func stepMempool(s State, t Tx) (State, []Effect) {
	next := s.RecordUnmined(t)
	if len(next.Rows) == len(s.Rows) {
		return s, nil
	}

	return next, []Effect{{Kind: EffRecordTx, Tx: t}}
}

// stepBlock records each delivered transaction of a block at height h, in
// block order, each against the state the previous one produced, which is
// what one committed batch does in the syncer.
func stepBlock(s State, h uint64, txs []Tx) (State, []Effect) {
	effs := make([]Effect, 0, len(txs))

	cur := s
	for _, t := range txs {
		r, ok := cur.Find(t.ID)
		if ok && r.Mined {
			continue
		}

		after := cur.RecordMined(t, h)
		if !ok && len(after.Rows) == len(cur.Rows) {
			// A confirmed conflict refused the insert.
			continue
		}

		effs = append(effs, Effect{
			Kind: EffRecordTx, Tx: t, Mined: true, Height: h,
		})
		cur = after
	}

	return cur, effs
}

// stepRebroadcast applies the backend's verdict on retrying row id. A
// missing-inputs verdict invalidates the branch when ShouldInvalidate holds
// (#1631); an accept verdict on a Published unmined row relays it again. No
// other verdict changes history.
func stepRebroadcast(s State, id TxID, v Verdict) (State, []Effect) {
	r, ok := s.Find(id)
	if !ok {
		return s, nil
	}

	if s.ShouldInvalidate(v == VerdictMissingInputs, r) {
		return s.Invalidate(id), []Effect{{Kind: EffInvalidate, ID: id}}
	}

	if v == VerdictAccept && !r.Mined && r.Status == StatusPublished {
		return s, []Effect{{Kind: EffPublish, Tx: r.Tx}}
	}

	return s, nil
}

// stepAuthor records the wallet's own transaction before it is sent. A
// transaction the backend already knows is neither recorded nor sent; a
// refused record answers the caller and sends nothing.
func stepAuthor(s State, t Tx, known bool) (State, []Effect) {
	if known {
		return s, nil
	}

	r, existed := s.Find(t.ID)

	next, err := s.RecordUnminedE(t)
	if err != ErrNone {
		return s, []Effect{{Kind: EffReject, ID: t.ID, Err: err}}
	}

	if !existed {
		return next, []Effect{
			{Kind: EffRecordTx, Tx: t},
			{Kind: EffPublish, Tx: t},
		}
	}

	// A live unmined duplicate is a retry of the same send. Lean's
	// recordUnminedE accepts an echo of a confirmed or terminal row
	// unchanged, and there is nothing to send for it.
	if !r.Mined && r.Status.IsLive() {
		return next, []Effect{{Kind: EffPublish, Tx: t}}
	}

	return next, nil
}

// stepSendResult applies the backend's answer to a send. Only a malformed or
// script rejection removes the branch; an accepted send is recorded through
// the backend's own mempool notification.
func stepSendResult(s State, t Tx, o SendOutcome) (State, []Effect) {
	if o != SendInvalid {
		return s, nil
	}

	return stepRemove(s, t.ID)
}

// stepRemove deletes an unmined live row and its unmined descendants. A
// refused delete changes nothing and writes nothing.
func stepRemove(s State, id TxID) (State, []Effect) {
	next, err := s.RemoveE(id)
	if err != ErrNone {
		return s, nil
	}

	return next, []Effect{{Kind: EffRemove, ID: id}}
}

// appendWatch adds an EffWatch for the outpoints next's watch set holds and
// prev's does not, so the backend's live watch set keeps covering the
// store's (Run.lean's ordering assumption). Outpoints that left the watch set
// are not unwatched: a larger live watch set only delivers more.
func appendWatch(effs []Effect, prev, next State) []Effect {
	before := prev.WatchSet()

	var added []OutPoint
	for _, op := range next.WatchSet() {
		if !containsOutPoint(before, op) && !containsOutPoint(added, op) {
			added = append(added, op)
		}
	}

	if len(added) == 0 {
		return effs
	}

	// The watch goes in before any publish, so the backend already
	// watches the new outpoints when its notice of the sent transaction
	// arrives.
	out := make([]Effect, 0, len(effs)+1)
	for _, e := range effs {
		if e.Kind != EffPublish {
			out = append(out, e)
		}
	}

	out = append(out, Effect{Kind: EffWatch, OutPoints: added})
	for _, e := range effs {
		if e.Kind == EffPublish {
			out = append(out, e)
		}
	}

	return out
}
