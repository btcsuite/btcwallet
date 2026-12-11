package txgraph

// Spends is Lean's Tx.spends (Basic.lean): t has an input spending op.
func (t Tx) Spends(op OutPoint) bool {
	for _, in := range t.Ins {
		if in == op {
			return true
		}
	}

	return false
}

// Conflicts is Lean's Tx.conflicts (Basic.lean): two distinct transactions
// that spend a common outpoint. The id check keeps a transaction from
// conflicting itself.
func (t Tx) Conflicts(b Tx) bool {
	if t.ID == b.ID {
		return false
	}

	for _, in := range t.Ins {
		if b.Spends(in) {
			return true
		}
	}

	return false
}

// containsScript is Lean's `owned.contains`.
func containsScript(owned []Script, s Script) bool {
	for _, o := range owned {
		if o == s {
			return true
		}
	}

	return false
}

// containsID is Lean's `ids.contains` on a list of txids.
func containsID(ids []TxID, id TxID) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}

	return false
}

// containsOutPoint is Lean's `W.contains` on a list of outpoints.
func containsOutPoint(ops []OutPoint, op OutPoint) bool {
	for _, x := range ops {
		if x == op {
			return true
		}
	}

	return false
}

// OwnedOutPoints is Lean's Tx.ownedOutPoints (Basic.lean): the outpoints of
// t whose script is owned, in output order.
func (t Tx) OwnedOutPoints(owned []Script) []OutPoint {
	var ops []OutPoint
	for i, o := range t.Outs {
		if containsScript(owned, o.Script) {
			ops = append(ops, OutPoint{TxID: t.ID, Index: uint64(i)})
		}
	}

	return ops
}

// PaysOwned is Lean's Tx.paysOwned (Basic.lean): t pays an owned script.
func (t Tx) PaysOwned(owned []Script) bool {
	for _, o := range t.Outs {
		if containsScript(owned, o.Script) {
			return true
		}
	}

	return false
}

// outAt is Lean's Tx.outAt (Basic.lean): the output at op when t is its
// funding transaction. The bool is false for Lean's none.
func (t Tx) outAt(op OutPoint) (TxOut, bool) {
	if t.ID != op.TxID || op.Index >= uint64(len(t.Outs)) {
		return TxOut{}, false
	}

	return t.Outs[op.Index], true
}
