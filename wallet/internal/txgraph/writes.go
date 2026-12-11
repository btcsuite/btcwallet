package txgraph

// This file transcribes the write side of Lean's Store (Store.lean, the
// "Writes" sections), which in turn transcribes the store methods in
// wallet/internal/db/txstore_common.go. Every write returns a fresh State and
// never mutates its receiver.

// withRows returns s with its rows replaced, keeping the parameters.
func (s State) withRows(rows []Row) State {
	return State{Rows: rows, Owned: s.Owned, Rule: s.Rule}
}

// appendRow returns s with r appended, in a fresh backing array.
func (s State) appendRow(r Row) State {
	rows := make([]Row, 0, len(s.Rows)+1)
	rows = append(rows, s.Rows...)
	rows = append(rows, r)

	return s.withRows(rows)
}

// descendants is Lean's Store.descendantsF: the rows that descend from ids
// through unmined live-status rows (CollectDescendantTxIDs over
// ListUnminedTxRecords), with fuel. The result starts with ids.
func (s State) descendants(fuel uint64, ids []TxID) []TxID {
	if fuel == 0 {
		return ids
	}

	var next []TxID
	for _, r := range s.Rows {
		if r.Mined || !r.Status.IsLive() || containsID(ids, r.Tx.ID) {
			continue
		}

		if spendsAny(r.Tx, ids) {
			next = append(next, r.Tx.ID)
		}
	}

	if len(next) == 0 {
		return ids
	}

	return s.descendants(fuel-1, concatIDs(ids, next))
}

// unminedDesc is Lean's Store.unminedDescF: as descendants, but through
// unmined rows of any status (ListTransactionsWithoutBlock, as
// DeleteUnminedTxWithOps walks it).
func (s State) unminedDesc(fuel uint64, ids []TxID) []TxID {
	if fuel == 0 {
		return ids
	}

	var next []TxID
	for _, r := range s.Rows {
		if r.Mined || containsID(ids, r.Tx.ID) {
			continue
		}

		if spendsAny(r.Tx, ids) {
			next = append(next, r.Tx.ID)
		}
	}

	if len(next) == 0 {
		return ids
	}

	return s.unminedDesc(fuel-1, concatIDs(ids, next))
}

// spendsAny is Lean's `r.tx.ins.any fun op => ids.contains op.txid`.
func spendsAny(t Tx, ids []TxID) bool {
	for _, op := range t.Ins {
		if containsID(ids, op.TxID) {
			return true
		}
	}

	return false
}

// concatIDs is Lean's `ids ++ next` in a fresh backing array.
func concatIDs(a, b []TxID) []TxID {
	out := make([]TxID, 0, len(a)+len(b))
	out = append(out, a...)

	return append(out, b...)
}

// setStatus is Lean's Store.setStatus: the rows whose id is in ids take
// status st.
func (s State) setStatus(ids []TxID, st Status) State {
	rows := make([]Row, len(s.Rows))
	for i, r := range s.Rows {
		if containsID(ids, r.Tx.ID) {
			r.Status = st
		}

		rows[i] = r
	}

	return s.withRows(rows)
}

// handleConflicts is Lean's Store.handleConflicts (handleTxConflicts,
// txstore_common.go:1247): for t confirmed in a block, the direct unmined
// live-status claimants of t's inputs become Replaced and their unmined
// descendants Failed.
func (s State) handleConflicts(t Tx) State {
	var roots []TxID
	for _, r := range s.Rows {
		if !r.Mined && r.Status.IsLive() && r.Tx.Conflicts(t) {
			roots = append(roots, r.Tx.ID)
		}
	}

	if len(roots) == 0 {
		return s
	}

	var desc []TxID
	for _, id := range s.descendants(s.fuel(), roots) {
		if !containsID(roots, id) {
			desc = append(desc, id)
		}
	}

	return s.setStatus(roots, StatusReplaced).setStatus(desc, StatusFailed)
}

// invalidParent is Lean's Store.invalidParent (has_invalid_parent): a
// recorded parent of t is not eligible.
func (s State) invalidParent(t Tx) bool {
	for _, op := range t.Ins {
		p, ok := s.Find(op.TxID)
		if ok && !s.Eligible(p) {
			return true
		}
	}

	return false
}

// RecordUnmined is Lean's Store.recordUnmined (ApplyTxBatch of one
// unconfirmed observation, with the store's errors swallowed as the mempool
// path does): a known txid is left as is; a new one is inserted Published
// unless a recorded parent is ineligible or a confirmed row conflicts it.
func (s State) RecordUnmined(t Tx) State {
	if _, ok := s.Find(t.ID); ok {
		return s
	}

	if s.invalidParent(t) || s.confirmedConflict(t) {
		return s
	}

	return s.appendRow(Row{Tx: t, Status: StatusPublished})
}

// confirmInPlace is Lean's Store.confirmInPlace: the row of t becomes
// Published and confirmed at height h, whatever its status
// (checkReuseCreateTx).
func (s State) confirmInPlace(t Tx, h uint64) State {
	rows := make([]Row, len(s.Rows))
	for i, r := range s.Rows {
		if r.Tx.ID == t.ID {
			r.Status = StatusPublished
			r.Mined = true
			r.Height = h
		}

		rows[i] = r
	}

	return s.withRows(rows)
}

// RecordMined is Lean's Store.recordMined (ApplyTxBatch of one confirmed
// observation at height h): an unmined row is confirmed in place, Replaced
// and Failed rows included; a new row is inserted unless a confirmed row
// conflicts it. Either way handleConflicts runs afterwards.
func (s State) RecordMined(t Tx, h uint64) State {
	r, ok := s.Find(t.ID)
	if ok {
		if r.Mined {
			return s
		}

		return s.confirmInPlace(t, h).handleConflicts(t)
	}

	if s.confirmedConflict(t) {
		return s
	}

	row := Row{Tx: t, Status: StatusPublished, Mined: true, Height: h}

	return s.appendRow(row).handleConflicts(t)
}

// Invalidate is Lean's Store.invalidate (InvalidateUnminedTx): an unmined
// live row and its unmined live descendants become Failed.
func (s State) Invalidate(id TxID) State {
	r, ok := s.Find(id)
	if !ok || r.Mined || !r.Status.IsLive() {
		return s
	}

	return s.setStatus(s.descendants(s.fuel(), []TxID{id}), StatusFailed)
}

// parentsConfirmed is Lean's Store.parentsConfirmed, the #1631 guard: no
// input's recorded parent is unconfirmed.
func (s State) parentsConfirmed(t Tx) bool {
	for _, op := range t.Ins {
		p, ok := s.Find(op.TxID)
		if ok && !p.Mined {
			return false
		}
	}

	return true
}

// ShouldInvalidate is Lean's Store.shouldInvalidate, the #1631 decision
// kernel (invalidateDeadUnminedTx): a Published unmined row the backend
// refuses for missing inputs, whose recorded parents are all confirmed, is
// invalidated. A wallet-built chain is judged by its parent instead.
func (s State) ShouldInvalidate(missing bool, r Row) bool {
	return !r.Mined && r.Status == StatusPublished && missing &&
		s.parentsConfirmed(r.Tx)
}

// Rebroadcast is Lean's Store.rebroadcast: one rebroadcast verdict on row id.
func (s State) Rebroadcast(missing bool, id TxID) State {
	r, ok := s.Find(id)
	if ok && s.ShouldInvalidate(missing, r) {
		return s.Invalidate(id)
	}

	return s
}

// Disconnect is Lean's Store.disconnect
// (trg_disconnect_transactions_before_block_delete): every row confirmed at
// h or above becomes unmined with its status kept, so a Replaced row is not
// revived.
func (s State) Disconnect(h uint64) State {
	rows := make([]Row, len(s.Rows))
	for i, r := range s.Rows {
		if r.Mined && h <= r.Height {
			r.Mined = false
			r.Height = 0
		}

		rows[i] = r
	}

	return s.withRows(rows)
}

// validate is Lean's Store.validate (validateCreateTxInputs,
// txstore_common.go:1297): the parent check applies only without a block,
// the confirmed-conflict check always.
func (s State) validate(t Tx, mined bool) StoreErr {
	if !mined && s.invalidParent(t) {
		return ErrInvalidParent
	}

	if s.confirmedConflict(t) {
		return ErrInputConflict
	}

	return ErrNone
}

// RecordUnminedE is Lean's Store.recordUnminedE: CreateTx of an unconfirmed
// observation, with its error. An echo of a confirmed or terminal row
// succeeds unchanged; an echo of a live unmined row revalidates.
func (s State) RecordUnminedE(t Tx) (State, StoreErr) {
	r, ok := s.Find(t.ID)
	if ok {
		if r.Mined || !r.Status.IsLive() {
			return s, ErrNone
		}

		return s, s.validate(t, false)
	}

	err := s.validate(t, false)
	if err != ErrNone {
		return s, err
	}

	return s.appendRow(Row{Tx: t, Status: StatusPublished}), ErrNone
}

// RecordMinedE is Lean's Store.recordMinedE: CreateTx of a confirmed
// observation at height h, with its error (handleExistingCreateTx,
// txstore_common.go:1368). Heights stand for block identities.
func (s State) RecordMinedE(t Tx, h uint64) (State, StoreErr) {
	r, ok := s.Find(t.ID)
	if ok {
		return s.recordExistingMinedE(r, t, h)
	}

	err := s.validate(t, true)
	if err != ErrNone {
		return s, err
	}

	row := Row{Tx: t, Status: StatusPublished, Mined: true, Height: h}

	return s.appendRow(row).handleConflicts(t), ErrNone
}

// recordExistingMinedE is the `some r` arm of Lean's Store.recordMinedE: a
// row confirmed in the same block replays validation and the conflict pass,
// one confirmed in another block is ErrAlreadyExists, and an unmined row is
// confirmed in place first.
func (s State) recordExistingMinedE(r Row, t Tx, h uint64) (State,
	StoreErr) {

	if r.Mined && r.Height != h {
		return s, ErrAlreadyExists
	}

	confirmed := s
	if !r.Mined {
		confirmed = s.confirmInPlace(t, h)
	}

	err := confirmed.validate(t, true)
	if err != ErrNone {
		return s, err
	}

	return confirmed.handleConflicts(t), ErrNone
}

// RemoveE is Lean's Store.removeE (DeleteUnminedTxWithOps,
// txstore_deleteunminedtx_common.go:36): the root must be an unmined live
// row; it and every unmined descendant are deleted.
func (s State) RemoveE(id TxID) (State, StoreErr) {
	r, ok := s.Find(id)
	if !ok {
		return s, ErrNotFound
	}

	if r.Mined {
		return s, ErrRequiresUnmined
	}

	if !r.Status.IsLive() {
		return s, ErrNotFound
	}

	gone := s.unminedDesc(s.fuel(), []TxID{id})

	var rows []Row
	for _, x := range s.Rows {
		if !containsID(gone, x.Tx.ID) {
			rows = append(rows, x)
		}
	}

	return s.withRows(rows), ErrNone
}

// Remove is Lean's Store.remove: the delete as an event, where a refused
// delete leaves the state unchanged (Lean's Store.swallow).
func (s State) Remove(id TxID) State {
	next, err := s.RemoveE(id)
	if err != ErrNone {
		return s
	}

	return next
}
