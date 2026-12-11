package txgraph

// This file transcribes the read side of Lean's Store (Store.lean): the
// eligibility walk, conflict marking, coins, balance and the watch set. Each
// is a transcription of one SQL view or query, so these functions are also
// the reference the SQL store is checked against.

// Find is Lean's Store.find: the first row with this txid
// (uidx_transactions_hash). The bool is false for Lean's none.
func (s State) Find(id TxID) (Row, bool) {
	for _, r := range s.Rows {
		if r.Tx.ID == id {
			return r, true
		}
	}

	return Row{}, false
}

// confirmedConflict is Lean's Store.confirmedConflict: another confirmed row
// claims one of t's inputs (has_confirmed_conflict).
func (s State) confirmedConflict(t Tx) bool {
	for _, o := range s.Rows {
		if o.Mined && o.Tx.Conflicts(t) {
			return true
		}
	}

	return false
}

// badAnc is Lean's Store.badAncF: the ancestor walk of
// eligible_transactions with fuel. An ancestor is bad when its status is not
// live, or when it is unmined and conflicts a confirmed row; the walk
// continues only through unmined ancestors.
func (s State) badAnc(fuel uint64, a Row) bool {
	if fuel == 0 {
		return false
	}

	if !a.Status.IsLive() {
		return true
	}

	if a.Mined {
		return false
	}

	if s.confirmedConflict(a.Tx) {
		return true
	}

	for _, op := range a.Tx.Ins {
		p, ok := s.Find(op.TxID)
		if ok && s.badAnc(fuel-1, p) {
			return true
		}
	}

	return false
}

// fuel is Lean's Store.fuel: one round per row, for the descendant walks.
func (s State) fuel() uint64 {
	return uint64(len(s.Rows)) + 1
}

// Eligible is Lean's Store.eligible (eligible_transactions, 000006:208): a
// live row that is confirmed or has no bad unmined ancestor.
func (s State) Eligible(r Row) bool {
	if !r.Status.IsLive() {
		return false
	}

	return r.Mined || !s.badAnc(uint64(r.Tx.ID)+1, r)
}

// eligibleRows is Lean's Store.eligibleRows.
func (s State) eligibleRows() []Row {
	var rows []Row
	for _, r := range s.Rows {
		if s.Eligible(r) {
			rows = append(rows, r)
		}
	}

	return rows
}

// unminedAnc is Lean's Store.unminedAncF: r and the unmined live-status
// ancestors walked by conflict_affected_transactions.
func (s State) unminedAnc(fuel uint64, r Row) []Row {
	out := []Row{r}
	if fuel == 0 {
		return out
	}

	for _, op := range r.Tx.Ins {
		p, ok := s.Find(op.TxID)
		if ok && !p.Mined && p.Status.IsLive() {
			out = append(out, s.unminedAnc(fuel-1, p)...)
		}
	}

	return out
}

// ConflictAffected is Lean's Store.conflictAffected
// (conflict_affected_transactions, 000006:264): an eligible unmined row whose
// branch shares an input with another eligible unmined row.
func (s State) ConflictAffected(r Row) bool {
	if r.Mined || !s.Eligible(r) {
		return false
	}

	for _, a := range s.unminedAnc(uint64(r.Tx.ID)+1, r) {
		for _, peer := range s.Rows {
			if !peer.Mined && s.Eligible(peer) &&
				peer.Tx.Conflicts(a.Tx) {

				return true
			}
		}
	}

	return false
}

// claimCounts is Lean's Store.claimCounts: a live row that is confirmed or
// eligible, whose spends count.
func (s State) claimCounts(r Row) bool {
	return r.Status.IsLive() && (r.Mined || s.Eligible(r))
}

// claimed is Lean's Store.claimed: some counting row spends op.
func (s State) claimed(op OutPoint) bool {
	for _, r := range s.Rows {
		if s.claimCounts(r) && r.Tx.Spends(op) {
			return true
		}
	}

	return false
}

// Utxos is Lean's Store.utxos (LoadUtxoCacheRows, ListUTXOs): owned outputs
// of counting rows that no counting row spends.
func (s State) Utxos() []OutPoint {
	var ops []OutPoint
	for _, r := range s.Rows {
		if !s.claimCounts(r) {
			continue
		}

		for _, op := range r.Tx.OwnedOutPoints(s.Owned) {
			if !s.claimed(op) {
				ops = append(ops, op)
			}
		}
	}

	return ops
}

// Spendable is Lean's Store.spendable: Utxos without conflict-affected
// creators (HasConflictingTx), as automatic selection and Balance see it.
func (s State) Spendable() []OutPoint {
	var ops []OutPoint
	for _, r := range s.Rows {
		if !s.claimCounts(r) || s.ConflictAffected(r) {
			continue
		}

		for _, op := range r.Tx.OwnedOutPoints(s.Owned) {
			if !s.claimed(op) {
				ops = append(ops, op)
			}
		}
	}

	return ops
}

// valueOf is Lean's Store.valueOf: the value of op, looked up in the rows.
func (s State) valueOf(op OutPoint) uint64 {
	r, ok := s.Find(op.TxID)
	if !ok || op.Index >= uint64(len(r.Tx.Outs)) {
		return 0
	}

	return r.Tx.Outs[op.Index].Value
}

// Balance is Lean's Store.balance: the Balance query with no filters.
func (s State) Balance() uint64 {
	var total uint64
	for _, op := range s.Spendable() {
		total += s.valueOf(op)
	}

	return total
}

// isCredit is Lean's Store.isCredit: a utxos row exists for op, whatever the
// status of its creator.
func (s State) isCredit(op OutPoint) bool {
	p, ok := s.Find(op.TxID)
	if !ok {
		return false
	}

	o, ok := p.Tx.outAt(op)
	if !ok {
		return false
	}

	return containsScript(s.Owned, o.Script)
}

// ownsSomething is Lean's Store.ownsSomething: r pays an owned script or
// spends a wallet credit.
func (s State) ownsSomething(r Row) bool {
	if r.Tx.PaysOwned(s.Owned) {
		return true
	}

	for _, op := range r.Tx.Ins {
		if s.isCredit(op) {
			return true
		}
	}

	return false
}

// creditArm is Lean's Store.creditArm (outputs_to_watch, 000007:82): credits
// of eligible rows not spent by a confirmed row.
func (s State) creditArm() []OutPoint {
	var ops []OutPoint
	for _, r := range s.eligibleRows() {
		for _, op := range r.Tx.OwnedOutPoints(s.Owned) {
			if !s.spentConfirmed(op) {
				ops = append(ops, op)
			}
		}
	}

	return ops
}

// spentConfirmed is the inner `s.rows.any fun c => c.block.isSome &&
// c.tx.spends op` of Lean's Store.creditArm.
func (s State) spentConfirmed(op OutPoint) bool {
	for _, c := range s.Rows {
		if c.Mined && c.Tx.Spends(op) {
			return true
		}
	}

	return false
}

// claimant selects the claimant predicate of Lean's Store.foreignArm. Lean
// passes a function; the core passes the rule, since function values are
// outside the Goose subset.
func (s State) claimant(r Row) bool {
	switch s.Rule {
	case RuleCreditsOnly:
		return false

	case RuleAllUnmined:
		return true

	case RuleOwnedOnly:
		return s.ownsSomething(r)

	case RuleOwnedBranch:
		return s.onOwnedBranch(r)

	case RuleOwnedBranchConflicts:
		return s.onOwnedBranch(r) || s.conflictsOwnedBranch(r)

	default:
		return false
	}
}

// foreignArm is Lean's Store.foreignArm under the claimant of s.Rule:
// prevouts of eligible unmined claimants that are not wallet credits.
func (s State) foreignArm() []OutPoint {
	var ops []OutPoint
	for _, r := range s.eligibleRows() {
		if r.Mined || !s.claimant(r) {
			continue
		}

		for _, op := range r.Tx.Ins {
			if !s.isCredit(op) {
				ops = append(ops, op)
			}
		}
	}

	return ops
}

// ownedUnmined is Lean's Store.ownedUnmined: the eligible unmined owned rows.
func (s State) ownedUnmined() []Row {
	var rows []Row
	for _, r := range s.eligibleRows() {
		if !r.Mined && s.ownsSomething(r) {
			rows = append(rows, r)
		}
	}

	return rows
}

// ownedBranches is Lean's Store.ownedBranches: each eligible unmined owned
// row and its unmined live-status ancestors.
func (s State) ownedBranches() []Row {
	var rows []Row
	for _, o := range s.ownedUnmined() {
		rows = append(rows, s.unminedAnc(uint64(o.Tx.ID)+1, o)...)
	}

	return rows
}

// onOwnedBranch is Lean's Store.onOwnedBranch.
func (s State) onOwnedBranch(r Row) bool {
	for _, a := range s.ownedBranches() {
		if a.Tx.ID == r.Tx.ID {
			return true
		}
	}

	return false
}

// conflictsOwnedBranch is Lean's Store.conflictsOwnedBranch.
func (s State) conflictsOwnedBranch(r Row) bool {
	for _, a := range s.ownedBranches() {
		if r.Tx.Conflicts(a.Tx) {
			return true
		}
	}

	return false
}

// WatchSet is Lean's Store.watchSet under s.Rule (LoadWatchSet,
// ListOutputsToWatch outpoint arms). Owned scripts are watched as well and
// are not listed. The list may hold duplicates, as Lean's does.
func (s State) WatchSet() []OutPoint {
	ops := s.creditArm()
	if s.Rule == RuleCreditsOnly {
		return ops
	}

	return append(ops, s.foreignArm()...)
}

// Relevant is Lean's `relevant` (chain/bitcoind_client.go filterTx): t pays
// an owned script or spends a watched outpoint. The shell's backend applies
// it; the core exports it so the DST's simulated backend delivers exactly
// what a real one would.
func Relevant(owned []Script, watch []OutPoint, t Tx) bool {
	if t.PaysOwned(owned) {
		return true
	}

	for _, op := range t.Ins {
		if containsOutPoint(watch, op) {
			return true
		}
	}

	return false
}
