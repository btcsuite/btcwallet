import Formal.Wallet.Weakens
/-!
# 11. The block step as row maps

`Weakens` gave the transfer lemmas; this file puts `handleTxConflicts`
(`wallet/internal/db/txstore_common.go:1247`) into the form they need, as a
single map over rows. `BlockInv` (next) uses it to prove the block step.

A confirmed transaction `c` either is not delivered (then, under a delivery
that covers the owned-branch arm, it competes with no eligible row on an
owned branch and spends no wallet coin), or it is recorded by `recordMined`:
its row is confirmed in place or appended (`s1`), and `handleTxConflicts`
then demotes its direct competitors and their descendants. Both writes are
weakenings, so watch sufficiency transfers back to the old store, and the
competitors of `c` are exactly the rows that lose their live status.
-/
namespace Formal.Wallet
open World Store

namespace Store

/-! ## Row maps that keep transactions and blocks -/

theorem isCredit_mapRows (s : Store) (f : Row → Row) (hf : ∀ r, (f r).tx = r.tx)
    (owned : List Script) (op : OutPoint) :
    (s.mapRows f).isCredit owned op = s.isCredit owned op := by
  unfold isCredit
  rw [find_mapRows s f hf]
  cases s.find op.txid <;> simp [hf]

theorem ownsSomething_mapRows (s : Store) (f : Row → Row) (hf : ∀ r, (f r).tx = r.tx)
    (owned : List Script) (a : Row) :
    (s.mapRows f).ownsSomething owned a = s.ownsSomething owned a := by
  unfold ownsSomething
  congr 1
  apply any_congr'
  intro op _
  exact isCredit_mapRows s f hf owned op

theorem mem_mapRows (s : Store) (f : Row → Row) (r : Row) :
    r ∈ (s.mapRows f).rows ↔ ∃ a ∈ s.rows, f a = r := by
  simp [mapRows]

/-- A map that keeps tx and block and only demotes statuses is a weakening. -/
theorem weakens_mapRows (owned : List Script) (s : Store) (f : Row → Row)
    (hf : ∀ r, (f r).tx = r.tx) (hb : ∀ r, (f r).block = r.block)
    (hs : ∀ r, r.status.isLive = false → (f r).status.isLive = false) :
    Weakens owned (fun _ => False) s (s.mapRows f) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro id a ha
    refine ⟨f a, by rw [find_mapRows s f hf, ha]; rfl, hf a, hs a, ?_, ?_⟩
    · rw [hb a]; exact fun h => h
    · intro h1 h2; rw [hb a, h2] at h1; cases h1
  · intro id a' ha'
    rw [find_mapRows s f hf] at ha'
    cases h : s.find id with
    | none => rw [h] at ha'; cases ha'
    | some a => exact Or.inl ⟨a, rfl⟩
  · intro _ _ h; exact h.elim
  · intro _ _ h; exact h.elim
  · intro id a a' ha ha' ho
    rw [find_mapRows s f hf, ha] at ha'
    cases ha'
    rw [ownsSomething_mapRows s f hf] at ho
    unfold ownsSomething at ho ⊢
    rw [hf a] at ho
    exact ho

/-! ## `handleTxConflicts` as one map

`roots` are the unmined live-status competitors of `c`, `desc` their
unmined descendants. `handleConflicts_eq` shows the two `setStatus` passes
of the definition equal one `mapRows` of `conflictMap`, which demotes
`roots` to Replaced and the rest of the walk to Failed. -/

/-- The status demotion used by `setStatus` with a non-live status. -/
def demote (ids : List Nat) (st : Status) (r : Row) : Row :=
  if ids.contains r.tx.id then { r with status := st } else r

theorem demote_tx (ids : List Nat) (st : Status) (r : Row) : (demote ids st r).tx = r.tx := by
  unfold demote; split <;> rfl

theorem demote_block (ids : List Nat) (st : Status) (r : Row) :
    (demote ids st r).block = r.block := by
  unfold demote; split <;> rfl

theorem demote_status (ids : List Nat) (st : Status) (hst : st.isLive = false) (r : Row) :
    (demote ids st r).status.isLive = false ∨ (demote ids st r).status = r.status := by
  unfold demote; split
  · left; exact hst
  · right; rfl

theorem demote_changed (ids : List Nat) (st : Status) (r : Row)
    (h : (demote ids st r).status ≠ r.status) : r.tx.id ∈ ids := by
  unfold demote at h; split at h
  · rename_i hc; simpa using hc
  · exact absurd rfl h

/-- The direct competitors of `c` that `handleTxConflicts` replaces. -/
def roots (s : Store) (c : Tx) : List Nat :=
  (s.rows.filter fun r => r.block.isNone && r.status.isLive && r.tx.conflicts c).map (·.tx.id)

/-- Their descendants, which it fails. -/
def desc (s : Store) (c : Tx) : List Nat :=
  (descendantsF s.fuel s (s.roots c)).filter fun id => !(s.roots c).contains id

/-- The row map `handleTxConflicts` applies. -/
def conflictMap (s : Store) (c : Tx) (r : Row) : Row :=
  demote (s.desc c) .failed (demote (s.roots c) .replaced r)

theorem demote_nil (st : Status) (r : Row) : demote [] st r = r := by
  simp [demote]

theorem descendantsF_nil (s : Store) : ∀ n, descendantsF n s [] = [] := by
  intro n
  cases n with
  | zero => rfl
  | succ n => simp [descendantsF]

theorem handleConflicts_eq (s : Store) (c : Tx) :
    s.handleConflicts c = s.mapRows (s.conflictMap c) := by
  change (if (s.roots c).isEmpty then s
    else (s.setStatus (s.roots c) .replaced).setStatus (s.desc c) .failed) = _
  split
  · rename_i h
    have hnil := List.isEmpty_iff.mp h
    have hd : s.desc c = [] := by simp [desc, hnil, descendantsF_nil]
    have : ∀ r, s.conflictMap c r = r := by
      intro r; simp [conflictMap, hnil, hd, demote_nil]
    cases s with
    | mk rows =>
      simp only [mapRows]
      congr 1
      conv => lhs; rw [← List.map_id rows]
      apply List.map_congr_left
      intro r _
      exact (this r).symm
  · rw [setStatus_eq, setStatus_eq]
    simp only [mapRows, List.map_map]
    rfl

/-! ## What the map changes

Only tx-preserving, block-preserving demotions (`conflictMap_tx`,
`_block`, `_status`); a changed row is a root or a descendant
(`conflictMap_changed`); every root loses its live status
(`conflictMap_root`). `descendantsF_closed` is the induction principle for
the descendant walk. -/

theorem conflictMap_tx (s : Store) (c : Tx) (r : Row) : (s.conflictMap c r).tx = r.tx := by
  unfold conflictMap; rw [demote_tx, demote_tx]

theorem conflictMap_block (s : Store) (c : Tx) (r : Row) :
    (s.conflictMap c r).block = r.block := by
  unfold conflictMap; rw [demote_block, demote_block]

theorem conflictMap_status (s : Store) (c : Tx) (r : Row) :
    (s.conflictMap c r).status = r.status ∨ (s.conflictMap c r).status.isLive = false := by
  unfold conflictMap
  rcases demote_status (s.desc c) .failed rfl (demote (s.roots c) .replaced r) with h | h
  · exact Or.inr h
  · rw [h]
    rcases demote_status (s.roots c) .replaced rfl r with h2 | h2
    · exact Or.inr h2
    · exact Or.inl h2

theorem conflictMap_changed (s : Store) (c : Tx) (r : Row)
    (h : (s.conflictMap c r).status ≠ r.status) :
    r.tx.id ∈ s.roots c ∨ r.tx.id ∈ descendantsF s.fuel s (s.roots c) := by
  unfold conflictMap at h
  by_cases h1 : (demote (s.roots c) .replaced r).status = r.status
  · rw [← h1] at h
    have := demote_changed _ _ _ h
    rw [demote_tx] at this
    right
    simp only [desc, List.mem_filter] at this
    exact this.1
  · left; exact demote_changed _ _ _ h1

theorem mem_roots (s : Store) (c : Tx) (id : Nat) :
    id ∈ s.roots c ↔ ∃ r ∈ s.rows, r.block = none ∧ r.status.isLive = true ∧
      r.tx.conflicts c = true ∧ r.tx.id = id := by
  simp [roots, List.mem_filter, Option.isNone_iff_eq_none, and_assoc]

/-- A live-status unmined competitor of `c` loses its live status. -/
theorem conflictMap_root (s : Store) (c : Tx) (r : Row) (hr : r ∈ s.rows)
    (hb : r.block = none) (hl : r.status.isLive = true) (hc : r.tx.conflicts c = true) :
    (s.conflictMap c r).status.isLive = false := by
  have hroot : (s.roots c).contains r.tx.id = true := by
    simp only [List.contains_iff_mem]
    exact (mem_roots s c r.tx.id).mpr ⟨r, hr, hb, hl, hc, rfl⟩
  unfold conflictMap
  rcases demote_status (s.desc c) .failed rfl (demote (s.roots c) .replaced r) with h | h
  · exact h
  · rw [h]; unfold demote; simp only [List.contains_iff_mem] at hroot; simp [hroot, Status.isLive]

/-- Every id the descendant walk reaches satisfies a property that holds on
the start ids and passes from a parent to an unmined live-status child. -/
theorem descendantsF_closed (s : Store) (Q : Nat → Prop)
    (hstep : ∀ r ∈ s.rows, r.block = none → r.status.isLive = true →
      (∃ op ∈ r.tx.ins, Q op.txid) → Q r.tx.id) :
    ∀ n ids, (∀ id ∈ ids, Q id) → ∀ id ∈ descendantsF n s ids, Q id := by
  intro n
  induction n with
  | zero => intro ids h id hid; exact h id hid
  | succ n ih =>
    intro ids h id hid
    simp only [descendantsF] at hid
    split at hid
    · exact h id hid
    · apply ih _ _ id hid
      intro j hj
      rcases List.mem_append.mp hj with hj | hj
      · exact h j hj
      · obtain ⟨r, hrf, hrid⟩ := List.mem_map.mp hj
        have ⟨hr, hcond⟩ := List.mem_filter.mp hrf
        simp only [Bool.and_eq_true, Bool.not_eq_true', Option.isNone_iff_eq_none,
          List.any_eq_true, List.contains_iff_mem] at hcond
        obtain ⟨⟨⟨hb, hl⟩, _⟩, op, hop, hin⟩ := hcond
        rw [← hrid]
        exact hstep r hr hb hl ⟨op, hop, h _ hin⟩

end Store
end Formal.Wallet
