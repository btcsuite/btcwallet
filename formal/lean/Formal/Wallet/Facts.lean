import Formal.Wallet.Run
/-!
# 6. Basic facts: list helpers, conflicts, and the id-fuelled walks

From here on the files prove properties of every trace rather than check
particular ones. This file has no Go counterpart; it makes the definitions
of `Spec` and `Store` usable in proofs. `WorldInv` and `StoreInv` (next)
state the invariants on top of it.

The ancestry walks (`World.liveF`, `Store.badAncF`, `Store.unminedAncF`) take
the id plus one as fuel. Under the topological numbering (every input refers
to a smaller id) any fuel above the id gives the same answer, so each walk
satisfies its one-step unfolding equation. Later proofs only use the
unfolding equations, never the fuel, which is why a change of fuel in a
definition would touch only this file.
-/
namespace Formal.Wallet

/-! ## List helpers and transaction predicates

Congruence lemmas for `all`, `any` and `flatMap` that only need the two
functions to agree on members of the list, and the propositional forms of
`spends`, `conflicts` and `ownedOutPoints`. -/

theorem all_congr' {α} {l : List α} {f g : α → Bool}
    (h : ∀ x ∈ l, f x = g x) : l.all f = l.all g := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    simp only [List.all_cons]
    rw [h a (by simp), ih (fun x hx => h x (by simp [hx]))]

theorem any_congr' {α} {l : List α} {f g : α → Bool}
    (h : ∀ x ∈ l, f x = g x) : l.any f = l.any g := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    simp only [List.any_cons]
    rw [h a (by simp), ih (fun x hx => h x (by simp [hx]))]

theorem flatMap_congr' {α β} {l : List α} {f g : α → List β}
    (h : ∀ x ∈ l, f x = g x) : l.flatMap f = l.flatMap g := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    simp only [List.flatMap_cons]
    rw [h a (by simp), ih (fun x hx => h x (by simp [hx]))]

theorem Tx.spends_iff (t : Tx) (op : OutPoint) : t.spends op = true ↔ op ∈ t.ins := by
  simp [Tx.spends]

theorem Tx.conflicts_iff (a b : Tx) :
    a.conflicts b = true ↔ a.id ≠ b.id ∧ ∃ op ∈ a.ins, op ∈ b.ins := by
  simp [Tx.conflicts, Tx.spends, List.any_eq_true]

theorem Tx.conflicts_comm (a b : Tx) : a.conflicts b = b.conflicts a := by
  apply Bool.eq_iff_iff.mpr
  rw [Tx.conflicts_iff, Tx.conflicts_iff]
  constructor
  · rintro ⟨h, op, h1, h2⟩; exact ⟨Ne.symm h, op, h2, h1⟩
  · rintro ⟨h, op, h1, h2⟩; exact ⟨Ne.symm h, op, h2, h1⟩

theorem Tx.mem_ownedOutPoints (owned : List Script) (t : Tx) (op : OutPoint) :
    op ∈ t.ownedOutPoints owned ↔
      op.txid = t.id ∧ ∃ o, t.outs[op.idx]? = some o ∧ owned.contains o.script = true := by
  simp only [Tx.ownedOutPoints, List.mem_filterMap, List.mem_range]
  constructor
  · rintro ⟨i, hi, h⟩
    split at h
    · rename_i o ho
      split at h
      · cases h; exact ⟨rfl, o, ho, by assumption⟩
      · cases h
    · cases h
  · rintro ⟨h1, o, ho, hs⟩
    refine ⟨op.idx, ?_, ?_⟩
    · exact (List.getElem?_eq_some_iff.mp ho).1
    · rw [ho]; simp only [hs, ite_true]; cases op; simp_all

/-! ## The world

`Ordered` is the topological numbering. Under it, `live_unfold` states
liveness as one step of its own definition, with `live` in place of the
fuelled walk on the parents. -/

namespace World

/-- Topological numbering of the world's transactions. -/
def Ordered (w : World) : Prop := ∀ x ∈ w.all, ∀ op ∈ x.ins, op.txid < x.id

theorem find_spec {w : World} {id : TxId} {p : Tx} (h : w.find id = some p) :
    p ∈ w.all ∧ p.id = id := by
  refine ⟨List.mem_of_find?_eq_some h, ?_⟩
  have := List.find?_some h
  simpa using this

theorem find_none {w : World} {id : TxId} (h : w.find id = none) :
    ∀ x ∈ w.all, x.id ≠ id := by
  intro x hx heq
  have := (List.find?_eq_none.mp h) x hx
  simp [heq] at this

theorem find_of_mem {w : World} {x : Tx}
    (huniq : ∀ a ∈ w.all, ∀ b ∈ w.all, a.id = b.id → a = b)
    (hx : x ∈ w.all) : w.find x.id = some x := by
  cases h : w.find x.id with
  | none => exact absurd rfl (find_none h x hx)
  | some p =>
    have ⟨hp, hid⟩ := find_spec h
    rw [huniq p hp x hx hid]

theorem liveF_stable (w : World) (hord : w.Ordered) :
    ∀ n m (t : Tx), (∀ op ∈ t.ins, op.txid < t.id) → t.id < n → t.id < m →
      liveF n w t = liveF m w t := by
  intro n
  induction n with
  | zero => intro m t _ h; omega
  | succ n ih =>
    intro m t ht hn hm
    cases m with
    | zero => omega
    | succ m =>
      simp only [liveF]
      congr 2
      apply all_congr'
      intro op hop
      cases hp : w.find op.txid with
      | none => rfl
      | some p =>
        have ⟨hpm, hpid⟩ := find_spec hp
        have := ht op hop
        simp only
        rw [ih m p (hord p hpm) (by omega) (by omega)]

/-- The one-step unfolding of `live`. -/
theorem live_unfold (w : World) (hord : w.Ordered) (t : Tx)
    (ht : ∀ op ∈ t.ins, op.txid < t.id) :
    w.live t = (w.confirmed t.id || (!w.chainConflict t && t.ins.all fun op =>
      match w.find op.txid with
      | none => false
      | some p => op.idx < p.outs.length && w.live p)) := by
  show liveF (t.id + 1) w t = _
  rw [liveF]
  congr 2
  apply all_congr'
  intro op hop
  cases hp : w.find op.txid with
  | none => rfl
  | some p =>
    have ⟨hpm, hpid⟩ := find_spec hp
    have := ht op hop
    simp only
    rw [liveF_stable w hord t.id (p.id + 1) p (hord p hpm) (by omega) (by omega)]
    rfl

end World

/-! ## The store

The same for the store's walks. `bad` is the canonical-fuel badness of a
row, so eligibility reads as "live status, and confirmed or not bad"
(`eligible_eq`), and `bad_unfold` is one step of the
`eligible_transactions` recursion. `unminedAnc` is the canonical
`conflict_affected_transactions` walk, and `mem_unminedAnc` characterises
membership in it. -/

namespace Store

/-- Topological numbering of the store's rows. -/
def Ordered (s : Store) : Prop := ∀ r ∈ s.rows, ∀ op ∈ r.tx.ins, op.txid < r.tx.id

theorem find_spec {s : Store} {id : TxId} {p : Row} (h : s.find id = some p) :
    p ∈ s.rows ∧ p.tx.id = id := by
  refine ⟨List.mem_of_find?_eq_some h, ?_⟩
  have := List.find?_some h
  simpa using this

theorem find_none {s : Store} {id : TxId} (h : s.find id = none) :
    ∀ x ∈ s.rows, x.tx.id ≠ id := by
  intro x hx heq
  have := (List.find?_eq_none.mp h) x hx
  simp [heq] at this

theorem find_of_mem {s : Store} {x : Row}
    (huniq : ∀ a ∈ s.rows, ∀ b ∈ s.rows, a.tx.id = b.tx.id → a = b)
    (hx : x ∈ s.rows) : s.find x.tx.id = some x := by
  cases h : s.find x.tx.id with
  | none => exact absurd rfl (find_none h x hx)
  | some p =>
    have ⟨hp, hid⟩ := find_spec h
    rw [huniq p hp x hx hid]

theorem badAncF_stable (s : Store) (hord : s.Ordered) :
    ∀ n m (a : Row), (∀ op ∈ a.tx.ins, op.txid < a.tx.id) → a.tx.id < n →
      a.tx.id < m → badAncF n s a = badAncF m s a := by
  intro n
  induction n with
  | zero => intro m t _ h; omega
  | succ n ih =>
    intro m a ha hn hm
    cases m with
    | zero => omega
    | succ m =>
      simp only [badAncF]
      congr 3
      apply any_congr'
      intro op hop
      cases hp : s.find op.txid with
      | none => rfl
      | some p =>
        have ⟨hpm, hpid⟩ := find_spec hp
        have := ha op hop
        simp only
        rw [ih m p (hord p hpm) (by omega) (by omega)]

/-- The canonical ancestor check of `eligible_transactions`. -/
def bad (s : Store) (a : Row) : Bool := badAncF (a.tx.id + 1) s a

/-- The one-step unfolding of `bad`. -/
theorem bad_unfold (s : Store) (hord : s.Ordered) (a : Row)
    (ha : ∀ op ∈ a.tx.ins, op.txid < a.tx.id) :
    s.bad a = (!a.status.isLive ||
      (a.block.isNone &&
        (s.confirmedConflict a.tx || a.tx.ins.any fun op =>
          match s.find op.txid with
          | none => false
          | some p => s.bad p))) := by
  show badAncF (a.tx.id + 1) s a = _
  rw [badAncF]
  congr 3
  apply any_congr'
  intro op hop
  cases hp : s.find op.txid with
  | none => rfl
  | some p =>
    have ⟨hpm, hpid⟩ := find_spec hp
    have := ha op hop
    simp only
    rw [badAncF_stable s hord a.tx.id (p.tx.id + 1) p (hord p hpm) (by omega) (by omega)]
    rfl

theorem eligible_eq (s : Store) (r : Row) :
    s.eligible r = (r.status.isLive && (r.block.isSome || !s.bad r)) := rfl

theorem unminedAncF_stable (s : Store) (hord : s.Ordered) :
    ∀ n m (a : Row), (∀ op ∈ a.tx.ins, op.txid < a.tx.id) → a.tx.id < n →
      a.tx.id < m → unminedAncF n s a = unminedAncF m s a := by
  intro n
  induction n with
  | zero => intro m t _ h; omega
  | succ n ih =>
    intro m a ha hn hm
    cases m with
    | zero => omega
    | succ m =>
      simp only [unminedAncF]
      congr 1
      apply flatMap_congr'
      intro op hop
      cases hp : s.find op.txid with
      | none => rfl
      | some p =>
        have ⟨hpm, hpid⟩ := find_spec hp
        have := ha op hop
        simp only
        rw [ih m p (hord p hpm) (by omega) (by omega)]

/-- The canonical unmined ancestor walk. -/
def unminedAnc (s : Store) (a : Row) : List Row := unminedAncF (a.tx.id + 1) s a

/-- Membership in the unmined ancestor walk. -/
theorem mem_unminedAnc (s : Store) (hord : s.Ordered) (a : Row)
    (ha : ∀ op ∈ a.tx.ins, op.txid < a.tx.id) (x : Row) :
    x ∈ s.unminedAnc a ↔ x = a ∨ ∃ op ∈ a.tx.ins, ∃ p, s.find op.txid = some p ∧
      p.block = none ∧ p.status.isLive = true ∧ x ∈ s.unminedAnc p := by
  show x ∈ unminedAncF (a.tx.id + 1) s a ↔ _
  rw [unminedAncF]
  simp only [List.mem_cons, List.mem_flatMap]
  apply or_congr Iff.rfl
  constructor
  · rintro ⟨op, hop, hx⟩
    refine ⟨op, hop, ?_⟩
    split at hx
    · rename_i p hp
      split at hx
      · rename_i hc
        have ⟨hpm, hpid⟩ := find_spec hp
        have := ha op hop
        rw [unminedAncF_stable s hord a.tx.id (p.tx.id + 1) p (hord p hpm) (by omega)
          (by omega)] at hx
        simp at hc
        exact ⟨p, hp, hc.1, hc.2, hx⟩
      · simp at hx
    · simp at hx
  · rintro ⟨op, hop, p, hp, hb, hl, hx⟩
    refine ⟨op, hop, ?_⟩
    rw [hp]
    have ⟨hpm, hpid⟩ := find_spec hp
    have := ha op hop
    simp [hb, hl]
    rw [unminedAncF_stable s hord a.tx.id (p.tx.id + 1) p (hord p hpm) (by omega)
      (by omega)]
    exact hx

end Store
end Formal.Wallet
