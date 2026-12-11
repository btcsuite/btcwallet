import Formal.Wallet.WorldInv
/-!
# 8. The store invariant

`WorldInv` made the world well formed; this file states what the store
keeps true about its relation to the world in every reachable state, and
the store-side facts the step proofs share. `MempoolStep`, `Weakens`,
`BlockStep` and `BlockInv` (next) prove each step preserves it, and
`Safety` derives the no-phantom theorem from it.

`Inv0 owned w s` is the part of the invariant that does not mention the
watch rule. Its mempool step is proved under a delivery that covers only
the credits (master's watch set, `mempoolStepD_inv` takes a
`CreditDelivery`); the block step is proved for the full `Inv`, under
`BranchDelivery`. Its fields:

* the rows are world transactions with unique ids, and confirmed rows are on
  the chain and Published;
* a Replaced or Failed row is dead in the spec (`dead`), so the store never
  forgets a live claim;
* every live seen payment to the wallet is a row (`recorded`);
* every confirmed payment, and every confirmed spend of a wallet coin, is a
  confirmed row (`ccPay`, `ccSpend`: confirmed completeness);
* every live unconfirmed spend of a wallet coin is a row (`mpSpend`).
* each id has one row (`rowIds`), so the views list each coin once.

`Inv` adds watch sufficiency (`main`): no eligible unmined row on an owned
branch has a confirmed competitor. It needs a delivery that covers the
owned-branch watch set (`BranchDelivery`); master's delivery does not, and
the #1620 scenario is the counterexample.
-/
namespace Formal.Wallet
open World

namespace Store

/-! ## Membership in the store's views

Propositional forms of the Boolean views of `Store`. -/

theorem confirmedConflict_iff (s : Store) (t : Tx) :
    s.confirmedConflict t = true ↔ ∃ o ∈ s.rows, o.block.isSome = true ∧ o.tx.conflicts t = true := by
  simp [confirmedConflict, List.any_eq_true]

theorem mem_eligibleRows (s : Store) (r : Row) :
    r ∈ s.eligibleRows ↔ r ∈ s.rows ∧ s.eligible r = true := by
  simp [eligibleRows, List.mem_filter]

theorem mem_ownedUnmined (s : Store) (owned : List Script) (r : Row) :
    r ∈ s.ownedUnmined owned ↔ r ∈ s.rows ∧ s.eligible r = true ∧ r.block = none ∧
      s.ownsSomething owned r = true := by
  simp [ownedUnmined, mem_eligibleRows, List.mem_filter, and_assoc]

theorem onOwnedBranch_iff (s : Store) (owned : List Script) (r : Row) :
    s.onOwnedBranch owned r = true ↔ ∃ o ∈ s.ownedUnmined owned,
      ∃ x ∈ s.unminedAncF (o.tx.id + 1) o, x.tx.id = r.tx.id := by
  simp [onOwnedBranch, ownedBranches, List.any_eq_true]

theorem mem_foreignArm (s : Store) (owned : List Script) (claimant : Row → Bool)
    (op : OutPoint) : op ∈ s.foreignArm owned claimant ↔
      ∃ r ∈ s.rows, s.eligible r = true ∧ r.block = none ∧ claimant r = true ∧
        op ∈ r.tx.ins ∧ s.isCredit owned op = false := by
  simp [foreignArm, List.mem_flatMap, mem_eligibleRows, List.mem_filter, and_assoc]

theorem mem_creditArm (s : Store) (owned : List Script) (op : OutPoint) :
    op ∈ s.creditArm owned ↔ ∃ r ∈ s.rows, s.eligible r = true ∧
      op ∈ r.tx.ownedOutPoints owned ∧ ∀ c ∈ s.rows, c.block.isSome = true → op ∉ c.tx.ins := by
  simp [creditArm, List.mem_flatMap, mem_eligibleRows, List.mem_filter, List.any_eq_false,
    Tx.spends_iff, and_assoc]

end Store

open Store

/-! ## Deliveries that cover a watch set

The step proofs never look at a rule. They assume a delivery covers either
the credits (`CreditDelivery`) or the credits plus the inputs of every
eligible unmined row on an owned branch (`BranchDelivery`, through
`branchArm`). `CoversBranches` says a rule's watch set contains
`branchArm`; it holds for owned branches, for #1632 and for owned branches
plus conflicters, which is how one theorem covers all three. -/

/-- The owned-branch arm: credits plus foreign inputs of owned branches. -/
def branchArm (s : Store) (owned : List Script) : List OutPoint :=
  s.creditArm owned ++ s.foreignArm owned (s.onOwnedBranch owned)

/-- A rule watches at least the owned-branch arm. -/
def CoversBranches (rule : WatchRule) : Prop :=
  ∀ (s : Store) (owned : List Script) op, op ∈ branchArm s owned → op ∈ s.watchSet owned rule

theorem covers_ownedBranch : CoversBranches .ownedBranch := by
  intro s owned op h; exact h

theorem covers_allUnmined : CoversBranches .allUnmined := by
  intro s owned op h
  simp only [branchArm, List.mem_append] at h
  simp only [Store.watchSet, List.mem_append]
  rcases h with h | h
  · exact Or.inl h
  · right
    obtain ⟨r, hr, he, hb, _, hop, hcr⟩ := (mem_foreignArm s owned _ op).mp h
    exact (mem_foreignArm s owned _ op).mpr ⟨r, hr, he, hb, rfl, hop, hcr⟩

theorem covers_ownedBranchConflicts : CoversBranches .ownedBranchConflicts := by
  intro s owned op h
  simp only [branchArm, List.mem_append] at h
  simp only [Store.watchSet, List.mem_append]
  rcases h with h | h
  · exact Or.inl h
  · right
    obtain ⟨r, hr, he, hb, hc, hop, hcr⟩ := (mem_foreignArm s owned _ op).mp h
    exact (mem_foreignArm s owned _ op).mpr ⟨r, hr, he, hb, by simp [hc], hop, hcr⟩

/-- A delivery covers the credit arm: every transaction that pays an owned
script or spends a watched credit is delivered. Every rule satisfies it. -/
def CreditDelivery (owned : List Script) (deliver : Delivery) : Prop :=
  ∀ x t, relevant owned (x.store.creditArm owned) t = true → deliver x t = true

/-- A delivery covers the owned-branch arm. -/
def BranchDelivery (owned : List Script) (deliver : Delivery) : Prop :=
  ∀ x t, relevant owned (branchArm x.store owned) t = true → deliver x t = true

theorem relevant_mono {owned : List Script} {W W' : List OutPoint}
    (h : ∀ op ∈ W, op ∈ W') {t : Tx} (hr : relevant owned W t = true) :
    relevant owned W' t = true := by
  simp only [relevant, Bool.or_eq_true, List.any_eq_true, List.contains_iff_mem] at hr ⊢
  rcases hr with hr | ⟨op, hop, hw⟩
  · exact Or.inl hr
  · exact Or.inr ⟨op, hop, h op hw⟩

theorem BranchDelivery.credit {owned : List Script} {deliver : Delivery}
    (h : BranchDelivery owned deliver) : CreditDelivery owned deliver :=
  fun x _t hr => h x _ (relevant_mono (fun op hop => by simp [branchArm, hop]) hr)

theorem ruleDelivery_branch {owned : List Script} {rule : WatchRule}
    (h : CoversBranches rule) : BranchDelivery owned (ruleDelivery rule owned) :=
  fun x _t hr => relevant_mono (fun op hop => h x.store owned op hop) hr

theorem ruleDelivery_credit (owned : List Script) (rule : WatchRule) :
    CreditDelivery owned (ruleDelivery rule owned) := by
  intro x t hr
  apply relevant_mono _ hr
  intro op hop
  cases rule <;> simp [Store.watchSet, hop]

/-! ## The invariant -/

/-- The store invariant that holds under every rule. -/
structure Inv0 (owned : List Script) (w : World) (s : Store) : Prop where
  world : WInv w
  rows : ∀ r ∈ s.rows, r.tx ∈ w.all
  uniq : ∀ a ∈ s.rows, ∀ b ∈ s.rows, a.tx.id = b.tx.id → a = b
  conf : ∀ r ∈ s.rows, r.block.isSome = true → r.tx ∈ w.chain ∧ r.status = .published
  dead : ∀ r ∈ s.rows, r.status.isLive = false → w.live r.tx = false
  recorded : ∀ t ∈ w.seen, t.paysOwned owned = true → w.live t = true →
    ∃ r ∈ s.rows, r.tx.id = t.id
  /-- Confirmed completeness: a confirmed payment to the wallet is a
  confirmed row. -/
  ccPay : ∀ t ∈ w.chain, t.paysOwned owned = true →
    ∃ r ∈ s.rows, r.tx.id = t.id ∧ r.block.isSome = true
  /-- Confirmed completeness: a confirmed spend of a wallet coin is a
  confirmed row. -/
  ccSpend : ∀ d ∈ w.chain, ∀ op ∈ d.ins, (∃ r ∈ s.rows, op ∈ r.tx.ownedOutPoints owned) →
    ∃ q ∈ s.rows, q.tx.id = d.id ∧ q.block.isSome = true
  /-- A live unconfirmed spend of a wallet coin is a row. -/
  mpSpend : ∀ u ∈ w.seen, w.live u = true → ∀ op ∈ u.ins,
    (∃ r ∈ s.rows, op ∈ r.tx.ownedOutPoints owned) → ∃ q ∈ s.rows, q.tx.id = u.id
  /-- Each id has one row, at one position: the store never lists a row
  twice, so its views list each coin once. -/
  rowIds : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id

/-- The full store invariant: `Inv0` plus watch sufficiency on owned
branches. -/
structure Inv (owned : List Script) (w : World) (s : Store) : Prop extends Inv0 owned w s where
  main : ∀ r ∈ s.rows, r.block = none → s.eligible r = true →
    s.onOwnedBranch owned r = true → w.chainConflict r.tx = false

theorem inv_empty (owned : List Script) : Inv owned World.empty ⟨[]⟩ := by
  refine ⟨⟨empty_winv, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩ <;> simp [World.empty]

variable {owned : List Script} {w : World} {s : Store}

/-! ## Consequences shared by the step proofs

The key one is `dead_of_not_eligible`: an ineligible row is dead in the
spec. Eligibility can fail only through a non-live status (dead by `dead`),
a confirmed competitor (dead because a chain transaction conflicts it), or
an ineligible recorded parent (dead by induction on the id). -/

theorem Inv0.ordered (h : Inv0 owned w s) : s.Ordered :=
  fun r hr => h.world.ord r.tx (h.rows r hr)

theorem Inv0.ins_lt (h : Inv0 owned w s) {r : Row} (hr : r ∈ s.rows) :
    ∀ op ∈ r.tx.ins, op.txid < r.tx.id := h.ordered r hr

/-- A recorded parent's transaction is the world's transaction with that id. -/
theorem Inv0.find_world (h : Inv0 owned w s) {id : Nat} {p : Row} (hp : s.find id = some p) :
    w.find id = some p.tx := by
  have ⟨hpm, hpid⟩ := Store.find_spec hp
  rw [← hpid]; exact World.find_of_mem h.world.uniq (h.rows p hpm)

/-- A confirmed row is never bad. -/
theorem Inv0.not_bad_of_confirmed (h : Inv0 owned w s) {r : Row} (hr : r ∈ s.rows)
    (hb : r.block.isSome = true) : s.bad r = false := by
  rw [bad_unfold s h.ordered r (h.ins_lt hr)]
  have := (h.conf r hr hb).2
  cases hbk : r.block with
  | none => rw [hbk] at hb; cases hb
  | some _ => simp [this, Status.isLive]

/-- An ineligible row is dead in the spec. -/
theorem Inv0.dead_of_not_eligible (h : Inv0 owned w s) :
    ∀ k, ∀ r ∈ s.rows, r.tx.id < k → s.eligible r = false → w.live r.tx = false := by
  intro k
  induction k with
  | zero => intro r _ hk; omega
  | succ k ih =>
    intro r hr hk he
    have hrw := h.rows r hr
    cases hst : r.status.isLive with
    | false => exact h.dead r hr hst
    | true =>
      cases hb : r.block with
      | some bh =>
        simp [eligible_eq, hst, hb] at he
      | none =>
        have hbad : s.bad r = true := by
          simp [eligible_eq, hst, hb] at he; exact he
        rw [bad_unfold s h.ordered r (h.ins_lt hr)] at hbad
        simp only [hst, hb, Option.isNone_none, Bool.not_true, Bool.false_or,
          Bool.true_and, Bool.or_eq_true, List.any_eq_true] at hbad
        rcases hbad with hcc | ⟨op, hop, hpb⟩
        · obtain ⟨o, ho, hob, hoc⟩ := (confirmedConflict_iff s r.tx).mp hcc
          have hoch := (h.conf o ho hob).1
          cases hl : w.live r.tx with
          | false => rfl
          | true =>
            have := not_chainConflict_of_live h.world hrw hl
            rw [(chainConflict_iff w r.tx).mpr ⟨o.tx, hoch, hoc⟩] at this
            cases this
        · cases hp : s.find op.txid with
          | none => rw [hp] at hpb; cases hpb
          | some p =>
            rw [hp] at hpb
            simp only at hpb
            have ⟨hpm, hpid⟩ := Store.find_spec hp
            have hpe : s.eligible p = false := by
              cases hpbk : p.block with
              | some _ =>
                rw [h.not_bad_of_confirmed hpm (by simp [hpbk])] at hpb; cases hpb
              | none => simp [eligible_eq, hpbk, hpb]
            have hlt := h.ins_lt hr op hop
            have hpl := ih p hpm (by omega) hpe
            cases hl : w.live r.tx with
            | false => rfl
            | true =>
              rw [live_parent h.world hrw hl hop (h.rows p hpm) hpid] at hpl
              cases hpl

theorem Inv0.dead_of_not_eligible' (h : Inv0 owned w s) {r : Row} (hr : r ∈ s.rows)
    (he : s.eligible r = false) : w.live r.tx = false :=
  h.dead_of_not_eligible (r.tx.id + 1) r hr (by omega) he

/-- A wallet coin spent by a live unconfirmed transaction is in the credit
arm: its creator is eligible and no confirmed row spends it. -/
theorem Inv0.creditArm_of_live_spender (h : Inv0 owned w s) {u : Tx}
    (hord : ∀ op ∈ u.ins, op.txid < u.id) (hnc : w.confirmed u.id = false)
    (hl : w.live u = true) {op : OutPoint} (hop : op ∈ u.ins) {r : Row} (hr : r ∈ s.rows)
    (hro : op ∈ r.tx.ownedOutPoints owned) : op ∈ s.creditArm owned := by
  have hrid := ((Tx.mem_ownedOutPoints owned r.tx op).mp hro).1
  apply (mem_creditArm s owned op).mpr
  refine ⟨r, hr, ?_, hro, ?_⟩
  · cases he : s.eligible r with
    | true => rfl
    | false =>
      have hd := h.dead_of_not_eligible' hr he
      rw [live_parent_unconf h.world hord hnc hl hop (h.rows r hr) hrid.symm] at hd
      cases hd
  · intro c hc hcb hopc
    have hcc := (h.conf c hc hcb).1
    have hne : c.tx.id ≠ u.id := by
      intro heq
      have := (confirmed_iff w u.id).mpr ⟨c.tx, hcc, heq⟩
      rw [hnc] at this; cases this
    have hcon : c.tx.conflicts u = true := (Tx.conflicts_iff c.tx u).mpr ⟨hne, op, hopc, hop⟩
    have := not_chainConflict_unconf h.world hord hnc hl
    rw [(chainConflict_iff w u).mpr ⟨c.tx, hcc, hcon⟩] at this
    cases this

/-- Every unmined ancestor row of a live row is live. -/
theorem Inv0.live_unminedAnc (h : Inv0 owned w s) :
    ∀ k, ∀ a ∈ s.rows, a.tx.id < k → w.live a.tx = true →
      ∀ x ∈ s.unminedAnc a, w.live x.tx = true := by
  intro k
  induction k with
  | zero => intro a _ hk; omega
  | succ k ih =>
    intro a ha hk hl x hx
    rcases (mem_unminedAnc s h.ordered a (h.ins_lt ha) x).mp hx with hx | hx
    · subst hx; exact hl
    · obtain ⟨op, hop, p, hp, _, _, hxp⟩ := hx
      have ⟨hpm, hpid⟩ := Store.find_spec hp
      have hpl := live_parent h.world (h.rows a ha) hl hop (h.rows p hpm) hpid
      have hlt := h.ins_lt ha op hop
      exact ih p hpm (by omega) hpl x hxp

theorem Inv0.mem_unminedAnc_rows (h : Inv0 owned w s) :
    ∀ k, ∀ a ∈ s.rows, a.tx.id < k → ∀ x ∈ s.unminedAnc a, x ∈ s.rows := by
  intro k
  induction k with
  | zero => intro a _ hk; omega
  | succ k ih =>
    intro a ha hk x hx
    rcases (mem_unminedAnc s h.ordered a (h.ins_lt ha) x).mp hx with hx | hx
    · subst hx; exact ha
    · obtain ⟨op, hop, p, hp, _, _, hxp⟩ := hx
      have ⟨hpm, hpid⟩ := Store.find_spec hp
      have hlt := h.ins_lt ha op hop
      exact ih p hpm (by omega) x hxp

end Formal.Wallet
