import Formal.Wallet.Interleave
import Formal.Wallet.Scenarios
/-!
# 24. The anchor invariant

`Scenarios` section 11 showed the regression class D1: #1632 records a
foreign row (it creates and spends no credit) because it spends a watched
foreign input of the owned branch, and every write that ends that claim
leaves the row eligible and unmined while the watch set no longer covers
it. When it confirms, nothing delivers it.

This file proves that the shared cleanup `Store.prune` closes the class,
with one invariant instead of one fix per write. The anchor invariant
(`Anchored`) says that every eligible unmined foreign row has an anchor:
it is on an owned branch, or it directly conflicts a row on one. The proof
has four parts.

1. `prune` establishes the invariant on every store with ordered,
   unique rows (`anchored_prune`), and it is the identity on a store that
   already holds it (`prune_of_anchored`). It deletes only rows that no
   view and no part of the owned-branch watch set reads: eligibility,
   ownership and the owned branches of the kept rows are unchanged
   (`eligible_prune`, `ownsSomething_prune`, `ownedBranches_prune`), and so
   are the watched outpoints (`mem_branchArm_prune`) and the wallet's coins
   (`utxos_prune`, `spendable_prune`, `balance_prune`).
2. The invariant gives the property the Go conformance test checks: every
   eligible unmined row with inputs pays an owned script or spends an
   outpoint of the owned-branch watch set (`watched_of_anchored`), so a
   block that confirms it delivers it (`delivered_of_anchored`).
3. The anchored step (`Sys.stepMBA`) keeps every invariant of the raw step:
   `Inv` (`runDA_inv`, `runDA_safe`) and the exactness invariant
   (`confirmedA_exact`, `blockErrA_none`).
4. After every trace of the anchored step, over every event of the
   alphabet (disconnects, verdicts, deletes, authored sends included), the
   store is anchored and watched (`runMBA_anchored`, `runMBA_watched`), and
   the D1 traces no longer strand the competitor
   (`d1_anchored_no_stale`).
-/
namespace Formal.Wallet
open World Store

/-- The anchor invariant: no row is stray. A foreign row exists only while
an owned-branch row anchors it. -/
def Anchored (owned : List Script) (s : Store) : Prop :=
  ∀ r ∈ s.rows, s.stray owned r = false

theorem allAnchored_iff (s : Store) (owned : List Script) :
    s.allAnchored owned = true ↔ Anchored owned s := by
  simp [Store.allAnchored, Anchored, List.all_eq_true]

namespace Store

variable {owned : List Script} {s : Store}

/-! ## What `prune` deletes -/

theorem mem_prune (r : Row) :
    r ∈ (s.prune owned).rows ↔ r ∈ s.rows ∧ s.stray owned r = false := by
  simp [prune, List.mem_filter]

theorem stray_spec {r : Row} (h : s.stray owned r = true) :
    r.block = none ∧ s.eligible r = true ∧ s.ownsSomething owned r = false ∧
      s.onOwnedBranch owned r = false ∧ s.conflictsOwnedBranch owned r = false := by
  simp only [stray, anchored, Bool.and_eq_true, Bool.not_eq_true', Option.isNone_iff_eq_none,
    Bool.or_eq_false_iff] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2.1, h.2.2⟩

/-- A confirmed row is never stray. -/
theorem stray_of_confirmed {r : Row} (hb : r.block.isSome = true) :
    s.stray owned r = false := by
  cases hbk : r.block with
  | none => rw [hbk] at hb; cases hb
  | some _ => simp [stray, hbk]

/-- A row that creates or spends a credit is never stray. -/
theorem stray_of_owns {r : Row} (ho : s.ownsSomething owned r = true) :
    s.stray owned r = false := by
  simp [stray, ho]

/-- A row on an owned branch is never stray. -/
theorem stray_of_onOwnedBranch {r : Row} (hb : s.onOwnedBranch owned r = true) :
    s.stray owned r = false := by
  simp [stray, anchored, hb]

theorem ordered_prune (hord : s.Ordered) : (s.prune owned).Ordered :=
  fun r hr => hord r ((mem_prune r).mp hr).1

theorem rowIds_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id) :
    (s.prune owned).rows.Pairwise fun a b => a.tx.id ≠ b.tx.id :=
  hids.sublist List.filter_sublist

/-! ## Lookups after `prune`

With unique ids, a lookup in the pruned store finds the same row, unless
that row was deleted. -/

theorem find?_filter_ids {l : List Row} (hids : l.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (q : Row → Bool) (id : Nat) :
    (l.filter q).find? (·.tx.id == id) = (l.find? (·.tx.id == id)).filter q := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    rw [List.pairwise_cons] at hids
    have ih := ih hids.2
    by_cases hid : a.tx.id = id
    · have hnone : l.find? (·.tx.id == id) = none := by
        rw [List.find?_eq_none]
        intro b hb
        have := hids.1 b hb
        simp only [beq_iff_eq]
        omega
      cases hq : q a
      · simp [hq, ih, hnone, hid, Option.filter]
      · simp [hq, hid, Option.filter]
    · cases hq : q a <;> simp [hq, hid, ih]

theorem find_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id) (id : Nat) :
    (s.prune owned).find id = (s.find id).filter fun r => !s.stray owned r :=
  find?_filter_ids hids _ id

/-! ## Reads that `prune` does not change -/

theorem confirmedConflict_prune (t : Tx) :
    (s.prune owned).confirmedConflict t = s.confirmedConflict t := by
  simp only [confirmedConflict, prune, List.any_filter]
  apply any_congr'
  intro o _
  cases hb : o.block with
  | none => simp
  | some _ => simp [stray_of_confirmed (s := s) (owned := owned) (r := o) (by simp [hb])]

theorem outAt_not_owned {t : Tx} (hp : t.paysOwned owned = false) {op : OutPoint}
    {o : TxOut} (ho : t.outAt op = some o) : owned.contains o.script = false := by
  unfold Tx.outAt at ho
  split at ho
  · have hm := List.mem_of_getElem? ho
    simp only [Tx.paysOwned, List.any_eq_false] at hp
    simpa using hp o hm
  · cases ho

theorem isCredit_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id) :
    (s.prune owned).isCredit owned = s.isCredit owned := by
  funext op
  unfold isCredit
  rw [find_prune hids]
  cases hf : s.find op.txid with
  | none => rfl
  | some p =>
    cases hs : s.stray owned p with
    | false => simp [Option.filter, hs]
    | true =>
      obtain ⟨-, -, ho, -, -⟩ := stray_spec hs
      simp only [ownsSomething, Bool.or_eq_false_iff] at ho
      simp only [Option.filter, hs, Bool.not_true]
      cases hout : p.tx.outAt op with
      | none => rfl
      | some o => simpa using outAt_not_owned ho.1 hout

theorem ownsSomething_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id) :
    (s.prune owned).ownsSomething owned = s.ownsSomething owned := by
  funext r
  simp only [ownsSomething, isCredit_prune hids]

/-- Deleting stray rows leaves every ancestor check as it was: a stray row
is eligible and unmined, so it was never what made a descendant bad. -/
theorem bad_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id) (hord : s.Ordered) :
    ∀ k, ∀ a : Row, a.tx.id < k → (∀ op ∈ a.tx.ins, op.txid < a.tx.id) →
      (s.prune owned).bad a = s.bad a := by
  intro k
  induction k with
  | zero => intro a hk; omega
  | succ k ih =>
    intro a hk ha
    rw [bad_unfold _ (ordered_prune hord) a ha, bad_unfold s hord a ha,
      confirmedConflict_prune]
    congr 3
    apply any_congr'
    intro op hop
    rw [find_prune hids]
    cases hf : s.find op.txid with
    | none => rfl
    | some p =>
      have ⟨hpm, hpid⟩ := find_spec hf
      have hlt := ha op hop
      cases hs : s.stray owned p with
      | false =>
        simp only [Option.filter, hs, Bool.not_false, ite_true]
        exact ih p (by omega) (hord p hpm)
      | true =>
        obtain ⟨hb, he, -⟩ := stray_spec hs
        simp only [Option.filter, hs, Bool.not_true]
        simp [eligible_eq, hb] at he
        rw [he.2]
        rfl

theorem eligible_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) {r : Row} (hr : ∀ op ∈ r.tx.ins, op.txid < r.tx.id) :
    (s.prune owned).eligible r = s.eligible r := by
  rw [eligible_eq, eligible_eq, bad_prune hids hord (r.tx.id + 1) r (by omega) hr]

theorem head_mem_unminedAncF (n : Nat) (a : Row) : a ∈ unminedAncF n s a := by
  cases n <;> simp [unminedAncF]

/-- An unmined ancestor walk that meets no stray row is the same walk after
`prune`. -/
theorem unminedAncF_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id) :
    ∀ n (a : Row), (∀ x ∈ unminedAncF n s a, s.stray owned x = false) →
      unminedAncF n (s.prune owned) a = unminedAncF n s a := by
  intro n
  induction n with
  | zero => intro a _; rfl
  | succ n ih =>
    intro a hk
    simp only [unminedAncF] at hk ⊢
    congr 1
    apply flatMap_congr'
    intro op hop
    rw [find_prune hids]
    cases hf : s.find op.txid with
    | none => rfl
    | some p =>
      have hsub : ∀ x ∈ (if p.block.isNone && p.status.isLive then unminedAncF n s p else []),
          s.stray owned x = false := by
        intro x hx
        apply hk
        simp only [List.mem_cons, List.mem_flatMap]
        right
        exact ⟨op, hop, by rw [hf]; exact hx⟩
      cases hs : s.stray owned p with
      | false =>
        simp only [Option.filter, hs, Bool.not_false, ite_true]
        split
        · rename_i hc
          exact ih p (fun x hx => hsub x (by simp only [hc, ite_true]; exact hx))
        · rfl
      | true =>
        exfalso
        obtain ⟨hb, he, -⟩ := stray_spec hs
        have hl : p.status.isLive = true := by
          simp [eligible_eq] at he; exact he.1
        have := hsub p (by simp [hb, hl, head_mem_unminedAncF])
        rw [hs] at this
        cases this

theorem ownedUnmined_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) : (s.prune owned).ownedUnmined owned = s.ownedUnmined owned := by
  have he := fun x (hx : x ∈ s.rows) => eligible_prune (owned := owned) hids hord (hord x hx)
  have ho := ownsSomething_prune (owned := owned) hids
  simp only [prune] at he ho
  simp only [ownedUnmined, eligibleRows, prune, List.filter_filter]
  apply List.filter_congr
  intro x hx
  rw [he x hx, ho]
  cases ho : s.ownsSomething owned x
  · simp
  · simp [stray_of_owns ho]

theorem ownedBranches_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) : (s.prune owned).ownedBranches owned = s.ownedBranches owned := by
  simp only [ownedBranches]
  rw [ownedUnmined_prune hids hord]
  apply flatMap_congr'
  intro o ho
  apply unminedAncF_prune hids
  intro x hx
  exact stray_of_onOwnedBranch ((onOwnedBranch_iff s owned x).mpr ⟨o, ho, x, hx, rfl⟩)

theorem onOwnedBranch_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) : (s.prune owned).onOwnedBranch owned = s.onOwnedBranch owned := by
  funext r
  simp only [onOwnedBranch, ownedBranches_prune hids hord]

theorem conflictsOwnedBranch_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) :
    (s.prune owned).conflictsOwnedBranch owned = s.conflictsOwnedBranch owned := by
  funext r
  simp only [conflictsOwnedBranch, ownedBranches_prune hids hord]

theorem stray_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) {r : Row} (hr : ∀ op ∈ r.tx.ins, op.txid < r.tx.id) :
    (s.prune owned).stray owned r = s.stray owned r := by
  simp only [stray, anchored, eligible_prune hids hord hr, ownsSomething_prune hids,
    onOwnedBranch_prune hids hord, conflictsOwnedBranch_prune hids hord]

/-! ## Coin views that `prune` does not change

A stray row has no owned output and spends no credit, so it is neither a
coin's creator nor its claimant. It also conflicts no row on an owned
branch, so it never marks a wallet coin conflicted. -/

theorem isCredit_of_owned (huniq : ∀ a ∈ s.rows, ∀ b ∈ s.rows, a.tx.id = b.tx.id → a = b)
    {r : Row} (hr : r ∈ s.rows) {op : OutPoint} (hop : op ∈ r.tx.ownedOutPoints owned) :
    s.isCredit owned op = true := by
  obtain ⟨hid, o, ho, hc⟩ := (Tx.mem_ownedOutPoints owned r.tx op).mp hop
  unfold isCredit
  rw [hid, find_of_mem huniq hr]
  have hout : r.tx.outAt op = some o := by
    unfold Tx.outAt
    simp [hid, ho]
  simp only [hout]
  exact hc

theorem ownedOutPoints_of_stray {x : Row} (hs : s.stray owned x = true) :
    x.tx.ownedOutPoints owned = [] := by
  obtain ⟨-, -, ho, -, -⟩ := stray_spec hs
  simp only [ownsSomething, Bool.or_eq_false_iff] at ho
  apply List.eq_nil_iff_forall_not_mem.mpr
  intro op hop
  rw [Tx.paysOwned_of_mem hop] at ho
  cases ho.1

theorem not_spends_of_stray (huniq : ∀ a ∈ s.rows, ∀ b ∈ s.rows, a.tx.id = b.tx.id → a = b)
    {x : Row} (hs : s.stray owned x = true) {r : Row} (hr : r ∈ s.rows) {op : OutPoint}
    (hop : op ∈ r.tx.ownedOutPoints owned) : op ∉ x.tx.ins := by
  intro hin
  obtain ⟨-, -, ho, -, -⟩ := stray_spec hs
  simp only [ownsSomething, Bool.or_eq_false_iff, List.any_eq_false] at ho
  have := ho.2 op hin
  rw [isCredit_of_owned huniq hr hop] at this
  exact this rfl

theorem flatMap_filter_congr {α β} {l : List α} {p q : α → Bool} {f : α → List β}
    (h : ∀ x ∈ l, p x ≠ q x → f x = []) : (l.filter p).flatMap f = (l.filter q).flatMap f := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    have ih := ih (fun x hx => h x (by simp [hx]))
    by_cases hpq : p a = q a
    · simp only [List.filter_cons, hpq]
      split <;> simp [ih]
    · have hf := h a (by simp) hpq
      cases hp : p a <;> cases hq : q a <;> simp_all

theorem claimCounts_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) {r : Row} (hr : r ∈ s.rows) :
    (s.prune owned).claimCounts r = s.claimCounts r := by
  simp only [claimCounts, eligible_prune hids hord (hord r hr)]

theorem claimed_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) {op : OutPoint} {r : Row} (hr : r ∈ s.rows)
    (hop : op ∈ r.tx.ownedOutPoints owned) :
    (s.prune owned).claimed op = s.claimed op := by
  have huniq := Formal.Wallet.eq_of_rowIds hids
  have hcc := fun x (hx : x ∈ s.rows) => claimCounts_prune (owned := owned) hids hord hx
  simp only [prune] at hcc
  simp only [claimed, prune, List.any_filter]
  apply any_congr'
  intro x hx
  rw [hcc x hx]
  cases hs : s.stray owned x with
  | false => simp
  | true =>
    have := not_spends_of_stray huniq hs hr hop
    simp [Tx.spends, this]

theorem utxos_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) : (s.prune owned).utxos owned = s.utxos owned := by
  have hcc := fun x (hx : x ∈ s.rows) => claimCounts_prune (owned := owned) hids hord hx
  have hcl := fun x (hx : x ∈ s.rows) op (hop : op ∈ x.tx.ownedOutPoints owned) =>
    claimed_prune (owned := owned) hids hord hx hop
  simp only [prune] at hcc hcl
  simp only [utxos, prune, List.filter_filter]
  rw [flatMap_congr' (g := fun r => (r.tx.ownedOutPoints owned).filter fun op => !s.claimed op)]
  · apply flatMap_filter_congr
    intro x hx hne
    rw [hcc x hx] at hne
    cases hs : s.stray owned x with
    | false => simp [hs] at hne
    | true => simp [ownedOutPoints_of_stray hs]
  · intro x hx
    have hxs := (List.mem_filter.mp hx).1
    apply List.filter_congr
    intro op hop
    rw [hcl x hxs op hop]

theorem conflictAffected_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) {r : Row} (hr : r ∈ s.rows) (ho : s.ownsSomething owned r = true) :
    (s.prune owned).conflictAffected r = s.conflictAffected r := by
  have hel := eligible_prune (owned := owned) hids hord (hord r hr)
  unfold conflictAffected
  rw [hel]
  cases hb : r.block with
  | some _ => simp
  | none =>
    cases he : s.eligible r with
    | false => simp
    | true =>
      have hown : r ∈ s.ownedUnmined owned := (mem_ownedUnmined s owned r).mpr ⟨hr, he, hb, ho⟩
      have hbr : ∀ x ∈ unminedAncF (r.tx.id + 1) s r, s.onOwnedBranch owned x = true :=
        fun x hx => (onOwnedBranch_iff s owned x).mpr ⟨r, hown, x, hx, rfl⟩
      rw [unminedAncF_prune hids _ r (fun x hx => stray_of_onOwnedBranch (hbr x hx))]
      simp only [Option.isNone_none, Bool.true_and]
      apply any_congr'
      intro a ha
      simp only [prune, List.any_filter]
      apply any_congr'
      intro peer hpeer
      rw [show ({ rows := s.rows.filter fun r => !s.stray owned r } : Store).eligible peer =
        s.eligible peer from eligible_prune hids hord (hord peer hpeer)]
      cases hs : s.stray owned peer with
      | false => simp
      | true =>
        obtain ⟨-, -, -, -, hcf⟩ := stray_spec hs
        simp only [conflictsOwnedBranch, ownedBranches, List.any_eq_false, List.mem_flatMap] at hcf
        have := hcf a ⟨r, hown, ha⟩
        simp [this]

theorem spendable_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) : (s.prune owned).spendable owned = s.spendable owned := by
  have hcc := fun x (hx : x ∈ s.rows) => claimCounts_prune (owned := owned) hids hord hx
  have hca := fun x (hx : x ∈ s.rows) (ho : s.ownsSomething owned x = true) =>
    conflictAffected_prune (owned := owned) hids hord hx ho
  have hcl := fun x (hx : x ∈ s.rows) op (hop : op ∈ x.tx.ownedOutPoints owned) =>
    claimed_prune (owned := owned) hids hord hx hop
  simp only [prune] at hcc hca hcl
  simp only [spendable, prune, List.filter_filter]
  rw [flatMap_congr' (g := fun r => (r.tx.ownedOutPoints owned).filter fun op => !s.claimed op)]
  · apply flatMap_filter_congr
    intro x hx hne
    apply List.eq_nil_iff_forall_not_mem.mpr
    intro op hop
    have hop' := (List.mem_filter.mp hop).1
    have ho : s.ownsSomething owned x = true := by
      simp [ownsSomething, Tx.paysOwned_of_mem hop']
    rw [hcc x hx, hca x hx ho, stray_of_owns ho] at hne
    simp at hne
  · intro x hx
    have hxs := (List.mem_filter.mp hx).1
    apply List.filter_congr
    intro op hop
    rw [hcl x hxs op hop]

theorem balance_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) : (s.prune owned).balance owned = s.balance owned := by
  have huniq := Formal.Wallet.eq_of_rowIds hids
  unfold balance
  rw [spendable_prune hids hord]
  congr 1
  apply List.map_congr_left
  intro op hop
  simp only [spendable, List.mem_flatMap, List.mem_filter] at hop
  obtain ⟨r, ⟨hr, -⟩, hro, -⟩ := hop
  have hid := ((Tx.mem_ownedOutPoints owned r.tx op).mp hro).1
  have ho : s.ownsSomething owned r = true := by
    simp [ownsSomething, Tx.paysOwned_of_mem hro]
  unfold valueOf
  rw [find_prune hids, hid, find_of_mem huniq hr]
  simp [Option.filter, stray_of_owns ho]

/-! ## The owned-branch watch set is unchanged -/

theorem mem_creditArm_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) (op : OutPoint) :
    op ∈ (s.prune owned).creditArm owned ↔ op ∈ s.creditArm owned := by
  rw [mem_creditArm, mem_creditArm]
  constructor
  · rintro ⟨r, hr, he, hop, hc⟩
    have ⟨hrm, _⟩ := (mem_prune r).mp hr
    refine ⟨r, hrm, by rwa [eligible_prune hids hord (hord r hrm)] at he, hop, ?_⟩
    intro c hc' hcb
    exact hc c ((mem_prune c).mpr ⟨hc', stray_of_confirmed hcb⟩) hcb
  · rintro ⟨r, hr, he, hop, hc⟩
    have hk : s.stray owned r = false :=
      stray_of_owns (by simp [ownsSomething, Tx.paysOwned_of_mem hop])
    refine ⟨r, (mem_prune r).mpr ⟨hr, hk⟩,
      by rw [eligible_prune hids hord (hord r hr)]; exact he, hop, ?_⟩
    intro c hc' hcb
    exact hc c ((mem_prune c).mp hc').1 hcb

theorem mem_foreignArm_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) (op : OutPoint) :
    op ∈ (s.prune owned).foreignArm owned ((s.prune owned).onOwnedBranch owned) ↔
      op ∈ s.foreignArm owned (s.onOwnedBranch owned) := by
  rw [onOwnedBranch_prune hids hord, mem_foreignArm, mem_foreignArm, isCredit_prune hids]
  constructor
  · rintro ⟨r, hr, he, hb, hob, hop, hc⟩
    have ⟨hrm, _⟩ := (mem_prune r).mp hr
    exact ⟨r, hrm, by rwa [eligible_prune hids hord (hord r hrm)] at he, hb, hob, hop, hc⟩
  · rintro ⟨r, hr, he, hb, hob, hop, hc⟩
    exact ⟨r, (mem_prune r).mpr ⟨hr, stray_of_onOwnedBranch hob⟩,
      by rw [eligible_prune hids hord (hord r hr)]; exact he, hb, hob, hop, hc⟩

/-- `prune` leaves the owned-branch watch set (`LoadWatchSet`,
`ListOutputsToWatch`) exactly as it was. -/
theorem mem_branchArm_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) (op : OutPoint) :
    op ∈ branchArm (s.prune owned) owned ↔ op ∈ branchArm s owned := by
  simp only [branchArm, List.mem_append, mem_creditArm_prune hids hord,
    mem_foreignArm_prune hids hord]

end Store

/-! ## `prune` establishes the invariant -/

variable {owned : List Script} {w : World} {s : Store}

/-- After `prune`, no row is stray. -/
theorem anchored_prune (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hord : s.Ordered) : Anchored owned (s.prune owned) := by
  intro r hr
  have ⟨hrm, hs⟩ := (mem_prune r).mp hr
  rw [stray_prune hids hord (hord r hrm)]
  exact hs

/-- On an anchored store `prune` deletes nothing, so the anchored step
differs from the raw one only where a write ends an anchor. -/
theorem prune_of_anchored (h : Anchored owned s) : s.prune owned = s := by
  cases s with
  | mk rows =>
    simp only [prune, Store.mk.injEq]
    apply List.filter_eq_self.mpr
    intro r hr
    simp [h r hr]

/-! ## The invariant gives the watch property

The Go conformance test checks this property directly: every eligible
unmined row pays a watched script or spends a watched outpoint. A row
that owns something is watched through its own outputs or the credit it
spends. A foreign row on an owned branch is watched through its own
inputs, and a foreign row that conflicts a branch row through the input
they share, which the branch row's foreign arm watches. Rows with no
inputs are excluded: they stand for coinbases, which a disconnect
orphans in Go and the model does not track. -/

/-- The unmined ancestors of an eligible unmined row are recorded, unmined
and eligible. -/
theorem eligible_of_unminedAnc (hord : s.Ordered) :
    ∀ k, ∀ x ∈ s.rows, x.tx.id < k → x.block = none → s.eligible x = true →
      ∀ a ∈ s.unminedAnc x, a ∈ s.rows ∧ a.block = none ∧ s.eligible a = true := by
  intro k
  induction k with
  | zero => intro x _ hk; omega
  | succ k ih =>
    intro x hx hk hb he a ha
    rcases (mem_unminedAnc s hord x (hord x hx) a).mp ha with rfl | ⟨op, hop, p, hp, hpb, hpl, hap⟩
    · exact ⟨hx, hb, he⟩
    · have ⟨hpm, hpid⟩ := find_spec hp
      have hlt := hord x hx op hop
      have hbad : s.bad x = false := by
        simp [eligible_eq, hb] at he; exact he.2
      rw [bad_unfold s hord x (hord x hx)] at hbad
      simp only [Bool.or_eq_false_iff, hb, Option.isNone_none, Bool.true_and,
        List.any_eq_false] at hbad
      have hpbad : s.bad p = false := by
        have := hbad.2.2 op hop
        rw [hp] at this
        simpa using this
      have hpe : s.eligible p = true := by simp [eligible_eq, hpl, hpb, hpbad]
      exact ih p hpm (by omega) hpb hpe a hap

/-- A credit spent by an eligible unmined row is in the credit arm: its
creator is eligible and no confirmed row spends it. The credit half of
`Inv0.branchArm_of_branch`, restated over the store facts it reads. -/
theorem creditArm_of_spender (hord : s.Ordered)
    (huniq : ∀ a ∈ s.rows, ∀ b ∈ s.rows, a.tx.id = b.tx.id → a = b)
    (hpub : ∀ r ∈ s.rows, r.block.isSome = true → r.status = .published)
    {r : Row} (hr : r ∈ s.rows) (hb : r.block = none) (he : s.eligible r = true)
    {op : OutPoint} (hop : op ∈ r.tx.ins) (hc : s.isCredit owned op = true) :
    op ∈ s.creditArm owned := by
  have hbad : s.bad r = false := by
    simp only [eligible_eq, hb, Option.isSome_none, Bool.false_or, Bool.and_eq_true,
      Bool.not_eq_true'] at he
    exact he.2
  have hbad' := hbad
  rw [bad_unfold s hord r (hord r hr)] at hbad'
  simp only [Bool.or_eq_false_iff, Bool.not_eq_false', hb, Option.isNone_none,
    Bool.true_and, List.any_eq_false] at hbad'
  unfold isCredit at hc
  cases hfp : s.find op.txid with
  | none => rw [hfp] at hc; cases hc
  | some p =>
    rw [hfp] at hc
    simp only at hc
    cases ho : p.tx.outAt op with
    | none => rw [ho] at hc; cases hc
    | some o =>
      rw [ho] at hc
      simp only at hc
      have ⟨hpm, hpid⟩ := find_spec hfp
      apply (mem_creditArm s owned op).mpr
      refine ⟨p, hpm, ?_, ?_, ?_⟩
      · have hpb : s.bad p = false := by
          have := hbad'.2.2 op hop
          rw [hfp] at this
          simpa using this
        cases hpbk : p.block with
        | some _ =>
          have := hpub p hpm (by simp [hpbk])
          simp [eligible_eq, this, Status.isLive, hpbk]
        | none =>
          have hpb' := hpb
          rw [bad_unfold s hord p (hord p hpm)] at hpb'
          simp only [Bool.or_eq_false_iff, Bool.not_eq_false'] at hpb'
          simp [eligible_eq, hpb'.1, hpbk, hpb]
      · apply (Tx.mem_ownedOutPoints owned p.tx op).mpr
        unfold Tx.outAt at ho
        split at ho
        · rename_i hid
          exact ⟨(by simpa using hid : p.tx.id = op.txid).symm, o, ho, hc⟩
        · cases ho
      · intro q hq hqb hopq
        have hne : q.tx.id ≠ r.tx.id := by
          intro heq
          have := huniq q hq r hr heq
          rw [this, hb] at hqb; cases hqb
        have : s.confirmedConflict r.tx = true :=
          (confirmedConflict_iff s r.tx).mpr
            ⟨q, hq, hqb, (Tx.conflicts_iff q.tx r.tx).mpr ⟨hne, op, hopq, hop⟩⟩
        rw [this] at hbad'
        simp at hbad'

/-- Every eligible unmined row with inputs of an anchored store pays an
owned script or spends an outpoint of the owned-branch watch set. -/
theorem watched_of_anchored (hord : s.Ordered)
    (huniq : ∀ a ∈ s.rows, ∀ b ∈ s.rows, a.tx.id = b.tx.id → a = b)
    (hpub : ∀ r ∈ s.rows, r.block.isSome = true → r.status = .published)
    (ha : Anchored owned s) {r : Row} (hr : r ∈ s.rows) (hb : r.block = none)
    (he : s.eligible r = true) (hins : r.tx.ins ≠ []) :
    relevant owned (branchArm s owned) r.tx = true := by
  simp only [relevant, Bool.or_eq_true, List.any_eq_true, List.contains_iff_mem]
  cases hown : s.ownsSomething owned r with
  | true =>
    simp only [ownsSomething, Bool.or_eq_true, List.any_eq_true] at hown
    rcases hown with hp | ⟨op, hop, hc⟩
    · exact Or.inl hp
    · right
      refine ⟨op, hop, ?_⟩
      simp only [branchArm, List.mem_append]
      exact Or.inl (creditArm_of_spender hord huniq hpub hr hb he hop hc)
  | false =>
    right
    have hnc : ∀ op ∈ r.tx.ins, s.isCredit owned op = false := by
      simp only [ownsSomething, Bool.or_eq_false_iff, List.any_eq_false] at hown
      intro op hop
      simpa using hown.2 op hop
    have hanc : s.anchored owned r = true := by
      have := ha r hr
      simp only [stray, hb, Option.isNone_none, he, hown, Bool.true_and, Bool.not_false,
        Bool.not_eq_false'] at this
      exact this
    simp only [anchored, Bool.or_eq_true] at hanc
    simp only [branchArm, List.mem_append]
    rcases hanc with hob | hcf
    · obtain ⟨op, hop⟩ := List.exists_mem_of_ne_nil _ hins
      exact ⟨op, hop, Or.inr ((mem_foreignArm s owned _ op).mpr
        ⟨r, hr, he, hb, hob, hop, hnc op hop⟩)⟩
    · simp only [conflictsOwnedBranch, ownedBranches, List.any_eq_true, List.mem_flatMap] at hcf
      obtain ⟨a, ⟨o, ho, hao⟩, hconf⟩ := hcf
      obtain ⟨-, op, hopr, hopa⟩ := (Tx.conflicts_iff r.tx a.tx).mp hconf
      have ⟨hom, he', hob', _⟩ := (mem_ownedUnmined s owned o).mp ho
      have ⟨ham, hab, hae⟩ :=
        eligible_of_unminedAnc hord (o.tx.id + 1) o hom (by omega) hob' he' a hao
      have hon : s.onOwnedBranch owned a = true :=
        (onOwnedBranch_iff s owned a).mpr ⟨o, ho, a, hao, rfl⟩
      exact ⟨op, hopr, Or.inr ((mem_foreignArm s owned _ op).mpr
        ⟨a, ham, hae, hab, hon, hopa, hnc op hopr⟩)⟩

/-- Under a delivery that covers the owned-branch arm, a block that
confirms an eligible unmined row of an anchored store delivers it, so the
store confirms the row instead of listing it as unmined. -/
theorem delivered_of_anchored {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (hord : x.store.Ordered)
    (huniq : ∀ a ∈ x.store.rows, ∀ b ∈ x.store.rows, a.tx.id = b.tx.id → a = b)
    (hpub : ∀ r ∈ x.store.rows, r.block.isSome = true → r.status = .published)
    (ha : Anchored owned x.store) {r : Row} (hr : r ∈ x.store.rows) (hb : r.block = none)
    (he : x.store.eligible r = true) (hins : r.tx.ins ≠ []) : deliver x r.tx = true :=
  hD x r.tx (watched_of_anchored hord huniq hpub ha hr hb he hins)

/-! ## `prune` keeps the invariants -/

/-- `prune` keeps the store invariant. A deleted row is foreign, so it is
not a payment `recorded` requires and not a spend of a wallet coin
`mpSpend` requires; it is unmined, so confirmed completeness is untouched;
and `main` reads eligibility and the owned branches, which `prune` keeps. -/
theorem Inv.prune (h : Inv owned w s) : Inv owned w (s.prune owned) := by
  have hids := h.rowIds
  have hord := h.ordered
  have hw : ∀ r ∈ s.rows, ∀ t ∈ w.seen, r.tx.id = t.id → r.tx = t := fun r hr t ht hid =>
    h.world.uniq r.tx (h.rows r hr) t (World.mem_all.mpr (Or.inr ht)) hid
  have hsub : ∀ r ∈ (s.prune owned).rows, r ∈ s.rows := fun r hr => ((mem_prune r).mp hr).1
  refine ⟨⟨h.world, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rowIds_prune hids⟩, ?_⟩
  · intro r hr; exact h.rows r (hsub r hr)
  · intro a ha b hb hab; exact h.uniq a (hsub a ha) b (hsub b hb) hab
  · intro r hr hb; exact h.conf r (hsub r hr) hb
  · intro r hr hl; exact h.dead r (hsub r hr) hl
  · intro t ht hp hl
    obtain ⟨r, hr, hid⟩ := h.recorded t ht hp hl
    have hrt := hw r hr t ht hid
    have ho : s.ownsSomething owned r = true := by simp [ownsSomething, hrt, hp]
    exact ⟨r, (mem_prune r).mpr ⟨hr, stray_of_owns ho⟩, hid⟩
  · intro t ht hp
    obtain ⟨r, hr, hid, hb⟩ := h.ccPay t ht hp
    exact ⟨r, (mem_prune r).mpr ⟨hr, stray_of_confirmed hb⟩, hid, hb⟩
  · intro d hd op hop ⟨r, hr, hro⟩
    obtain ⟨q, hq, hid, hb⟩ := h.ccSpend d hd op hop ⟨r, hsub r hr, hro⟩
    exact ⟨q, (mem_prune q).mpr ⟨hq, stray_of_confirmed hb⟩, hid, hb⟩
  · intro u hu hl op hop ⟨r, hr, hro⟩
    obtain ⟨q, hq, hid⟩ := h.mpSpend u hu hl op hop ⟨r, hsub r hr, hro⟩
    have hqu := hw q hq u hu hid
    have hc := isCredit_of_owned h.uniq (hsub r hr) hro
    have ho : s.ownsSomething owned q = true := by
      simp only [ownsSomething, Bool.or_eq_true, List.any_eq_true]
      exact Or.inr ⟨op, by rw [hqu]; exact hop, hc⟩
    exact ⟨q, (mem_prune q).mpr ⟨hq, stray_of_owns ho⟩, hid⟩
  · intro r hr hb he hob
    have hrm := hsub r hr
    rw [eligible_prune hids hord (hord r hrm)] at he
    rw [onOwnedBranch_prune hids hord] at hob
    exact h.main r hrm hb he hob

/-- `prune` keeps the exactness invariant: it deletes only unmined rows. -/
theorem XInv.prune {U : TxId → Tx} (h : XInv U owned w s) : XInv U owned w (s.prune owned) :=
  h.stable (fun r hr _ => ((mem_prune r).mp hr).1)
    (fun r hr hb => (mem_prune r).mpr ⟨hr, stray_of_confirmed hb⟩)
    (rowIds_prune h.rowIds) (fun r hr => h.univ r ((mem_prune r).mp hr).1)

theorem XInv0.prune {U : TxId → Tx} (h : XInv0 U owned w s) :
    XInv0 U owned w (s.prune owned) :=
  ⟨h.toXInv.prune, h.eq⟩

/-! ## The anchored step: the invariant lane

Each lemma is the raw step's lemma followed by `Inv.prune`. -/

theorem stepDA_inv {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) (ev : Event) (hev : ev.basic = true) :
    Inv owned (x.stepDA owned deliver ev).world (x.stepDA owned deliver ev).store :=
  (stepD_inv hD h ev hev).prune

theorem stepDA_rebroadcast_inv {deliver : Delivery} {x : Sys}
    (h : Inv owned x.world x.store) (id : Nat)
    (hcond : ∀ r, x.store.find id = some r →
      x.world.confirmed r.tx.id = false ∧ ParentsPooled x.world x.store r.tx) :
    Inv owned (x.stepDA owned deliver (.rebroadcast id)).world
      (x.stepDA owned deliver (.rebroadcast id)).store :=
  (stepD_rebroadcast_inv (deliver := deliver) h id hcond).prune

/-- After an anchored step from an `Inv` state, the store is anchored. -/
theorem stepDA_anchored {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) (ev : Event) (hev : ev.basic = true) :
    Anchored owned (x.stepDA owned deliver ev).store := by
  have h' := stepD_inv hD h ev hev
  exact anchored_prune h'.rowIds h'.ordered

theorem runDA_inv_anchored {deliver : Delivery} (hD : BranchDelivery owned deliver) :
    ∀ (evs : List Event) (x : Sys), (∀ ev ∈ evs, ev.basic = true) →
      Inv owned x.world x.store → Anchored owned x.store →
      Inv owned (evs.foldl (Sys.stepDA owned deliver) x).world
        (evs.foldl (Sys.stepDA owned deliver) x).store ∧
      Anchored owned (evs.foldl (Sys.stepDA owned deliver) x).store := by
  intro evs
  induction evs with
  | nil => intro x _ h ha; exact ⟨h, ha⟩
  | cons ev evs ih =>
    intro x hev h _
    have hev1 := hev ev List.mem_cons_self
    exact ih _ (fun e he => hev e (List.mem_cons_of_mem _ he))
      (stepDA_inv hD h ev hev1) (stepDA_anchored hD h ev hev1)

theorem anchored_empty : Anchored owned (⟨[]⟩ : Store) := by
  intro r hr; cases hr

/-- Every basic trace of the anchored step keeps the store invariant. -/
theorem runDA_inv {deliver : Delivery} (hD : BranchDelivery owned deliver)
    (evs : List Event) (hev : ∀ ev ∈ evs, ev.basic = true) :
    Inv owned (evs.foldl (Sys.stepDA owned deliver) Sys.empty).world
      (evs.foldl (Sys.stepDA owned deliver) Sys.empty).store :=
  (runDA_inv_anchored hD evs Sys.empty hev (inv_empty owned) anchored_empty).1

/-- `runD_safe` for the anchored step. -/
theorem runDA_safe {deliver : Delivery} (hD : BranchDelivery owned deliver)
    (evs : List Event) (hev : ∀ ev ∈ evs, ev.basic = true)
    (hc : Closed (evs.foldl (Sys.stepDA owned deliver) Sys.empty).world
      (evs.foldl (Sys.stepDA owned deliver) Sys.empty).store) :
    ∀ op ∈ (evs.foldl (Sys.stepDA owned deliver) Sys.empty).store.spendable owned,
      op ∈ (evs.foldl (Sys.stepDA owned deliver) Sys.empty).world.specUtxos owned :=
  (runDA_inv hD evs hev).spendable_safe hc

/-- After every basic trace of the anchored step, every eligible unmined
row with inputs is watched. -/
theorem runDA_watched {deliver : Delivery} (hD : BranchDelivery owned deliver)
    (evs : List Event) (hev : ∀ ev ∈ evs, ev.basic = true) :
    let x := evs.foldl (Sys.stepDA owned deliver) Sys.empty
    ∀ r ∈ x.store.rows, r.block = none → x.store.eligible r = true → r.tx.ins ≠ [] →
      relevant owned (branchArm x.store owned) r.tx = true := by
  intro x r hr hb he hins
  have ⟨h, ha⟩ := runDA_inv_anchored hD evs Sys.empty hev (inv_empty owned) anchored_empty
  exact watched_of_anchored h.ordered h.uniq (fun r hr hb => (h.conf r hr hb).2) ha hr hb he hins

/-! ## The anchored step: every event

The exactness lane covers the whole alphabet except a missed disconnect,
under any mempool delivery and a block delivery that covers the credits.
The store facts the anchor proofs read (ordered, unique rows) come from
the universe of transactions, assumed acyclic as Bitcoin's is. -/

/-- Every input of a universe transaction refers to a smaller id: the
model's numbering, which stands for the acyclic spend graph. -/
def UOrdered (U : TxId → Tx) : Prop := ∀ id, ∀ op ∈ (U id).ins, op.txid < id

theorem XInv.ordered {U : TxId → Tx} (hu : UOrdered U) (h : XInv U owned w s) : s.Ordered := by
  intro r hr op hop
  have hU := h.univ r hr
  exact hu r.tx.id op (by rw [hU]; exact hop)

theorem XInv0.stepA {U : TxId → Tx} {md bd : Delivery} (hb : CreditDelivery owned bd)
    {x : Sys} (h : XInv0 U owned x.world x.store) (ev : Event) (hU : ev.inU U)
    (hap : ev.applied = true) :
    XInv0 U owned (x.stepMBA owned md bd ev).world (x.stepMBA owned md bd ev).store :=
  (h.step hb ev hU hap).prune

theorem runMBA_xinv_anchored {U : TxId → Tx} {md bd : Delivery} (hb : CreditDelivery owned bd)
    (hu : UOrdered U) :
    ∀ (evs : List Event) (x : Sys), (∀ ev ∈ evs, ev.inU U ∧ ev.applied = true) →
      XInv0 U owned x.world x.store → Anchored owned x.store →
      XInv0 U owned (evs.foldl (Sys.stepMBA owned md bd) x).world
        (evs.foldl (Sys.stepMBA owned md bd) x).store ∧
      Anchored owned (evs.foldl (Sys.stepMBA owned md bd) x).store := by
  intro evs
  induction evs with
  | nil => intro x _ h ha; exact ⟨h, ha⟩
  | cons ev evs ih =>
    intro x hev h _
    have ⟨hU, hap⟩ := hev ev List.mem_cons_self
    have h' := h.step (md := md) hb ev hU hap
    exact ih _ (fun e he => hev e (List.mem_cons_of_mem _ he)) h'.prune
      (anchored_prune h'.rowIds (h'.toXInv.ordered hu))

/-- `confirmed_exact` for the anchored step. -/
theorem confirmedA_exact {md bd : Delivery} (hb : CreditDelivery owned bd)
    (U : TxId → Tx) (evs : List Event) (hev : ∀ ev ∈ evs, ev.inU U ∧ ev.applied = true)
    (op : OutPoint) :
    op ∈ (evs.foldl (Sys.stepMBA owned md bd) Sys.empty).store.confirmedCoins owned ↔
      op ∈ (evs.foldl (Sys.stepMBA owned md bd) Sys.empty).world.chainCoins owned := by
  have : ∀ (evs : List Event) (x : Sys), (∀ ev ∈ evs, ev.inU U ∧ ev.applied = true) →
      XInv0 U owned x.world x.store →
      XInv0 U owned (evs.foldl (Sys.stepMBA owned md bd) x).world
        (evs.foldl (Sys.stepMBA owned md bd) x).store := by
    intro evs
    induction evs with
    | nil => intro x _ h; exact h
    | cons ev evs ih =>
      intro x hev h
      have ⟨hU, hap⟩ := hev ev List.mem_cons_self
      exact ih _ (fun e he => hev e (List.mem_cons_of_mem _ he)) (h.stepA hb ev hU hap)
  exact (this evs Sys.empty hev xinv0_empty).exact op

/-- `blockErr_none` for the anchored step. -/
theorem blockErrA_none {md bd : Delivery} (hb : CreditDelivery owned bd)
    (U : TxId → Tx) (evs : List Event) (hev : ∀ ev ∈ evs, ev.inU U ∧ ev.applied = true)
    (txs : List Tx) (hU : ∀ c ∈ txs, U c.id = c) :
    let x := evs.foldl (Sys.stepMBA owned md bd) Sys.empty
    x.blockErr bd x.world.blocks.length txs = none := by
  have : ∀ (evs : List Event) (x : Sys), (∀ ev ∈ evs, ev.inU U ∧ ev.applied = true) →
      XInv0 U owned x.world x.store →
      XInv0 U owned (evs.foldl (Sys.stepMBA owned md bd) x).world
        (evs.foldl (Sys.stepMBA owned md bd) x).store := by
    intro evs
    induction evs with
    | nil => intro x _ h; exact h
    | cons ev evs ih =>
      intro x hev h
      have ⟨hU, hap⟩ := hev ev List.mem_cons_self
      exact ih _ (fun e he => hev e (List.mem_cons_of_mem _ he)) (h.stepA hb ev hU hap)
  exact (this evs Sys.empty hev xinv0_empty).toXInv.blockErr_none hb _ txs _ rfl hU

/-- After every trace of applied events of the anchored step (every event
but a missed disconnect: disconnects, verdicts, deletes and the wallet's
own sends included), the store is anchored. -/
theorem runMBA_anchored {U : TxId → Tx} {md bd : Delivery} (hb : CreditDelivery owned bd)
    (hu : UOrdered U) (evs : List Event) (hev : ∀ ev ∈ evs, ev.inU U ∧ ev.applied = true) :
    Anchored owned (evs.foldl (Sys.stepMBA owned md bd) Sys.empty).store :=
  (runMBA_xinv_anchored hb hu evs Sys.empty hev xinv0_empty anchored_empty).2

/-- After every such trace, every eligible unmined row with inputs pays an
owned script or spends an outpoint of the owned-branch watch set. -/
theorem runMBA_watched {U : TxId → Tx} {md bd : Delivery} (hb : CreditDelivery owned bd)
    (hu : UOrdered U) (evs : List Event) (hev : ∀ ev ∈ evs, ev.inU U ∧ ev.applied = true) :
    let x := evs.foldl (Sys.stepMBA owned md bd) Sys.empty
    ∀ r ∈ x.store.rows, r.block = none → x.store.eligible r = true → r.tx.ins ≠ [] →
      relevant owned (branchArm x.store owned) r.tx = true := by
  intro x r hr hb' he hins
  have ⟨h, ha⟩ := runMBA_xinv_anchored (md := md) hb hu evs Sys.empty hev xinv0_empty
    anchored_empty
  exact watched_of_anchored (h.toXInv.ordered hu) (eq_of_rowIds h.rowIds) h.pub ha hr hb' he hins

end Formal.Wallet

/-! ## The D1 traces under the anchored step

The traces of `Scenarios` section 11, run through `Sys.runA`. Each write
that ends the anchor now deletes the competitor in the same step, so the
store is anchored at every step, and when the competitor confirms the
store lists nothing stale: it no longer holds the row, and the competitor
touches no wallet coin. The coin views agree with the raw run's
(`utxos_prune`). The late notice is refused the same way: the insert
records the competitor and the cleanup in the same write deletes it. -/
namespace Formal.Wallet.Scenarios
open Formal.Wallet

/-- The late notice under the anchored store: the insert, then the
cleanup. -/
def lateNoticeA (x : Sys) (t : Tx) : Sys :=
  { x with store := (x.store.recordUnmined t).prune owned }

/-- Under the anchored step each write that ends the anchor deletes the
competitor, and when it confirms the store lists nothing stale. -/
theorem d1_anchored_no_stale :
    (Sys.runA .ownedBranch owned d1Rewind).store.allAnchored owned = true ∧
    (Sys.runA .ownedBranch owned d1Rewind).store.find tx2.id = none ∧
    staleUnmined (Sys.runA .ownedBranch owned (d1Rewind ++ [.block [tx2]])) = [] ∧
    (Sys.runA .ownedBranch owned (d1Rewind ++ [.block [tx2]])).agrees owned = true ∧
    (Sys.runA .ownedBranch owned d1Verdict).store.allAnchored owned = true ∧
    (Sys.runA .ownedBranch owned d1Verdict).store.find tx2.id = none ∧
    staleUnmined (Sys.runA .ownedBranch owned (d1Verdict ++ [.block [tx2]])) = [] ∧
    (Sys.runA .ownedBranch owned d1Replace).store.allAnchored owned = true ∧
    (Sys.runA .ownedBranch owned d1Replace).store.find d1c.id = none ∧
    staleUnmined (Sys.runA .ownedBranch owned (d1Replace ++ [.block [d1c]])) = [] ∧
    (Sys.runA .ownedBranch owned (d1Replace ++ [.block [d1c]])).agrees owned = true ∧
    (Sys.runA .ownedBranch owned d1Remove).store.allAnchored owned = true ∧
    (Sys.runA .ownedBranch owned d1Remove).store.find tx2.id = none ∧
    staleUnmined (Sys.runA .ownedBranch owned (d1Remove ++ [.block [tx2]])) = [] := by
  decide +kernel

/-- Before the anchor ends, the anchored run keeps the competitor: the
cleanup deletes only rows whose anchor ended. -/
theorem d1_anchored_keeps_live_competitor :
    (Sys.runA .ownedBranch owned (d1Verdict.take 3)).store =
      (Sys.run .ownedBranch owned (d1Verdict.take 3)).store ∧
    (Sys.runA .ownedBranch owned (d1Replace.take 3)).store =
      (Sys.run .ownedBranch owned (d1Replace.take 3)).store := by
  decide +kernel

/-- The late notice under the anchored store leaves the store as it was,
and the competitor's confirmation lists nothing stale. -/
theorem d1_anchored_late_notice :
    (lateNoticeA (runD (delayed .ownedBranch d1c.id) d1Replace) d1c).store =
      (runD (delayed .ownedBranch d1c.id) d1Replace).store ∧
    staleUnmined ((lateNoticeA (runD (delayed .ownedBranch d1c.id) d1Replace) d1c).stepDA
      owned (ruleDelivery .ownedBranch owned) (.block [d1c])) = [] := by
  decide +kernel

end Formal.Wallet.Scenarios
