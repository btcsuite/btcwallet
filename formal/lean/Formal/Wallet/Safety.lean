import Formal.Wallet.BlockInv
/-!
# 13. Safety: no phantom coin

`BlockInv` proved that the invariant holds after every trace; this file
draws the consequence a user cares about. `Rebroadcast` (next) extends the
invariant to the #1631 verdict.

Under the invariant, every wallet coin the store lists is a spec coin,
provided the store holds every unconfirmed parent of its eligible unmined
rows (`Closed`). The closure hypothesis is what the payment-parent and
orphan scenarios violate: a recorded child of an unrecorded, dead foreign
parent stays eligible, because nothing in the store says its parent died.

The proof has two halves. A listed coin is unspent in the spec
(`Inv0.not_spent`): a confirmed spender is a confirmed row, a live
unconfirmed spender is an eligible row, and either would claim it. Its
creator is live in the spec (`Inv.live_of_branch`): a confirmed creator is
on the chain, and an unconfirmed one is an eligible owned row, whose
ancestry is recorded (by `Closed`) and free of confirmed competitors (by
`main`).

Only the second half needs the watch rule. `Inv0.utxos_safe` states safety
from `Inv0` and `OwnedLive` (every eligible unmined owned row is live), and
`Inv.ownedLive_of_closed` is the route through `Closed`.

The target is `specUtxos`, not `specSpendable`. In the trace of
`Scenarios.replacement_first_every_rule_overselects` every rule lists `2:0` as
spendable while the spec calls it contested: tx2 arrived before tx1 and was
not relevant then, so no store holds it. The spendable view is a policy on
top of the coins; the coins are what must not be wrong.
-/
namespace Formal.Wallet
open World Store

variable {owned : List Script} {w : World} {s : Store}

/-! ## Closure -/

/-- Every unconfirmed parent of an eligible unmined row is itself a row. -/
def Closed (w : World) (s : Store) : Prop :=
  ∀ r ∈ s.rows, r.block = none → s.eligible r = true →
    ∀ op ∈ r.tx.ins, w.confirmed op.txid = false → ∃ q ∈ s.rows, q.tx.id = op.txid

theorem mem_utxos (s : Store) (owned : List Script) (op : OutPoint) :
    op ∈ s.utxos owned ↔ ∃ r ∈ s.rows, s.claimCounts r = true ∧
      op ∈ r.tx.ownedOutPoints owned ∧ s.claimed op = false := by
  simp [utxos, List.mem_filter, List.mem_flatMap, and_assoc]

/-- Membership in `txs` is membership in `all`, in a valid world. -/
theorem mem_txs (hw : WInv w) {t : Tx} : t ∈ w.txs ↔ t ∈ w.all := by
  simp only [txs, unconf, List.mem_append, List.mem_filter, Bool.not_eq_true']
  constructor
  · rintro (h | ⟨h, _⟩)
    · exact World.mem_all.mpr (Or.inl h)
    · exact World.mem_all.mpr (Or.inr h)
  · intro h
    cases hc : w.confirmed t.id with
    | true => exact Or.inl (mem_chain_of_confirmed hw h hc)
    | false =>
      rcases World.mem_all.mp h with h | h
      · rw [(confirmed_iff w t.id).mpr ⟨t, h, rfl⟩] at hc; cases hc
      · exact Or.inr ⟨h, by simp [hc]⟩

theorem mem_specUtxos (hw : WInv w) (owned : List Script) (op : OutPoint) :
    op ∈ w.specUtxos owned ↔ ∃ t ∈ w.all, w.live t = true ∧
      op ∈ t.ownedOutPoints owned ∧ w.spent op = false := by
  simp only [specUtxos, List.mem_flatMap, List.mem_filter, mem_txs hw]
  constructor
  · rintro ⟨t, ⟨ht, hl⟩, hop, hs⟩
    exact ⟨t, ht, hl, hop, by simpa using hs⟩
  · rintro ⟨t, ht, hl, hop, hs⟩
    exact ⟨t, ⟨ht, hl⟩, hop, by simpa using hs⟩

/-! ## Listed creators are live -/

/-- An unmined live-status parent of a row on an unmined branch is on the
branch. -/
theorem Inv0.anc_parent (h : Inv0 owned w s) :
    ∀ k, ∀ o ∈ s.rows, o.tx.id < k → ∀ x ∈ s.unminedAnc o, ∀ op ∈ x.tx.ins,
      ∀ p, s.find op.txid = some p → p.block = none → p.status.isLive = true →
        p ∈ s.unminedAnc o := by
  intro k
  induction k with
  | zero => intro o _ hk; omega
  | succ k ih =>
    intro o ho hk x hx op hop p hp hpb hpl
    have hpself : p ∈ s.unminedAnc p := by
      have ⟨hpm, _⟩ := Store.find_spec hp
      exact (mem_unminedAnc s h.ordered p (h.ins_lt hpm) p).mpr (Or.inl rfl)
    rcases (mem_unminedAnc s h.ordered o (h.ins_lt ho) x).mp hx with rfl | hx
    · exact (mem_unminedAnc s h.ordered x (h.ins_lt ho) p).mpr
        (Or.inr ⟨op, hop, p, hp, hpb, hpl, hpself⟩)
    · obtain ⟨op', hop', p', hp', hpb', hpl', hxp'⟩ := hx
      have ⟨hpm', hpid'⟩ := Store.find_spec hp'
      have hlt := h.ins_lt ho op' hop'
      have := ih p' hpm' (by omega) x hxp' op hop p hp hpb hpl
      exact (mem_unminedAnc s h.ordered o (h.ins_lt ho) p).mpr
        (Or.inr ⟨op', hop', p', hp', hpb', hpl', this⟩)

/-- Under the invariant and closure, every eligible unmined row on an owned
branch is live in the spec. -/
theorem Inv.live_of_branch (h : Inv owned w s) (hc : Closed w s) :
    ∀ k, ∀ x ∈ s.rows, x.tx.id < k → x.block = none → s.eligible x = true →
      s.onOwnedBranch owned x = true → w.live x.tx = true := by
  intro k
  induction k with
  | zero => intro x _ hk; omega
  | succ k ih =>
    intro x hx hk hb he hob
    have hxw := h.rows x hx
    cases hconf : w.confirmed x.tx.id with
    | true => exact live_of_chain x.tx (mem_chain_of_confirmed h.world hxw hconf)
    | false =>
      have hmain := h.main x hx hb he hob
      have hbad : s.bad x = false := by
        simp only [eligible_eq, hb, Option.isSome_none, Bool.false_or, Bool.and_eq_true,
          Bool.not_eq_true'] at he
        exact he.2
      rw [bad_unfold s h.ordered x (h.ins_lt hx)] at hbad
      simp only [Bool.or_eq_false_iff, Bool.not_eq_false', hb, Option.isNone_none,
        Bool.true_and, List.any_eq_false] at hbad
      obtain ⟨o, hoU, y, hy, hyid⟩ := (onOwnedBranch_iff s owned x).mp hob
      have ⟨hom, _, _, _⟩ := (mem_ownedUnmined s owned o).mp hoU
      have hym : y ∈ s.rows := h.mem_unminedAnc_rows (o.tx.id + 1) o hom (by omega) y hy
      have hyx : y = x := h.uniq y hym x hx hyid
      subst hyx
      rw [live_unfold w h.world.ord y.tx (h.ins_lt hx)]
      simp only [hconf, hmain, Bool.false_or, Bool.not_false, Bool.true_and,
        List.all_eq_true]
      intro op hop
      obtain ⟨p, hp, hpid, hidx⟩ := h.world.refs y.tx hxw op hop
      rw [← hpid, find_of_mem h.world.uniq hp]
      simp only [hidx, decide_true, Bool.true_and]
      cases hpc : w.confirmed p.id with
      | true => exact live_of_chain p (mem_chain_of_confirmed h.world hp hpc)
      | false =>
        obtain ⟨q, hq, hqid⟩ := hc y hx hb he op hop (hpid ▸ hpc)
        have hqp : q.tx = p := h.world.uniq q.tx (h.rows q hq) p hp (hqid.trans hpid.symm)
        have hfq : s.find op.txid = some q := hqid ▸ find_of_mem h.uniq hq
        have hqb : q.block = none := by
          cases hqb : q.block with
          | none => rfl
          | some _ =>
            have := (h.conf q hq (by simp [hqb])).1
            rw [hqp] at this
            rw [(confirmed_iff w p.id).mpr ⟨p, this, rfl⟩] at hpc
            cases hpc
        have hqbad' := hbad.2.2 op hop
        rw [hfq] at hqbad'
        have hqbad : s.bad q = false := by simpa using hqbad'
        have hql : q.status.isLive = true := by
          have := hqbad
          rw [bad_unfold s h.ordered q (h.ins_lt hq)] at this
          simp only [Bool.or_eq_false_iff, Bool.not_eq_false'] at this
          exact this.1
        have hqe : s.eligible q = true := by simp [eligible_eq, hql, hqbad]
        have hqo : s.onOwnedBranch owned q = true :=
          (onOwnedBranch_iff s owned q).mpr ⟨o, hoU, q,
            h.anc_parent (o.tx.id + 1) o hom (by omega) y hy op hop q hfq hqb hql, rfl⟩
        have hlt := h.ins_lt hx op hop
        rw [← hqp]
        exact ih q hq (by omega) hqb hqe hqo

/-! ## Listed coins are unspent -/

/-- A coin the store lists as unclaimed is unspent in the spec: a confirmed
spender is a confirmed row (confirmed completeness) and a live unconfirmed
spender is an eligible row (`mpSpend`), and either claims the coin. -/
theorem Inv0.not_spent (h : Inv0 owned w s) {r : Row} (hr : r ∈ s.rows) {op : OutPoint}
    (hro : op ∈ r.tx.ownedOutPoints owned) (hcl : s.claimed op = false) :
    w.spent op = false := by
  have hclaim : ∀ q ∈ s.rows, s.claimCounts q = true → op ∈ q.tx.ins → False := by
    intro q hq hqc hop
    have : s.claimed op = true := by
      simp only [claimed, List.any_eq_true, Bool.and_eq_true, Tx.spends_iff]
      exact ⟨q, hq, hqc, hop⟩
    rw [hcl] at this; cases this
  simp only [spent, Bool.or_eq_false_iff, List.any_eq_false, Tx.spends_iff]
  constructor
  · intro d hd hop
    obtain ⟨q, hq, hqid, hqb⟩ := h.ccSpend d hd op hop ⟨r, hr, hro⟩
    have hqd : q.tx = d := h.world.uniq q.tx (h.rows q hq) d
      (World.mem_all.mpr (Or.inl hd)) hqid
    have hqs := (h.conf q hq hqb).2
    apply hclaim q hq _ (hqd ▸ hop)
    simp [claimCounts, hqs, Status.isLive, hqb]
  · intro u hu hop
    simp only [liveUnconf, unconf, List.mem_filter, Bool.not_eq_true'] at hu
    obtain ⟨⟨hus, hnc⟩, hul⟩ := hu
    obtain ⟨q, hq, hqid⟩ := h.mpSpend u hus hul op hop ⟨r, hr, hro⟩
    have hqu : q.tx = u := h.world.uniq q.tx (h.rows q hq) u
      (World.mem_all.mpr (Or.inr hus)) hqid
    cases he : s.eligible q with
    | false =>
      have := h.dead_of_not_eligible' hq he
      rw [hqu, hul] at this; cases this
    | true =>
      apply hclaim q hq _ (hqu ▸ hop)
      simp only [eligible_eq, Bool.and_eq_true] at he
      simp [claimCounts, he.1, eligible_eq, he.2]

/-! ## The safety theorems -/

/-- Every eligible unmined owned row is live in the spec. This is the
weakest hypothesis the safety proof uses; `Closed` is one way to get it
under `Inv`, and the #1631 verdict is another (`Rebroadcast`). -/
def OwnedLive (owned : List Script) (w : World) (s : Store) : Prop :=
  ∀ r ∈ s.rows, r.block = none → s.eligible r = true →
    s.ownsSomething owned r = true → w.live r.tx = true

/-- Under `Inv` and `Closed` every eligible unmined owned row is live. -/
theorem Inv.ownedLive_of_closed (h : Inv owned w s) (hc : Closed w s) :
    OwnedLive owned w s := by
  intro r hr hb he hown
  have hoU : r ∈ s.ownedUnmined owned := (mem_ownedUnmined s owned r).mpr ⟨hr, he, hb, hown⟩
  have hself : r ∈ s.unminedAnc r :=
    (mem_unminedAnc s h.ordered r (h.ins_lt hr) r).mpr (Or.inl rfl)
  exact h.live_of_branch hc (r.tx.id + 1) r hr (by omega) hb he
    ((onOwnedBranch_iff s owned r).mpr ⟨r, hoU, r, hself, rfl⟩)

/-- Safety from `Inv0` alone, given that owned rows are live: the watch
rule enters only through how `OwnedLive` is obtained. -/
theorem Inv0.utxos_safe (h : Inv0 owned w s) (hl : OwnedLive owned w s) :
    ∀ op ∈ s.utxos owned, op ∈ w.specUtxos owned := by
  intro op hop
  obtain ⟨r, hr, hrc, hro, hcl⟩ := (mem_utxos s owned op).mp hop
  refine (mem_specUtxos h.world owned op).mpr ⟨r.tx, h.rows r hr, ?_, hro,
    h.not_spent hr hro hcl⟩
  have hrc' := hrc
  simp only [claimCounts, Bool.and_eq_true, Bool.or_eq_true] at hrc'
  obtain ⟨_, hb | he⟩ := hrc'
  · exact live_of_chain r.tx (h.conf r hr hb).1
  · cases hb : r.block with
    | some _ => exact live_of_chain r.tx (h.conf r hr (by simp [hb])).1
    | none =>
      exact hl r hr hb he (by simp [ownsSomething, Tx.paysOwned_of_mem hro])

/-- Safety: under the invariant and closure, every wallet coin the store
lists is a spec wallet coin. -/
theorem Inv.utxos_safe (h : Inv owned w s) (hc : Closed w s) :
    ∀ op ∈ s.utxos owned, op ∈ w.specUtxos owned :=
  h.toInv0.utxos_safe (h.ownedLive_of_closed hc)

theorem mem_spendable_utxos (s : Store) (owned : List Script) :
    ∀ op ∈ s.spendable owned, op ∈ s.utxos owned := by
  intro op hop
  simp only [spendable, utxos, List.mem_flatMap, List.mem_filter, Bool.and_eq_true] at hop ⊢
  obtain ⟨r, ⟨hr, hrc, _⟩, hop⟩ := hop
  exact ⟨r, ⟨hr, hrc⟩, hop⟩

/-- Safety for the spendable view. -/
theorem Inv.spendable_safe (h : Inv owned w s) (hc : Closed w s) :
    ∀ op ∈ s.spendable owned, op ∈ w.specUtxos owned :=
  fun op hop => h.utxos_safe hc op (mem_spendable_utxos s owned op hop)

/-- The run-level safety theorem: for every trace of mempool, block and drop
events, under every delivery that covers the owned-branch watch set, a store
closed over the unconfirmed parents of its eligible unmined rows lists no
phantom coin. -/
theorem runD_safe {deliver : Delivery} (hD : BranchDelivery owned deliver)
    (evs : List Event) (hev : ∀ ev ∈ evs, ev.basic = true)
    (hc : Closed (evs.foldl (Sys.stepD deliver) Sys.empty).world
      (evs.foldl (Sys.stepD deliver) Sys.empty).store) :
    ∀ op ∈ (evs.foldl (Sys.stepD deliver) Sys.empty).store.spendable owned,
      op ∈ (evs.foldl (Sys.stepD deliver) Sys.empty).world.specUtxos owned :=
  (runD_inv hD evs Sys.empty hev (inv_empty owned)).spendable_safe hc

end Formal.Wallet
