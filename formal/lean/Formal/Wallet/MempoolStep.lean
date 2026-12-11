import Formal.Wallet.StoreInv
/-!
# 9. The mempool step preserves the invariant

The first of the step proofs; `Weakens`, `BlockStep` and `BlockInv` handle
blocks. It corresponds to recording one unconfirmed transaction
(`ApplyBatchTxWithOps` without a block, with `validateCreateTxInputs` at
`wallet/internal/db/txstore_common.go:1297`).

Recording a new unconfirmed transaction appends one unmined row that no
existing row references (its id is fresh), so every existing row keeps its
eligibility, its ancestors and its ownership. The new row's branch is made
of live transactions, because the backend only accepts a transaction that
can still confirm. The validation in `recordUnmined` never rejects an
accepted transaction under the invariant (`recordUnmined_push`): a parent
that is ineligible is dead, and a dead parent would make the transaction
dead too.
-/
namespace Formal.Wallet
open World Store

namespace Store

/-! ## Appending a row nobody references -/

/-- Append a row. -/
def push (s : Store) (r : Row) : Store := ⟨s.rows ++ [r]⟩

theorem recordUnmined_cases (s : Store) (t : Tx) :
    s.recordUnmined t = s ∨
      (s.find t.id = none ∧ s.invalidParent t = false ∧ s.confirmedConflict t = false ∧
        s.recordUnmined t = s.push ⟨t, .published, none⟩) := by
  unfold recordUnmined
  cases hf : s.find t.id with
  | some _ => exact Or.inl rfl
  | none =>
    simp only
    cases hi : s.invalidParent t <;> cases hc : s.confirmedConflict t <;> simp [push]

section push
variable (s : Store) (t : Tx)
  (hnoref : ∀ r ∈ s.rows, ∀ op ∈ r.tx.ins, op.txid ≠ t.id)

theorem find_push_ne {id : Nat} (hid : id ≠ t.id) (st : Status) (b : Option Nat) :
    (s.push ⟨t, st, b⟩).find id = s.find id := by
  unfold find push
  simp only [List.find?_append]
  cases s.rows.find? (·.tx.id == id) with
  | some _ => rfl
  | none =>
    have h' : (t.id == id) = false := by simpa using (Ne.symm hid)
    simp [List.find?, h']

theorem find_push_self (hf : s.find t.id = none) (st : Status) (b : Option Nat) :
    (s.push ⟨t, st, b⟩).find t.id = some ⟨t, st, b⟩ := by
  unfold find push at *
  simp [List.find?_append, hf]

theorem confirmedConflict_push (st : Status) (x : Tx) :
    (s.push ⟨t, st, none⟩).confirmedConflict x = s.confirmedConflict x := by
  simp [confirmedConflict, push, List.any_append]

include hnoref in
theorem badAncF_push (st : Status) :
    ∀ n, ∀ a ∈ s.rows, badAncF n (s.push ⟨t, st, none⟩) a = badAncF n s a := by
  intro n
  induction n with
  | zero => intro a _; rfl
  | succ n ih =>
    intro a ha
    simp only [badAncF]
    rw [confirmedConflict_push]
    congr 3
    apply any_congr'
    intro op hop
    rw [find_push_ne s t (hnoref a ha op hop)]
    cases hp : s.find op.txid with
    | none => rfl
    | some p => exact ih p (Store.find_spec hp).1

include hnoref in
theorem eligible_push (st : Status) {a : Row} (ha : a ∈ s.rows) :
    (s.push ⟨t, st, none⟩).eligible a = s.eligible a := by
  unfold eligible
  rw [badAncF_push s t hnoref st _ a ha]

include hnoref in
theorem unminedAncF_push (st : Status) :
    ∀ n, ∀ a ∈ s.rows, unminedAncF n (s.push ⟨t, st, none⟩) a = unminedAncF n s a := by
  intro n
  induction n with
  | zero => intro a _; rfl
  | succ n ih =>
    intro a ha
    simp only [unminedAncF]
    congr 1
    apply flatMap_congr'
    intro op hop
    rw [find_push_ne s t (hnoref a ha op hop)]
    cases hp : s.find op.txid with
    | none => rfl
    | some p =>
      simp only
      rw [ih p (Store.find_spec hp).1]

theorem isCredit_push (owned : List Script) {op : OutPoint} (hid : op.txid ≠ t.id)
    (st : Status) (b : Option Nat) :
    (s.push ⟨t, st, b⟩).isCredit owned op = s.isCredit owned op := by
  unfold isCredit
  rw [find_push_ne s t hid]

include hnoref in
theorem ownsSomething_push (owned : List Script) (st : Status) (b : Option Nat)
    {a : Row} (ha : a ∈ s.rows) :
    (s.push ⟨t, st, b⟩).ownsSomething owned a = s.ownsSomething owned a := by
  unfold ownsSomething
  congr 1
  apply any_congr'
  intro op hop
  exact isCredit_push s t owned (hnoref a ha op hop) st b

/-- Appending a row with a new id keeps row ids distinct. -/
theorem rowIds_push (h : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hf : s.find t.id = none) (st : Status) (b : Option Nat) :
    (s.push ⟨t, st, b⟩).rows.Pairwise fun a b => a.tx.id ≠ b.tx.id := by
  refine List.pairwise_append.mpr ⟨h, by simp, ?_⟩
  intro a ha r hr
  simp at hr; subst hr
  exact find_none hf a ha

end push
end Store

variable {owned : List Script} {w : World} {s : Store}

/-! ## The step -/

theorem Inv0.noref (h : Inv0 owned w s) {t : Tx} (hfr : w.fresh t.id = true) :
    ∀ r ∈ s.rows, ∀ op ∈ r.tx.ins, op.txid ≠ t.id := by
  intro r hr op hop heq
  obtain ⟨p, hp, hid⟩ := refs_id h.world (h.rows r hr) op hop
  exact (fresh_iff w t.id).mp hfr p hp (hid.trans heq)

theorem Inv0.no_row_of_fresh (h : Inv0 owned w s) {t : Tx} (hfr : w.fresh t.id = true) :
    s.find t.id = none := by
  cases hf : s.find t.id with
  | none => rfl
  | some p =>
    have ⟨hpm, hpid⟩ := Store.find_spec hf
    exact absurd hpid ((fresh_iff w t.id).mp hfr p.tx (h.rows p hpm))

/-- A relevant transaction the backend accepted is recorded. -/
theorem Inv0.recordUnmined_push (h : Inv0 owned w s) {t : Tx}
    (ha : w.acceptsMempool t = true) :
    s.recordUnmined t = s.push ⟨t, .published, none⟩ := by
  obtain ⟨_, hfr, hrefs, hl⟩ := (acceptsMempool_iff w t).mp ha
  have hf := h.no_row_of_fresh hfr
  have htw : w.confirmed t.id = false := by
    cases hc : w.confirmed t.id with
    | false => rfl
    | true =>
      obtain ⟨c, hc, hid⟩ := (confirmed_iff w t.id).mp hc
      exact absurd hid ((fresh_iff w t.id).mp hfr c (by simp [World.all, hc]))
  have hrk := (refsOk_iff w t).mp hrefs
  have hlu := hl
  rw [live_unfold w h.world.ord t (fun op hop => (hrk op hop).1)] at hlu
  simp only [htw, Bool.false_or, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true]
    at hlu
  have hip : s.invalidParent t = false := by
    cases hi : s.invalidParent t with
    | false => rfl
    | true =>
      simp only [invalidParent, List.any_eq_true] at hi
      obtain ⟨op, hop, hp⟩ := hi
      cases hfp : s.find op.txid with
      | none => rw [hfp] at hp; cases hp
      | some p =>
        rw [hfp] at hp
        simp only [Bool.not_eq_true'] at hp
        have ⟨hpm, _⟩ := Store.find_spec hfp
        have hpd := h.dead_of_not_eligible' hpm hp
        have := hlu.2 op hop
        rw [h.find_world hfp] at this
        simp [hpd] at this
  have hcc : s.confirmedConflict t = false := by
    cases hc : s.confirmedConflict t with
    | false => rfl
    | true =>
      obtain ⟨o, ho, hob, hoc⟩ := (confirmedConflict_iff s t).mp hc
      have := hlu.1
      rw [(chainConflict_iff w t).mpr ⟨o.tx, (h.conf o ho hob).1, hoc⟩] at this
      cases this
  unfold recordUnmined
  simp [hf, hip, hcc, push]

theorem Inv0.not_confirmed_of_fresh (_h : Inv0 owned w s) {t : Tx}
    (hfr : w.fresh t.id = true) : w.confirmed t.id = false := by
  cases hc : w.confirmed t.id with
  | false => rfl
  | true =>
    obtain ⟨c, hc, hid⟩ := (confirmed_iff w t.id).mp hc
    exact absurd hid ((fresh_iff w t.id).mp hfr c (by simp [World.all, hc]))

/-- The mempool step preserves the invariant under any delivery that covers
the credit arm. Watch sufficiency is preserved under any delivery at all,
because the chain does not move. -/
theorem mempoolStepD_inv {deliver : Delivery} (hD : CreditDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) (t : Tx) :
    Inv owned (x.mempoolStepD deliver t).world (x.mempoolStepD deliver t).store := by
  unfold Sys.mempoolStepD
  cases ha : x.world.acceptsMempool t with
  | false => simpa using h
  | true =>
  simp only [ite_true]
  obtain ⟨_, hfr, hrefs, hl⟩ := (acceptsMempool_iff _ t).mp ha
  have hw' := addSeen_winv h.world ha
  have hnoref := h.noref hfr
  have hnc := h.not_confirmed_of_fresh hfr
  have hordt : ∀ op ∈ t.ins, op.txid < t.id := fun op hop => ((refsOk_iff _ t).mp hrefs op hop).1
  have hlt : (x.world.addSeen t).live t = true := by
    rw [live_addSeen h.world t t (refs_id' hrefs)]; exact hl
  have hold : ∀ r ∈ x.store.rows, (x.world.addSeen t).live r.tx = x.world.live r.tx :=
    fun r hr => live_addSeen_old h.world t (h.rows r hr)
  -- A row is never created by `t`, since nothing references a fresh id.
  have hnotchild : ∀ y ∈ x.world.all, ∀ op ∈ y.ins, op.txid ≠ t.id := by
    intro y hy op hop heq
    obtain ⟨p, hp, hid⟩ := refs_id h.world hy op hop
    exact (fresh_iff _ t.id).mp hfr p hp (hid.trans heq)
  -- The store does not change.
  have hsame : t.paysOwned owned = false →
      (∀ op ∈ t.ins, ∀ r ∈ x.store.rows, op ∉ r.tx.ownedOutPoints owned) →
      Inv owned (x.world.addSeen t) x.store := by
    intro hpo hns
    refine ⟨⟨hw', ?_, h.uniq, ?_, ?_, ?_, h.ccPay, h.ccSpend, ?_, h.rowIds⟩, ?_⟩
    · intro r hr; rw [addSeen_all]; exact List.mem_append_left _ (h.rows r hr)
    · intro r hr hb; exact h.conf r hr hb
    · intro r hr hs; rw [hold r hr]; exact h.dead r hr hs
    · intro u hu hpu hlu
      simp only [World.addSeen, List.mem_append, List.mem_singleton] at hu
      rcases hu with hu | hu
      · rw [live_addSeen_old h.world t (by simp [World.all, hu])] at hlu
        exact h.recorded u hu hpu hlu
      · subst hu; rw [hpo] at hpu; cases hpu
    · intro u hu hlu op hop hex
      simp only [World.addSeen, List.mem_append, List.mem_singleton] at hu
      rcases hu with hu | hu
      · rw [live_addSeen_old h.world t (by simp [World.all, hu])] at hlu
        exact h.mpSpend u hu hlu op hop hex
      · subst hu
        obtain ⟨r, hr, hro⟩ := hex
        exact absurd hro (hns op hop r hr)
    · intro r hr hb he hob; exact h.main r hr hb he hob
  -- The store records `t`.
  have hpush : Inv owned (x.world.addSeen t) (x.store.push ⟨t, .published, none⟩) := by
    have hf := h.no_row_of_fresh hfr
    have hrows' : ∀ r ∈ (x.store.push ⟨t, .published, none⟩).rows,
        r ∈ x.store.rows ∨ r = ⟨t, .published, none⟩ := by
      intro r hr; simpa [push] using hr
    have hin : ∀ r ∈ x.store.rows, r ∈ (x.store.push ⟨t, .published, none⟩).rows := by
      intro r hr; simp [push, hr]
    refine ⟨⟨hw', ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_,
      rowIds_push x.store t h.rowIds hf _ _⟩, ?_⟩
    · intro r hr
      rw [addSeen_all]
      rcases hrows' r hr with hr | hr
      · exact List.mem_append_left _ (h.rows r hr)
      · subst hr; simp
    · intro a ha b hb hid
      rcases hrows' a ha with ha | ha <;> rcases hrows' b hb with hb | hb
      · exact h.uniq a ha b hb hid
      · subst hb; exact absurd hid (Store.find_none hf a ha)
      · subst ha; exact absurd hid.symm (Store.find_none hf b hb)
      · rw [ha, hb]
    · intro r hr hb
      rcases hrows' r hr with hr | hr
      · exact h.conf r hr hb
      · subst hr; cases hb
    · intro r hr hs
      rcases hrows' r hr with hr | hr
      · rw [hold r hr]; exact h.dead r hr hs
      · subst hr; cases hs
    · intro u hu hpu hlu
      simp only [World.addSeen, List.mem_append, List.mem_singleton] at hu
      rcases hu with hu | hu
      · rw [live_addSeen_old h.world t (by simp [World.all, hu])] at hlu
        obtain ⟨r, hr, hid⟩ := h.recorded u hu hpu hlu
        exact ⟨r, hin r hr, hid⟩
      · subst hu; exact ⟨⟨u, .published, none⟩, by simp [push], rfl⟩
    · intro d hd hpd
      obtain ⟨r, hr, hid, hb⟩ := h.ccPay d hd hpd
      exact ⟨r, hin r hr, hid, hb⟩
    · intro d hd op hop hex
      obtain ⟨r, hr, hro⟩ := hex
      rcases hrows' r hr with hr' | hr'
      · obtain ⟨q, hq, hid, hb⟩ := h.ccSpend d hd op hop ⟨r, hr', hro⟩
        exact ⟨q, hin q hq, hid, hb⟩
      · subst hr'
        have := ((Tx.mem_ownedOutPoints owned t op).mp hro).1
        exact absurd this (hnotchild d (World.mem_all.mpr (Or.inl hd)) op hop)
    · intro u hu hlu op hop hex
      obtain ⟨r, hr, hro⟩ := hex
      simp only [World.addSeen, List.mem_append, List.mem_singleton] at hu
      rcases hu with hu | hu
      · rw [live_addSeen_old h.world t (by simp [World.all, hu])] at hlu
        rcases hrows' r hr with hr' | hr'
        · obtain ⟨q, hq, hid⟩ := h.mpSpend u hu hlu op hop ⟨r, hr', hro⟩
          exact ⟨q, hin q hq, hid⟩
        · subst hr'
          have := ((Tx.mem_ownedOutPoints owned t op).mp hro).1
          exact absurd this (hnotchild u (by simp [World.all, hu]) op hop)
      · subst hu; exact ⟨⟨u, .published, none⟩, by simp [push], rfl⟩
    · intro r hr hb he hob
      have hcc : (x.world.addSeen t).chainConflict r.tx = x.world.chainConflict r.tx := rfl
      rw [hcc]
      have hrw' : ∀ y ∈ (x.store.push ⟨t, .published, none⟩).rows,
          y.tx ∈ (x.world.addSeen t).all := by
        intro y hy
        rw [addSeen_all]
        rcases hrows' y hy with hy | hy
        · exact List.mem_append_left _ (h.rows y hy)
        · subst hy; simp
      -- Liveness in the new world rules out a confirmed competitor.
      have hlive_ok : (x.world.addSeen t).live r.tx = true →
          x.world.chainConflict r.tx = false := by
        intro hl'
        exact not_chainConflict_of_live hw' (hrw' r hr) hl'
      obtain ⟨o, ho, y, hy, hyid⟩ := (onOwnedBranch_iff _ owned r).mp hob
      have ⟨hom, hoe, hob', hoo⟩ := (mem_ownedUnmined _ owned o).mp ho
      rcases hrows' o hom with ho' | ho'
      · -- The owner is an old row: its branch is unchanged.
        rcases hrows' r hr with hr' | hr'
        · apply h.main r hr' hb
          · rw [← eligible_push x.store t hnoref .published hr']; exact he
          · apply (onOwnedBranch_iff _ owned r).mpr
            refine ⟨o, (mem_ownedUnmined _ owned o).mpr ⟨ho', ?_, hob', ?_⟩, y, ?_, hyid⟩
            · rw [← eligible_push x.store t hnoref .published ho']; exact hoe
            · rw [← ownsSomething_push x.store t hnoref owned .published none ho']; exact hoo
            · rw [← unminedAncF_push x.store t hnoref .published _ o ho']; exact hy
        · subst hr'; exact hlive_ok hlt
      · -- The owner is the new row: its branch is live.
        have hinv' : Inv owned (x.world.addSeen t) (x.store.push ⟨t, .published, none⟩) →
            True := fun _ => trivial
        clear hinv'
        have hord' : (x.store.push ⟨t, .published, none⟩).Ordered :=
          fun y hy => hw'.ord y.tx (hrw' y hy)
        -- Walk the new row's ancestors.
        have hwalk : ∀ k, ∀ a ∈ (x.store.push ⟨t, .published, none⟩).rows, a.tx.id < k →
            (x.world.addSeen t).live a.tx = true →
            ∀ z ∈ (x.store.push ⟨t, .published, none⟩).unminedAnc a,
              (x.world.addSeen t).live z.tx = true := by
          intro k
          induction k with
          | zero => intro a _ hk; omega
          | succ k ih =>
            intro a ha hk hla z hz
            rcases (mem_unminedAnc _ hord' a (hord' a ha) z).mp hz with hz | hz
            · subst hz; exact hla
            · obtain ⟨op, hop, p, hp, _, _, hzp⟩ := hz
              have ⟨hpm, hpid⟩ := Store.find_spec hp
              have hpl := live_parent hw' (hrw' a ha) hla hop (hrw' p hpm) hpid
              have := hord' a ha op hop
              exact ih p hpm (by omega) hpl z hzp
        subst ho'
        have hyl := hwalk (t.id + 1) _ hom (by simp) hlt y hy
        -- `y` and `r` are the same world transaction.
        have hym : y ∈ (x.store.push ⟨t, .published, none⟩).rows := by
          have hord'' := hord'
          have : ∀ k, ∀ a ∈ (x.store.push ⟨t, .published, none⟩).rows, a.tx.id < k →
              ∀ z ∈ (x.store.push ⟨t, .published, none⟩).unminedAnc a,
                z ∈ (x.store.push ⟨t, .published, none⟩).rows := by
            intro k
            induction k with
            | zero => intro a _ hk; omega
            | succ k ih =>
              intro a ha hk z hz
              rcases (mem_unminedAnc _ hord'' a (hord'' a ha) z).mp hz with hz | hz
              · subst hz; exact ha
              · obtain ⟨op, hop, p, hp, _, _, hzp⟩ := hz
                have ⟨hpm, _⟩ := Store.find_spec hp
                have := hord'' a ha op hop
                exact ih p hpm (by omega) z hzp
          exact this (t.id + 1) _ hom (by simp) y hy
        have hyr : y.tx = r.tx := hw'.uniq y.tx (hrw' y hym) r.tx (hrw' r hr) hyid
        exact hlive_ok (hyr ▸ hyl)
  -- Combine.
  simp only [World.addSeen] at hsame hpush
  cases hdel : deliver x t with
  | true =>
    simp only [ite_true]
    rw [h.recordUnmined_push ha]
    exact hpush
  | false =>
    simp only [Bool.false_eq_true, ite_false]
    apply hsame
    · cases hpo : t.paysOwned owned with
      | false => rfl
      | true =>
        have := hD x t (by simp [relevant, hpo])
        rw [hdel] at this; cases this
    · intro op hop r hr hro
      have hca := h.creditArm_of_live_spender hordt hnc hl hop hr hro
      have := hD x t (by
        simp only [relevant, Bool.or_eq_true, List.any_eq_true, List.contains_iff_mem]
        exact Or.inr ⟨op, hop, hca⟩)
      rw [hdel] at this; cases this

end Formal.Wallet
