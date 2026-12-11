import Formal.Wallet.BlockStep
/-!
# 12. The block step preserves the invariant

With `Weakens` and the row-map form of `handleTxConflicts` from `BlockStep`,
this file proves that one valid block transaction keeps `Inv`, then lifts
that to whole blocks and to whole traces of mempool, block and drop events
(`run_inv`). `Safety` (next) turns the invariant into the no-phantom
theorem.

The proof follows the three ways `recordMined`
(`wallet/internal/db/txstore_common.go`, `checkReuseCreateTx` at `:1057`
and `handleTxConflicts` at `:1247`) can go:

* `c` is not delivered. Then it spends no watched outpoint, so it competes
  with no eligible owned-branch row and spends no wallet coin; the store is
  unchanged and the world change only kills transactions.
* `c` has an unmined row (case E). The row is confirmed in place. Its status
  was live, because `c` is live and a non-live row is dead (`dead`).
* `c` has no row (case N). A confirmed row is pushed. No row can spend an
  owned output of `c`: such a spender would make `c` a live seen payment,
  which `recorded` says is a row.

In both delivered cases the result of the first write is a weakening with
only `c.id` newly confirmed, and `handleConflicts_inv` finishes: the rows
that lose their live status are competitors of `c` and their descendants,
all dead, and every surviving eligible owned-branch row was one before.
The two remaining shapes of `recordMined` (an already confirmed row, a
confirmed conflict) are ruled out by ingest validity.
-/
namespace Formal.Wallet
open World Store

variable {owned : List Script} {w : World} {s : Store}

/-! ## Case: `c` is not delivered

The first lemma is where `BranchDelivery` is used: every input of an
eligible unmined owned-branch row is in `branchArm`, so a confirmed
competitor of such a row would have been delivered. -/

/-- An input of an eligible unmined row on an owned branch is in the
owned-branch arm. -/
theorem Inv0.branchArm_of_branch (h : Inv0 owned w s) {r : Row} (hr : r ∈ s.rows)
    (hb : r.block = none) (he : s.eligible r = true) (hob : s.onOwnedBranch owned r = true)
    {op : OutPoint} (hop : op ∈ r.tx.ins) : op ∈ branchArm s owned := by
  have hbad : s.bad r = false := by
    simp only [eligible_eq, hb, Option.isSome_none, Bool.false_or, Bool.and_eq_true,
      Bool.not_eq_true'] at he
    exact he.2
  have hbad' := hbad
  rw [bad_unfold s h.ordered r (h.ins_lt hr)] at hbad'
  simp only [Bool.or_eq_false_iff, Bool.not_eq_false', hb, Option.isNone_none,
    Bool.true_and, List.any_eq_false] at hbad'
  simp only [branchArm, List.mem_append]
  cases hc : s.isCredit owned op with
  | false =>
    right
    exact (mem_foreignArm s owned _ op).mpr ⟨r, hr, he, hb, hob, hop, hc⟩
  | true =>
    left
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
        have ⟨hpm, hpid⟩ := Store.find_spec hfp
        apply (mem_creditArm s owned op).mpr
        refine ⟨p, hpm, ?_, ?_, ?_⟩
        · -- The parent is eligible: confirmed, or not bad.
          have hpb : s.bad p = false := by
            have := hbad'.2.2 op hop
            rw [hfp] at this
            simpa using this
          cases hpbk : p.block with
          | some _ =>
            have := (h.conf p hpm (by simp [hpbk])).2
            simp [eligible_eq, this, Status.isLive, hpbk]
          | none =>
            have hpb' := hpb
            rw [bad_unfold s h.ordered p (h.ins_lt hpm)] at hpb'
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
            have := h.uniq q hq r hr heq
            rw [this, hb] at hqb; cases hqb
          have : s.confirmedConflict r.tx = true :=
            (confirmedConflict_iff s r.tx).mpr
              ⟨q, hq, hqb, (Tx.conflicts_iff q.tx r.tx).mpr ⟨hne, op, hopq, hop⟩⟩
          rw [this] at hbad'
          simp at hbad'

/-- The world after `c` confirms keeps the old rows' transactions. -/
theorem rows_addChain (h : Inv0 owned w s) (c : Tx) :
    ∀ r ∈ s.rows, r.tx ∈ (w.addChain c).all :=
  fun r hr => addChain_all_mem.mpr (Or.inl (h.rows r hr))

/-- A world transaction that is dead stays dead when a block transaction
confirms (the contrapositive of: liveness in the new world implies liveness
in the old one). -/
theorem dead_addChain (h : Inv0 owned w s) {c : Tx} (ha : w.acceptsBlockTx c = true)
    {x : Tx} (hx : x ∈ w.all) (hd : w.live x = false) : (w.addChain c).live x = false := by
  cases hl : (w.addChain c).live x with
  | false => rfl
  | true =>
    rw [live_addChain' h.world ha (addChain_all_mem.mpr (Or.inl hx)) hl] at hd
    cases hd

/-- The block step when the backend does not deliver `c`. -/
theorem blockTx_not_delivered {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) {c : Tx}
    (ha : x.world.acceptsBlockTx c = true) (hnd : deliver x c = false) :
    Inv owned (x.world.addChain c) x.store := by
  obtain ⟨hnc, _, hrefs, hins⟩ := (acceptsBlockTx_iff _ c).mp ha
  have hw' := addChain_winv h.world ha
  have hrel : relevant owned (branchArm x.store owned) c = false := by
    cases hr : relevant owned (branchArm x.store owned) c with
    | false => rfl
    | true => rw [hD x c hr] at hnd; cases hnd
  have hcred : relevant owned (x.store.creditArm owned) c = false := by
    cases hr : relevant owned (x.store.creditArm owned) c with
    | false => rfl
    | true =>
      rw [relevant_mono (fun op hop => by simp [branchArm, hop]) hr] at hrel
      cases hrel
  simp only [relevant, Bool.or_eq_false_iff, List.any_eq_false, List.contains_iff_mem]
    at hrel hcred
  refine ⟨⟨hw', rows_addChain h.toInv0 c, h.uniq, ?_, ?_, ?_, ?_, ?_, ?_, h.rowIds⟩, ?_⟩
  · intro r hr hb
    have := h.conf r hr hb
    exact ⟨by rw [addChain_chain]; exact List.mem_append_left _ this.1, this.2⟩
  · intro r hr hs; exact dead_addChain h.toInv0 ha (h.rows r hr) (h.dead r hr hs)
  · intro u hu hpu hlu
    exact h.recorded u hu hpu
      (live_addChain' h.world ha (addChain_all_mem.mpr (Or.inl (World.mem_all.mpr (Or.inr hu)))) hlu)
  · intro t ht hpt
    rw [addChain_chain] at ht
    rcases List.mem_append.mp ht with ht | ht
    · exact h.ccPay t ht hpt
    · simp at ht; subst ht; rw [hcred.1] at hpt; cases hpt
  · intro d hd op hop hex
    rw [addChain_chain] at hd
    rcases List.mem_append.mp hd with hd | hd
    · exact h.ccSpend d hd op hop hex
    · simp at hd; subst hd
      obtain ⟨r, hr, hro⟩ := hex
      exfalso
      apply hcred.2 op hop
      have hrid := ((Tx.mem_ownedOutPoints owned r.tx op).mp hro).1
      obtain ⟨o, hoo, hos⟩ := ((Tx.mem_ownedOutPoints owned r.tx op).mp hro).2
      apply (mem_creditArm _ owned op).mpr
      refine ⟨r, hr, ?_, hro, ?_⟩
      · -- The parent is confirmed and pays the wallet, so it is a confirmed row.
        have hrc := mem_chain_of_confirmed h.world (h.rows r hr) (hrid ▸ (hins op hop).1)
        have hpay : r.tx.paysOwned owned = true := by
          simp only [Tx.paysOwned, List.any_eq_true]
          exact ⟨o, List.mem_of_getElem? hoo, hos⟩
        obtain ⟨q, hq, hqid, hqb⟩ := h.ccPay r.tx hrc hpay
        have hqr := h.uniq q hq r hr hqid
        subst hqr
        have := (h.conf q hq hqb).2
        simp [eligible_eq, this, Status.isLive, hqb]
      · intro q hq hqb hopq
        exact (hins op hop).2 q.tx (h.conf q hq hqb).1 hopq
  · intro u hu hlu op hop hex
    exact h.mpSpend u hu
      (live_addChain' h.world ha (addChain_all_mem.mpr (Or.inl (World.mem_all.mpr (Or.inr hu)))) hlu)
      op hop hex
  · intro r hr hb he hob
    cases hcc : (x.world.addChain c).chainConflict r.tx with
    | false => rfl
    | true =>
      obtain ⟨d, hd, hdc⟩ := (chainConflict_iff _ r.tx).mp hcc
      rw [addChain_chain] at hd
      rcases List.mem_append.mp hd with hd | hd
      · have := h.main r hr hb he hob
        rw [(chainConflict_iff _ r.tx).mpr ⟨d, hd, hdc⟩] at this
        cases this
      · simp at hd; subst hd
        obtain ⟨_, op, hop1, hop2⟩ := (Tx.conflicts_iff d r.tx).mp hdc
        exact absurd (h.branchArm_of_branch hr hb he hob hop2) (hrel.2 op hop1)

/-! ## Handling the conflicts of a confirmed transaction

Given the store `s1` after `c`'s row is confirmed, as a weakening of `s`,
the conflict pass keeps the invariant. The demoted rows are dead: the roots
conflict `c`, which is on the chain, and the descendants spend outputs of
dead rows. Watch sufficiency transfers back through two weakenings to `s`;
the one new confirmed competitor is `c`, and a row that conflicts `c` was
demoted, so it is not eligible any more. -/

/-- The descendant walk keeps its starting ids. -/
theorem descendantsF_sub (s : Store) :
    ∀ n ids, ∀ id ∈ ids, id ∈ descendantsF n s ids := by
  intro n
  induction n with
  | zero => intro ids id h; exact h
  | succ n ih =>
    intro ids id h
    simp only [descendantsF]
    split
    · exact h
    · exact ih _ _ (List.mem_append_left _ h)

/-- After `c` is recorded as a confirmed row (store `s1`), handling its
conflicts yields a store satisfying the full invariant. -/
theorem handleConflicts_inv {w' : World} {s1 : Store} {c : Tx}
    (h : Inv owned w s) (h1 : Inv0 owned w' s1) (hcw : c ∈ w'.chain)
    (hchain : w'.chain = w.chain ++ [c])
    (hW : Weakens owned (· = c.id) s s1) :
    Inv owned w' (s1.handleConflicts c) := by
  rw [handleConflicts_eq]
  have hft := conflictMap_tx s1 c
  have hfb := conflictMap_block s1 c
  have hmem := mem_mapRows s1 (s1.conflictMap c)
  -- Ids whose status the map may change belong to unmined rows.
  have hQ1 : ∀ id ∈ descendantsF s1.fuel s1 (s1.roots c),
      ∃ r ∈ s1.rows, r.tx.id = id ∧ r.block = none := by
    intro id hid
    refine descendantsF_closed s1 (fun id => ∃ r ∈ s1.rows, r.tx.id = id ∧ r.block = none)
      (fun r hr hb _ _ => ⟨r, hr, rfl, hb⟩) _ _ ?_ id hid
    intro id hid
    obtain ⟨r, hr, hb, _, _, hrid⟩ := (mem_roots s1 c id).mp hid
    exact ⟨r, hr, hrid, hb⟩
  -- And are dead in the new world.
  have hQ2 : ∀ id ∈ descendantsF s1.fuel s1 (s1.roots c),
      ∀ p ∈ w'.all, p.id = id → w'.live p = false := by
    intro id hid
    refine descendantsF_closed s1
      (fun id => ∀ p ∈ w'.all, p.id = id → w'.live p = false) ?_ _ _ ?_ id hid
    · intro r hr _ _ ⟨op, hop, hq⟩ p hp hpid
      have hrp : r.tx = p := h1.world.uniq r.tx (h1.rows r hr) p hp hpid.symm
      subst hrp
      cases hl : w'.live r.tx with
      | false => rfl
      | true =>
        obtain ⟨q, hq', hqid, _⟩ := h1.world.refs r.tx (h1.rows r hr) op hop
        have := hq q hq' hqid
        rw [live_parent h1.world (h1.rows r hr) hl hop hq' hqid] at this
        cases this
    · intro id hid p hp hpid
      obtain ⟨r, hr, _, _, hrc, hrid⟩ := (mem_roots s1 c id).mp hid
      have hrp : r.tx = p := h1.world.uniq r.tx (h1.rows r hr) p hp (hrid.trans hpid.symm)
      subst hrp
      cases hl : w'.live r.tx with
      | false => rfl
      | true =>
        have := not_chainConflict_of_live h1.world (h1.rows r hr) hl
        rw [(chainConflict_iff w' r.tx).mpr ⟨c, hcw, by rw [Tx.conflicts_comm]; exact hrc⟩]
          at this
        cases this
  have hchanged : ∀ r ∈ s1.rows, (s1.conflictMap c r).status ≠ r.status →
      r.block = none ∧ ∀ p ∈ w'.all, p.id = r.tx.id → w'.live p = false := by
    intro r hr hne
    have hin : r.tx.id ∈ descendantsF s1.fuel s1 (s1.roots c) := by
      rcases conflictMap_changed s1 c r hne with h' | h'
      · exact descendantsF_sub s1 _ _ _ h'
      · exact h'
    obtain ⟨r', hr', hrid, hb⟩ := hQ1 _ hin
    have := h1.uniq r' hr' r hr hrid
    subst this
    exact ⟨hb, hQ2 _ hin⟩
  have hInv0 : Inv0 owned w' (s1.mapRows (s1.conflictMap c)) := by
    refine ⟨h1.world, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rowIds_mapRows hft h1.rowIds⟩
    · intro r' hr'
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hft]; exact h1.rows r hr
    · intro a' ha' b' hb' hid
      obtain ⟨a, ha, rfl⟩ := (hmem a').mp ha'
      obtain ⟨b, hb, rfl⟩ := (hmem b').mp hb'
      rw [hft, hft] at hid
      rw [h1.uniq a ha b hb hid]
    · intro r' hr' hb'
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hfb] at hb'
      have := h1.conf r hr hb'
      refine ⟨by rw [hft]; exact this.1, ?_⟩
      by_cases hne : (s1.conflictMap c r).status = r.status
      · rw [hne]; exact this.2
      · have := (hchanged r hr hne).1
        rw [this] at hb'; cases hb'
    · intro r' hr' hs'
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hft]
      by_cases hne : (s1.conflictMap c r).status = r.status
      · rw [hne] at hs'; exact h1.dead r hr hs'
      · exact (hchanged r hr hne).2 r.tx (h1.rows r hr) rfl
    · intro u hu hpu hlu
      obtain ⟨r, hr, hid⟩ := h1.recorded u hu hpu hlu
      exact ⟨_, (hmem _).mpr ⟨r, hr, rfl⟩, by rw [hft]; exact hid⟩
    · intro t ht hpt
      obtain ⟨r, hr, hid, hb⟩ := h1.ccPay t ht hpt
      exact ⟨_, (hmem _).mpr ⟨r, hr, rfl⟩, by rw [hft]; exact hid, by rw [hfb]; exact hb⟩
    · intro d hd op hop ⟨r', hr', hro⟩
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hft] at hro
      obtain ⟨q, hq, hid, hb⟩ := h1.ccSpend d hd op hop ⟨r, hr, hro⟩
      exact ⟨_, (hmem _).mpr ⟨q, hq, rfl⟩, by rw [hft]; exact hid, by rw [hfb]; exact hb⟩
    · intro u hu hlu op hop ⟨r', hr', hro⟩
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hft] at hro
      obtain ⟨q, hq, hid⟩ := h1.mpSpend u hu hlu op hop ⟨r, hr, hro⟩
      exact ⟨_, (hmem _).mpr ⟨q, hq, rfl⟩, by rw [hft]; exact hid⟩
  refine ⟨hInv0, ?_⟩
  -- Watch sufficiency.
  intro r' hr' hb' he' hob'
  have hW2 := weakens_mapRows owned s1 (s1.conflictMap c) hft hfb
    (fun r hs => by
      rcases conflictMap_status s1 c r with h' | h'
      · rw [h']; exact hs
      · exact h')
  have ho1 := h1.ordered
  have ho' := hInv0.ordered
  obtain ⟨r1, hr1, htx1, hb1, he1⟩ :=
    hW2.eligible_mono ho1 ho' h1.uniq hr' hInv0.uniq hb' he'
  have hob1 := hW2.onOwnedBranch_mono ho1 ho' h1.uniq hInv0.uniq hob' r1 hr1 (by rw [htx1])
  obtain ⟨r0, hr0, htx0, hb0, he0⟩ :=
    hW.eligible_mono h.ordered ho1 h.uniq hr1 h1.uniq hb1 he1
  have hob0 := hW.onOwnedBranch_mono h.ordered ho1 h.uniq h1.uniq hob1 r0 hr0 (by rw [htx0])
  have hold := h.main r0 hr0 hb0 he0 hob0
  -- `c` does not compete with `r'`: a competitor of `c` lost its status.
  have hnc : c.conflicts r'.tx = false := by
    cases hcc : c.conflicts r'.tx with
    | false => rfl
    | true =>
      have hr'eq : r' = s1.conflictMap c r1 := by
        have hf' := find_of_mem hInv0.uniq hr'
        rw [find_mapRows s1 _ hft, ← htx1, find_of_mem h1.uniq hr1] at hf'
        simp at hf'; exact hf'.symm
      have hl1 : r1.status.isLive = true := by
        simp only [eligible_eq, Bool.and_eq_true] at he1; exact he1.1
      have := conflictMap_root s1 c r1 hr1 hb1 hl1
        (by rw [Tx.conflicts_comm, htx1]; exact hcc)
      rw [← hr'eq] at this
      simp only [eligible_eq, this, Bool.false_and] at he'
      cases he'
  cases hcc : w'.chainConflict r'.tx with
  | false => rfl
  | true =>
    obtain ⟨d, hd, hdc⟩ := (chainConflict_iff _ _).mp hcc
    rw [hchain] at hd
    rcases List.mem_append.mp hd with hd | hd
    · rw [← htx1, ← htx0] at hdc
      rw [(chainConflict_iff _ _).mpr ⟨d, hd, hdc⟩] at hold
      cases hold
    · simp at hd; subst hd; rw [hnc] at hdc; cases hdc

/-! ## The two delivered cases -/

/-- A transaction paying an owned outpoint pays the wallet. -/
theorem Tx.paysOwned_of_mem {owned : List Script} {t : Tx} {op : OutPoint}
    (h : op ∈ t.ownedOutPoints owned) : t.paysOwned owned = true := by
  obtain ⟨_, o, ho, hs⟩ := (Tx.mem_ownedOutPoints owned t op).mp h
  simp only [Tx.paysOwned, List.any_eq_true]
  exact ⟨o, List.mem_of_getElem? ho, hs⟩

/-- A world transaction with the id of an accepted block transaction is that
transaction. -/
theorem same_id_of_accepts {c : Tx} (ha : w.acceptsBlockTx c = true)
    {x : Tx} (hx : x ∈ w.all) (hid : x.id = c.id) : x = c := by
  obtain ⟨hnc, hseen, _, _⟩ := (acceptsBlockTx_iff w c).mp ha
  rcases World.mem_all.mp hx with hx | hx
  · rw [(confirmed_iff w c.id).mpr ⟨x, hx, hid⟩] at hnc; cases hnc
  · exact hseen x hx hid

/-- Confirm the row with id `id` at height `h`. -/
def confirmRow (id h : Nat) (x : Row) : Row :=
  if x.tx.id == id then { x with status := .published, block := some h } else x

theorem recordMined_existing {c : Tx} {e : Row} {h : Nat} (hf : s.find c.id = some e)
    (hb : e.block = none) :
    s.recordMined c h = (s.mapRows (confirmRow c.id h)).handleConflicts c := by
  unfold recordMined
  rw [hf]
  simp only [hb, Option.isSome_none]
  rfl

theorem recordMined_new {c : Tx} {h : Nat} (hf : s.find c.id = none)
    (hcc : s.confirmedConflict c = false) :
    s.recordMined c h = (s.push ⟨c, .published, some h⟩).handleConflicts c := by
  unfold recordMined
  rw [hf]
  simp only [hcc]
  rfl

/-- Case E of `recordMined`: an existing unmined row of `c` is confirmed. -/
theorem confirm_existing (h : Inv owned w s) {c : Tx} (ha : w.acceptsBlockTx c = true)
    {e : Row} (hf : s.find c.id = some e) (hb : e.block = none) (hgt : Nat) :
    Inv0 owned (w.addChain c) (s.mapRows (confirmRow c.id hgt)) ∧
      Weakens owned (· = c.id) s (s.mapRows (confirmRow c.id hgt)) := by
  have hcl := live_of_acceptsBlockTx h.world ha
  have hw' := addChain_winv h.world ha
  have ⟨hem, heid⟩ := Store.find_spec hf
  have hetx : e.tx = c := same_id_of_accepts ha (h.rows e hem) heid
  have hel : e.status.isLive = true := by
    cases hs : e.status.isLive with
    | true => rfl
    | false => have := h.dead e hem hs; rw [hetx, hcl] at this; cases this
  have hft : ∀ r, (confirmRow c.id hgt r).tx = r.tx := by
    intro r; unfold confirmRow; split <;> rfl
  have hfo : ∀ r, r.tx.id ≠ c.id → confirmRow c.id hgt r = r := by
    intro r hne; unfold confirmRow; simp [hne]
  have hfc : ∀ r, r.tx.id = c.id → confirmRow c.id hgt r =
      { r with status := .published, block := some hgt } := by
    intro r heq; unfold confirmRow; simp [heq]
  have hmem := mem_mapRows s (confirmRow c.id hgt)
  -- The image of an old row: same tx, and a confirmed block if the old one was.
  have himg : ∀ r, ((confirmRow c.id hgt r).block.isSome = true ∨ r.block.isSome = false) ∧
      (r.block.isSome = true → (confirmRow c.id hgt r).block.isSome = true) := by
    intro r
    by_cases hr : r.tx.id = c.id
    · rw [hfc r hr]; simp
    · rw [hfo r hr]; cases r.block.isSome <;> simp
  have hcRow : ∃ r ∈ (s.mapRows (confirmRow c.id hgt)).rows, r.tx.id = c.id ∧
      r.block.isSome = true :=
    ⟨_, (hmem _).mpr ⟨e, hem, rfl⟩, by rw [hft]; exact heid, by rw [hfc e heid]; rfl⟩
  have hall : ∀ {u}, u ∈ w.seen → u ∈ (w.addChain c).all :=
    fun hu => addChain_all_mem.mpr (Or.inl (World.mem_all.mpr (Or.inr hu)))
  refine ⟨⟨hw', ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rowIds_mapRows hft h.rowIds⟩, ?_⟩
  · intro r' hr'
    obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
    rw [hft]; exact rows_addChain h.toInv0 c r hr
  · intro a' ha' b' hb' hid
    obtain ⟨a, ha, rfl⟩ := (hmem a').mp ha'
    obtain ⟨b, hb, rfl⟩ := (hmem b').mp hb'
    rw [hft, hft] at hid
    rw [h.uniq a ha b hb hid]
  · intro r' hr' hb'
    obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
    by_cases hrc : r.tx.id = c.id
    · rw [hfc r hrc]
      have : r = e := h.uniq r hr e hem (hrc.trans heid.symm)
      subst this
      refine ⟨?_, rfl⟩
      show r.tx ∈ (w.addChain c).chain
      rw [hetx, addChain_chain]; simp
    · rw [hfo r hrc] at hb' ⊢
      have := h.conf r hr hb'
      exact ⟨by rw [addChain_chain]; exact List.mem_append_left _ this.1, this.2⟩
  · intro r' hr' hs'
    obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
    by_cases hrc : r.tx.id = c.id
    · rw [hfc r hrc] at hs'; cases hs'
    · rw [hfo r hrc] at hs' ⊢
      exact dead_addChain h.toInv0 ha (h.rows r hr) (h.dead r hr hs')
  · intro u hu hpu hlu
    obtain ⟨r, hr, hid⟩ := h.recorded u hu hpu (live_addChain' h.world ha (hall hu) hlu)
    exact ⟨_, (hmem _).mpr ⟨r, hr, rfl⟩, by rw [hft]; exact hid⟩
  · intro t ht hpt
    rw [addChain_chain] at ht
    rcases List.mem_append.mp ht with ht | ht
    · obtain ⟨r, hr, hid, hb⟩ := h.ccPay t ht hpt
      exact ⟨_, (hmem _).mpr ⟨r, hr, rfl⟩, by rw [hft]; exact hid, (himg r).2 hb⟩
    · simp at ht; subst ht; exact hcRow
  · intro d hd op hop ⟨r', hr', hro⟩
    obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
    rw [hft] at hro
    rw [addChain_chain] at hd
    rcases List.mem_append.mp hd with hd | hd
    · obtain ⟨q, hq, hid, hb⟩ := h.ccSpend d hd op hop ⟨r, hr, hro⟩
      exact ⟨_, (hmem _).mpr ⟨q, hq, rfl⟩, by rw [hft]; exact hid, (himg q).2 hb⟩
    · simp at hd; subst hd; exact hcRow
  · intro u hu hlu op hop ⟨r', hr', hro⟩
    obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
    rw [hft] at hro
    obtain ⟨q, hq, hid⟩ := h.mpSpend u hu (live_addChain' h.world ha (hall hu) hlu)
      op hop ⟨r, hr, hro⟩
    exact ⟨_, (hmem _).mpr ⟨q, hq, rfl⟩, by rw [hft]; exact hid⟩
  · have hfind := find_mapRows s (confirmRow c.id hgt) hft
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro id a hfa
      have ⟨_, haid⟩ := Store.find_spec hfa
      refine ⟨confirmRow c.id hgt a, by rw [hfind, hfa]; rfl, hft a, ?_, (himg a).2, ?_⟩
      · intro hs
        by_cases hac : a.tx.id = c.id
        · have : a = e := h.uniq a (Store.find_spec hfa).1 e hem (hac.trans heid.symm)
          rw [this, hel] at hs; cases hs
        · rw [hfo a hac]; exact hs
      · intro hb' hb0
        by_cases hac : a.tx.id = c.id
        · exact haid ▸ hac
        · rw [hfo a hac, hb0] at hb'; cases hb'
    · intro id a' hfa'
      rw [hfind] at hfa'
      cases hfa0 : s.find id with
      | none => rw [hfa0] at hfa'; cases hfa'
      | some a => exact Or.inl ⟨a, rfl⟩
    · intro id a' hid hfa'
      subst hid
      rw [hfind, hf] at hfa'
      cases hfa'
      rw [hfc e heid]; rfl
    · intro id a hid hfa hab
      subst hid
      rw [hf] at hfa
      cases hfa
      cases hbad : s.bad e with
      | false => rfl
      | true =>
        have hne : s.eligible e = false := by
          simp [eligible_eq, hab, hbad]
        have := h.dead_of_not_eligible' hem hne
        rw [hetx, hcl] at this; cases this
    · intro id a a' hfa hfa' hown
      rw [hfind, hfa] at hfa'
      cases hfa'
      rw [ownsSomething_mapRows s _ hft] at hown
      unfold ownsSomething at hown ⊢
      rw [hft] at hown
      exact hown

/-- In case N no world transaction spends an owned output of `c`: the
spender would make `c` a seen payment, hence a recorded row. -/
theorem no_spender_of_new (h : Inv0 owned w s) {c : Tx} (ha : w.acceptsBlockTx c = true)
    (hf : s.find c.id = none) {x : Tx} (hx : x ∈ w.all) {op : OutPoint}
    (hop : op ∈ x.ins) (ho : op ∈ c.ownedOutPoints owned) : False := by
  have hcl := live_of_acceptsBlockTx h.world ha
  have hopid := ((Tx.mem_ownedOutPoints owned c op).mp ho).1
  obtain ⟨p, hp, hpid, _⟩ := h.world.refs x hx op hop
  have hpc : p = c := same_id_of_accepts ha hp (hpid.trans hopid)
  subst hpc
  obtain ⟨hnc, _, _, _⟩ := (acceptsBlockTx_iff w p).mp ha
  rcases World.mem_all.mp hp with hp | hp
  · rw [(confirmed_iff w p.id).mpr ⟨p, hp, rfl⟩] at hnc; cases hnc
  · obtain ⟨r, hr, hid⟩ := h.recorded p hp (Tx.paysOwned_of_mem ho) hcl
    exact Store.find_none hf r hr hid

/-- Case N of `recordMined`: `c` has no row and is pushed as a confirmed row. -/
theorem confirm_new (h : Inv owned w s) {c : Tx} (ha : w.acceptsBlockTx c = true)
    (hf : s.find c.id = none) (hgt : Nat) :
    Inv0 owned (w.addChain c) (s.push ⟨c, .published, some hgt⟩) ∧
      Weakens owned (· = c.id) s (s.push ⟨c, .published, some hgt⟩) := by
  have hw' := addChain_winv h.world ha
  have hne := Store.find_none hf
  have hall : ∀ {u}, u ∈ w.seen → u ∈ (w.addChain c).all :=
    fun hu => addChain_all_mem.mpr (Or.inl (World.mem_all.mpr (Or.inr hu)))
  have hmem : ∀ r, r ∈ (s.push ⟨c, .published, some hgt⟩).rows ↔
      r ∈ s.rows ∨ r = ⟨c, .published, some hgt⟩ := by
    intro r; simp [Store.push]
  have hcRow : ∃ r ∈ (s.push ⟨c, .published, some hgt⟩).rows, r.tx.id = c.id ∧
      r.block.isSome = true := ⟨_, (hmem _).mpr (Or.inr rfl), rfl, rfl⟩
  have hcw : c ∈ (w.addChain c).chain := by rw [addChain_chain]; simp
  refine ⟨⟨hw', ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rowIds_push s c h.rowIds hf _ _⟩, ?_⟩
  · intro r hr
    rcases (hmem r).mp hr with hr | rfl
    · exact rows_addChain h.toInv0 c r hr
    · exact addChain_all_mem.mpr (Or.inr rfl)
  · intro a ha' b hb' hid
    rcases (hmem a).mp ha' with ha' | rfl <;> rcases (hmem b).mp hb' with hb' | rfl
    · exact h.uniq a ha' b hb' hid
    · exact absurd hid (hne a ha')
    · exact absurd hid.symm (hne b hb')
    · rfl
  · intro r hr hb
    rcases (hmem r).mp hr with hr | rfl
    · have := h.conf r hr hb
      exact ⟨by rw [addChain_chain]; exact List.mem_append_left _ this.1, this.2⟩
    · exact ⟨hcw, rfl⟩
  · intro r hr hs
    rcases (hmem r).mp hr with hr | rfl
    · exact dead_addChain h.toInv0 ha (h.rows r hr) (h.dead r hr hs)
    · cases hs
  · intro u hu hpu hlu
    obtain ⟨r, hr, hid⟩ := h.recorded u hu hpu (live_addChain' h.world ha (hall hu) hlu)
    exact ⟨r, (hmem r).mpr (Or.inl hr), hid⟩
  · intro t ht hpt
    rw [addChain_chain] at ht
    rcases List.mem_append.mp ht with ht | ht
    · obtain ⟨r, hr, hid, hb⟩ := h.ccPay t ht hpt
      exact ⟨r, (hmem r).mpr (Or.inl hr), hid, hb⟩
    · simp at ht; subst ht; exact hcRow
  · intro d hd op hop ⟨r, hr, hro⟩
    rw [addChain_chain] at hd
    rcases List.mem_append.mp hd with hd | hd
    · rcases (hmem r).mp hr with hr | rfl
      · obtain ⟨q, hq, hid, hb⟩ := h.ccSpend d hd op hop ⟨r, hr, hro⟩
        exact ⟨q, (hmem q).mpr (Or.inl hq), hid, hb⟩
      · exact (no_spender_of_new h.toInv0 ha hf
          (World.mem_all.mpr (Or.inl hd)) hop hro).elim
    · simp at hd; subst hd; exact hcRow
  · intro u hu hlu op hop ⟨r, hr, hro⟩
    rcases (hmem r).mp hr with hr | rfl
    · obtain ⟨q, hq, hid⟩ := h.mpSpend u hu (live_addChain' h.world ha (hall hu) hlu)
        op hop ⟨r, hr, hro⟩
      exact ⟨q, (hmem q).mpr (Or.inl hq), hid⟩
    · exact (no_spender_of_new h.toInv0 ha hf
        (World.mem_all.mpr (Or.inr hu)) hop hro).elim
  · have hcred : ∀ r ∈ s.rows, ∀ op ∈ r.tx.ins,
        (s.push ⟨c, .published, some hgt⟩).isCredit owned op = s.isCredit owned op := by
      intro r hr op hop
      by_cases hid : op.txid = c.id
      · have h0 : s.isCredit owned op = false := by
          unfold isCredit; rw [hid, hf]
        rw [h0]
        unfold isCredit
        rw [hid, find_push_self s c hf]
        simp only
        cases hout : c.outAt op with
        | none => rfl
        | some o =>
          simp only
          cases hs : owned.contains o.script with
          | false => rfl
          | true =>
            exfalso
            unfold Tx.outAt at hout
            simp only [hid, BEq.rfl, ite_true] at hout
            exact no_spender_of_new h.toInv0 ha hf (h.rows r hr) hop
              ((Tx.mem_ownedOutPoints owned c op).mpr ⟨hid, o, hout, hs⟩)
      · exact isCredit_push s c owned hid _ _
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro id a hfa
      have hid : id ≠ c.id := by
        intro heq; subst heq; rw [hf] at hfa; cases hfa
      exact ⟨a, by rw [find_push_ne s c hid]; exact hfa, rfl, fun h => h, fun h => h,
        fun hb hb0 => by rw [hb0] at hb; cases hb⟩
    · intro id a' hfa'
      by_cases hid : id = c.id
      · exact Or.inr hid
      · rw [find_push_ne s c hid] at hfa'; exact Or.inl ⟨a', hfa'⟩
    · intro id a' hid hfa'
      subst hid
      rw [find_push_self s c hf] at hfa'
      cases hfa'; rfl
    · intro id a hid hfa
      subst hid; rw [hf] at hfa; cases hfa
    · intro id a a' hfa hfa' hown
      have hid : id ≠ c.id := by
        intro heq; subst heq; rw [hf] at hfa; cases hfa
      rw [find_push_ne s c hid, hfa] at hfa'
      cases hfa'
      have hm := (Store.find_spec hfa).1
      unfold ownsSomething at hown ⊢
      rwa [any_congr' (fun op hop => hcred a hm op hop)] at hown

/-! ## From one transaction to whole traces

The pool and the block sizes do not enter the invariant (`Inv.congr_world`),
so the bookkeeping parts of a block event and the drop event keep it for
free. Disconnects and rebroadcast verdicts are not covered here: a
disconnect revives transactions, and a verdict can be wrong
(`Rebroadcast`). -/

/-- Liveness depends only on the chain and the seen set. -/
theorem liveF_congr {w w' : World} (hc : w'.chain = w.chain) (hs : w'.seen = w.seen) :
    ∀ n t, liveF n w' t = liveF n w t := by
  have hall : w'.all = w.all := by simp [World.all, hc, hs]
  intro n
  induction n with
  | zero => intro t; rfl
  | succ n ih =>
    intro t
    simp only [liveF, World.confirmed, World.chainConflict, World.find, hc, hall, ih]

/-- The invariant depends only on the chain and the seen set. -/
theorem Inv.congr_world {w' : World} (hc : w'.chain = w.chain) (hs : w'.seen = w.seen)
    (h : Inv owned w s) : Inv owned w' s := by
  have hall : w'.all = w.all := by simp [World.all, hc, hs]
  have hconf : w'.confirmed = w.confirmed := by funext id; simp [World.confirmed, hc]
  have hcc : w'.chainConflict = w.chainConflict := by
    funext t; simp [World.chainConflict, hc]
  have hlive : w'.live = w.live := by
    funext t; exact liveF_congr hc hs _ t
  have hw : WInv w' := by
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · unfold World.Ordered; rw [hall]; exact h.world.ord
    · rw [hall]; exact h.world.uniq
    · rw [hall]; exact h.world.refs
    · rw [hc]; exact h.world.noDouble
    · rw [hc, hconf]; exact h.world.closed
    · rw [hc]; exact h.world.chainIds
    · rw [hs]; exact h.world.seenIds
  refine ⟨⟨hw, ?_, h.uniq, ?_, ?_, ?_, ?_, ?_, ?_, h.rowIds⟩, ?_⟩
  · rw [hall]; exact h.rows
  · rw [hc]; exact h.conf
  · rw [hlive]; exact h.dead
  · rw [hs, hlive]; exact h.recorded
  · rw [hc]; exact h.ccPay
  · rw [hc]; exact h.ccSpend
  · rw [hs, hlive]; exact h.mpSpend
  · rw [hcc]; exact h.main

/-- One valid block transaction preserves the invariant, for any delivery
that covers the owned-branch watch set. -/
theorem blockTxStepD_inv {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) (hgt : Nat) (c : Tx) :
    Inv owned (x.blockTxStepD deliver hgt c).world (x.blockTxStepD deliver hgt c).store := by
  unfold Sys.blockTxStepD
  cases ha : x.world.acceptsBlockTx c with
  | false => simpa using h
  | true =>
    simp only [ite_true]
    show Inv owned (x.world.addChain c) _
    cases hd : deliver x c with
    | false => simpa using blockTx_not_delivered hD h ha hd
    | true =>
      simp only [ite_true]
      have hcw : c ∈ (x.world.addChain c).chain := by rw [addChain_chain]; simp
      obtain ⟨hnc, _, _, hins⟩ := (acceptsBlockTx_iff _ c).mp ha
      cases hf : x.store.find c.id with
      | some e =>
        have ⟨hem, heid⟩ := Store.find_spec hf
        cases hb : e.block with
        | some k =>
          exfalso
          have := (h.conf e hem (by simp [hb])).1
          rw [(confirmed_iff _ c.id).mpr ⟨e.tx, this, heid⟩] at hnc
          cases hnc
        | none =>
          rw [recordMined_existing hf hb]
          obtain ⟨h1, hW⟩ := confirm_existing h ha hf hb hgt
          exact handleConflicts_inv h h1 hcw (addChain_chain c) hW
      | none =>
        cases hcc : x.store.confirmedConflict c with
        | true =>
          exfalso
          obtain ⟨o, ho, hob, hoc⟩ := (confirmedConflict_iff _ c).mp hcc
          obtain ⟨_, op, hop1, hop2⟩ := (Tx.conflicts_iff o.tx c).mp hoc
          exact (hins op hop2).2 o.tx (h.conf o ho hob).1 hop1
        | false =>
          rw [recordMined_new hf hcc]
          obtain ⟨h1, hW⟩ := confirm_new h ha hf hgt
          exact handleConflicts_inv h h1 hcw (addChain_chain c) hW

/-- A whole block preserves the invariant. -/
theorem blockStepD_inv {deliver : Delivery} (hD : BranchDelivery owned deliver)
    (hgt : Nat) : ∀ (txs : List Tx) (x : Sys), Inv owned x.world x.store →
      Inv owned (txs.foldl (Sys.blockTxStepD deliver hgt) x).world
        (txs.foldl (Sys.blockTxStepD deliver hgt) x).store := by
  intro txs
  induction txs with
  | nil => intro x h; exact h
  | cons c txs ih => intro x h; exact ih _ (blockTxStepD_inv hD h hgt c)

/-- The events the invariant theorem covers: mempool arrivals, blocks and
mempool drops. Disconnects and rebroadcast verdicts have their own
theorems. -/
def Event.basic : Event → Bool
  | .mempool _ | .block _ | .drop _ => true
  | _ => false

/-- One basic event preserves the invariant. -/
theorem stepD_inv {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) (ev : Event) (hev : ev.basic = true) :
    Inv owned (x.stepD deliver ev).world (x.stepD deliver ev).store := by
  cases ev with
  | mempool t => exact mempoolStepD_inv hD.credit h t
  | block txs =>
    have := blockStepD_inv hD x.world.blocks.length txs x h
    simp only [Sys.stepD, Sys.addBlockSize]
    exact Inv.congr_world (w := (txs.foldl (Sys.blockTxStepD deliver x.world.blocks.length) x).world) rfl rfl this
  | drop id =>
    simp only [Sys.stepD]
    exact Inv.congr_world (w := x.world) rfl rfl h
  | disconnect => cases hev
  | rebroadcast _ => cases hev

/-- Every trace of basic events preserves the invariant, from any system
that satisfies it. -/
theorem runD_inv {deliver : Delivery} (hD : BranchDelivery owned deliver) :
    ∀ (evs : List Event) (x : Sys), (∀ ev ∈ evs, ev.basic = true) →
      Inv owned x.world x.store →
      Inv owned (evs.foldl (Sys.stepD deliver) x).world
        (evs.foldl (Sys.stepD deliver) x).store := by
  intro evs
  induction evs with
  | nil => intro x _ h; exact h
  | cons ev evs ih =>
    intro x hev h
    exact ih _ (fun e he => hev e (List.mem_cons_of_mem _ he))
      (stepD_inv hD h ev (hev ev List.mem_cons_self))

/-- The invariant holds after every basic trace from the empty system, under
every watch rule that covers the owned branches. -/
theorem run_inv {rule : WatchRule} (hr : CoversBranches rule) (evs : List Event)
    (hev : ∀ ev ∈ evs, ev.basic = true) :
    Inv owned (Sys.run rule owned evs).world (Sys.run rule owned evs).store :=
  runD_inv (ruleDelivery_branch hr) evs Sys.empty hev (inv_empty owned)

end Formal.Wallet
