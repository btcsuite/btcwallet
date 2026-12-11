import Formal.Wallet.Safety
/-!
# 14. The #1631 rebroadcast verdict

The last file. `Safety` proved the store lists no phantom under `Closed`;
the scenarios showed that the payment-parent family breaks `Closed` and
that #1631's verdict repairs it. This file says when the verdict is itself
safe to apply.

`invalidateDeadUnminedTx` (`wallet/tx_publisher.go:524` on `origin/pr/1631`)
marks an unmined Published row and its unmined descendants Failed when the
backend refuses the row's rebroadcast for missing inputs
(`chain.ErrMissingInputs`, `ErrMissingInputsOrSpent`, `:458`), unless a
recorded parent is still unconfirmed. The model is `Store.rebroadcast` with
the verdict `World.missingInputs`: some input is neither an unspent confirmed
output nor an output of a transaction in the backend's current mempool.

v0.18.1 removed an unmined transaction on any rebroadcast refusal
(`wallet/wallet.go` around line 4110, `RemoveUnminedTx` after any error
other than already-in-mempool, already-known or already-confirmed). #1631 is
strictly narrower: it acts only on a missing-inputs verdict and only when no
recorded parent is unconfirmed, and it keeps the row as Failed history.

Results:

* `invalidate_inv`: invalidating a row whose transaction is dead in the spec
  preserves the invariant.
* `verdict_dead`: the verdict comes from a dead transaction when the row's
  transaction is unconfirmed and every live unconfirmed parent the store does
  not hold is still in the backend's mempool (`ParentsPooled`). The recorded
  parents are covered by the guard.
* `rebroadcast_inv`, `stepD_rebroadcast_inv`: under those two conditions the
  verdict preserves the invariant, so the safety theorem still applies.
* The parent-dropped scenarios (`Scenarios.lean`) show the verdict is unsound when a
  live unrecorded parent left the mempool: the Failed row stops claiming its
  inputs, and a wallet coin it spends reappears as spendable.
* `verdict_complete`: if the backend's mempool holds only live unconfirmed
  transactions (`PoolOk`), every dead unconfirmed transaction reads as
  missing inputs. The guard is therefore the only gap: a dead row with a
  live recorded unconfirmed parent is never failed
  (`Scenarios.recorded_parent_guard_keeps_phantom`), so no verdict pass
  reaches `Closed` or `OwnedLive` in general.
* `heal_on_confirm`: when the wrongly Failed row confirms, the reuse of the
  Failed row (`checkReuseCreateTx`, `txstore_common.go:1057`) yields exactly
  the store the block would have produced without the verdict, so the
  invariant holds again. Descendants stay Failed until they confirm.
-/
namespace Formal.Wallet
open World Store

variable {owned : List Script} {w : World} {s : Store}

/-! ## Invalidating a dead row

A row map that only demotes statuses of unmined rows whose transactions are
dead keeps the invariant: `dead` holds by assumption, the completeness
fields do not mention statuses, and watch sufficiency transfers back as in
the block step. Invalidation is such a map once its root is dead, because
everything the descendant walk reaches spends an output of something dead. -/

/-- A status-demoting row map whose changed rows are all dead in the spec
preserves the invariant. -/
theorem inv_demote (h : Inv owned w s) (f : Row → Row) (hft : ∀ r, (f r).tx = r.tx)
    (hfb : ∀ r, (f r).block = r.block)
    (hfs : ∀ r, (f r).status = r.status ∨ (f r).status.isLive = false)
    (hch : ∀ r ∈ s.rows, (f r).status ≠ r.status → r.block = none ∧ w.live r.tx = false) :
    Inv owned w (s.mapRows f) := by
  have hmem := mem_mapRows s f
  have hInv0 : Inv0 owned w (s.mapRows f) := by
    refine ⟨h.world, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rowIds_mapRows hft h.rowIds⟩
    · intro r' hr'
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hft]; exact h.rows r hr
    · intro a' ha' b' hb' hid
      obtain ⟨a, ha, rfl⟩ := (hmem a').mp ha'
      obtain ⟨b, hb, rfl⟩ := (hmem b').mp hb'
      rw [hft, hft] at hid
      rw [h.uniq a ha b hb hid]
    · intro r' hr' hb'
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hfb] at hb'
      have := h.conf r hr hb'
      refine ⟨by rw [hft]; exact this.1, ?_⟩
      by_cases hne : (f r).status = r.status
      · rw [hne]; exact this.2
      · have := (hch r hr hne).1
        rw [this] at hb'; cases hb'
    · intro r' hr' hs'
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hft]
      by_cases hne : (f r).status = r.status
      · rw [hne] at hs'; exact h.dead r hr hs'
      · exact (hch r hr hne).2
    · intro u hu hpu hlu
      obtain ⟨r, hr, hid⟩ := h.recorded u hu hpu hlu
      exact ⟨_, (hmem _).mpr ⟨r, hr, rfl⟩, by rw [hft]; exact hid⟩
    · intro t ht hpt
      obtain ⟨r, hr, hid, hb⟩ := h.ccPay t ht hpt
      exact ⟨_, (hmem _).mpr ⟨r, hr, rfl⟩, by rw [hft]; exact hid, by rw [hfb]; exact hb⟩
    · intro d hd op hop ⟨r', hr', hro⟩
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hft] at hro
      obtain ⟨q, hq, hid, hb⟩ := h.ccSpend d hd op hop ⟨r, hr, hro⟩
      exact ⟨_, (hmem _).mpr ⟨q, hq, rfl⟩, by rw [hft]; exact hid, by rw [hfb]; exact hb⟩
    · intro u hu hlu op hop ⟨r', hr', hro⟩
      obtain ⟨r, hr, rfl⟩ := (hmem r').mp hr'
      rw [hft] at hro
      obtain ⟨q, hq, hid⟩ := h.mpSpend u hu hlu op hop ⟨r, hr, hro⟩
      exact ⟨_, (hmem _).mpr ⟨q, hq, rfl⟩, by rw [hft]; exact hid⟩
  refine ⟨hInv0, ?_⟩
  intro r' hr' hb' he' hob'
  have hW := weakens_mapRows owned s f hft hfb (fun r hs => by
    rcases hfs r with h' | h'
    · rw [h']; exact hs
    · exact h')
  obtain ⟨r1, hr1, htx1, hb1, he1⟩ :=
    hW.eligible_mono h.ordered hInv0.ordered h.uniq hr' hInv0.uniq hb' he'
  have hob1 := hW.onOwnedBranch_mono h.ordered hInv0.ordered h.uniq hInv0.uniq hob' r1 hr1
    (by rw [htx1])
  rw [← htx1]
  exact h.main r1 hr1 hb1 he1 hob1

/-- The descendant walk from dead ids reaches only dead ids. -/
theorem Inv0.desc_dead (h : Inv0 owned w s) (ids : List Nat)
    (hids : ∀ id ∈ ids, ∀ p ∈ w.all, p.id = id → w.live p = false) :
    ∀ n, ∀ id ∈ descendantsF n s ids, ∀ p ∈ w.all, p.id = id → w.live p = false := by
  intro n id hid
  refine descendantsF_closed s
    (fun id => ∀ p ∈ w.all, p.id = id → w.live p = false) ?_ n ids hids id hid
  intro r hr _ _ ⟨op, hop, hq⟩ p hp hpid
  have hrp : r.tx = p := h.world.uniq r.tx (h.rows r hr) p hp hpid.symm
  subst hrp
  cases hl : w.live r.tx with
  | false => rfl
  | true =>
    obtain ⟨q, hq', hqid, _⟩ := h.world.refs r.tx (h.rows r hr) op hop
    have := hq q hq' hqid
    rw [live_parent h.world (h.rows r hr) hl hop hq' hqid] at this
    cases this

/-- Invalidating a row whose transaction is dead preserves the invariant:
the row and every unmined descendant it fails are dead. -/
theorem invalidate_inv (h : Inv owned w s) (id : Nat)
    (hdead : ∀ r, s.find id = some r → w.live r.tx = false) :
    Inv owned w (s.invalidate id) := by
  unfold invalidate
  cases hf : s.find id with
  | none => exact h
  | some r =>
    simp only
    split
    · rw [setStatus_eq]
      have ⟨hrm, hrid⟩ := Store.find_spec hf
      have hD := h.desc_dead [id] (by
        intro j hj p hp hpid
        simp at hj; subst hj
        have := h.world.uniq p hp r.tx (h.rows r hrm) (hpid.trans hrid.symm)
        rw [this]; exact hdead r hf) s.fuel
      rename_i hcond
      have hrb : r.block = none := by
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hcond
        exact hcond.1
      have hU : ∀ j ∈ descendantsF s.fuel s [id], ∀ x ∈ s.rows, x.tx.id = j →
          x.block = none := by
        intro j hj
        refine descendantsF_closed s
          (fun j => ∀ x ∈ s.rows, x.tx.id = j → x.block = none) ?_ _ _ ?_ j hj
        · intro y hy hyb _ _ x hx hxid
          rw [h.uniq x hx y hy hxid]; exact hyb
        · intro j hj x hx hxid
          simp at hj; subst hj
          rw [h.uniq x hx r hrm (hxid.trans hrid.symm)]; exact hrb
      apply inv_demote h
      · intro x; split <;> rfl
      · intro x; split <;> rfl
      · intro x; split
        · exact Or.inr rfl
        · exact Or.inl rfl
      · intro x hx hne
        split at hne
        · rename_i hc
          have hc' : x.tx.id ∈ descendantsF s.fuel s [id] := by simpa using hc
          exact ⟨hU _ hc' x hx rfl, hD x.tx.id hc' x.tx (h.rows x hx) rfl⟩
        · exact absurd rfl hne
    · exact h

/-! ## When the verdict is right

A missing input is one the backend cannot see. If the row is live and
unconfirmed, each parent is live: a confirmed parent's output is unspent
(a chain spender would conflict the row), a recorded parent is confirmed
(the guard), and an unrecorded parent is in the mempool (`ParentsPooled`).
So the verdict cannot fire on a live row. `ParentsPooled` is exactly what
a drop or restart breaks. The hypothesis that the row is unconfirmed is
needed because the model's verdict does not report "already confirmed":
under owned branches a recorded non-branch row can confirm without being
delivered, and bitcoind then answers "already known" while an output is
unspent and "missing inputs" once every output is spent. -/

/-- Every live unconfirmed parent of `t` that the store does not hold is in
the backend's mempool. The orphan scenarios violate this. -/
def ParentsPooled (w : World) (s : Store) (t : Tx) : Prop :=
  ∀ op ∈ t.ins, ∀ p ∈ w.seen, p.id = op.txid → s.find op.txid = none →
    w.confirmed p.id = false → w.live p = true → p ∈ w.pool

/-- Soundness of the verdict: for an unconfirmed row that passes the #1631
guard, a missing-inputs verdict means the transaction is dead, provided
`ParentsPooled`. -/
theorem verdict_dead (h : Inv0 owned w s) {r : Row} (hr : r ∈ s.rows)
    (hnc : w.confirmed r.tx.id = false) (hpc : s.parentsConfirmed r.tx = true)
    (hpp : ParentsPooled w s r.tx) (hm : w.missingInputs r.tx = true) :
    w.live r.tx = false := by
  cases hl : w.live r.tx with
  | false => rfl
  | true =>
    exfalso
    have hrw := h.rows r hr
    have hord := h.ins_lt hr
    obtain ⟨op, hop, hav⟩ := List.any_eq_true.mp hm
    simp only [Bool.not_eq_true'] at hav
    obtain ⟨p, hp, hpid, hidx⟩ := h.world.refs r.tx hrw op hop
    have hpl := live_parent_unconf h.world hord hnc hl hop hp hpid
    cases hpconf : w.confirmed p.id with
    | true =>
      -- A confirmed parent: the output is unspent on the chain, since a
      -- chain spender would conflict the live unconfirmed `r`.
      have hpch := mem_chain_of_confirmed h.world hp hpconf
      have hncc := not_chainConflict_unconf h.world hord hnc hl
      have : w.available op = true := by
        simp only [available, Bool.or_eq_true, Bool.and_eq_true, List.any_eq_true,
          Bool.not_eq_true', List.any_eq_false, Tx.spends_iff, beq_iff_eq,
          decide_eq_true_eq]
        refine Or.inl ⟨⟨p, hpch, hpid, hidx⟩, ?_⟩
        intro d hd hopd
        have hne : d.id ≠ r.tx.id := by
          intro heq
          rw [(confirmed_iff w r.tx.id).mpr ⟨d, hd, heq⟩] at hnc; cases hnc
        rw [(chainConflict_iff w r.tx).mpr ⟨d, hd,
          (Tx.conflicts_iff d r.tx).mpr ⟨hne, op, hopd, hop⟩⟩] at hncc
        cases hncc
      rw [this] at hav; cases hav
    | false =>
      have hps : p ∈ w.seen := by
        rcases World.mem_all.mp hp with hpc' | hps
        · rw [(confirmed_iff w p.id).mpr ⟨p, hpc', rfl⟩] at hpconf; cases hpconf
        · exact hps
      cases hfq : s.find op.txid with
      | some q =>
        -- The guard: a recorded parent is confirmed, hence on the chain.
        have hq := (List.all_eq_true.mp hpc) op hop
        rw [hfq] at hq
        simp only at hq
        have ⟨hqm, hqid⟩ := Store.find_spec hfq
        have hqp : q.tx = p := h.world.uniq q.tx (h.rows q hqm) p hp (hqid.trans hpid.symm)
        have := (h.conf q hqm hq).1
        rw [hqp] at this
        rw [(confirmed_iff w p.id).mpr ⟨p, this, rfl⟩] at hpconf
        cases hpconf
      | none =>
        have hpool := hpp op hop p hps hpid hfq hpconf hpl
        have : w.available op = true := by
          simp only [available, Bool.or_eq_true, List.any_eq_true, Bool.and_eq_true,
            beq_iff_eq, decide_eq_true_eq]
          exact Or.inr ⟨p, hpool, hpid, hidx⟩
        rw [this] at hav; cases hav

/-- The #1631 verdict preserves the invariant when the row it would fail is
world-unconfirmed and its unrecorded parents are pooled. -/
theorem rebroadcast_inv (h : Inv owned w s) (id : Nat)
    (hcond : ∀ r, s.find id = some r → w.confirmed r.tx.id = false ∧ ParentsPooled w s r.tx) :
    Inv owned w (s.rebroadcast w.missingInputs id) := by
  unfold rebroadcast
  cases hf : s.find id with
  | none => exact h
  | some r =>
    simp only
    split
    · rename_i hsi
      apply invalidate_inv h id
      intro r' hf'
      rw [hf] at hf'
      cases hf'
      obtain ⟨hnc, hpp⟩ := hcond r hf
      simp only [shouldInvalidate, Bool.and_eq_true] at hsi
      exact verdict_dead h.toInv0 (Store.find_spec hf).1 hnc hsi.2 hpp hsi.1.2
    · exact h

/-- The rebroadcast event preserves the invariant under the same
conditions. -/
theorem stepD_rebroadcast_inv {deliver : Delivery} {x : Sys}
    (h : Inv owned x.world x.store) (id : Nat)
    (hcond : ∀ r, x.store.find id = some r →
      x.world.confirmed r.tx.id = false ∧ ParentsPooled x.world x.store r.tx) :
    Inv owned (x.stepD deliver (.rebroadcast id)).world
      (x.stepD deliver (.rebroadcast id)).store :=
  rebroadcast_inv h id hcond

/-! ## Healing on confirmation

A wrong verdict leaves a live row Failed. When that transaction confirms it
is delivered (if it pays the wallet or spends a watched outpoint), and
`checkReuseCreateTx` confirms the Failed row in place. Confirming in place
overwrites the status, and the conflict pass ignores the confirmed row, so
the result is the same store the block would have produced without the
verdict. The hypothesis that no live unmined row spends the transaction is
needed: a Failed descendant is not revived, as
`parent_dropped_child_stays_failed_after_heal` shows. -/

/-- Invalidation, then confirmation of the same transaction, equals the
confirmation alone when no live unmined row spends the invalidated one. -/
theorem invalidate_then_confirm {c : Tx} {r : Row}
    (hf : s.find c.id = some r) (hb : r.block = none) (hgt : Nat)
    (hnd : ∀ x ∈ s.rows, x.block = none → x.status.isLive = true →
      ∀ op ∈ x.tx.ins, op.txid ≠ c.id) :
    (s.invalidate c.id).recordMined c hgt = s.recordMined c hgt := by
  have hdesc : descendantsF s.fuel s [c.id] = [c.id] := by
    unfold Store.fuel
    simp only [descendantsF]
    have : (s.rows.filter fun r => r.block.isNone && r.status.isLive &&
        ![c.id].contains r.tx.id && r.tx.ins.any fun op => [c.id].contains op.txid) = [] := by
      apply List.filter_eq_nil_iff.mpr
      intro x hx
      simp only [Bool.and_eq_true, Bool.not_eq_true', Option.isNone_iff_eq_none,
        List.any_eq_true, List.contains_iff_mem, List.mem_singleton, not_and]
      intro ⟨⟨hxb, hxl⟩, _⟩ ⟨op, hop, hopid⟩
      exact hnd x hx hxb hxl op hop hopid
    rw [this]
    rfl
  unfold invalidate
  rw [hf]
  simp only [hb, Option.isNone_none, Bool.true_and]
  split
  · rw [hdesc]
    have hf' : (s.setStatus [c.id] .failed).find c.id = some { r with status := .failed } := by
      rw [setStatus_eq, find_mapRows s _ (fun x => by split <;> rfl), hf]
      have := (Store.find_spec hf).2
      simp [this]
    rw [recordMined_existing hf' hb, recordMined_existing hf hb, setStatus_eq]
    congr 1
    unfold mapRows confirmRow
    simp only [List.map_map, Store.mk.injEq]
    apply List.map_congr_left
    intro x _
    simp only [Function.comp, List.contains_cons, List.contains_nil, Bool.or_false]
    by_cases hx : x.tx.id = c.id
    · simp [hx]
    · simp [hx]
  · rfl

/-- Heal on confirm: a store that satisfied the invariant before a wrong
verdict failed a live transaction `c` satisfies it again once `c` confirms,
because the reused Failed row is confirmed in place and the result is the
store the block would have produced without the verdict. -/
theorem heal_on_confirm {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) {c : Tx} {r : Row}
    (hf : x.store.find c.id = some r) (hb : r.block = none) (hgt : Nat)
    (hnd : ∀ y ∈ x.store.rows, y.block = none → y.status.isLive = true →
      ∀ op ∈ y.tx.ins, op.txid ≠ c.id)
    (ha : x.world.acceptsBlockTx c = true) (hd : deliver x c = true) :
    Inv owned (x.world.addChain c) ((x.store.invalidate c.id).recordMined c hgt) := by
  rw [invalidate_then_confirm hf hb hgt hnd]
  have := blockTxStepD_inv hD h hgt c
  unfold Sys.blockTxStepD at this
  simp only [ha, hd, ite_true] at this
  exact this

/-! ## The verdict is complete, and the guard is where it stops

The converse of `verdict_dead`: if the backend's mempool holds only live
unconfirmed transactions (`PoolOk`), every dead unconfirmed transaction
reads as missing inputs. Either a chain transaction spends one of its
inputs (so the output is spent on chain, and its creator, being confirmed,
is not in the mempool), or some parent is dead (so it is neither confirmed
nor in the mempool).

So for rows that pass the guard the verdict is exact under `PoolOk` and
`ParentsPooled`. What it misses is a dead row with a recorded unconfirmed
parent: the guard skips it, and the parent's own verdict does not fire if
the parent is live. `Scenarios.recorded_parent_guard_keeps_phantom` is such
a trace. -/

/-- The backend's mempool holds only live unconfirmed world transactions.
Not proved to be maintained by the steps; it is the condition under which
the verdict is complete. -/
def PoolOk (w : World) : Prop :=
  ∀ t ∈ w.pool, t ∈ w.all ∧ w.confirmed t.id = false ∧ w.live t = true

/-- A dead unconfirmed transaction reads as missing inputs. -/
theorem verdict_complete (hw : WInv w) (hpool : PoolOk w) {t : Tx} (ht : t ∈ w.all)
    (hd : w.live t = false) : w.missingInputs t = true := by
  have hord := hw.ord t ht
  have hnc : w.confirmed t.id = false := by
    cases hc : w.confirmed t.id with
    | false => rfl
    | true => rw [live_of_chain t (mem_chain_of_confirmed hw ht hc)] at hd; cases hd
  -- An outpoint whose creator is unconfirmed and not live in the mempool,
  -- or that a chain transaction spends, is unavailable.
  have hunavail : ∀ op : OutPoint,
      ((∀ c ∈ w.chain, c.id ≠ op.txid) ∨ (∃ d ∈ w.chain, op ∈ d.ins)) →
      (∀ p ∈ w.pool, p.id = op.txid → False) → w.available op = false := by
    intro op h1 h2
    simp only [available, Bool.or_eq_false_iff, List.any_eq_false, Bool.and_eq_true,
      beq_iff_eq, decide_eq_true_eq, not_and, Bool.and_eq_false_iff, Bool.not_eq_false',
      List.any_eq_true, Tx.spends_iff]
    refine ⟨?_, fun p hp hid _ => h2 p hp hid⟩
    rcases h1 with h1 | ⟨d, hd, hop⟩
    · exact Or.inl fun c hc hid _ => h1 c hc hid
    · exact Or.inr ⟨d, hd, hop⟩
  rw [live_unfold w hw.ord t hord] at hd
  simp only [hnc, Bool.false_or, Bool.and_eq_false_iff, Bool.not_eq_false',
    List.all_eq_false] at hd
  apply List.any_eq_true.mpr
  rcases hd with hcc | ⟨op, hop, hbad⟩
  · obtain ⟨d, hd, hdc⟩ := (chainConflict_iff w t).mp hcc
    obtain ⟨_, op, hopd, hopt⟩ := (Tx.conflicts_iff d t).mp hdc
    refine ⟨op, hopt, ?_⟩
    have hconf := hw.closed d hd op hopd
    rw [hunavail op (Or.inr ⟨d, hd, hopd⟩) (fun p hp hid => by
      have := (hpool p hp).2.1
      rw [hid, hconf] at this; cases this)]
    rfl
  · refine ⟨op, hop, ?_⟩
    obtain ⟨p, hp, hpid, hidx⟩ := hw.refs t ht op hop
    rw [← hpid, find_of_mem hw.uniq hp] at hbad
    simp only [hidx, decide_true, Bool.true_and, Bool.not_eq_true] at hbad
    have hpnc : w.confirmed p.id = false := by
      cases hc : w.confirmed p.id with
      | false => rfl
      | true => rw [live_of_chain p (mem_chain_of_confirmed hw hp hc)] at hbad; cases hbad
    rw [hunavail op (Or.inl fun c hc hid => by
        rw [(confirmed_iff w p.id).mpr ⟨c, hc, hid.trans hpid.symm⟩] at hpnc; cases hpnc)
      (fun p' hp' hid => by
        have ⟨hpa, _, hpl⟩ := hpool p' hp'
        have := hw.uniq p' hpa p hp (hid.trans hpid.symm)
        subst this
        rw [hpl] at hbad; cases hbad)]
    rfl

end Formal.Wallet
