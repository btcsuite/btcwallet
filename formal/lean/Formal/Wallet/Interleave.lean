import Formal.Wallet.Lifecycle
/-!
# 21. Interleaving: split verdicts and split broadcasts

Every earlier file applies an event atomically. Two wallet operations are
not atomic in Go. The #1631 rebroadcast reads the backend's verdict, then
invalidates in a later store write (`invalidateDeadUnminedTx`,
`wallet/tx_publisher.go:524` on `origin/pr/1631`), while the syncer keeps
writing in between. `Wallet.Broadcast` checks the backend, records, sends
and cleans up in four steps (`tx_publisher.go:343-410`). The model splits
the verdict into the backend read and `Event.applyVerdict id m`, which
applies a verdict `m` computed earlier, and asks what the syncer's events
in between can do.

* Between basic events (mempool, block, drop) a stale verdict is as good as
  a fresh one (`stale_verdict_inv`): a dead transaction stays dead while
  the chain only grows, so a verdict that was right when read is right when
  applied.
* Across a disconnect it is not. `Scenarios.stale_verdict_after_disconnect_fails_live_payment`
  reads a correct missing-inputs verdict on a payment whose input a
  confirmed transaction spent, then disconnects that block. The payment is
  live again, a fresh verdict would now find its input, and the stale one
  fails it anyway. The Go code has the same window: the guard rereads the
  parents and `InvalidateUnminedTx` checks the row is still unmined and
  live, but nothing rereads the backend.
* The broadcast's record step is safe against every syncer write that
  lands first (`record_known_noop`): if the syncer already recorded the
  transaction, confirmed or not, the record is a no-op or a swallowed
  error.
-/
namespace Formal.Wallet
open World Store

variable {owned : List Script}

/-! ## Deadness persists across basic events -/

/-- A world transaction that is dead stays a dead world transaction across
one basic event. -/
theorem step_dead {deliver : Delivery} (hD : BranchDelivery owned deliver) {x : Sys}
    (h : Inv owned x.world x.store) (ev : Event) (hev : ev.basic = true) {t : Tx}
    (ht : t ∈ x.world.all) (hd : x.world.live t = false) :
    t ∈ (x.stepD deliver ev).world.all ∧ (x.stepD deliver ev).world.live t = false := by
  cases ev with
  | mempool t' =>
    show t ∈ (x.mempoolStepD deliver t').world.all ∧ (x.mempoolStepD deliver t').world.live t = false
    unfold Sys.mempoolStepD
    split
    · show t ∈ (x.world.addSeen t').all ∧ (x.world.addSeen t').live t = false
      rw [addSeen_all, live_addSeen_old h.world t' ht]
      exact ⟨List.mem_append_left _ ht, hd⟩
    · exact ⟨ht, hd⟩
  | block txs =>
    show t ∈ (Sys.addBlockSize _ (txs.foldl (Sys.blockTxStepD deliver x.world.blocks.length) x)).world.all ∧
      (Sys.addBlockSize _ (txs.foldl (Sys.blockTxStepD deliver x.world.blocks.length) x)).world.live t = false
    have fold : ∀ (cs : List Tx) (y : Sys), Inv owned y.world y.store → t ∈ y.world.all →
        y.world.live t = false →
        t ∈ (cs.foldl (Sys.blockTxStepD deliver x.world.blocks.length) y).world.all ∧
          (cs.foldl (Sys.blockTxStepD deliver x.world.blocks.length) y).world.live t = false := by
      intro cs
      induction cs with
      | nil => intro y _ h1 h2; exact ⟨h1, h2⟩
      | cons c cs ih =>
        intro y hy h1 h2
        apply ih _ (blockTxStepD_inv hD hy _ c)
        · unfold Sys.blockTxStepD; split
          · exact addChain_all_mem.mpr (Or.inl h1)
          · exact h1
        · unfold Sys.blockTxStepD; split
          · rename_i ha; exact dead_addChain hy.toInv0 ha h1 h2
          · exact h2
    obtain ⟨h1, h2⟩ := fold txs x h ht hd
    refine ⟨h1, ?_⟩
    exact (liveF_congr (w := (txs.foldl (Sys.blockTxStepD deliver x.world.blocks.length) x).world)
      (w' := (Sys.addBlockSize x.world.chain.length
        (txs.foldl (Sys.blockTxStepD deliver x.world.blocks.length) x)).world)
      rfl rfl (t.id + 1) t).trans h2
  | drop id =>
    refine ⟨ht, ?_⟩
    exact (liveF_congr (w := x.world) (w' := (x.stepD deliver (.drop id)).world)
      rfl rfl (t.id + 1) t).trans hd
  | _ => cases hev

/-- Deadness persists across a trace of basic events. -/
theorem run_dead {deliver : Delivery} (hD : BranchDelivery owned deliver) :
    ∀ (evs : List Event) (x : Sys), (∀ ev ∈ evs, ev.basic = true) →
      Inv owned x.world x.store → ∀ t ∈ x.world.all, x.world.live t = false →
      t ∈ (evs.foldl (Sys.stepD deliver) x).world.all ∧
        (evs.foldl (Sys.stepD deliver) x).world.live t = false := by
  intro evs
  induction evs with
  | nil => intro x _ _ t ht hd; exact ⟨ht, hd⟩
  | cons ev evs ih =>
    intro x hev h t ht hd
    have hb := hev ev List.mem_cons_self
    obtain ⟨h1, h2⟩ := step_dead hD h ev hb ht hd
    exact ih _ (fun e he => hev e (List.mem_cons_of_mem _ he)) (stepD_inv hD h ev hb) t h1 h2

/-! ## A stale verdict between basic events -/

/-- `stale_verdict_inv`: if row `id` was dead when the verdict was read,
applying the verdict after any trace of basic events preserves `Inv`,
whatever the verdict says. -/
theorem stale_verdict_inv {deliver : Delivery} (hD : BranchDelivery owned deliver) {x : Sys}
    (h : Inv owned x.world x.store) {id : Nat} {r : Row} (hf : x.store.find id = some r)
    (hdead : x.world.live r.tx = false) (evs : List Event)
    (hev : ∀ ev ∈ evs, ev.basic = true) (m : Bool) :
    Inv owned ((evs.foldl (Sys.stepD deliver) x).stepD deliver (.applyVerdict id m)).world
      ((evs.foldl (Sys.stepD deliver) x).stepD deliver (.applyVerdict id m)).store := by
  have ⟨hrm, hrid⟩ := Store.find_spec hf
  have hy := runD_inv hD evs x hev h
  obtain ⟨hin, hd⟩ := run_dead hD evs x hev h r.tx (h.rows r hrm) hdead
  show Inv owned (evs.foldl (Sys.stepD deliver) x).world
    ((evs.foldl (Sys.stepD deliver) x).store.rebroadcast (fun _ => m) id)
  unfold Store.rebroadcast
  cases hf' : (evs.foldl (Sys.stepD deliver) x).store.find id with
  | none => exact hy
  | some r' =>
    simp only
    split
    · apply invalidate_inv hy id
      intro r'' hf''
      rw [hf'] at hf''; cases hf''
      have ⟨hm', hid'⟩ := Store.find_spec hf'
      have : r'.tx = r.tx := hy.world.uniq _ (hy.rows r' hm') _ hin (by rw [hid', hrid])
      rw [this]; exact hd
    · exact hy

/-- The fresh verdict's soundness carries over: a verdict that `verdict_dead`
justifies when read stays safe to apply after any basic trace. -/
theorem stale_verdict_inv_of_fresh {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) {id : Nat} {r : Row}
    (hf : x.store.find id = some r) (hnc : x.world.confirmed r.tx.id = false)
    (hpc : x.store.parentsConfirmed r.tx = true) (hpp : ParentsPooled x.world x.store r.tx)
    (hm : x.world.missingInputs r.tx = true) (evs : List Event)
    (hev : ∀ ev ∈ evs, ev.basic = true) :
    Inv owned ((evs.foldl (Sys.stepD deliver) x).stepD deliver (.applyVerdict id true)).world
      ((evs.foldl (Sys.stepD deliver) x).stepD deliver (.applyVerdict id true)).store :=
  stale_verdict_inv hD h hf
    (verdict_dead h.toInv0 (Store.find_spec hf).1 hnc hpc hpp hm) evs hev true

/-! ## The broadcast's record step -/

/-- `record_known_noop`: once the syncer has recorded `t`, confirmed or
not, the broadcast's own record of `t` leaves the store unchanged. -/
theorem record_known_noop {s : Store} {t : Tx} (hk : (s.find t.id).isSome = true) :
    s.swallow (s.recordUnminedE t) = s := by
  unfold recordUnminedE
  cases hf : s.find t.id with
  | none => rw [hf] at hk; cases hk
  | some r =>
    simp only
    split
    · rfl
    · cases s.validate t false <;> rfl

end Formal.Wallet
