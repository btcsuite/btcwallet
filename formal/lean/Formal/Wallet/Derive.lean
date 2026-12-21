import Formal.Wallet.Interleave
import Formal.Wallet.Scenarios
/-!
# 22. Derive or store: two ways to keep conflict deaths current

A confirmation's conflict pass (`handleTxConflicts`,
`wallet/internal/db/txstore_common.go:1247`) stores a judgment: direct
conflicters become Replaced and their unmined descendants Failed. A
disconnect keeps every status (`Reorg.disconnect_keeps_status`), so the
judgment goes stale when the winner's block leaves the chain, and
`Inv0.dead` fails (`Scenarios`, section 5). This file is an experiment, not
a model of Go. It runs two variants beside master on the same events:

* `derive` (Variant A): the conflict pass is the identity. Nothing records a
  conflict death; the store derives it on every read through the
  `confirmedConflict` arm of `eligible_transactions`, which master already
  evaluates (`Store.badAncF`). A disconnect removes the confirmed winner,
  and the loser counts again with no write.
* `revive` (Variant B): master's conflict pass, plus a replay of the
  `tx_replacements` edges on disconnect. Go writes one edge from each
  direct root to the confirmed winner (`InsertReplacementEdges`,
  `txstore_common.go:1220`). When a disconnect unmines the winner, the
  variant sets the Replaced root back to Published. The table has no edge
  for a Failed descendant, so the variant cannot tell a descendant the pass
  failed from one a #1631 verdict failed, and leaves both Failed.

Results:

* `derive_dead` (proved): under `derive`, after any trace without a #1631
  verdict, every row has a live status, so `Inv0.dead` holds whatever
  disconnects the trace contains.
* `revive_fails_child` (`decide`): under `revive` a revived payment's Failed
  child stays Failed while it is live, and the store lists the coin the
  child spends, a phantom. Master understates the same trace, and `derive`
  agrees with the spec.
* `verdict_death_stays_stale` (`decide`): a correct #1631 verdict followed
  by a disconnect leaves a live payment Failed under every variant. A
  verdict is the backend's judgment, not a chain fact, so neither variant
  can rederive it.
* `derive_keeps_dead_rows_unmined` (`decide`): the cost of `derive` is that
  a dead loser stays an unmined live-status row, so every eligibility walk
  visits it and runs the confirmed-conflict check. After a payer replaces
  its payment 20 times and the last one confirms, master has no unmined
  live-status row and `derive` has 19. After that block disconnects,
  master understates (19 live payments stay Replaced) and both variants
  agree with the spec.

`runV_master` checks that the harness runs master unchanged.
-/
namespace Formal.Wallet
open World Store

/-! ## The variants -/

/-- Which conflict handling the store runs. -/
inductive Variant
  | master
  | derive
  | revive
deriving DecidableEq, Repr

/-- `recordMined` without the conflict pass: Variant A's block write. -/
def Store.recordMinedA (s : Store) (t : Tx) (h : Nat) : Store :=
  match s.find t.id with
  | some r => if r.block.isSome then s else s.confirmInPlace t h
  | none => if s.confirmedConflict t then s else ⟨s.rows ++ [⟨t, .published, some h⟩]⟩

/-- A system plus the `tx_replacements` edges (replaced id, winner id), which
only `revive` reads. -/
structure VSys where
  sys : Sys
  edges : List (TxId × TxId)

/-- One block transaction under a variant. Master and `revive` run master's
step; `revive` also records an edge for each row that became Replaced. -/
def blockTxV (v : Variant) (deliver : Delivery) (h : Nat) (x : VSys) (c : Tx) : VSys :=
  match v with
  | .derive =>
    if x.sys.world.acceptsBlockTx c then
      ⟨⟨{ x.sys.world with chain := x.sys.world.chain ++ [c],
                           pool := x.sys.world.poolConfirm c },
        if deliver x.sys c then x.sys.store.recordMinedA c h else x.sys.store⟩, x.edges⟩
    else x
  | _ =>
    let y := x.sys.blockTxStepD deliver h c
    let fresh := (y.store.rows.filter fun r => r.status == .replaced &&
      !x.sys.store.rows.any fun q => q.tx.id == r.tx.id && q.status == .replaced).map
        (·.tx.id)
    ⟨y, x.edges ++ fresh.map (·, c.id)⟩

/-- Variant B's replay: every edge whose winner is no longer confirmed sets
its Replaced root back to Published and is dropped. -/
def reviveStore (s : Store) (edges : List (TxId × TxId)) : Store × List (TxId × TxId) :=
  let back := edges.filter fun e => match s.find e.2 with
    | some r => r.block.isNone
    | none => true
  let ids := (back.map (·.1)).filter fun a => match s.find a with
    | some r => r.status == .replaced
    | none => false
  (s.setStatus ids .published, edges.filter fun e => !back.contains e)

/-- One event under a variant. Only blocks and disconnects differ. -/
def stepV (v : Variant) (deliver : Delivery) (x : VSys) : Event → VSys
  | .block txs =>
    let y := txs.foldl (blockTxV v deliver x.sys.world.blocks.length) x
    ⟨y.sys.addBlockSize x.sys.world.chain.length, y.edges⟩
  | .disconnect =>
    let y := x.sys.disconnectStep
    match v with
    | .revive =>
      let r := reviveStore y.store x.edges
      ⟨{ y with store := r.1 }, r.2⟩
    | _ => ⟨y, x.edges⟩
  | ev => ⟨x.sys.stepD deliver ev, x.edges⟩

/-- Run a trace from the empty system under a variant and a rule. -/
def runV (v : Variant) (rule : WatchRule) (owned : List Script) (evs : List Event) : VSys :=
  evs.foldl (stepV v (ruleDelivery rule owned)) ⟨Sys.empty, []⟩

/-! ## The harness runs master unchanged -/

theorem blockTxV_master_fold (deliver : Delivery) (h : Nat) (txs : List Tx) (x : VSys) :
    (txs.foldl (blockTxV .master deliver h) x).sys =
      txs.foldl (Sys.blockTxStepD deliver h) x.sys := by
  induction txs generalizing x with
  | nil => rfl
  | cons c cs ih => simp only [List.foldl_cons]; rw [ih]; rfl

theorem stepV_master (deliver : Delivery) (x : VSys) (ev : Event) :
    (stepV .master deliver x ev).sys = x.sys.stepD deliver ev := by
  cases ev <;> simp only [stepV, Sys.stepD, Sys.stepMB] <;> try rfl
  rw [blockTxV_master_fold]

/-- Master under the harness is `Sys.run`. -/
theorem runV_master (rule : WatchRule) (owned : List Script) (evs : List Event) :
    (runV .master rule owned evs).sys = Sys.run rule owned evs := by
  unfold runV Sys.run Sys.runFrom
  suffices ∀ x : VSys, (evs.foldl (stepV .master (ruleDelivery rule owned)) x).sys =
      evs.foldl (Sys.step rule owned) x.sys from this _
  induction evs with
  | nil => intro; rfl
  | cons ev evs ih => intro x; simp only [List.foldl_cons]; rw [ih, stepV_master]

/-! ## Variant A keeps every status live -/

/-- Every row has a live status. -/
def AllLive (s : Store) : Prop := ∀ r ∈ s.rows, r.status.isLive = true

/-- Events other than a #1631 verdict. -/
def Event.noVerdict : Event → Bool
  | .rebroadcast _ | .applyVerdict _ _ => false
  | _ => true

theorem AllLive.push {s : Store} (h : AllLive s) (t : Tx) (b : Option Nat) :
    AllLive ⟨s.rows ++ [⟨t, .published, b⟩]⟩ := by
  intro r hr
  rcases List.mem_append.mp hr with hr | hr
  · exact h r hr
  · simp at hr; subst hr; rfl

theorem AllLive.recordUnmined {s : Store} (h : AllLive s) (t : Tx) :
    AllLive (s.recordUnmined t) := by
  unfold Store.recordUnmined
  split
  · exact h
  · split
    · exact h
    · exact h.push t none

theorem AllLive.recordMinedA {s : Store} (h : AllLive s) (t : Tx) (n : Nat) :
    AllLive (s.recordMinedA t n) := by
  unfold Store.recordMinedA
  split
  · split
    · exact h
    · intro r hr
      simp only [Store.confirmInPlace, List.mem_map] at hr
      obtain ⟨x, hx, rfl⟩ := hr
      split
      · rfl
      · exact h x hx
  · split
    · exact h
    · exact h.push t (some n)

theorem AllLive.disconnect {s : Store} (h : AllLive s) (n : Nat) :
    AllLive (s.disconnect n) := by
  intro r hr
  simp only [Store.disconnect, List.mem_map] at hr
  obtain ⟨x, hx, rfl⟩ := hr
  split
  · exact h x hx
  · exact h x hx

theorem AllLive.remove {s : Store} (h : AllLive s) (id : TxId) : AllLive (s.remove id) := by
  unfold Store.remove Store.removeE
  split
  · split
    · exact h
    · split
      · exact h
      · intro r hr
        exact h r (List.mem_filter.mp hr).1
  · exact h

theorem AllLive.blockFold {deliver : Delivery} {n : Nat} (txs : List Tx) :
    ∀ x : VSys, AllLive x.sys.store →
      AllLive (txs.foldl (blockTxV .derive deliver n) x).sys.store := by
  induction txs with
  | nil => intro x h; exact h
  | cons c cs ih =>
    intro x h
    simp only [List.foldl_cons]
    apply ih
    simp only [blockTxV]
    split
    · split
      · exact h.recordMinedA c n
      · exact h
    · exact h

theorem AllLive.stepV {deliver : Delivery} {x : VSys} (h : AllLive x.sys.store)
    {ev : Event} (hev : ev.noVerdict = true) : AllLive (stepV .derive deliver x ev).sys.store := by
  cases ev with
  | mempool t =>
    show AllLive (x.sys.stepD deliver (.mempool t)).store
    simp only [Sys.stepD, Sys.stepMB, Sys.mempoolStepD]
    split
    · split
      · exact h.recordUnmined t
      · exact h
    · exact h
  | sendOk t =>
    show AllLive (x.sys.stepD deliver (.sendOk t)).store
    simp only [Sys.stepD, Sys.stepMB, Sys.mempoolStepD]
    split
    · split
      · exact h.recordUnmined t
      · exact h
    · exact h
  | block txs => exact AllLive.blockFold txs x h
  | disconnect =>
    show AllLive x.sys.disconnectStep.store
    unfold Sys.disconnectStep
    split
    · exact h
    · exact h.disconnect _
  | drop id => exact h
  | rebroadcast id => simp [Event.noVerdict] at hev
  | applyVerdict id m => simp [Event.noVerdict] at hev
  | author t =>
    show AllLive (x.sys.stepD deliver (.author t)).store
    simp only [Sys.stepD, Sys.stepMB]
    split
    · exact h
    · rw [← recordUnmined_swallow]; exact h.recordUnmined t
  | sendFail t why =>
    cases why with
    | invalid => exact h.remove t.id
    | retained => exact h
  | remove id => exact h.remove id
  | missedDisconnect => exact h

/-- Under Variant A, after any trace without a #1631 verdict, `Inv0.dead`
holds against every world: no row has a non-live status. Disconnects to
any depth included. -/
theorem derive_dead (deliver : Delivery) (evs : List Event)
    (hev : ∀ ev ∈ evs, ev.noVerdict = true) (w : World) :
    ∀ r ∈ (evs.foldl (stepV .derive deliver) ⟨Sys.empty, []⟩).sys.store.rows,
      r.status.isLive = false → w.live r.tx = false := by
  suffices ∀ x : VSys, AllLive x.sys.store → (∀ ev ∈ evs, ev.noVerdict = true) →
      AllLive (evs.foldl (stepV .derive deliver) x).sys.store by
    intro r hr hl
    have := this _ (by intro r hr; simp [Sys.empty] at hr) hev r hr
    rw [this] at hl; cases hl
  clear hev
  induction evs with
  | nil => intro x h _; exact h
  | cons ev evs ih =>
    intro x h hev
    simp only [List.foldl_cons]
    exact ih _ (h.stepV (hev ev (by simp))) (fun e he => hev e (by simp [he]))

/-! ## Traces

Each trace runs all three variants. `Scenarios.tx1` pays the wallet from
`A`, `Scenarios.k1` is the wallet's spend of it, and `Scenarios.tx2` is
the payer's replacement on `A`. -/

section Traces
open Scenarios

/-- tx1 and its child k1 are recorded, tx2 replaces tx1 and confirms, and
the block disconnects. -/
def reviveChild : List Event :=
  [.block [fund 0], .mempool tx1, .mempool k1, .mempool tx2, .block [tx2], .disconnect]

/-- Under `revive` the replayed edge revives tx1 but not k1, which the same
pass failed and the table has no edge for. tx1 then counts and k1 does not,
so the store lists `2:0`, which the live k1 spends: a phantom. Master keeps
both dead and understates; `derive` agrees with the spec. -/
theorem revive_fails_child :
    (runV .revive .ownedBranch owned reviveChild).sys.store.rows =
      [⟨tx1, .published, none⟩, ⟨k1, .failed, none⟩, ⟨tx2, .published, none⟩] ∧
    (runV .revive .ownedBranch owned reviveChild).sys.world.live k1 = true ∧
    (runV .revive .ownedBranch owned reviveChild).sys.store.utxos owned = [⟨2, 0⟩] ∧
    (runV .revive .ownedBranch owned reviveChild).sys.world.specUtxos owned = [⟨4, 0⟩] ∧
    (runV .revive .ownedBranch owned reviveChild).sys.phantomFree owned = false ∧
    (runV .master .ownedBranch owned reviveChild).sys.store.utxos owned = [] ∧
    (runV .derive .ownedBranch owned reviveChild).sys.agrees owned = true := by
  decide +kernel

/-- A correct verdict fails the dead tv; the disconnect makes tv live, and
every variant keeps it Failed. -/
theorem verdict_death_stays_stale :
    [Variant.master, .derive, .revive].all (fun v =>
      let x := (runV v .creditsOnly owned
        (staleVerdictPre ++ [.rebroadcast tv.id, .disconnect])).sys
      x.store.rows == [⟨tv, .failed, none⟩] && x.world.live tv) = true := by
  decide +kernel

/-- The payer's last replacement in `payerRbfChain 20`. -/
def lastHop : Tx := ⟨319, [A, B 20], [⟨1, 881⟩]⟩

/-- The unmined live-status rows: what the eligibility walk visits. -/
def unminedLive (x : VSys) : Nat :=
  (x.sys.store.rows.filter fun r => r.block.isNone && r.status.isLive).length

theorem derive_keeps_dead_rows_unmined :
    unminedLive (runV .master .ownedBranch owned (payerRbfChain 20 ++ [.block [lastHop]])) = 0 ∧
    unminedLive (runV .derive .ownedBranch owned (payerRbfChain 20 ++ [.block [lastHop]])) = 19 ∧
    (runV .derive .ownedBranch owned (payerRbfChain 20 ++ [.block [lastHop]])).sys.agrees owned ∧
    (runV .master .ownedBranch owned
      (payerRbfChain 20 ++ [.block [lastHop], .disconnect])).sys.agrees owned = false ∧
    (runV .derive .ownedBranch owned
      (payerRbfChain 20 ++ [.block [lastHop], .disconnect])).sys.agrees owned ∧
    (runV .revive .ownedBranch owned
      (payerRbfChain 20 ++ [.block [lastHop], .disconnect])).sys.agrees owned := by
  decide +kernel

end Traces

end Formal.Wallet
