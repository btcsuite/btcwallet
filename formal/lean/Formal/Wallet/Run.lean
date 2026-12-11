import Formal.Wallet.Store
/-!
# 4. Events, delivery and the sequential run

`Spec` and `Store` each define a state; this file moves them together and
is the last definitional file. `Scenarios` (next) runs concrete traces
through it, and the invariant files prove properties of every trace.

The world and the store move together. Each event updates the world, and the
backend delivers the transactions that are relevant to the watch set the
store implies at that moment (`relevant`), which the syncer records
(`applyStoreTxBatch`, `wallet/wallet_syncer.go:1243`).

Ingest-time validity: a mempool event takes effect only if the backend would
accept the transaction (`World.acceptsMempool`), and a block keeps only the
transactions that are valid on the chain built so far
(`World.acceptsBlockTx`). An invalid event leaves the system unchanged, so
every reachable world is a valid one.

Delivery is a parameter (`Delivery`): which transactions the backend hands
the syncer in a given state. The theorems assume only that it covers what the
watch set makes relevant (`deliver ⊇ relevant (watchSet)`); a stale, larger
live watch set or a chatty backend only delivers more. `ruleDelivery` is the
exact filter, used by the scenarios.

Ordering assumption (discharged by the TLA+ lane): events are processed in
order, and at each delivery the backend's live watch set already covers the
store's watch set. In code the live set is refreshed by `LoadWatchSet` on
subscription and grown by `NotifySpent`/`watchTxInputs` after each committed
batch, asynchronously; a block filtered before such a watch lands is outside
this model.
-/
namespace Formal.Wallet

/-! ## Events

Five things can happen in the world. Mempool arrivals and blocks are the
backend's notifications. A disconnect is a reorg of depth one; a deeper
reorg is a run of them. A drop is the backend losing a mempool transaction
without a replacement (an eviction or a restart); the spec ignores it,
because a dropped transaction can still confirm, but the backend's
rebroadcast verdict does not. A rebroadcast is the wallet's periodic retry
of one unmined row, judged against the current mempool (#1631).

The wallet acts too. `Wallet.Broadcast` (`wallet/tx_publisher.go:343`)
records its own transaction as a Published row before it sends it
(`author`), then the send either lands (`sendOk`, which is the backend
accepting it) or fails (`sendFail`). A refusal that proves the transaction
malformed removes the row and its descendants (`shouldRemoveTx`, `:1062`);
any other refusal keeps the row and returns `ErrTxRetained`. The user can
delete an unmined row (`remove`). The rebroadcast verdict can be split
from its application (`applyVerdict` carries a verdict computed earlier),
and a disconnect can reach the world without reaching the store
(`missedDisconnect`), which is what a stale-guarded or lost notification
does. -/

/-- Why a send failed: a malformed or script rejection, which the wallet
cleans up, or any other refusal, which it retains. -/
inductive SendFail
  /-- `shouldRemoveTx`: the backend proved the transaction invalid. -/
  | invalid
  /-- Policy or an uncertain outcome: the row is kept (`ErrTxRetained`). -/
  | retained
deriving DecidableEq, Repr

/-- What happens in the world. -/
inductive Event
  /-- The backend accepts `t` into its mempool. -/
  | mempool (t : Tx)
  /-- A block with these transactions connects to the canonical chain. -/
  | block (txs : List Tx)
  /-- The tip block disconnects; its transactions return to the mempool. -/
  | disconnect
  /-- The backend drops `id` from its mempool (eviction or restart). -/
  | drop (id : TxId)
  /-- The rebroadcast pass judges unmined row `id` (#1631). -/
  | rebroadcast (id : TxId)
  /-- The wallet records its own transaction before sending it. -/
  | author (t : Tx)
  /-- The backend accepts the wallet's send of `t`. -/
  | sendOk (t : Tx)
  /-- The backend refuses the wallet's send of `t`. -/
  | sendFail (t : Tx) (why : SendFail)
  /-- `DeleteUnminedTx` on row `id`: the broadcast cleanup or the user. -/
  | remove (id : TxId)
  /-- The second half of a rebroadcast: a verdict computed earlier is
  applied to row `id` now. -/
  | applyVerdict (id : TxId) (missing : Bool)
  /-- The tip block disconnects, and the store is not told. -/
  | missedDisconnect
deriving DecidableEq, Repr

/-- World plus store. -/
structure Sys where
  world : World
  store : Store
deriving DecidableEq, Repr

/-! ## Delivery

The theorems quantify over the delivery so that they hold for every
backend and every refresh timing, not just for the exact filter. A
theorem proved only for `ruleDelivery` would say nothing about a backend
that delivers more, and every real backend does (bitcoind delivers whole
blocks to the filter, neutrino matches scripts). -/

/-- Which transactions the backend delivers to the syncer in a state. -/
abbrev Delivery := Sys → Tx → Bool

/-- The exact filter: relevance to the watch set of a rule. -/
def ruleDelivery (rule : WatchRule) (owned : List Script) : Delivery :=
  fun x t => relevant owned (x.store.watchSet owned rule) t

namespace Sys

/-! ## The step function

A mempool event and each transaction of a block are applied only when
valid; a delivered transaction is recorded with `recordUnmined` or
`recordMined`. The block's transactions are applied in order, each one
against the store the previous one produced, which is what one committed
batch does in the syncer. -/

/-- The empty system. -/
def empty : Sys := ⟨World.empty, ⟨[]⟩⟩

/-- Accept one mempool transaction: the world records it, and the store
records it if the backend delivers it. -/
def mempoolStepD (deliver : Delivery) (x : Sys) (t : Tx) : Sys :=
  if x.world.acceptsMempool t then
    let w := { x.world with seen := x.world.seen ++ [t],
                            pool := x.world.poolAccept t }
    let s := if deliver x t then x.store.recordUnmined t else x.store
    ⟨w, s⟩
  else x

/-- Confirm one block transaction at height `h`, if it is valid. -/
def blockTxStepD (deliver : Delivery) (h : Nat) (x : Sys) (c : Tx) : Sys :=
  if x.world.acceptsBlockTx c then
    let w := { x.world with chain := x.world.chain ++ [c],
                            pool := x.world.poolConfirm c }
    let s := if deliver x c then x.store.recordMined c h else x.store
    ⟨w, s⟩
  else x

/-- The mempool step under a rule's exact filter. -/
abbrev mempoolStep (rule : WatchRule) (owned : List Script) : Sys → Tx → Sys :=
  mempoolStepD (ruleDelivery rule owned)

/-- The block transaction step under a rule's exact filter. -/
abbrev blockTxStep (rule : WatchRule) (owned : List Script) (h : Nat) :
    Sys → Tx → Sys :=
  blockTxStepD (ruleDelivery rule owned) h

/-- The number of transactions a block step actually confirmed. -/
def addBlockSize (before : Nat) (x : Sys) : Sys :=
  { x with world := { x.world with
      blocks := x.world.blocks ++ [x.world.chain.length - before] } }

/-- Disconnect the tip block. -/
def disconnectStep (x : Sys) : Sys :=
  match x.world.blocks.getLast? with
  | none => x
  | some k =>
    let w := x.world
    let gone := w.chain.drop (w.chain.length - k)
    let h := w.blocks.length - 1
    let w' : World := {
      chain := w.chain.take (w.chain.length - k),
      seen := w.seen ++ gone.filter fun t => !w.seen.any (·.id == t.id),
      pool := w.pool ++ gone.filter fun t => !t.ins.isEmpty,
      blocks := w.blocks.dropLast }
    ⟨w', x.store.disconnect h⟩

/-- The backend already has `t`: `checkMempool` reports it known or
confirmed, and `broadcastTx` returns without recording. -/
def knows (x : Sys) (t : Tx) : Bool :=
  x.world.pool.any (·.id == t.id) || x.world.confirmed t.id

/-- One event, with separate deliveries for mempool notifications (`md`)
and block transactions (`bd`). The backend pushes the two through
different channels, and `Exact` assumes nothing about the first. -/
def stepMB (md bd : Delivery) (x : Sys) : Event → Sys
  | .mempool t | .sendOk t => x.mempoolStepD md t
  | .block txs =>
    addBlockSize x.world.chain.length
      (txs.foldl (blockTxStepD bd x.world.blocks.length) x)
  | .disconnect => x.disconnectStep
  | .drop id => { x with world := { x.world with pool := x.world.poolDrop id } }
  | .rebroadcast id =>
    { x with store := x.store.rebroadcast x.world.missingInputs id }
  | .author t =>
    if x.knows t then x
    else { x with store := x.store.swallow (x.store.recordUnminedE t) }
  | .sendFail t .invalid => { x with store := x.store.remove t.id }
  | .sendFail _ .retained => x
  | .remove id => { x with store := x.store.remove id }
  | .applyVerdict id missing =>
    { x with store := x.store.rebroadcast (fun _ => missing) id }
  | .missedDisconnect => { x with world := x.disconnectStep.world }

/-- The first error the block path would hit: each valid, delivered block
transaction runs the `Except` write (`Store.recordMinedE`) against the store
the previous one produced. In Go an error aborts the batch, and the syncer
retries the same block, so `some _` is a permanent stall. -/
def blockErr (bd : Delivery) (h : Nat) : Sys → List Tx → Option Store.StoreErr
  | _, [] => none
  | x, c :: cs =>
    let rest := blockErr bd h (x.blockTxStepD bd h c) cs
    if x.world.acceptsBlockTx c && bd x c then
      match x.store.recordMinedE c h with
      | .error e => some e
      | .ok _ => rest
    else rest

/-- One event under one delivery for both channels. -/
def stepD (deliver : Delivery) (x : Sys) (ev : Event) : Sys :=
  x.stepMB deliver deliver ev

/-- One event under a rule's exact filter. -/
abbrev step (rule : WatchRule) (owned : List Script) : Sys → Event → Sys :=
  stepD (ruleDelivery rule owned)

/-- Run a trace from a given system. -/
def runFrom (rule : WatchRule) (owned : List Script) (x : Sys)
    (evs : List Event) : Sys :=
  evs.foldl (step rule owned) x

/-- Run a trace from the empty system. -/
def run (rule : WatchRule) (owned : List Script) (evs : List Event) : Sys :=
  runFrom rule owned empty evs

/-! ## The anchored step (branch `foreign-anchor`)

The step above is the store as #1632 left it, and `Scenarios` compares the
watch rules on it. The fix for D1 runs one more step inside every write
that can end an anchor: `Store.prune` deletes the eligible unmined foreign
rows that no owned-branch row anchors any more. The model applies it after
every event. On a store that is already anchored it deletes nothing
(`Anchor.prune_of_allAnchored`), so it changes only the steps that end an
anchor. The vectors and the oracle run this step. -/

/-- Run the shared cleanup on the store. -/
def settle (owned : List Script) (x : Sys) : Sys :=
  { x with store := x.store.prune owned }

/-- One event, then the cleanup. -/
def stepMBA (owned : List Script) (md bd : Delivery) (x : Sys) (ev : Event) : Sys :=
  (x.stepMB md bd ev).settle owned

/-- The anchored step under one delivery for both channels. -/
def stepDA (owned : List Script) (deliver : Delivery) (x : Sys) (ev : Event) : Sys :=
  x.stepMBA owned deliver deliver ev

/-- The anchored step under a rule's exact filter. -/
abbrev stepA (rule : WatchRule) (owned : List Script) : Sys → Event → Sys :=
  stepDA owned (ruleDelivery rule owned)

/-- Run a trace of anchored steps from the empty system. -/
def runA (rule : WatchRule) (owned : List Script) (evs : List Event) : Sys :=
  evs.foldl (stepA rule owned) empty

/-! ## Comparing the store with the spec

`phantomFree` is the safety property: the store lists no coin the spec does
not have. A phantom is a coin the wallet may try to spend that is already
spent by something that will or did confirm. `conservative` adds the
spendable view; it is too strong for a safety target (the spec's contest
check reads the whole mempool history, which the store never sees in full),
so the safety theorem in `Safety` targets `specUtxos`. -/

/-- The store agrees with the spec on both views: the wallet coins
(`ListUnspent`, which callers such as lnd read) and the spendable coins
(selection and balance). -/
def agrees (owned : List Script) (x : Sys) : Bool :=
  setEq (x.store.utxos owned) (x.world.specUtxos owned) &&
    setEq (x.store.spendable owned) (x.world.specSpendable owned)

/-- No phantom coin: every wallet coin the store lists is a spec coin. This
is the safety property. -/
def phantomFree (owned : List Script) (x : Sys) : Bool :=
  subset (x.store.utxos owned) (x.world.specUtxos owned)

/-- The store understates at most: no phantom coin, and no spendable coin
the spec would not select. -/
def conservative (owned : List Script) (x : Sys) : Bool :=
  x.phantomFree owned && subset (x.store.spendable owned) (x.world.specSpendable owned)

/-- The store lists a coin the spec does not have (a phantom). -/
def unsound (owned : List Script) (x : Sys) : Bool :=
  !x.phantomFree owned

end Sys
end Formal.Wallet
