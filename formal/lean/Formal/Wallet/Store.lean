import Formal.Wallet.Spec
/-!
# The SQL store, as a derivation of its queries

A store row is a recorded transaction with its status and block. Every view
below is a Lean transcription of one SQL view or query (sqlite migrations
000006/000007 and `queries/*.sql`); the README maps each to file:line.

Credits are the owned outputs of a recorded transaction (the `utxos` rows
inserted at record time); inputs are the `tx_inputs` rows (all prevouts,
foreign ones included).
-/
namespace Formal.Wallet

/-- `TxStatus`: 0 pending, 1 published, 2 replaced, 3 failed. Orphaned
coinbase (4) is out of scope. -/
inductive Status
  | pending
  | published
  | replaced
  | failed
deriving DecidableEq, Repr

/-- `tx_status IN (0, 1)`. -/
def Status.isLive : Status → Bool
  | .pending | .published => true
  | _ => false

/-- One `transactions` row. -/
structure Row where
  tx : Tx
  status : Status
  block : Option Nat
deriving DecidableEq, Repr

/-- The SQL store: the wallet's rows, oldest first. -/
structure Store where
  rows : List Row
deriving DecidableEq, Repr

namespace Store

/-- Look up the row of a txid (`uidx_transactions_hash`). -/
def find (s : Store) (id : TxId) : Option Row := s.rows.find? (·.tx.id == id)

/-- Some other confirmed row claims one of `r`'s inputs (the EXISTS arm of
`eligible_transactions`, also `has_confirmed_conflict`). -/
def confirmedConflict (s : Store) (t : Tx) : Bool :=
  s.rows.any fun o => o.block.isSome && o.tx.conflicts t

/-- The ancestor walk of `eligible_transactions` with fuel: an ancestor is bad
when its status is not live, or when it is unmined and conflicts a confirmed
row; the walk continues only through unmined live-status ancestors. -/
def badAncF : Nat → Store → Row → Bool
  | 0, _, _ => false
  | n + 1, s, a =>
    !a.status.isLive ||
      (a.block.isNone &&
        (s.confirmedConflict a.tx || a.tx.ins.any fun op =>
          match s.find op.txid with
          | none => false
          | some p => badAncF n s p))

/-- Enough fuel for the descendant walk: one round per row. -/
def fuel (s : Store) : Nat := s.rows.length + 1

/-- `eligible_transactions`. -/
def eligible (s : Store) (r : Row) : Bool :=
  r.status.isLive && (r.block.isSome || !badAncF (r.tx.id + 1) s r)

/-- The rows in `eligible_transactions`. -/
def eligibleRows (s : Store) : List Row := s.rows.filter s.eligible

/-- The unmined live-status ancestors walked by
`conflict_affected_transactions` (including the row itself). -/
def unminedAncF : Nat → Store → Row → List Row
  | 0, _, r => [r]
  | n + 1, s, r =>
    r :: r.tx.ins.flatMap fun op =>
      match s.find op.txid with
      | some p =>
        if p.block.isNone && p.status.isLive then unminedAncF n s p else []
      | none => []

/-- `conflict_affected_transactions`: an eligible unmined row whose branch
shares an input with another eligible unmined row. -/
def conflictAffected (s : Store) (r : Row) : Bool :=
  r.block.isNone && s.eligible r &&
    (unminedAncF (r.tx.id + 1) s r).any fun a =>
      s.rows.any fun peer =>
        peer.block.isNone && s.eligible peer && peer.tx.conflicts a.tx

/-- A row whose claim counts (`spender.tx_status IN (0, 1)` and confirmed or
eligible), as in `LoadUtxoCacheRows` and `Balance`. -/
def claimCounts (s : Store) (r : Row) : Bool :=
  r.status.isLive && (r.block.isSome || s.eligible r)

/-- Some counting claimant spends `op`. -/
def claimed (s : Store) (op : OutPoint) : Bool :=
  s.rows.any fun r => s.claimCounts r && r.tx.spends op

/-- Wallet coins (`LoadUtxoCacheRows`/`ListUTXOs` before the conflict flag). -/
def utxos (s : Store) (owned : List Script) : List OutPoint :=
  (s.rows.filter s.claimCounts).flatMap fun r =>
    (r.tx.ownedOutPoints owned).filter fun op => !s.claimed op

/-- Spendable coins: wallet coins without `HasConflictingTx`, which is what
automatic selection and the `Balance` query use. -/
def spendable (s : Store) (owned : List Script) : List OutPoint :=
  (s.rows.filter fun r => s.claimCounts r && !s.conflictAffected r).flatMap
    fun r => (r.tx.ownedOutPoints owned).filter fun op => !s.claimed op

/-- Confirmed coins (minconf 1). -/
def confirmedUtxos (s : Store) (owned : List Script) : List OutPoint :=
  (s.rows.filter fun r => r.block.isSome && r.status.isLive).flatMap fun r =>
    (r.tx.ownedOutPoints owned).filter fun op => !s.claimed op

/-- The value of an outpoint, looked up in the store. -/
def valueOf (s : Store) (op : OutPoint) : Nat :=
  match s.find op.txid with
  | some r => (r.tx.outs[op.idx]?.map (·.value)).getD 0
  | none => 0

/-- Store balance: the `Balance` query with no filters. -/
def balance (s : Store) (owned : List Script) : Nat :=
  ((s.spendable owned).map s.valueOf).sum

/-- `op` is a wallet credit: a `utxos` row exists for it, whatever the
status of its creator (the `NOT EXISTS utxos` guard of #1632's arm). -/
def isCredit (s : Store) (owned : List Script) (op : OutPoint) : Bool :=
  match s.find op.txid with
  | some p => match p.tx.outAt op with
    | some o => owned.contains o.script
    | none => false
  | none => false

/-- A row is wallet-relevant by ownership: it pays an owned script or spends
a wallet credit. -/
def ownsSomething (s : Store) (owned : List Script) (r : Row) : Bool :=
  r.tx.paysOwned owned || r.tx.ins.any (s.isCredit owned)

/-- The credit arm, `outputs_to_watch`: credits of eligible rows not spent by
a confirmed claimant. -/
def creditArm (s : Store) (owned : List Script) : List OutPoint :=
  (s.eligibleRows).flatMap fun r =>
    (r.tx.ownedOutPoints owned).filter fun op =>
      !s.rows.any fun c => c.block.isSome && c.tx.spends op

/-- The foreign-input arm over a chosen set of claimant rows: prevouts of
eligible unmined claimants that are not wallet credits. -/
def foreignArm (s : Store) (owned : List Script) (claimant : Row → Bool) :
    List OutPoint :=
  (s.eligibleRows.filter fun r => r.block.isNone && claimant r).flatMap
    fun r => r.tx.ins.filter fun op => !s.isCredit owned op

end Store

/-- The watch rules under comparison. -/
inductive WatchRule
  /-- master: credits only. -/
  | creditsOnly
  /-- #1632: foreign inputs of every eligible unmined row. -/
  | allUnmined
  /-- Depth 1: foreign inputs of eligible unmined rows that pay an owned
  script or spend a wallet credit. -/
  | ownedOnly
  /-- Owned branches: foreign inputs of eligible unmined rows that are owned
  or are an unmined ancestor of an eligible unmined owned row. -/
  | ownedBranch
  /-- Owned branches plus their direct conflicters: as `ownedBranch`, plus
  foreign inputs of eligible unmined rows that directly conflict an owned
  branch. -/
  | ownedBranchConflicts
deriving DecidableEq, Repr

namespace Store

/-- The eligible unmined owned rows. -/
def ownedUnmined (s : Store) (owned : List Script) : List Row :=
  s.eligibleRows.filter fun r => r.block.isNone && s.ownsSomething owned r

/-- The unmined branches of the eligible unmined owned rows: each owned row
and its unmined live-status ancestors. -/
def ownedBranches (s : Store) (owned : List Script) : List Row :=
  (s.ownedUnmined owned).flatMap fun o => unminedAncF (o.tx.id + 1) s o

/-- `r` is on an owned branch. -/
def onOwnedBranch (s : Store) (owned : List Script) (r : Row) : Bool :=
  (s.ownedBranches owned).any (·.tx.id == r.tx.id)

/-- `r` conflicts a row on an owned branch. -/
def conflictsOwnedBranch (s : Store) (owned : List Script) (r : Row) : Bool :=
  (s.ownedBranches owned).any fun a => r.tx.conflicts a.tx

/-- The watched outpoints under a rule (`LoadWatchSet` / `ListOutputsToWatch`
outpoint arms). Owned scripts are always watched as well. -/
def watchSet (s : Store) (owned : List Script) : WatchRule → List OutPoint
  | .creditsOnly => s.creditArm owned
  | .allUnmined => s.creditArm owned ++ s.foreignArm owned fun _ => true
  | .ownedOnly => s.creditArm owned ++ s.foreignArm owned (s.ownsSomething owned)
  | .ownedBranch => s.creditArm owned ++ s.foreignArm owned (s.onOwnedBranch owned)
  | .ownedBranchConflicts =>
    s.creditArm owned ++ s.foreignArm owned fun r =>
      s.onOwnedBranch owned r || s.conflictsOwnedBranch owned r

end Store

/-- Backend relevance (`chain/bitcoind_client.go` `filterTx`): the transaction
pays a watched script or spends a watched outpoint. -/
def relevant (owned : List Script) (W : List OutPoint) (t : Tx) : Bool :=
  t.paysOwned owned || t.ins.any W.contains

namespace Store

/-- The rows that descend from `roots` through unmined live-status rows
(`CollectDescendantTxIDs` over `ListUnminedTxRecords`), with fuel. -/
def descendantsF : Nat → Store → List TxId → List TxId
  | 0, _, ids => ids
  | n + 1, s, ids =>
    let next := (s.rows.filter fun r =>
      r.block.isNone && r.status.isLive && !ids.contains r.tx.id &&
        r.tx.ins.any fun op => ids.contains op.txid).map (·.tx.id)
    if next.isEmpty then ids else descendantsF n s (ids ++ next)

/-- Set the status of the rows whose id is in `ids`. -/
def setStatus (s : Store) (ids : List TxId) (st : Status) : Store :=
  ⟨s.rows.map fun r => if ids.contains r.tx.id then { r with status := st }
    else r⟩

/-- `handleTxConflicts` for a transaction `t` confirmed in a block: direct
unmined live-status claimants of `t`'s inputs become Replaced, and their
unmined descendants Failed. -/
def handleConflicts (s : Store) (t : Tx) : Store :=
  let roots := (s.rows.filter fun r =>
    r.block.isNone && r.status.isLive && r.tx.conflicts t).map (·.tx.id)
  if roots.isEmpty then s
  else
    let desc := (descendantsF s.fuel s roots).filter fun id => !roots.contains id
    (s.setStatus roots .replaced).setStatus desc .failed

/-- `has_invalid_parent`: a recorded parent of `t` is not eligible. -/
def invalidParent (s : Store) (t : Tx) : Bool :=
  t.ins.any fun op => match s.find op.txid with
    | some p => !s.eligible p
    | none => false

/-- `ApplyTxBatch` of one unconfirmed observation. A known txid is left as
is; a new one is validated (`validateCreateTxInputs`) and inserted. -/
def recordUnmined (s : Store) (t : Tx) : Store :=
  match s.find t.id with
  | some _ => s
  | none =>
    if s.invalidParent t || s.confirmedConflict t then s
    else ⟨s.rows ++ [⟨t, .published, none⟩]⟩

/-- `ApplyTxBatch` of one confirmed observation at height `h`. An unmined row
is confirmed in place (Replaced and Failed rows may be reused,
`checkReuseCreateTx`); a new row is validated against confirmed conflicts and
inserted. Either way `handleTxConflicts` runs afterwards. -/
def recordMined (s : Store) (t : Tx) (h : Nat) : Store :=
  match s.find t.id with
  | some r =>
    if r.block.isSome then s
    else
      let s' : Store := ⟨s.rows.map fun x => if x.tx.id == t.id then
        { x with status := .published, block := some h } else x⟩
      s'.handleConflicts t
  | none =>
    if s.confirmedConflict t then s
    else (⟨s.rows ++ [⟨t, .published, some h⟩]⟩ : Store).handleConflicts t

/-- `InvalidateUnminedTx`: the row and its unmined descendants become
Failed. -/
def invalidate (s : Store) (id : TxId) : Store :=
  match s.find id with
  | some r =>
    if r.block.isNone && r.status.isLive then
      s.setStatus (descendantsF s.fuel s [id]) .failed
    else s
  | none => s

/-- The #1631 guard: no input's parent is an unconfirmed wallet transaction. -/
def parentsConfirmed (s : Store) (t : Tx) : Bool :=
  t.ins.all fun op => match s.find op.txid with
    | some p => p.block.isSome
    | none => true

/-- The #1631 decision kernel (`invalidateDeadUnminedTx`): a Published,
unmined row whose rebroadcast the backend refuses for missing inputs, and
whose recorded parents are all confirmed, is invalidated. `missing` is the
backend's verdict on the row's transaction. -/
def shouldInvalidate (s : Store) (missing : Tx → Bool) (r : Row) : Bool :=
  r.block.isNone && r.status == .published && missing r.tx &&
    s.parentsConfirmed r.tx

/-- One rebroadcast verdict on row `id`. -/
def rebroadcast (s : Store) (missing : Tx → Bool) (id : TxId) : Store :=
  match s.find id with
  | some r => if s.shouldInvalidate missing r then s.invalidate id else s
  | none => s

/-- Disconnect the block at height `h`: its rows become unmined with their
status kept (`trg_disconnect_transactions_before_block_delete`, sqlite
migration 000006). Coinbase orphaning is out of scope. -/
def disconnect (s : Store) (h : Nat) : Store :=
  ⟨s.rows.map fun r => if r.block == some h then { r with block := none } else r⟩

end Store
end Formal.Wallet
