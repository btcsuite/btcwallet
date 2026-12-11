import Formal.Wallet.Spec
/-!
# 3. The SQL store, as a derivation of its queries

`Spec` said what the wallet should list; this file says what the SQL store
does list. A store row is a recorded transaction with its status and block.
Every view below is a Lean transcription of one SQL view or query, under
`wallet/internal/sql/sqlite/` (migrations `000006_transactions.up.sql`,
`000007_utxos.up.sql`, and `queries/*.sql`); PostgreSQL has the same views.
The writes at the end (`recordUnmined`, `recordMined`, `invalidate`,
`disconnect`) transcribe the store methods in
`wallet/internal/db/txstore_common.go`. `Run` (next) decides which
transactions reach these writes.

The store is deliberately not a function of the world. It sees only what
the backend delivered, and it keeps statuses that no later fact rewrites.
Every bug the scenarios exhibit is a gap between a stale status here and
the live view in `Spec`.

Credits are the owned outputs of a recorded transaction (the `utxos` rows
inserted at record time); inputs are the `tx_inputs` rows (all prevouts,
foreign ones included).
-/
namespace Formal.Wallet

/-! ## Rows and statuses

`tx_status` has five values. Pending and Published are the live statuses:
the row may still confirm and its spends count. Replaced and Failed are
terminal history: the row stays (so a later confirmation can reuse it) but
no longer claims its inputs. -/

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

/-! ## Eligibility (`eligible_transactions`, `000006:208`)

A row is eligible when its status is live and, if unmined, no ancestor
reached through unmined live-status rows is bad: non-live, or in conflict
with a confirmed row. Eligibility is the store's stand-in for liveness. The
two differ in exactly one way that matters: the store can only see
ancestors it recorded. An unrecorded parent that died is invisible, so its
recorded child stays eligible; that is the payment-parent and
parent-dropped family in `Scenarios`. -/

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

/-! ## Conflict marking (`conflict_affected_transactions`, `000006:264`)

An eligible unmined row is conflict-affected when it or an unmined ancestor
shares an input with another eligible unmined row. This is the store's
`contested`, and `HasConflictingTx` reads it to keep such coins out of
automatic selection. -/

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

/-! ## Coins and balance (`queries/utxos.sql:70`, `:158`)

A wallet coin is an owned output of a counting row that no counting row
spends. A row counts when its status is live and it is confirmed or
eligible. So a coin is freed exactly when every spender stops counting:
a spender that the store never learned is dead keeps the coin claimed. The
spendable view and the balance also skip conflict-affected creators. -/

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

/-! ## The watch set (`outputs_to_watch`, `000007:82`, and #1632's arm)

What the backend delivers is decided by the watch set: owned scripts plus a
list of outpoints. On master the outpoints are the credits of eligible rows
not spent by a confirmed row (`creditArm`). #1632 adds the inputs of
unmined rows that are not wallet credits (`foreignArm`), so that a
transaction spending such an input (a replacement of a recorded row) is
delivered and marks the row Replaced when it confirms. The rules under
comparison differ only in which unmined rows contribute their inputs. -/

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

/-! ## Writes (`wallet/internal/db/txstore_common.go`)

Recording an unconfirmed transaction inserts a Published row unless a
recorded parent is ineligible or a confirmed row conflicts it
(`validateCreateTxInputs`, `:1297`). Recording a confirmed transaction
confirms an existing unmined row in place, whatever its status
(`checkReuseCreateTx`, `:1057`), or inserts a new one, and then runs
`handleTxConflicts` (`:1247`): unmined live-status conflicters become
Replaced and their unmined descendants Failed. Invalidation (#1631) fails a
row and its descendants. Disconnect unmines a block's rows and keeps their
statuses, so a Replaced row is not revived. -/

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

/-- Disconnect from height `h` up: every row confirmed at `h` or above
becomes unmined with its status kept
(`trg_disconnect_transactions_before_block_delete`, sqlite migration
000006). `DisconnectBlockWithOps` (`txstore_common.go:1987`) removes every
stored height from the proven fork up whose hash is not canonical, not just
the notified block, so the removal is a range. In an in-order run no row
sits above the tip, and the range is the tip block. Coinbase orphaning is
out of scope. -/
def disconnect (s : Store) (h : Nat) : Store :=
  ⟨s.rows.map fun r => if r.block.any (h ≤ ·) then { r with block := none } else r⟩

/-! ## Writes that can fail (`CreateTxWithOps`, `DeleteUnminedTxWithOps`)

The writes above return a store. The Go writes return an error as well, and
what the caller does with it differs by path. On the mempool path
`processMempoolTx` (`wallet/wallet_syncer.go:2616`) swallows
`ErrTxAlreadyExists`, `ErrTxInputConflict` and `ErrTxInputInvalidParent`
(`isStaleMempoolTxErr`, `:2643`), so a refused notice leaves the store as
it was. On the block and scan-batch path the same errors abort the batch,
and the syncer retries the same block: an error there is a permanent stall.
The `E` variants below return `Except StoreErr Store` and follow
`handleExistingCreateTx` (`txstore_common.go:1368`) branch by branch:

* An unmined echo of a confirmed or terminal row returns nil unchanged.
* A duplicate with the same block (or, unmined, the same live row) replays
  `recordCreateTxEdges`, which reruns `validateCreateTxInputs` (`:1297`).
* A confirmed observation of a row confirmed in a different block is
  `ErrTxAlreadyExists` (`checkReuseCreateTx`, `:1057`).
* A confirmed observation of an unmined row confirms it in place, then
  replays the edges, so a confirmed conflict is `ErrTxInputConflict` on the
  reuse path too.
* A new row is validated (`invalidParent` only without a block), then
  inserted.

`Errors` proves that the plain writes are the swallowed form of the mempool
variant, and that under the invariant the block variant never fails. -/

/-- The store errors the writes can return. -/
inductive StoreErr
  /-- `ErrTxInputConflict`: a confirmed row already spends an input. -/
  | inputConflict
  /-- `ErrTxInputInvalidParent`: a recorded parent is ineligible. -/
  | invalidParent
  /-- `ErrTxAlreadyExists`: the row is confirmed in another block. -/
  | alreadyExists
  /-- `ErrTxNotFound`: no unmined live row with this id. -/
  | notFound
  /-- `ErrDeleteRequiresUnmined`: the row to delete is confirmed. -/
  | requiresUnmined
deriving DecidableEq, Repr

/-- `validateCreateTxInputs`: the parent check applies only without a block,
the confirmed-conflict check always. -/
def validate (s : Store) (t : Tx) (mined : Bool) : Except StoreErr Unit :=
  if !mined && s.invalidParent t then .error .invalidParent
  else if s.confirmedConflict t then .error .inputConflict
  else .ok ()

/-- `CreateTx` of an unconfirmed observation, with its error. -/
def recordUnminedE (s : Store) (t : Tx) : Except StoreErr Store :=
  match s.find t.id with
  | some r =>
    if r.block.isSome || !r.status.isLive then .ok s
    else (s.validate t false).map fun _ => s
  | none =>
    (s.validate t false).map fun _ => ⟨s.rows ++ [⟨t, .published, none⟩]⟩

/-- The row of `t` confirmed in place at height `h`. -/
def confirmInPlace (s : Store) (t : Tx) (h : Nat) : Store :=
  ⟨s.rows.map fun x => if x.tx.id == t.id then
    { x with status := .published, block := some h } else x⟩

/-- `CreateTx` of a confirmed observation at height `h`, with its error.
Heights stand for block identities: the model has one block per height. -/
def recordMinedE (s : Store) (t : Tx) (h : Nat) : Except StoreErr Store :=
  match s.find t.id with
  | some r =>
    if r.block.isSome then
      if r.block == some h then
        (s.validate t true).map fun _ => s.handleConflicts t
      else .error .alreadyExists
    else
      let s' := s.confirmInPlace t h
      (s'.validate t true).map fun _ => s'.handleConflicts t
  | none =>
    (s.validate t true).map fun _ =>
      (⟨s.rows ++ [⟨t, .published, some h⟩]⟩ : Store).handleConflicts t

/-- What the mempool path keeps: the new store, or the old one when the
write failed (`isStaleMempoolTxErr`). -/
def swallow (s : Store) : Except StoreErr Store → Store
  | .ok s' => s'
  | .error _ => s

/-- The unmined descendants of `roots`, whatever their status, with fuel:
`CollectDescendantTxIDs` over `ListTransactionsWithoutBlock`, as
`DeleteUnminedTxWithOps` walks it. -/
def unminedDescF : Nat → Store → List TxId → List TxId
  | 0, _, ids => ids
  | n + 1, s, ids =>
    let next := (s.rows.filter fun r =>
      r.block.isNone && !ids.contains r.tx.id &&
        r.tx.ins.any fun op => ids.contains op.txid).map (·.tx.id)
    if next.isEmpty then ids else unminedDescF n s (ids ++ next)

/-- `DeleteUnminedTxWithOps`
(`wallet/internal/db/txstore_deleteunminedtx_common.go:36`): the root must
be an unmined row with a live status; it and every unmined descendant are
hard-deleted, with the credits they created. Called by the broadcast
cleanup (`deleteUnminedTx`, `wallet/tx_publisher.go:1020`) and by the user
(`handleDeleteUnconfirmedTx`, `wallet/tx_writer.go:177`). -/
def removeE (s : Store) (id : TxId) : Except StoreErr Store :=
  match s.find id with
  | some r =>
    if r.block.isSome then .error .requiresUnmined
    else if !r.status.isLive then .error .notFound
    else
      let gone := unminedDescF s.fuel s [id]
      .ok ⟨s.rows.filter fun x => !gone.contains x.tx.id⟩
  | none => .error .notFound

/-- The delete as an event: a refused delete leaves the store unchanged. -/
def remove (s : Store) (id : TxId) : Store := s.swallow (s.removeE id)

/-! ## kvdb's unmined insert (branch `kvdb-stale-mempool`)

The kvdb store hard-deletes a replaced transaction instead of keeping it as
Replaced history, so a late mempool notice for the loser of a double spend
finds no row and is inserted again. `checkConfirmedSpendConflict`
(`wallet/internal/db/kvdb/txstore.go:824` on `kvdb-stale-mempool`,
f9ab1778e) refuses the insert when an input is a confirmed wallet credit
that a confirmed transaction spent. It cannot see an input that is not a
wallet credit, because wtxmgr only tracks spends of wallet outputs. The SQL
store's `confirmedConflict` check sees every input of every recorded
confirmed row. `Scenarios`, section 6, compares the two on late notices. -/

/-- Some input of `t` is a confirmed wallet credit that a confirmed row
spends. -/
def creditSpentConfirmed (s : Store) (owned : List Script) (t : Tx) : Bool :=
  t.ins.any fun op =>
    (match s.find op.txid with
      | some p => p.block.isSome && (p.tx.ownedOutPoints owned).contains op
      | none => false) &&
    s.rows.any fun c => c.block.isSome && c.tx.spends op

/-- kvdb's unmined insert: a known txid is left as is, and a new one is
refused only by the credit check. -/
def recordUnminedKvdb (s : Store) (owned : List Script) (t : Tx) : Store :=
  match s.find t.id with
  | some _ => s
  | none =>
    if s.creditSpentConfirmed owned t then s
    else ⟨s.rows ++ [⟨t, .published, none⟩]⟩

/-! ## Unanchored foreign rows (branch `foreign-anchor`)

A foreign row creates no credit and spends none (`ownsSomething` is
false). #1632 records one only because it spends a watched foreign input
of the owned branch, so when it is recorded it is anchored: it directly
conflicts a row on an owned branch, or it is itself a foreign parent on
one. Every write that ends such an anchor (a confirmed competitor that
replaces the branch row, a disconnect that unmines the foreign row while
its claimant stays Replaced, the #1631 verdict, a delete) used to leave
the foreign row behind, eligible and unmined, while nothing in the watch
set covers its inputs any more. When it then confirmed, no backend
delivered it, so the store listed a confirmed transaction as unmined for
good (D1).

The anchor invariant says such a row exists only while its anchor does.
`prune` is the step that keeps it: it deletes every eligible unmined
foreign row without an anchor. The Go stores run it in the same database
transaction as every transaction-graph write, on branch `foreign-anchor`:
the SQL stores list the rows with `ListUnanchoredForeignTransactions` and
delete each one (`deleteUnanchoredForeignTxns`,
`wallet/internal/db/sqlite/txstore_anchor.go` and its PostgreSQL twin),
and kvdb walks the same branch (`removeUnanchoredForeignTxns`,
`wallet/internal/db/kvdb/txstore_anchor.go`). `Run.stepMBA` applies it
after every event;
`Anchor` proves that the result is anchored, that it changes no coin view
and no part of the owned-branch watch set, and that every invariant of the
raw step survives it.

The model's `ownsSomething` reads owned scripts, where SQL reads utxos rows.
The two differ only for a row that pays an owned script recorded without its
credits, which the publisher and the syncer never write. -/

/-- `r` has an anchor: it is on an owned branch, or it directly conflicts
a row on one. -/
def anchored (s : Store) (owned : List Script) (r : Row) : Bool :=
  s.onOwnedBranch owned r || s.conflictsOwnedBranch owned r

/-- `r` is an eligible unmined foreign row without an anchor. -/
def stray (s : Store) (owned : List Script) (r : Row) : Bool :=
  r.block.isNone && s.eligible r && !s.ownsSomething owned r && !s.anchored owned r

/-- The shared cleanup step: delete every stray row. The test reads the
store before any delete, as the SQL list query does before the deletes
it drives. -/
def prune (s : Store) (owned : List Script) : Store :=
  ⟨s.rows.filter fun r => !s.stray owned r⟩

/-- No row is stray: the anchor invariant, as a decidable Boolean. -/
def allAnchored (s : Store) (owned : List Script) : Bool :=
  s.rows.all fun r => !s.stray owned r

/-- kvdb's wallet coins (`wtxmgr` `UnspentOutputs`): owned outputs of
stored transactions that no stored transaction spends. kvdb has no
eligibility walk; a stored row is a live claim until it is deleted. -/
def utxosKvdb (s : Store) (owned : List Script) : List OutPoint :=
  (s.rows.filter (·.status.isLive)).flatMap fun r =>
    (r.tx.ownedOutPoints owned).filter fun op =>
      !s.rows.any fun c => c.status.isLive && c.tx.spends op

end Store
end Formal.Wallet
