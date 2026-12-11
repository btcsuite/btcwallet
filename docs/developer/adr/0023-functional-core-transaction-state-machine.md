# ADR 0023: A Functional Core for the Transaction Lifecycle

## Status

- **Status:** Proposed
- **Date:** 2026-12-11

## Relationships

- **Amends:** None.
- **Supersedes:** None.
- **Amended by:** None.
- **Superseded by:** None.

## 1. Problem

The rules that decide what happens to a wallet transaction are spread across
the syncer, the publisher, the transaction writer and both stores. Each rule
is mixed with the I/O that feeds it: a store read, a backend call, a watch
registration. A rule can only be exercised by running the code around it, so
the deterministic simulation test (DST) on branch `dst-syncer` has to run the
real Manager, syncer and stores, under a simulated chain backend, to reach
any of them. That costs tens of milliseconds per step, and it hides which
step made a decision.

The Lean model on branch `formal-models` already describes the same rules as
pure functions: `Store.recordUnminedE`, `Store.recordMinedE`,
`Store.handleConflicts`, `Store.invalidate`, `Store.shouldInvalidate`,
`Store.disconnect`, `Store.removeE`, the watch rules, and `Sys.stepMB`, which
ties them to events. The proofs in that model say nothing about the Go code
unless the Go code computes the same functions. Today the link is a set of
vectors replayed against the stores; a definition-by-definition link is not
possible, because no Go function corresponds to a Lean definition.

The decision is the shape the transaction lifecycle takes in Go: which part is
a pure state machine, what its state, events and effects are, which part stays
imperative, and how the two are kept equal to each other and to the model.
It affects `wallet/`, the stores under `wallet/internal/db/`, and the DST.
Leaving it open keeps every lifecycle bug a property of goroutine and store
interleavings that only the slow DST can reach.

## 2. Context

### Who owns the lifecycle today

| Path | Owner | Decision it makes | I/O it does |
|---|---|---|---|
| Mempool notice | `syncer.processMempoolTx` (`wallet/wallet_syncer.go`) | Record, or swallow a stale refusal (`isStaleMempoolTxErr`). | `ApplyTxBatch`, watch refresh. |
| Block connect | `syncer.applyStoreTxBatch`, scan batches | Record each delivered tx; the store marks conflicts. | `ApplyScanBatch`, `watchTxInputs`. |
| Block disconnect | `syncer.disconnectBlock`, `applyDisconnect` | Find the fork, unmine the range. | `DisconnectBlock`, block reads. |
| Rebroadcast | `Wallet.handleRebroadcast` (`wallet/tx_publisher.go`) | Skip, relay, or invalidate on missing inputs (#1631). | `GetTx`, `TestMempoolAccept`, `InvalidateUnminedTx`, `SendRawTransaction`. |
| Authored tx | `Wallet.broadcastTx`, `addTxToWallet` | Record before send; retained or removed on failure (`shouldRemoveTx`). | `CreateTx`, `UpdateTx`, `DeleteUnminedTx`, publish. |
| User remove | `Wallet.handleDeleteUnconfirmedTx` (`wallet/tx_writer.go`) | Delete the branch. | `DeleteUnminedTx`. |
| Leases | `Wallet.handleLeaseOutput`, `handleReleaseOutput` (`wallet/utxo_manager.go`) | Lease or release an outpoint until an expiry. | Lease table, clock. |
| Store writes | `CreateTxWithOps`, `handleTxConflicts`, `InvalidateUnminedTxWithOps`, `DeleteUnminedTxWithOps`, `DisconnectBlockWithOps` (`wallet/internal/db/`) | Validation, conflict marking, descendant walks. | SQL, in one transaction each. |
| Views | `eligible_transactions`, `conflict_affected_transactions`, `outputs_to_watch`, `LoadWatchSet` (SQL) | Eligibility, contest, coins, the watch set. | Set-based queries. |

Every row of that table holds both a decision and I/O. The bugs the formal
work found sit at the seams between rows: the #1620 phantom (a confirmed
competitor is never delivered, so `handleTxConflicts` never runs), T1 (a
mempool notice applied after the block that confirmed its conflict, #1625 and
#1626), A1 (a block burst retires the subscription, #1627 and #1629), and the
stale #1631 verdict (a verdict read before a disconnect applied after it).

### The model

`formal/lean/Formal/Wallet/Store.lean` transcribes the SQL views and writes
as Lean functions over a list of rows; `Run.lean` defines the events and
`Sys.stepMB`. `StoreInv.lean` states the invariant `Inv0`/`Inv`, and
`BlockInv.lean` and `Safety.lean` prove that every trace of mempool, block
and drop events keeps it and lists no phantom coin, under a delivery that
covers the owned-branch watch set (the rule ADR 0022 adopts).
`scripts/WalletOracle.lean` builds `wallet-oracle`, which runs one trace and
prints the rows, views and balance after each event.

### Goose

`roasbeef/btclean` proves btcd's script engine against a Lean rule by
translating the Go with Goose (Perennial commit `4b18a8f4`) and proving the
translation in Perennial's Iris logic. Goose accepts a Go subset: structs,
slices, maps with care, simple loops, multiple returns. The proofs are much
easier on code without interfaces, closures, goroutines or maps.

### State machine drivers

lnd's `protofsm` and its extraction `lightninglabs/stateactor` (v0.1.0) give
a `State.ProcessEvent(event, env)` that returns the next state, internal
events to feed back, and outbox (effect) events for a driver to execute, plus
an inline runner (`InlineStateMachine`) and an actor wrapper.

### Constraints

- Behaviour must not change. Each step of the migration is checked by the
  existing unit tests, the Lean vector replay
  (`TestLeanWallet`, branch `combined-fixes-lean`) and the DST.
- The SQL stores keep their set-based queries. A Go core that walks rows one
  at a time cannot replace a CTE on a wallet with a large history.
- The core must stay translatable by Goose, so a Perennial proof can state
  that each Go function returns what its Lean definition returns.
- `btcwallet` cannot import lnd's main module (lnd imports `btcwallet`).
- Write effects of one event must commit atomically, as each store call does
  today.

## 3. Decision

### The state machine

The transaction lifecycle becomes one pure state machine in a new package,
`wallet/internal/txgraph`:

```go
func Step(s State, ev Event) (State, []Effect)
```

`State` is the wallet's view of its transaction rows: each row's
transaction (txid, spent outpoints, outputs), status and confirmation height,
in insertion order, plus the owned scripts and the watch rule. It is Lean's
`Store` with the two parameters every Lean step takes. Later slices add the
lease table and the sync tip.

`Event` is a closed set, encoded as a tagged struct:

| Event | Lean | Carries |
|---|---|---|
| `EvMempoolTx` | `mempool t`, `sendOk t` after delivery | the tx |
| `EvBlockConnected` | `block txs` after delivery | height, delivered txs in block order |
| `EvBlockDisconnected` | `disconnect` | first height removed |
| `EvRebroadcastVerdict` | `rebroadcast id`, `applyVerdict id m` | row, backend verdict |
| `EvAuthorTx` | `author t` | the tx, whether the backend knows it |
| `EvSendResult` | `sendFail t why`, `sendOk` | the tx, accepted, invalid or retained |
| `EvRemoveTx` | `remove id` | row |
| `EvLease`, `EvRelease` (later) | none yet | outpoint, lock id, expiry, now |
| `EvRescan` (later) | none yet | range |

Lean's `drop` and `missedDisconnect` change only the world, which the wallet
does not observe, so they have no event. Every fact a decision needs from
outside the state arrives on the event: the backend's verdict, whether the
backend knows a tx, and (for leases) the current time. The core has no
clock, no I/O and no randomness.

`Effect` is a closed set of commands for the shell, also a tagged struct:

| Effect | Shell action |
|---|---|
| `EffRecordTx` | `CreateTx`, unmined or in a block, with the store's own conflict handling |
| `EffInvalidate` | `InvalidateUnminedTx` |
| `EffRemove` | `DeleteUnminedTx` |
| `EffDisconnect` | the disconnect range removal |
| `EffWatch` | register outpoints the watch set gained |
| `EffPublish` | send the tx to the backend |
| `EffReject` | answer the caller with a store error |
| `EffLease`, `EffRelease` (later) | lease table writes |

Write effects name the store's existing atomic operations, not row edits. The
store keeps doing set-based work inside one call (the conflict pass of
`CreateTx`, the descendant walk of `InvalidateUnminedTx`). The core computes
the same result on its own state; the two must agree, and that agreement is
the conformance check below.

The transition table is data in the core (`txgraph.Transitions`): one row per
event kind, listing the effect kinds it may emit in order and the Lean
definition it transcribes. Tests fail if an event kind has no row or if
`Step` emits an effect outside its row.

| Event | Effects, in order | Lean |
|---|---|---|
| `EvMempoolTx` | `RecordTx`, `Watch` | `Sys.mempoolStepD`, `Store.recordUnmined` |
| `EvBlockConnected` | `RecordTx`*, `Watch` | `Sys.blockTxStepD`, `Store.recordMined` |
| `EvBlockDisconnected` | `Disconnect`, `Watch` | `Sys.disconnectStep`, `Store.disconnect` |
| `EvRebroadcastVerdict` | `Invalidate`, `Watch`, `Publish` | `Store.rebroadcast`, `Store.shouldInvalidate` |
| `EvAuthorTx` | `Reject`, `RecordTx`, `Watch`, `Publish` | `Sys.stepMB author`, `Store.recordUnminedE` |
| `EvSendResult` | `Remove`, `Watch` | `Sys.stepMB sendFail`, `Store.remove` |
| `EvRemoveTx` | `Remove`, `Watch` | `Store.removeE`, `Store.remove` |

### Invariants Step keeps

Store invariants, which hold after any event and are checked by the harness
after every event:

- One row per txid (Lean `Inv0.rowIds`).
- A confirmed row is Published (the second half of `Inv0.conf`).
- Ids are topological: every input names a smaller id. The ancestor walks
  take their fuel from the id, as Lean's do.
- The effects reproduce the state: applying a step's write effects with the
  store-shaped writes (`RecordUnminedE`, `RecordMinedE`, `Invalidate`,
  `RemoveE`, `Disconnect`) to the old state yields the new state. The one
  exception is Lean's `blockErr`: after a missed disconnect, a block can
  confirm an unmined row that a confirmed row conflicts. `Step` confirms it in
  place, as Lean's `recordMined` does, while `RecordMinedE` refuses it with
  `ErrInputConflict`. The block shell PR has to decide how the store executes
  that effect.
- Watch coverage: the union of every `EffWatch` emitted so far covers the
  current watch set, which is Run.lean's ordering assumption.

World invariants, which Lean proves for traces of mempool, block and drop
events under an owned-branch delivery, and which the harness checks against a
transcription of Lean's `World` on such traces: `Inv0` (`rows`, `conf`,
`dead`, `recorded`, `ccPay`, `ccSpend`, `mpSpend`), `Inv.main`, and the
no-phantom theorem `runD_safe` under `Closed`.

### Bug classes the core rules out

- #1620 phantom: the watch set is a function of the state, and every step
  emits `EffWatch` for what it gained. A step that forgets to watch an
  outpoint fails the watch-coverage invariant, so a confirmed competitor
  cannot go undelivered because a registration was missed. Coverage is
  checked per event, not per transaction within a block: a block's
  `EffWatch` comes once, after its transactions, so the shell must match a
  block's transactions against the watch set as it grows within the block,
  as Run.lean assumes.
- T1 (late mempool notice): `RecordUnmined` refuses a tx a confirmed row
  conflicts. The refusal is part of the transition, not of a store, so kvdb
  and SQL get it from the same place once both execute the core's effects.
- Stale #1631 verdict: the verdict is an event field, applied by `Step` to
  the state at the time `Step` runs. A verdict read before a disconnect and
  applied after it is a different event sequence, which the simulator
  enumerates (Lean trace `staleVerdict`). The shell must read the verdict and
  apply it inside one actor turn; the type cannot carry a verdict across
  turns without the shell building a new event.
- A1 (block burst) is a shell property (channel capacity and the controller's
  retry) and stays a TLA+ and DST concern.

### Reads: snapshots and views

`Step` takes its reads as the state argument; there are no query effects. The
shell may pass a view: a state holding only the rows the event's decision
reads (its read footprint). The effects are exact on a view; the returned
state is correct only on the footprint, and the shell discards it. The #1631
verdict, for example, reads the target row and the recorded parent of each
input, so its view is at most one row per input plus the root. A decision
whose footprint is unbounded (eligibility over a deep unmined chain, the
owned-branch watch set) stays a planner: the core decides which set-based
operation to run, and the store runs it as one query. The core's own
transcription of that query is the reference the SQL is tested against, not
the code path production runs.

### The shell

The shell turns observations into events, calls `Step`, and performs the
effects. For one event it:

1. Reads the view the event needs, in one read transaction.
2. Calls `Step`.
3. Applies every write effect in one database transaction, in order.
4. Performs `EffWatch`, then `EffPublish`, then answers the caller.

A write effect that fails is fed back as an event. A refusal that means the
view was stale (`ErrInvalidateTx`, `ErrTxNotFound` on a row another path
changed) is answered by re-reading the view and stepping again, or by dropping
the event when the target is gone, which is what the current code does. Any
other store error aborts the event and reaches the caller, as today. The core
never sees an error type; `StoreErr` is a plain enum.

The syncer's event loop becomes a driver around `Step`. The driver hosts the
machine in an actor: one owner per piece of state, one event per turn. The
driver uses `lightninglabs/stateactor`'s `protofsm` (a separate module that
imports neither lnd's main module nor `btcwallet`), wrapping `Step` in a
`State` adapter whose `ProcessEvent` calls `Step` and maps effects to outbox
events. The adapter lives in a small driver package next to the shell, not in
`txgraph`, so the core keeps no dependencies. lnd's own `protofsm` is not
imported: it lives in lnd's main module, which imports `btcwallet`.

### What stays imperative

SQL queries and migrations; the actor and goroutine plumbing; the chain
backend clients and their subscriptions; fork finding on disconnect (it reads
block hashes the core does not model); address derivation and ownership
lookup (the shell resolves "is this script mine" and interns scripts); fee
estimation and signing.

### Goose subset rules for the core

The package doc (`wallet/internal/txgraph/doc.go`) is normative:

- Concrete types only: structs, slices, `bool`, `uint64` and named integer
  types. No interfaces, type parameters, function values or closures.
- Sum types are tagged structs (`Kind` plus every variant's fields), never
  sealed interfaces.
- No maps; lookups are linear scans in Lean's order, so "first match" agrees.
- No goroutines, channels, `select`, `defer`, `panic`, reflection, package
  variables or `init`.
- Recursion only where Lean recurses on fuel, with the same fuel.
- No mutation of arguments; writes return a fresh `State`.
- Errors are the `StoreErr` enum.
- No imports at all. `TestGooseSubset` parses the package and fails on any
  import or excluded construct, so the purity check runs in every `go test`.

### Lean mapping

Every exported or internal function names its Lean definition in its doc
comment. The table lists the main definitions; helpers such as
`confirmedConflict`, `invalidParent`, `parentsConfirmed`, `validate`,
`confirmInPlace`, `outAt` and `relevant` are transcribed under the same names
and cite Lean in their own comments:

| Go | Lean |
|---|---|
| `Tx.Spends`, `Tx.Conflicts`, `Tx.OwnedOutPoints`, `Tx.PaysOwned` | `Tx.spends`, `Tx.conflicts`, `Tx.ownedOutPoints`, `Tx.paysOwned` |
| `State.Find`, `Eligible`, `ConflictAffected`, `Utxos`, `Spendable`, `Balance`, `WatchSet` | `Store.find`, `eligible`, `conflictAffected`, `utxos`, `spendable`, `balance`, `watchSet` |
| `State.badAnc`, `unminedAnc`, `descendants`, `unminedDesc` | `Store.badAncF`, `unminedAncF`, `descendantsF`, `unminedDescF` |
| `State.RecordUnmined`, `RecordMined`, `RecordUnminedE`, `RecordMinedE` | `Store.recordUnmined`, `recordMined`, `recordUnminedE`, `recordMinedE` |
| `State.handleConflicts`, `Invalidate`, `ShouldInvalidate`, `Rebroadcast`, `Disconnect`, `RemoveE`, `Remove` | `Store.handleConflicts`, `invalidate`, `shouldInvalidate`, `rebroadcast`, `disconnect`, `removeE`, `remove` |
| `Step` | `Sys.stepMB`, store half |
| test `world` | `World` (Spec.lean) |

Lean's `Option Nat` block becomes `Mined bool` plus `Height uint64`; Lean's
claimant function in `foreignArm` becomes a switch on the rule.

### Refinement by the real stores

The SQL store is one concrete `State`: its rows, read back with their status
and block, are the abstraction. The conformance check runs a trace through
`Step`, executes the effects against the real store, reads the store back, and
requires the rows, coins, spendable view, balance and watch set to equal the
core's after every event. kvdb is checked the same way, with its documented
divergences (it deletes Replaced and Failed rows) listed per trace, as
`TestLeanWallet` does today.

## 4. Rationale

A pure `Step` makes each lifecycle decision a function of two values, so a
simulator can apply millions of events per minute with no goroutines and no
store, and a counterexample is an event list. The same function is the
refinement target: the Lean model, the Go core and the stores are compared on
the same traces, step by step. Because the Go transcribes the Lean definition
by definition, a Goose proof can be stated per function rather than for a
whole syncer.

Effects as data keep the atomicity the stores already have. Each write effect
is one existing store call, so the migration changes who decides, not what
the database does.

Taking reads as views instead of query effects keeps `Step` total and
synchronous. Query effects would need a second round trip per decision and
would make the order of reads part of the transition, which is the kind of
interleaving the refactor removes.

## 5. Alternatives Considered

### Alternative: Kernels only

Extract the pure functions one at a time (`CollectDescendantTxIDs`, the #1631
decision, eligibility, coin selection arithmetic, lease logic) without a
state machine. Each kernel becomes testable and translatable, but nothing
ties them together: the events and their ordering stay in the shell, and the
bugs above are ordering bugs. The kernels are still produced by this plan, as
the functions `Step` calls.

### Alternative: Full event sourcing

Persist the event log and derive every row from it. It gives replay for free
but changes the storage model, the migration story and the SQL schema, and
the store would have to re-derive set-based views from a log on every read.
The benefit for verification is the same as this decision's, at a much larger
diff.

### Alternative: Depend on lnd's protofsm

The pattern fits, but lnd's main module imports `btcwallet`, so importing it
creates a module cycle. `stateactor` carries the same pattern without the
cycle.

### Alternative: Sealed-interface events in the core

Idiomatic Go, and what `protofsm` users write. Goose handles interfaces, but
the proofs are harder, and a tagged struct maps directly to a Lean inductive.
The driver adapts the tagged struct to `protofsm`'s interfaces.

## 6. Consequences

### Positive

- The DST can drive the core alone, at volume, and compare it with
  `wallet-oracle` on every step.
- The Lean model, the Go core and each store are checked against each other on
  the same traces.
- Each lifecycle rule lives in one place, with a cited Lean definition and a
  transition table row.
- The core's tests break the model on purpose: mutants that each remove one
  rule must be caught by the vector replay, the invariants or the oracle.

### Negative and Risks

- **Performance.** The core's views are row-by-row transcriptions. They are a
  reference, not a production path; a decision with an unbounded footprint
  must stay a planner that emits one set-based effect.
- **Diff surface.** Every lifecycle path changes owner. The series keeps each
  PR to one path and behaviour-preserving, checked by the existing tests, the
  vector replay and the DST.
- **Topological ids.** The ancestor walks take their fuel from the id. The
  shell must intern parents before children; an unrecorded parent recorded
  later breaks that, and needs either a renumbering or a fuel of the row count.
  The PR that records unrecorded parents has to choose one.
- **Two sources of truth during migration.** Until a path moves, its decision
  exists in the shell and in the core. The conformance check covers the gap.
- **Views can be wrong.** A view missing a row the decision reads gives a
  wrong effect. Each view-building function documents its footprint and has a
  test.
- **Deliberate departures from the model.** Lean's `shouldInvalidate`
  requires a Published row, but the explicit Broadcast preflight also
  invalidates a retained Pending row. The #1631 view presents the root as
  Published to keep that behaviour. Whether Pending rows should follow the
  model is a behaviour change for its own PR.

## 7. Implementation Overview

`wallet/internal/txgraph` holds the types, the transcribed views and writes,
the transition table and `Step`. Its tests hold a transcription of Lean's
`World`, a simulator, a generator, the invariant checker, the vector replay,
the oracle differential test and the mutants. A small driver package wraps
`Step` for `stateactor`'s inline runner. The shell code lives in `wallet/`
beside the paths it replaces.

Validation per PR: `go test ./wallet/...`, the Lean vector replay
(`TestLeanWallet`) with identical results, the pure harness, and a DST hook
that runs the migrated path's events through `Step` alongside the real code.

The series, each PR small and behaviour-preserving:

1. The package, its types and the Goose rules.
2. `Step` for the transaction lifecycle, transcribed from Store.lean and
   Run.lean, with the pure harness and the oracle differential test.
3. The #1631 verdict through `Step` (the first shell path).
4. The user remove and the broadcast cleanup through `Step`.
5. The authored path (`broadcastTx`) through `Step`.
6. The mempool path (`processMempoolTx`).
7. The block path (`applyStoreTxBatch`, scan batches), with `EffWatch`
   replacing `watchTxInputs`.
8. The disconnect path, with fork finding kept in the shell.
9. Leases and release, with time on the event.
10. The `stateactor` driver hosting the syncer's loop.
11. The store conformance check against the core, for SQLite, PostgreSQL and
    kvdb.
12. Goose translation in CI and the first Perennial proofs.

## 8. References

- [ADR 0018](0018-unconfirmed-transaction-candidates.md) and
  [ADR 0022](0022-watch-unmined-transaction-inputs.md): the conflict rule and
  the owned-branch watch set the core transcribes.
- Branch `formal-models`, `formal/lean/Formal/Wallet/` (Store.lean, Run.lean,
  StoreInv.lean, Safety.lean) and `formal/lean/scripts/WalletOracle.lean`.
- Branch `combined-fixes-lean`, `wallet/lean_wallet_conformance_test.go`.
- Branch `dst-syncer`, `wallet/dst_*_test.go`.
- `roasbeef/btclean`, `Verification/Btcd/README.md`, for the Goose and
  Perennial setup.
- `lightninglabs/stateactor`, `PROTOFSM_ACTOR_GUIDE.md`.
- Issues #1620, #1625, #1626, #1627, #1629, #1631, #1632.
