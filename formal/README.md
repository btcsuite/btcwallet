# Formal models of the btcwallet wallet

This directory holds executable specifications of what the wallet should
know about its transactions and coins, and proofs or model-checking runs
that compare the Go code against them. Read this file first. It explains
what the models are for, how they fit together, how each one maps onto the
SQL schema and the kvdb buckets, and which theorem backs which issue. Each
model directory has its own README with a line-by-line model-to-code map.
[ARCHITECTURE.md](ARCHITECTURE.md) maps each model onto the Go code it
covers, in diagrams.
[verification_findings.md](../docs/developer/verification_findings.md)
lists every bug the models and the rest of the verification tooling found.

```
formal/
  README.md                this file
  lean/                    Lean 4 (v4.36.0, core only, no Mathlib)
    Formal/Wallet/         the transaction-graph spec and the SQL store
    Formal/Migration/      backend and release compatibility, test vectors
    Formal/*.lean          vsize, fee and dust for the transaction builder
  tla/                     TLA+ (TLC 2.19)
    TxStoreLifecycle.tla   the kvdb tx store under reorgs and restarts
    syncer/                the syncer, controller and chain event delivery
  p/neutrino-watch/        P: neutrino spend watching across a restart
```

## 1. What the models are for

A wallet's job, stated without reference to any database, is short. Given
the chain and the unconfirmed transactions the network has shown, list the
coins that are mine and can still be spent, and report a balance that
counts each of them once. Everything else (watching for transactions,
handling replacement and RBF, tracking unconfirmed chains, marking
conflicts, migrating between backends) exists to keep that list right as
the chain and the mempool change.

The Lean model `Formal/Wallet/Spec.lean` writes that job down as a pure
function of the world. A transaction is *live* when it can still confirm:
it is confirmed, or no confirmed transaction spends one of its inputs and
all of its parents are live. A wallet coin is an owned output of a live
transaction that no confirmed and no live unconfirmed transaction spends.
The spec has no notion of rows, statuses, buckets or watch lists.

The SQL and kvdb stores are meant to be derivations of that spec. A store
holds what it was told, and its SQL views (`eligible_transactions`,
`conflict_affected_transactions`, `outputs_to_watch`) compute the wallet's
view from those rows. The models ask whether that derived view agrees with
the spec for every sequence of events the backend can deliver, and when it
does not, they produce the shortest trace that shows it.

Most of the issues in section 5 are places where the derivation and the
spec come apart. #1620 is the clearest case. A payment to the wallet is
replaced by a transaction that pays someone else. Nothing in the
replacement is wallet-relevant, so the backend never delivers it, and the
store keeps the dead payment's output as spendable forever.

## 2. How the layers fit

The models are split by the kind of question each tool answers well.

```mermaid
flowchart TB
  subgraph Lean["Lean: state and spec (proofs)"]
    Spec["Spec.lean<br/>World, live, specUtxos"]
    Store["Store.lean<br/>rows, SQL views as functions"]
    Run["Run.lean<br/>Sys.stepD: one event, atomically"]
    Inv["StoreInv / *Step / BlockInv<br/>Inv preserved by every step"]
    Safe["Safety.lean<br/>store.spendable ⊆ specUtxos"]
    Mig["Migration/*<br/>kvdb, SQL, releases"]
    Spec --> Run
    Store --> Run --> Inv --> Safe
  end
  subgraph Conc["TLA+ and P: ordering (model checking)"]
    Syn["syncer/SyncerLifecycle.tla<br/>channels, buffers, restarts"]
    TxS["TxStoreLifecycle.tla<br/>kvdb store, reorgs, rebroadcast"]
    PW["p/neutrino-watch<br/>rescan and watch handover"]
  end
  subgraph Go["Go code"]
    SQL["wallet/internal/sql<br/>schema and queries"]
    DB["wallet/internal/db<br/>sqlite, pg, kvdb stores"]
    Sync["wallet/wallet_syncer.go<br/>chain/"]
  end
  Store -. transcribes .-> SQL
  Run -. one store call .-> DB
  Syn -. store steps are Lean steps .-> Run
  Syn -. transcribes .-> Sync
  TxS -. transcribes .-> DB
  PW -. transcribes .-> Sync
  Mig -. JSON vectors .-> DB
```

**Lean holds the state and the spec.** Every store operation is a total,
computable function from one store to the next (`Store.recordUnmined`,
`Store.recordMined`, `Store.invalidate`, `Store.disconnect`), and every SQL
view is a function from a store to a list. `Run.lean` composes them into
`Sys.stepD`, which applies one event to the world and the store together.
The invariant `Inv` is proved preserved by every step, for every delivery
policy that covers the wallet's owned branches. Because the functions are
computable, concrete scenarios are closed by `decide` and can be printed as
test vectors.

**TLA+ and P hold concurrency and ordering.** They do not repeat the store
logic. In `SyncerLifecycle.tla` each store step (`StoreApplyMempoolTx`,
`StoreApplyBlock`, `StoreRewind`) is one atomic action whose effect on the
transaction graph is the matching Lean step function (`mempoolStepD`, `blockTxStepD` or `disconnectStep`). What the TLA+
model adds is the order in which those calls can happen: two independent
channels for blocks and mempool transactions, a bounded block buffer, a
lagging `GetBestBlock`, restarts, and the controller's retry or stop
decision. The P model does the same for the neutrino rescan, where the
question is whether a watch registered after a restart covers a block that
was already scanned. `TxStoreLifecycle.tla` predates this split and models
the kvdb store's own steps inline.

This division is also the main assumption to keep in mind. The Lean
theorems hold for a store that applies one event at a time. That is true of
the Go code because the syncer is one goroutine and each store write is one
database transaction, but it is an assumption of the Lean model, not
something it proves. The TLA+ model is where that assumption is exercised.

**Tests cover what the models abstract.** The models fix small universes:
a handful of transactions, scripts as numbers, two or three blocks. Go-side
conformance tests replay the Lean vectors against the real stores
(`TestLean*` on branch `lean-migration-conformance`, see
`lean/Formal/Migration/README.md`). Deterministic simulation, rapid
property tests and fuzzing exercise the same properties at scale against
the real code. They live on their own branches, not in this tree: a rapid
property test that drives the compiled `wallet-oracle` against every store
(`lean-wallet-conformance`), the syncer DST (`dst-syncer-stack`, guide in
`wallet/DST.md`), and the old-versus-new differential fuzzer
(`wallet-diff-harness`).

**Goose and Perennial refinement.** The decision kernels the Lean
functions describe are small and pure: the #1631 verdict
(`Store.shouldInvalidate`), eligibility, the fingerprint resolver, and the
importer's `MapAccount` and `MapTxStatus`. Following the approach in
`roasbeef/btclean`, each is written as a plain Go function with no
interfaces, translated with Goose, and proved to refine the Lean function in
Perennial. The wallet lane's first step is on branch `pure-core`: package
`wallet/internal/txgraph` transcribes `Store.lean` and the store half of the
step function as one pure `Step`, Goose translates it, and the translation
elaborates against Perennial. The proofs are not started (see section 10 of
`lean/README.md`). The Go candidates for the migration lane are listed in
`lean/Formal/Migration/README.md`.

## 3. The data model

### Lean types and the SQL schema

The wallet lane's store is a transcription of the SQLite schema in
`wallet/internal/sql/sqlite/migrations/` (the PostgreSQL schema is the
same shape). The Lean model keeps only the columns the views read.

| Lean | SQL | Where |
|---|---|---|
| `Tx.id` | `transactions.tx_hash` (unique per wallet) | `000006_transactions.up.sql:6`, `:79` |
| `Row.status : Status` | `transactions.tx_status` (0 pending, 1 published, 2 replaced, 3 failed, 4 orphaned) | `000006_transactions.up.sql:49` |
| `Row.block : Option Nat` | `transactions.block_height` (NULL means unmined) | `000006_transactions.up.sql:31` |
| `Tx.ins : List OutPoint` | `tx_inputs` rows, foreign prevouts included | `000006_transactions.up.sql:186` |
| `Tx.ownedOutPoints owned` | `utxos` rows inserted at record time (credits, spent or not) | `000007_utxos.up.sql:5` |
| `Store.eligible` | `eligible_transactions` view | `000006_transactions.up.sql:208` |
| `Store.conflictAffected` | `conflict_affected_transactions` view | `000006_transactions.up.sql:264` |
| `Store.creditArm` | `outputs_to_watch` view | `000007_utxos.up.sql:82` |
| `Store.watchSet` | `LoadWatchSet` query | `queries/addresses.sql:405` |
| `Store.utxos`, `Store.spendable` | `LoadUtxoCacheRows`, `Balance` | `queries/utxos.sql:70`, `:158` |
| `Store.disconnect` | `trg_disconnect_transactions_before_block_delete`, over the height range `DisconnectBlockWithOps` removes | `000006_transactions.up.sql:156`; `txstore_common.go:1987` |
| `Store.recordMinedE`, `recordUnminedE` | `CreateTxWithOps` and `ApplyBatchTxWithOps` with their errors | `txstore_common.go:1368`, `:1297` |
| `Store.removeE` | `DeleteUnminedTxWithOps` | `txstore_deleteunminedtx_common.go:36` |

There is no status table. The status is an inline column, and "spent" is
never stored: a credit is spent when some counting row's `tx_inputs` claims
its outpoint. The Lean `Store.claimed` computes the same thing.

The `World` of the spec has no table. It is the reference the store is
judged against. `tx_replacements` (`000008`) and `utxo_leases` (`000009`)
are not in the wallet lane. Leases appear in the migration lane.

```mermaid
erDiagram
  transactions ||--o{ tx_inputs : "Tx.ins"
  transactions ||--o{ utxos : "Tx.ownedOutPoints"
  utxos ||--o{ utxo_leases : "KvLease (Migration)"
  transactions {
    blob tx_hash "Tx.id"
    int block_height "Row.block"
    int tx_status "Row.status"
    text tx_label "KvTx.label (Migration)"
  }
  tx_inputs {
    int tx_id "the spending Row"
    blob prev_tx_hash "OutPoint.txid"
    int prev_output_index "OutPoint.idx"
  }
  utxos {
    int tx_id "the funding Row"
    int output_index "OutPoint.idx"
    int amount "TxOut.value"
    int address_id "owned script"
  }
  utxo_leases {
    int utxo_id "KvLease.outpoint"
    blob lock_id "KvLease.lockId"
  }
```

The views are where the derivation happens, so it helps to see them as a
pipeline over those three tables.

```mermaid
flowchart LR
  T[transactions] --> E["eligible_transactions<br/>Store.eligible"]
  I[tx_inputs] --> E
  E --> C["conflict_affected_transactions<br/>Store.conflictAffected"]
  I --> C
  E --> W["outputs_to_watch<br/>Store.creditArm"]
  U[utxos] --> W
  W --> L["LoadWatchSet<br/>Store.watchSet"]
  L --> F["chain client filter<br/>relevant"]
  E --> S["LoadUtxoCacheRows / Balance<br/>Store.utxos, Store.spendable"]
  C --> S
  U --> S
  F -. "delivered txs" .-> T
```

The loop at the bottom is the heart of the watch problem. The watch set is
computed from the store, and what the backend delivers is filtered by the
watch set. A transaction the store does not know cannot make the store
watch its competitors. #1632 widens `Store.watchSet` with a second arm (the
foreign inputs of unmined rows) to close that loop.

### The kvdb buckets

kvdb keeps the legacy wtxmgr layout (`wtxmgr/db.go:63-72`) plus side
buckets that v0.19 added for facts wtxmgr cannot represent.

| Lean | kvdb | Note |
|---|---|---|
| `Row` with `block = some h` | `t` (`bucketTxRecords`), keyed by txid and block | |
| `Row` with `block = none` | `m` (`bucketUnmined`) | |
| `Tx.ownedOutPoints` | `c` (mined credits), `mc` (unmined credits) | |
| `Store.claimed` | `u` (unspent), `d` (debits), `mi` (unmined inputs) | spends are stored, not derived |
| `Row.status = pending` | `db-tx-status` side bucket (`kvdb/txstore.go:32`) | Published is the absence of an entry |
| `Row.status = replaced`, `failed` | no representation | the row is deleted (`wtxmgr/unconfirmed.go:68`, `:117`) |
| `Store.creditArm` | `wtxmgr.OutputsToWatch` (`wtxmgr/tx.go:1236`) | |
| `KvFp` (Migration) | waddrmgr row, `account-master-fingerprint` (`kvdb/accountstore_fingerprints.go:25`), LF's `account-fingerprint-omitted` | |
| `KvLease` (Migration) | `lo` (`bucketLockedOutputs`) | |

The important difference is the last two status rows. SQL keeps a replaced
or failed row and derives its effect through `eligible_transactions`; kvdb
deletes the row and its descendants. A refinement from the Lean store to
kvdb therefore maps "not eligible" to "absent". That refinement is not
written yet (section 6).

### Migration lane types

| Lean | Storage |
|---|---|
| `KvFp` | one imported account's fingerprint cells in kvdb |
| `SqlAccount` | `accounts` row (`000004_accounts.up.sql`) |
| `KvTx`, `SqlTx` | wtxmgr record plus status and label; `transactions` row |
| `KvCredit` | wtxmgr credit; `utxos` row |
| `KvLease` | `lo` bucket entry; `utxo_leases` row |
| `MigState` | the `schema_migrations` row plus the DDL actually applied |

## 4. Reading order

Read the wallet lane first; it is the spec the rest refers to.

1. `lean/Formal/Wallet/Basic.lean`: transactions, outpoints, conflicts.
2. `lean/Formal/Wallet/Spec.lean`: the world, `live`, `specUtxos`,
   `specSpendable`. This is the definition of correct.
3. `lean/Formal/Wallet/Store.lean`: rows and the SQL views as functions,
   the five watch rules, and the store writes.
4. `lean/Formal/Wallet/Run.lean`: events, delivery, `Sys.stepD`.
5. `lean/Formal/Wallet/Scenarios.lean`: concrete traces for every issue,
   closed by `decide`. Read these before the invariant proofs; they show
   what goes wrong.
6. `lean/Formal/Wallet/StoreInv.lean`: the invariants `Inv0` and `Inv`,
   and the delivery conditions `CreditDelivery` and `BranchDelivery`.
7. `MempoolStep`, `Weakens`, `BlockStep`, `BlockInv`: each step preserves
   `Inv`. `BlockInv.run_inv` is the result.
8. `lean/Formal/Wallet/Safety.lean`: `Inv` implies no phantom coin.
9. `lean/Formal/Wallet/Rebroadcast.lean`: when the #1631 verdict is sound
   and complete.
   `lean/Formal/Wallet/Balance.lean`: each coin counted once, and the
   balance comparison. `lean/Formal/Wallet/Reorg.lean`: what a disconnect
   does to Replaced rows. `lean/Formal/Wallet/Errors.lean`: which store
   writes can fail, and why the block path cannot in a reachable state.
   `lean/Formal/Wallet/Exact.lean`: the store's confirmed coins equal the
   chain's under any mempool delivery, with block delivery covering only
   the credits. `lean/Formal/Wallet/Lifecycle.lean`: the wallet's own
   sends, fee bumps and deletes. `Interleave.lean` and `Derive.lean`: split
   verdicts and the derive-or-store experiment. `Import.lean`: what a kvdb
   import keeps. `Anchor.lean`: the anchor invariant, which deletes a
   foreign row once nothing owned anchors it.
10. `tla/syncer/SyncerLifecycle.tla`: the same store steps under real
    event ordering. Then `p/neutrino-watch/README.md` for the neutrino
    variant, and `tla/README.md` for the kvdb store under restarts.
11. `lean/Formal/Migration.lean` and the files it lists: what survives a
    change of backend or release.
12. `lean/Formal/Basic.lean` through `Counterexamples.lean`: the
    transaction builder's size, fee and dust arithmetic. This lane is
    independent of the others.

## 5. Theorems and checks by issue

Lean theorems are named by file; their line numbers move as the files are
edited, so `grep -n` the name. Go and SQL locations are against this tree
(`formal-models`, based on `origin/master` `d3ee80dec`). Paths under
`queries/` and `0000*` are in `wallet/internal/sql/sqlite/`; paths starting
`txstore_` are in `wallet/internal/db/`.

TLA+ results marked "this tree" were rerun on the configs in
`tla/syncer/` with TLC 2.19; the rest are from the model READMEs.

### U1: dead unmined transactions are never pruned (#1620, #1631, #1632)

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `replaced_payment_confirms_master_phantom` (Scenarios) | On master, after a replacement that pays no wallet script confirms, the store keeps the replaced payment's output spendable; the spec has no such coin. | `outputs_to_watch` `000007_utxos.up.sql:82` (credits only); `filterTx` `chain/bitcoind_client.go:1363` | #1620 |
| `replacement_in_mempool_master_overselects` (Scenarios) | Before the replacement confirms, master already offers the contested coin. | `HasConflictingTx` skip `wallet/tx_creator.go:1676` | #1620 |
| `replaced_payment_confirms_input_watch_exact` (Scenarios) | With the foreign inputs of unmined rows watched, the same trace agrees with the spec. | `LoadWatchSet` `queries/addresses.sql:405` (second arm on branch `unmined-input-watch`) | #1632 |
| `mempoolStepD_inv` (MempoolStep) | Recording a valid mempool transaction preserves `Inv` under any delivery that covers credits. | `validateCreateTxInputs` `txstore_common.go:1297`; `GetTxInputValidity` `queries/tx_inputs.sql:43` | #1620 |
| `blockTxStepD_inv`, `handleConflicts_inv` (BlockInv) | Recording a block transaction, confirming an unmined row in place or inserting a new one, then marking conflicts Replaced and descendants Failed, preserves `Inv` under `BranchDelivery`. | `checkReuseCreateTx` `txstore_common.go:1057`; `handleTxConflicts` `:1247`; `ListConflictingTransactions` `queries/tx_inputs.sql:23` | #1620, #1632 |
| `run_inv`, `runD_inv` (BlockInv) | Every trace of mempool, block and drop events preserves `Inv` under any rule whose watch set covers owned branches. | `applyStoreTxBatch` `wallet/wallet_syncer.go:1243`; `ApplyBatchTxWithOps` `txstore_common.go:1465` | #1632 |
| `covers_allUnmined`, `covers_ownedBranch`, `covers_ownedBranchConflicts` (StoreInv) | #1632's rule and the two narrower owned-branch rules all satisfy the coverage `run_inv` needs. Master's credits-only rule has no such theorem, and `replaced_payment_confirms_master_phantom` shows why. | `LoadWatchSet` `queries/addresses.sql:405` | #1632 |
| `Inv.spendable_safe`, `runD_safe` (Safety) | Under `Inv` and `Closed`, every coin the store offers is a spec coin: `store.spendable ⊆ world.specUtxos`. | `LoadUtxoCacheRows` `queries/utxos.sql:70`; `Balance` `:158` | #1620 |
| `Inv0.not_spent` (Safety) | A coin the store lists as unclaimed is unspent in the spec, with no watch-rule hypothesis. | `queries/utxos.sql:70` | #1620 |
| `Inv0.utxos_safe`, `Inv.ownedLive_of_closed` (Safety) | Safety factors through `OwnedLive` (every eligible unmined owned row is live), which `Closed` implies under `Inv`. | `queries/utxos.sql:70` | #1620 |
| `Inv0.spendable_nodup`, `specUtxos_nodup`, `balance_eq_of_views`, `utxoValue_le` (Balance) | Both sides list each coin once; the balances agree when the spendable views have the same members; under `OwnedLive` the store's coin value is at most the spec's. | `Balance` `queries/utxos.sql:158` | #1620 |
| `rbf_cascade_20_hops`, `rbf_cascade_confirms_1632_keeps_foreign_rows`, `payer_rbf_chain_grows_all_rules_equally` (Scenarios) | Under #1632 each RBF hop adds a row and a watched outpoint (21 rows, 22 outpoints after 20 hops); owned-branch rules stay at 2 or 3 rows. A chain of self-payments grows every rule equally. | `outputs_to_watch` `000007_utxos.up.sql:82` | #1632 |
| `conflicter_dies_by_other_input_depth1_understates`, `conflicter_parent_dies_all_understate`, `owned_parent_dies_depth1_overstates`, `unrecorded_parent_dies_owned_branch_overstates`, `two_hop_residue_all_exact` (Scenarios) | Where the five watch rules differ: which understate and which overstate. Owned branches overstate when an unrecorded parent dies, where #1632 is exact. | `eligible_transactions` `000006_transactions.up.sql:208` | #1632 |
| `payment_parent_dies_all_overstate` (Scenarios) | A payment that dies through a foreign unconfirmed parent is overstated by every watch rule; only #1631's invalidation heals it. | `InvalidateUnminedTxWithOps` `txstore_invalidateunmined_common.go:99` | #1631 |
| `verdict_dead`, `verdict_complete`, `rebroadcast_inv`, `stepD_rebroadcast_inv` (Rebroadcast) | A missing-inputs verdict on a row whose recorded parents are confirmed means the transaction is dead, provided every live unrecorded parent is still in the backend mempool (`ParentsPooled`). Under that condition the verdict preserves `Inv`. Conversely a dead unconfirmed transaction always reads as missing inputs when the mempool holds only live transactions. | `handleRebroadcast` `wallet/tx_publisher.go:118`; `checkMempool` `:450`; `invalidateDeadUnminedTx` is on the #1631 branch | #1631 |
| `parent_dropped_verdict_fails_payment_then_confirm_heals`, `parent_dropped_verdict_frees_spent_coin`, `parent_dropped_child_stays_failed_after_heal`, `recorded_parent_guard_keeps_phantom` (Scenarios); `heal_on_confirm` (Rebroadcast) | Without `ParentsPooled` the verdict can fail a live transaction. Its confirmation heals the row itself through reuse of the Failed row, but a Failed wallet child stays Failed until it confirms. In the other direction, the guard skips a dead payment with a live recorded unconfirmed parent, which stays a phantom until the parent confirms. | `checkReuseCreateTx` `txstore_common.go:1057` | #1631 |
| `NoPhantom`, `HealOnLiveEntry`, `EventuallyHealed` (SyncerLifecycle, `MC_watch*`) | With real event ordering, a phantom arises under every rule combination, including a conflict mined before the payment is seen. #1631's pass clears phantoms at live-mode entry (`HealOnLiveEntry` holds with #1631, this tree). `EventuallyHealed` fails under every combination, #1632 and #1631 together included (this tree). | `refreshLiveWatches` `wallet/wallet_syncer.go:443`; `broadcastUnminedTxns` `:1002` | #1631, #1632 |
| `NoLockByDead`, `SpendableNotDead` (TxStoreLifecycle) | On kvdb, v0.19.0 keeps a dead wallet spend after a restart rebroadcast, which v0.18.1 removed. | `handleRebroadcast` `wallet/tx_publisher.go:118` | #1620 |

### T1: a late mempool event re-inserts a loser (#1625, #1626)

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `RelevantConflictRemoved` (TxStoreLifecycle) | Violated on `MC_new` in 6 steps: a mempool event applied after the block that confirmed its conflict is re-inserted by kvdb and never removed. Holds with ordered events (`MC_new_ordered`). | `applyUnconfirmedLegacyTx` `wallet/internal/db/kvdb/txstore.go:758` calls `InsertUnconfirmedTx` `wtxmgr/tx.go:465`, then `insertMemPoolTx` `wtxmgr/unconfirmed.go:16`, which has no conflict check | #1625 |
| `NoStaleMempoolApply`, `NoStaleMempoolApplyLive` (SyncerLifecycle) | Violated on `MC_master` and `MC_pr1629` in 10 states (this tree): the split channels let a mempool event follow the block that confirmed its conflict. The order is reachable, so the store has to reject it. | `sendBlockEvent` `chain/chain_events.go:755`; `sendMempoolTx` `:770`; `processMempoolTx` `wallet/wallet_syncer.go:2616` | #1625 |
| `Store.recordUnmined` guard, used by `mempoolStepD_inv` (MempoolStep) | The Lean unconfirmed write refuses a transaction with a confirmed conflicting row, as SQL does. `mempoolStepD_inv` depends on that refusal; kvdb lacks it. | SQL: `validateCreateTxInputs` `txstore_common.go:1297` returns `ErrTxInputConflict` at `:1313`; `isStaleMempoolTxErr` `wallet/wallet_syncer.go:2643` | #1626 |

### N1: neutrino does not watch held outpoints (#1621)

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `WalletMatchesChain` (P, `PSpec/Spec.p`) | After a restart, v0.19.0 loses a confirmed spend of a wallet coin in 8 of 9 scenarios. The fix passes 7; it fails s4 (a catch-up spend reorged out and re-confirmed live, new relative to v0.18.1) and s8 (pre-existing in v0.18.1). The `m3` remedy passes all. | `NotifySpent` is a no-op `chain/neutrino.go:701`, reached from `WatchOutputs` `chain/chain_events.go:282` via `refreshLiveWatches` `wallet/wallet_syncer.go:486` | #1621 |

### S1: legacy zero fingerprints read as absent (#1628, #1630)

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `upgrade_new_iff`, `s1_counterexample` (Accounts) | A v0.18.1 imported account reads correctly on v0.19.0 exactly when its fingerprint is non-zero. lnd's remote-signer imports wrote 0, which reads as nil. | `resolveImportedMasterFingerprint` `wallet/internal/db/kvdb/accountstore_fingerprints.go:106`, the `nativeFingerprint != 0` branch at `:119`; `derivationForAddressInfo` `wallet/address_manager.go:2002-2006` | #1628 |
| `upgrade_lf`, `upgrade_old_new_lf` (Accounts) | ADR 0021's reader returns every v0.18.1 row as written, including after a pass through v0.19.0. | `accountstore_fingerprints.go:106` (rewritten on #1630) | #1630 |
| `lf_reads_new_nil_as_zero`, `downgrade_lf_to_new`, `downgrade_lf_to_old`, `downgrade_empty_marker_breaks` (Accounts) | The documented cost of the fix, safe downgrade in both directions, and why the empty-marker alternative was rejected. | `accountstore_fingerprints.go:25` | #1630 |
| `s1_migration` (Mapping) | An importer built on v0.19.0's rule would write NULL for the same rows. | none yet (no importer) | #1628 |

### A1: a block burst stops the wallet permanently (#1627, #1629)

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `NotPermanentlyStopped` (SyncerLifecycle) | On `MC_master` a full block buffer retires the subscription and the controller stops the wallet for good (violated, 13 states, this tree). With #1629 an overflow takes the retry path, and the property holds over 4,466,321 states (`MC_pr1629`, this tree). | `sendBlockEvent` `chain/chain_events.go:755-764`; `runSyncLoop` fatal stop `wallet/controller.go:290-303` | #1627, #1629 |

### B1: the block path and store errors (no issue)

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `recordUnmined_swallow` (Errors) | The Lean unconfirmed write is exactly the Go write with its stale-mempool errors swallowed. | `processMempoolTx` `wallet/wallet_syncer.go:2616`; `isStaleMempoolTxErr` `:2643` | none |
| `recordMined_ok`, `Inv0.recordMined_ok` (Errors) | When every confirmed row is on the chain, a valid block transaction is recorded without error, with the plain write's result; the reuse-path replay of `validateCreateTxInputs` never fires. | `handleExistingCreateTx` `txstore_common.go:1368`; `checkReuseCreateTx` `:1057` | none |
| `confirmed_exact`, `blockErr_none` (Exact) | Under any mempool delivery and a block delivery that covers only the credits (master's watch set), after any trace of mempool, block, drop, rebroadcast, author, send, delete and disconnect events to any depth, the store's confirmed coins are exactly the owned chain outputs no chain transaction spends, and the next block records without error. No `Closed`, `PoolOk` or `ParentsPooled` hypothesis. | `outputs_to_watch` `000007_utxos.up.sql:82`; `handleExistingCreateTx` `txstore_common.go:1368`; `DisconnectBlockWithOps` `:1987` | #1620 |
| `missed_disconnect_stalls_block_path` (Scenarios) | A disconnect that reaches the world but not the store leaves a confirmed row off the chain; the next block then fails with `ErrTxInputConflict` or `ErrTxAlreadyExists`, a permanent stall. A later disconnect at or below the orphan heals it through the range removal. Needs an upstream fault; not a Go bug on its own. | `DisconnectBlockWithOps` guards `txstore_common.go:2000-2011`; range removal `disconnectStoredHistory` `:2084` | none |

### W1: the wallet's own transactions (no issue)

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `no_self_double_spend` (Lifecycle) | A transaction selected from the store's coins spends nothing a counting row claims; recording before the send is what blocks a second selection. | `broadcastTx` records before `publishTx` `wallet/tx_publisher.go:343-380` | none |
| `rbf_bounds` (Lifecycle), `own_bump_replaces_only_its_branch` (Scenarios) | A confirmed fee bump marks its original Replaced and the original's unmined descendants Failed, and touches nothing else. | `handleTxConflicts` `txstore_common.go:1247` | none |
| `authored_change_not_coin_fails` (Scenarios) | Refutes "an authored transaction's change is not a coin until the backend has it": the change is listed from the record, and still after a retained send (`ErrTxRetained`). | `addTxToWallet` before `publishTx`; `handlePublicationFailure` `tx_publisher.go:388` | none |
| `claim_release_sound_fails_on_user_remove` (Scenarios) | Refutes "a released claim frees an unspent coin": the user's delete of a transaction the backend accepted lists the coin it spends, a phantom. The broadcast cleanup is sound, since it deletes only after a malformed refusal. Bitcoin Core's `abandontransaction` refuses a transaction in its mempool. | `handleDeleteUnconfirmedTx` `wallet/tx_writer.go:177`; `DeleteUnminedTxWithOps` `txstore_deleteunminedtx_common.go:36`; `shouldRemoveTx` `tx_publisher.go:1062` | none |
| `eventually_released_fails_unconfirmed_parent` (Scenarios) | Refutes "every claim by a transaction the network lacks is eventually released": a retained child of an evicted, still-live parent is skipped by the #1631 guard on every rebroadcast pass. | `invalidateDeadUnminedTx` guard (#1631 branch) | #1631 |
| `stale_verdict_inv` (Interleave), `stale_verdict_after_disconnect_fails_live_payment` (Scenarios) | The #1631 pass reads the verdict and invalidates in a later write. Across mempool, block and drop events a verdict read while the row was dead stays safe. Across a disconnect it does not: a payment dead at the read is live after its killer's block disconnects, the stale verdict marks it Failed, and the store hides its coin. Vector `staleVerdict`. | `invalidateDeadUnminedTx` `wallet/tx_publisher.go:524` (#1631 branch) reads `rejectErr`, then calls `InvalidateUnminedTx` with no recheck | #1631 |

### F1: a foreign row outlives its anchor (#1632; the syncer DST's D1)

This is D1 in the syncer DST's numbering, unrelated to the fingerprint D1
under "Unfiled" below.

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `d1_raw_strands_competitor`, `d1_raw_late_notice_strands_competitor` (Scenarios) | #1632 records a competitor of a watched foreign input. A rewind, a #1631 verdict, a confirmed spend of the payment's other input, a delete, or a late notice ends its anchor and leaves it eligible and unmined while the watch set no longer covers it; when it confirms the store lists it as unmined for good. Vectors `d1Rewind`, `d1Verdict`, `d1Replace`, `d1Remove`. | `LoadWatchSet` second arm (branch `unmined-input-watch`); `DisconnectBlock`, `InvalidateUnminedTx`, `DeleteUnminedTx`, `ApplyTxBatch` | #1632 |
| `anchored_prune`, `utxos_prune`, `mem_branchArm_prune`, `Inv.prune`, `XInv0.prune` (Anchor) | Deleting every eligible unmined row that owns nothing and has no owned-branch anchor leaves no such row, changes no coin view and no part of the watch set, and keeps every store invariant. | `ListUnanchoredForeignTransactions` `queries/transactions.sql`, `deleteUnanchoredForeignTxns` `wallet/internal/db/sqlite/txstore_anchor.go`, `removeUnanchoredForeignTxns` `wallet/internal/db/kvdb/txstore_anchor.go` (branch `foreign-anchor`) | #1632 |
| `runMBA_anchored`, `runMBA_watched`, `delivered_of_anchored`, `runDA_safe`, `confirmedA_exact` (Anchor) | With the deletion run after every write, every applied trace leaves the store anchored, every eligible unmined row with inputs is watched, so its confirmation is delivered; `runD_safe` and `confirmed_exact` still hold. `TestRewoundForeignTxConformance` checks the watched property on the Go stores. | `execTxWrite` `wallet/internal/db/sqlite/runtime.go` and the batch writes (branch `foreign-anchor`) | #1632 |

### X1: derive or store conflict deaths (experiment, no issue)

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `derive_dead` (Derive) | Variant A (no conflict pass; the death is derived on read through the confirmed-conflict arm of `eligible_transactions`): after any trace without a #1631 verdict every status is live, so `Inv0.dead` survives disconnects to any depth. Cost: dead losers stay unmined live-status rows the eligibility walk visits (`derive_keeps_dead_rows_unmined`: 19 against master's 0 after 20 replacements). | `handleTxConflicts` `txstore_common.go:1247`; `eligible_transactions` `000006_transactions.up.sql:208` | none |
| `revive_fails_child` (Derive) | Variant B (replay `tx_replacements` on disconnect) revives a replaced root but not the descendant the same pass failed, which has no edge: the store lists the coin the live child spends, a phantom. | `InsertReplacementEdges` `txstore_common.go:1220`; the edges have no reader | none |
| `verdict_death_stays_stale` (Derive) | Neither variant repairs a #1631 verdict's Failed status after a disconnect; the verdict is not derivable from the chain. | `invalidateDeadUnminedTx` (#1631 branch) | #1631 |

### I1: importing a kvdb wallet into SQL (specification, no issue)

No importer exists in Go; these theorems specify the one lnd would need if
kvdb wallets move to SQL.

| Theorem or check | Claim | Code | Issue |
|---|---|---|---|
| `import_inv0`, `import_inv`, `import_safe` (Import) | A row copy of kvdb records satisfying `KInv0` satisfies `Inv0`. With no unmined record in a chain conflict it satisfies `Inv`, and with `Closed` the imported store lists no phantom. | `Migration.mapTx` `lean/Formal/Migration/Mapping.lean:235`; kvdb status entries `kvdb/txstore.go:942-962` | none |
| `import_confirmed_exact`, `import_confirmedCoins` (Import) | From records satisfying `KX`, confirmed coins equal the chain's at the import and after every later trace `confirmed_exact` covers. | `outputs_to_watch` `000007_utxos.up.sql:82` | none |
| `import_keeps_1620`, `import_keeps_orphan_child` (Import) | The #1620 state and K1 (a child of a loser kvdb deleted) import with the dead coin still listed, as in kvdb; a #1631 verdict pass after the import would clear both. | kvdb `RemoveConflict` walks credits only | #1620, #1631 |
| `import_hides_dead_loser` (Import) | A loser kvdb kept because it conflicts its recorded winner only on a foreign input is hidden by SQL's eligibility walk: the import fixes kvdb's phantom. | `eligible_transactions` `000006_transactions.up.sql:208` | none |
| `import_rejects_double_spend`, `import_ok` (Import) | The importer refuses K2 (two confirmed spends of one outpoint) and malformed records; under `KInv0` its checks always pass. | none (no importer) | none |

### Unfiled: D1, A6, L1

| Theorem or check | Claim | Code |
|---|---|---|
| `d1_child_vs_account` (Accounts) | **D1.** On kvdb, a child address of a derived account with no side-bucket entry reports fingerprint 0 while the account reports the wallet's root. SQL does not. `TestLeanDerivedChildFingerprint` fails on kvdb. | `resolveChildMasterFingerprint` `wallet/internal/db/kvdb/addressstore.go:1523`, the fallback at `:1545`; `canonicalStoreAccountInfo` `wallet/account_manager.go:472` |
| `a6_counterexample`, `a6_general`, `unsafe_sqlite`, `safe_postgres`, `safe_fixed` (MigrateDriver) | **A6.** One failed `Version()` read on SQLite turns a migrated database into `(1, dirty)`, and every later open fails with `ErrDirty`. PostgreSQL and a fixed SQLite driver write nothing on a failed read. | `ApplyMigrations` `wallet/internal/sql/sqlite/migrations.go:39`; the driver is the `replace` target at `go.mod:152` |
| `l1_family_differs`, `l1_psbt_path_preserved` (Accounts) | **L1.** `Derivation.Account` changed from the hardened child index to the plain number. The PSBT path is unchanged, but lnd's key family changes for every account, and account 0 becomes family 0. | `Account: *storeAddr.AccountNumber` `wallet/address_manager.go:427`; `+ HardenedKeyStart` `:2032-2033` |

### The transaction builder (audit F7, no issue)

| Theorem | Claim | Code |
|---|---|---|
| `upper_bound_new` (UpperBound) | v0.19.0's vsize estimate is at least the signed size, for every signature length up to the consensus maximum. | `EstimateVirtualSize` `wallet/txsizes/size.go:216-272` |
| `ce1_old_underestimates` (Counterexamples) | v0.18.1 underestimates by 1 to 2 vB when change is the 253rd output. | `wallet/txsizes/size.go:216-272` (fixed) |
| `fee_covers_actual` (Fee) | For lnd's sat/kw rate, the fee charged on the estimate covers the real weight at floor rounding. | `CheckedFeeForSerializeSize` `wallet/txauthor/amounts.go:159-193` |
| `dust_new_eq_old` (Dust) | The reimplemented change dust rule decides exactly as btcd's `IsDust`. | `isDustChange` `wallet/txauthor/author.go:482-506` |
| `val_wraps` (Counterexamples) | An absurd requested rate wraps in int64 before the max-rate check. | `numerator := fee * kilo` `pkg/btcunit/rates.go:281` |

## 6. Open items and assumptions

These are the places where a passing theorem does not yet mean the Go code
is right.

**Atomic store steps.** Every Lean theorem assumes one event is applied at
a time against the store the previous event produced. The Go syncer is one
goroutine and each `ApplyTxBatch` is one database transaction, so this
holds by construction there, but nothing in Lean checks it. The TLA+ model
treats each store call as atomic for the same reason.

**`Closed` and `OwnedLive` are assumed, not proved.** The safety theorem
needs every eligible unmined owned row to be live (`OwnedLive`), and the
route to that through `Inv` needs every unconfirmed parent of an eligible
unmined row to be a row (`Closed`).
`payment_parent_dies_all_overstate` and the `parent_dropped_*` scenarios
violate it. No watch rule is shown to maintain either, and
`recorded_parent_guard_keeps_phantom` shows no verdict pass restores
`OwnedLive` in general.

**`ParentsPooled` is assumed for #1631.** The verdict is sound only when
every live unrecorded parent is still in the backend's mempool. A parent
evicted from the mempool but still live breaks it, and the
`parent_dropped_*` scenarios show the result.

**Healing is not eventual in the syncer model.** `EventuallyHealed` fails
on every watch configuration in this tree, #1632 and #1631 together
included. In the shortest trace the conflict confirms before the payment's
mempool event is applied; the conflict is not wallet-relevant, so it is not
recorded, and the late payment is recorded live. #1631 clears it only at
the next live-mode entry, which needs a disconnect, a retry or a restart.

**Disconnects.** Disconnect events are outside `Event.basic`, so `run_inv`
does not cover a reorg; `confirmed_exact` does, for the confirmed coins. A disconnect only
unmines the block's rows and keeps their status
(`000006_transactions.up.sql:166-170`); nothing revives a row that the
block's transactions had Replaced. That row stays Replaced while its
transaction is live again, and `has_invalid_parent`
(`queries/tx_inputs.sql:58`) then refuses its children
(`disconnect_keeps_status`, `invalidParent_refuses` in `Reorg.lean`;
`replacement_disconnected_payment_stays_replaced` and
`replacement_disconnected_revived_spend_phantom` in `Scenarios.lean`, the
second a phantom). The invariant has to be weakened or healed across a
reorg; neither is proved.

**Confirmed completeness without branch coverage.** `Inv0` under
`CreditDelivery` for the block step is not separated from the `Inv` proof.
Master's credits-only rule does have a run theorem for the confirmed side:
`confirmed_exact` (`Exact.lean`) holds under `CreditDelivery` for blocks
and any mempool delivery, across disconnects. The unconfirmed side is still
stated against the world's `seen`.

**Balance.** `utxoValue_le` bounds the store's coin value by the spec's
only under `OwnedLive`, and `balance_eq_of_views` needs the two spendable
views to have the same members. Neither is a run theorem.

**kvdb refinement.** The wallet lane models the SQL store. kvdb deletes
replaced rows instead of marking them, has no `eligible_transactions`, and
lacks the unconfirmed conflict check (T1). A refinement from `Store` to the
kvdb buckets is not written.

**Go conformance for the wallet lane.** The migration lane has JSON vectors
and Go tests. The wallet lane's emitter exists
(`lean/scripts/EmitWalletVectors.lean`, three of the five watch rules), but
the Go test that replays its vectors against the stores does not.

**Bounded model checking.** The TLA+ and P results hold for the bounds in
their configs (three blocks, two reorgs, a handful of transactions). Every
violation found is well inside the bounds, but a "holds" is a statement
about those bounds only. The neutrino model also assumes the tip height
never decreases across a reorg.

**Unmodeled backends.** `TxStoreLifecycle.tla` covers kvdb only, and the
P model covers neutrino only. Neither SQL store is run under restarts with
the rebroadcast policy.

**The anchor invariant in Go.** `Anchor.lean` proves the invariant for the
anchored step. The Go stores that run the deletion are on branch
`foreign-anchor`, not in this tree, and kvdb's `RemoveUnminedTx` also
removes a deleted row's descendants, which the model leaves to the next
deletion.

**Results from other branches.** #1631's `invalidateDeadUnminedTx` and
#1632's foreign-input arm are not in this tree, so their rows above cite
the master code they change. The migration conformance tests live on
`lean-migration-conformance`.

The per-model READMEs list finer-grained gaps:
`lean/README.md` ("Open items", "Scope not covered"),
`lean/Formal/Migration/README.md` ("Abstractions"),
`tla/README.md` ("Gaps and assumptions not checked") and
`p/neutrino-watch/README.md` ("Gaps").

## 7. Building and running

**Lean.** Install `elan`; the toolchain is pinned in
`lean/lean-toolchain`.

```
cd formal/lean
lake build
lake env lean --run scripts/EmitMigrationVectors.lean > vectors.json
```

The build must finish with no warnings and no `sorry`. `Formal/Axioms.lean`
and `Formal/Migration/Axioms.lean` print the axioms of every headline
theorem during the build; only `propext`, `Classical.choice` and
`Quot.sound` may appear.

**TLA+.** TLC 2.19 on OpenJDK 17. Each script runs one TLC process per
invariant or property so every violation comes with its own shortest
trace.

```
cd formal/tla/syncer
JAVA=/path/to/java TLA_JAR=/path/to/tla2tools.jar WORKERS=4 \
  ./run.sh <out-dir> MC_master.cfg MC_pr1629.cfg MC_watch_1632_1631.cfg
ONLY="NotPermanentlyStopped" ./run.sh <out-dir> MC_master.cfg

cd formal/tla
TOGETHER="<invariants expected to hold>" ./run.sh <out-dir> MC_new.cfg
```

The syncer configs are small: most runs finish in seconds, and
`MC_pr1629`'s `NotPermanentlyStopped` takes about three minutes. The
`TxStoreLifecycle` hold groups take minutes and tens of millions of states;
`tla/README.md` lists the exact commands.

**P.** The P compiler and checker (`p`), with .NET.

```
cd formal/p/neutrino-watch
./gen_tests.sh
p compile
./run_all.sh 10000 6
./run_one.sh tc_V0190_s0_t6_m0 10000 pct3 --sch-pct 3
```

Use the PCT strategy; random scheduling finds the ordering bugs in about
0.1% of schedules.
