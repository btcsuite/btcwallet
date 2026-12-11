# Formal Models Architecture

The formal models in this directory describe how btcwallet keeps its
transaction store in step with the chain backend: which events arrive, in
what order, what each store write does to a row, and which coins the store
then offers. This document maps each model onto the Go code it transcribes.
It shows which model owns which question, where each model step sits on the
path from a backend notification to a committed row and back to a filter
registration, and which hypotheses the top theorems still rest on. It
reflects the `formal-models` branch at commit `0d8f25b92`. Go and SQL line
numbers are against that tree. Paths starting `lean/`, `tla/` and `p/` are
under `formal/`; all other paths are from the repository root.

[README.md](README.md) is the prose walkthrough: what the models are for,
the issue-by-issue theorem tables (section 5) and the open items (section
6). This document does not repeat those tables. For line-level maps, see
[lean/README.md](lean/README.md),
[lean/Formal/Migration/README.md](lean/Formal/Migration/README.md),
[tla/README.md](tla/README.md),
[tla/syncer/README.md](tla/syncer/README.md) and
[p/neutrino-watch/README.md](p/neutrino-watch/README.md).

## Components

Each model covers one question about one Go subsystem. The Lean wallet lane
transcribes the SQL store and its views. The TLA+ syncer model covers the
order in which the syncer goroutine reaches the store. The P model covers
the neutrino rescan handover. The two diagrams below split the map by
lane: store semantics first, then ordering and migration.

```mermaid
flowchart LR
    subgraph LW["lean/Formal/Wallet"]
        direction TB
        spec["Spec.lean<br/>World, World.live, specUtxos"]
        store["Store.lean<br/>Row, Status, Store.eligible,<br/>Store.watchSet, recordMined"]
        run["Run.lean<br/>Event, Sys.stepD, Delivery"]
        proofs["StoreInv, BlockInv, Safety<br/>Inv, runD_inv, runD_safe"]
        rb["Rebroadcast, Balance, Reorg"]
        anc["Anchor.lean<br/>Store.prune, runMBA_anchored"]
        vec["Vectors.lean<br/>scripts/EmitWalletVectors.lean"]
    end

    subgraph SQL["wallet/internal/sql/sqlite"]
        direction TB
        mig["000006_transactions.up.sql<br/>000007_utxos.up.sql"]
        q["queries/addresses.sql LoadWatchSet<br/>queries/utxos.sql Balance"]
    end

    subgraph DB["wallet/internal/db"]
        direction TB
        common["txstore_common.go<br/>ApplyBatchTxWithOps,<br/>checkReuseCreateTx, handleTxConflicts"]
        inval["txstore_invalidateunmined_common.go<br/>InvalidateUnminedTxWithOps"]
    end

    pub["wallet/tx_publisher.go<br/>handleRebroadcast, checkMempool"]

    store -. "views as functions" .-> mig
    store -. "watchSet, spendable" .-> q
    store -. "recordUnmined, recordMined" .-> common
    store -. "Store.invalidate" .-> inval
    rb -. "Store.shouldInvalidate (#1631 branch)" .-> pub
    spec --> run
    store --> run --> proofs --> rb
    proofs --> anc
    anc -. "deleteUnanchoredForeignTxns (branch foreign-anchor)" .-> common
    vec -. "JSON, no Go consumer yet" .-> common
```

Dotted edges are transcriptions: the Lean definition is written to compute
what the Go or SQL computes, and the correspondence rests on the doc
comments, not on a proof. Solid edges are Lean imports. The vectors edge
has no consumer in this tree; `EmitWalletVectors.lean` prints the JSON and
no Go test reads it.

```mermaid
flowchart LR
    subgraph TLA["tla/"]
        direction TB
        syn["syncer/SyncerLifecycle.tla<br/>StoreApplyMempoolTx, StoreRewind,<br/>Publish, AdvOpenSub, Register"]
        txs["TxStoreLifecycle.tla<br/>WalletConnect, WalletMempoolEvent,<br/>ResendOne"]
    end

    subgraph P["p/neutrino-watch"]
        direction TB
        pw["PSrc/Wallet.p<br/>RefreshLiveWatches, CheckRollback"]
        pcs["PSrc/ChainService.p<br/>RescanStep, ScanNeutrino"]
    end

    subgraph LM["lean/Formal/Migration"]
        direction TB
        acc["Accounts.lean<br/>KvFp, readNew, readLF"]
        drv["MigrateDriver.lean<br/>MigState, Driver"]
    end

    subgraph GO["Go"]
        direction TB
        ws["wallet/wallet_syncer.go<br/>syncer.run, controller.go runSyncLoop"]
        ce["chain/chain_events.go<br/>chainEventStream, eventSubscription"]
        bc["chain/bitcoind_client.go filterTx<br/>chain/neutrino.go NotifySpent"]
        kv["wallet/internal/db/kvdb<br/>txstore.go, accountstore_fingerprints.go"]
        sm["wallet/internal/sql/sqlite/migrations.go<br/>ApplyMigrations"]
    end

    syn -. "one goroutine, buffers, restarts" .-> ws
    syn -. "split channels, overflow" .-> ce
    syn -. "watched bit" .-> bc
    txs -. "wtxmgr under reorg and restart" .-> kv
    pw -. "rescan handover" .-> ws
    pcs -. "neutrino Rescan" .-> bc
    acc -. "fingerprint readers" .-> kv
    drv -. "Version, dirty flag" .-> sm
```

The ordering models do not repeat the store logic. `SyncerLifecycle.tla`
reduces the transaction graph to one payment `P`, its conflict `C` and the
outpoint `F` they share, and asks only in which order the store sees them.
`TxStoreLifecycle.tla` predates that split and models the kvdb store's
writes inline, so it is the only model of the kvdb transaction store.

| Model | Covers | Does not cover |
| --- | --- | --- |
| `lean/Formal/Wallet` | What one store write does to the rows (`Store.recordUnmined`, `Store.recordMined`, `Store.handleConflicts`, `Store.invalidate`, `Store.disconnect`); the SQL views; the five watch rules; the spec the views are judged against. | Event order, goroutines, restarts. kvdb, except the `recordUnminedKvdb` comparison used by the late-notice scenarios. Pending rows created by callers, labels, leases. |
| `tla/syncer/SyncerLifecycle.tla` | The syncer goroutine's control flow, the two subscription channels and their capacities, the controller's retry or stop decision, rescans, restarts, filter registration timing. | Row contents beyond `P` and `C`. Request goroutines. Which backend: the filter decision is bitcoind-shaped. |
| `tla/TxStoreLifecycle.tla` | kvdb and wtxmgr writes under reorgs, restarts and the two rebroadcast policies (v0.18.1 and v0.19.0). | The SQL store. The syncer's channel structure. |
| `p/neutrino-watch` | A restart while a spend of a wallet coin is in flight on neutrino: the rescan actor, `refreshLiveWatches`, rollback. | Mempool delivery, buffer overflow, the SQL views. |
| `lean/Formal/Migration` | Fingerprint layouts across releases, kvdb to SQL mapping, the SQLite migration driver's dirty flag. | Any importer code; none exists. |

## Event flow from the backend to the store

A chain event reaches the store through four hops: the backend client's
own goroutine, the chain event stream, the syncer goroutine, and one
database transaction. Every TLA+ action sits on one of those hops, and
every store write is one Lean step. The diagram below runs from a backend
notification to a committed row; the next section covers the path back
from the store to the backend filter.

```mermaid
flowchart TB
    ntfn["BitcoindClient.ntfnHandler<br/>filterBlock, filterTx<br/>TLA: Mine sets r = c /\ watched"]
    pub["chainEventStream.publish<br/>TLA: Publish"]
    blk["sendBlockEvent<br/>BlockEvents, cap 100"]
    mem["sendMempoolTx<br/>MempoolTxns, cap 1000"]
    full["removeSubscriber(<br/>ErrEventSubscriptionBufferFull)<br/>TLA: sub = closed, subErr = full"]
    drop["event dropped"]
    wait["syncer.waitForNextEvent<br/>TLA: WaitBlock, WaitMem"]
    pbe["processBlockEvent<br/>putBlockNotifications<br/>TLA: ProcC, StoreApplyBlock comment"]
    pmt["processMempoolTx<br/>putTxNotifications<br/>TLA: StoreApplyMempoolTx"]
    dis["disconnectBlock, applyDisconnect<br/>TLA: ProcD, StoreRewind"]
    apply["applyStoreTxBatch<br/>Store.ApplyTxBatch<br/>Lean: blockTxStepD, mempoolStepD"]
    stale["isStaleMempoolTxErr<br/>error swallowed"]
    stop["handleSubClosed, runSyncLoop<br/>fatalStopChan on master<br/>TLA: Fail, FatalOnClose"]

    ntfn --> pub
    pub -- "block" --> blk
    pub -- "mempool tx" --> mem
    blk -- "buffer full" --> full --> stop
    mem -- "buffer full" --> drop
    blk --> wait
    mem --> wait
    wait --> pbe --> apply
    wait --> pmt --> apply
    wait --> dis
    apply -- "ErrTxInputConflict,<br/>ErrTxInputInvalidParent" --> stale
```

The two channels are independent, and that independence is the source of
the T1 ordering. A mempool event for `P` can be read after the block event
that confirmed `C`, so the store sees a transaction whose input is already
spent on chain. The SQL store refuses it, and the syncer drops the error;
`Store.recordUnmined` makes the same refusal in Lean.

1. **Filter at the backend.** `BitcoindClient.ntfnHandler`
   (`chain/bitcoind_client.go:726`) runs `filterBlock` (`:1282`) and
   `filterTx` (`:1363`) against `watchedAddresses` and `watchedOutPoints`.
   An unwatched transaction is never delivered. TLA+ fixes this decision
   when the block is mined: `Mine` stamps the notification with
   `r = c /\ watched` (`tla/syncer/SyncerLifecycle.tla:355`). In Lean the
   decision is the `Delivery` parameter of `Sys.stepD`
   (`lean/Formal/Wallet/Run.lean:108`), and `ruleDelivery` is the exact
   filter `relevant owned (watchSet owned rule)`.
2. **Publish to the subscription.** `chainEventStream.publish`
   (`chain/chain_events.go:845`) runs under `chainEventStream.mu` and
   routes each event to every subscriber. `sendBlockEvent` (`:755`) never
   blocks: when the 100-slot buffer (`chainEventSubscriberBufferSize`,
   `:20`) is full it retires the subscription with
   `ErrEventSubscriptionBufferFull`. `sendMempoolTx` (`:770`) drops the
   event when the 1000-slot buffer (`chainMempoolSubscriberBufferSize`,
   `:31`) is full. TLA+ `Publish` (`SyncerLifecycle.tla:407`) models both,
   with the capacities as `BufCap` and `MemCap`.
3. **Select in the syncer.** `syncer.waitForNextEvent`
   (`wallet/wallet_syncer.go:2766`) selects over both channels, the
   rescan results and scan requests. TLA+ splits the select into
   `WaitBlock` (`SyncerLifecycle.tla:656`) and `WaitMem` (`:668`); their
   interleaving is what `NoStaleMempoolApply` (`:906`) checks.
4. **Apply a block.** `putBlockNotifications` (`wallet_syncer.go:1125`)
   calls `applyStoreTxBatch` (`:1243`) only when the block extends the
   stored tip by one; otherwise it leaves live mode. TLA+ `ProcC`
   (`SyncerLifecycle.tla:252`) holds this step, marked by the comment
   "StoreApplyBlock" at `:258`, and `LearnC` (`:184`) records whether the
   delivered block carried `C`. The Lean step is `Sys.blockTxStepD`
   (`Run.lean:138`), folded over the block in `Sys.stepMB`.
5. **Apply a mempool transaction.** `processMempoolTx`
   (`wallet_syncer.go:2616`) calls `putTxNotifications` (`:1106`), and
   `isStaleMempoolTxErr` (`:2643`) swallows `ErrTxAlreadyExists`,
   `ErrTxInputConflict` and `ErrTxInputInvalidParent`. TLA+
   `StoreApplyMempoolTx` (`SyncerLifecycle.tla:169`) is this step; the
   Lean step is `Sys.mempoolStepD` (`Run.lean:129`).
6. **Catch up.** Outside live mode, `advanceChainSync`
   (`wallet_syncer.go:2189`) scans blocks and `putSyncBatch` (`:1350`)
   commits them with `ApplyScanBatch` (`:1391`). TLA+ `AdvScan`
   (`SyncerLifecycle.tla:552`) and `CommitBatch` (`:634`, the
   "StoreApplyBatch" comment at `:630`) model it; the batch learns `C`
   through `StoreWatchesF` (`:195`) at commit time.
7. **Disconnect.** `disconnectBlock` (`wallet_syncer.go:3695`) reaches
   `applyDisconnect` (`:3767`) and the store's `DisconnectBlock`, whose
   shared body is `DisconnectBlockWithOps`
   (`wallet/internal/db/txstore_common.go:1987`). Deleting the
   `wallet_blocks` row fires
   `trg_disconnect_transactions_before_block_delete`
   (`wallet/internal/sql/sqlite/migrations/000006_transactions.up.sql:156`).
   TLA+ `ProcD` (`SyncerLifecycle.tla:243`) calls `StoreRewind` (`:201`);
   Lean has `Sys.disconnectStep` (`Run.lean:161`) and `Store.disconnect`
   (`lean/Formal/Wallet/Store.lean:375`), which unmines the height range
   from the disconnected block up, as `disconnectStoredHistory` does. The
   guards that return nil for a stale or still-canonical event
   (`txstore_common.go:2000-2011`) have the Lean counterpart
   `missedDisconnect`, a disconnect the store never applies; the block path
   then fails (`missed_disconnect_stalls_block_path`).
8. **Commit.** `Store.ApplyTxBatch`
   (`wallet/internal/db/sqlite/txstore_batch.go:16`) runs the whole batch
   in one database transaction and calls `ApplyBatchTxWithOps`
   (`txstore_common.go:1465`) once per transaction, parents first. This
   is the unit Lean treats as one step.
9. **Fail.** A retired subscription surfaces as `ErrEventSubscriptionClosed`
   from `handleSubClosed` (`wallet_syncer.go:2653`). `runSyncLoop`
   (`wallet/controller.go:261`) sends on `fatalStopChan` at `:290-295`
   instead of retrying. TLA+ `FatalOnClose`
   (`SyncerLifecycle.tla:306`) is TRUE on master and excludes
   `subErr = "full"` on `pr1629`; `NotPermanentlyStopped` (`:937`) is the
   property that separates them.

README.md section 2 says each TLA+ store step is the Lean step function of
the same name, but the names differ: no Lean definition is called
`StoreApplyMempoolTx` or `StoreRewind`, and "StoreApplyBlock" and
"StoreApplyBatch" are comments inside `ProcC` and `CommitBatch`, not
operators. The table gives the mapping as it stands.

| Go entry | TLA+ | Lean |
| --- | --- | --- |
| `processMempoolTx` | operator `StoreApplyMempoolTx` | `Sys.mempoolStepD`, `Store.recordUnmined` |
| `putBlockNotifications` | `ProcC`, comment "StoreApplyBlock", plus `LearnC` | `Sys.blockTxStepD`, `Store.recordMined` |
| `putSyncBatch` | `CommitBatch`, comment "StoreApplyBatch" | `Sys.stepD` on `.block` |
| `applyDisconnect` | operator `StoreRewind` | `Sys.disconnectStep`, `Store.disconnect` |
| `handleRebroadcast` (with #1631) | `AdvSynced` with `HealPass` | `Store.rebroadcast` |

## The watch loop back to the backend

The watch set is computed from the store, and the backend filters by the
watch set, so the store's contents decide what the store can learn next.
README.md section 3 explains why that loop matters (#1620, #1632). The
diagram shows where it is closed in the code and which model action stands
for each hop.

```mermaid
flowchart TB
    view["outputs_to_watch view<br/>Lean: Store.creditArm"]
    lws["Store.LoadWatchSet<br/>Lean: Store.watchSet rule<br/>TLA: StoreWatchesF"]
    open["syncer.openSubscription<br/>refreshLiveWatches<br/>TLA: AdvOpenSub"]
    batch["putSyncBatch, account rescan batch<br/>refreshLiveWatches<br/>TLA: CommitBatch keeps watched"]
    wo["eventSubscription.WatchOutputs<br/>registerWatchKeys"]
    ns["BitcoindClient.NotifySpent<br/>updateWatchedFilters"]
    nns["NeutrinoClient.NotifySpent<br/>returns nil"]
    wop["watchedOutPoints<br/>TLA: watched"]
    ft["filterTx<br/>adds paid outpoints"]
    reg["watchTxInputs, #1632 branch<br/>TLA: regPending, Register"]
    heal["broadcastUnminedTxns<br/>handleRebroadcast, checkMempool<br/>TLA: AdvSynced, HealPass"]

    view --> lws --> open --> wo
    lws --> batch --> wo
    wo --> ns --> wop
    wo --> nns
    wop --> ft
    ft -- "auto-index output match" --> wop
    ft -- "delivered tx, next ApplyTxBatch" --> view
    reg -. "per mempool tx" .-> wo
    open -- "live-mode entry" --> heal
```

On this tree the store reinstalls its watch set at three points: when a
subscription opens, after a catch-up batch that stored transactions or
horizons while subscribed (`wallet/wallet_syncer.go:1404`), and after an
account rescan batch (`wallet/account_rescan.go:544`). A live mempool or
block write triggers no reinstall. Between reinstalls, the filter grows
only through `filterTx` adding the outpoints of matched outputs
(`chain/bitcoind_client.go:1459`) and the stream's `recordOutputMatches`
(`chain/chain_events.go:521`). A foreign input of an unmined row is never
in the set, which is the gap #1632's `watchTxInputs` closes; that function
is on branch `unmined-input-watch` and is shown dotted.

1. **Compute.** `Store.LoadWatchSet` is the `LoadWatchSet` query
   (`wallet/internal/sql/sqlite/queries/addresses.sql:405`), a union of
   address scripts and the `outputs_to_watch` view (`000007_utxos.up.sql:82`).
   Lean `Store.watchSet` (`Store.lean:250`) has five arms: `creditsOnly`
   is this tree, `allUnmined` is #1632, and `ownedOnly`, `ownedBranch` and
   `ownedBranchConflicts` are narrower alternatives. TLA+ reduces the set
   to one bit, `StoreWatchesF`.
2. **Install.** `openSubscription` (`wallet_syncer.go:377`) calls
   `refreshLiveWatches` (`:443`), which calls `WatchAddrs` and then
   `WatchOutputs` (`:486`). TLA+ `AdvOpenSub` (`SyncerLifecycle.tla:512`)
   sets `watched' = StoreWatchesF`. TLA+ `CommitBatch` leaves `watched`
   unchanged, so the post-batch reinstall is not a separate action there.
   P `RefreshLiveWatches` (`p/neutrino-watch/PSrc/Wallet.p:364`) is the
   neutrino counterpart, and the P mutation `m2` removes its post-batch
   call.
3. **Register at the backend.** `eventSubscription.WatchOutputs`
   (`chain_events.go:253`) indexes the outpoints in the stream and calls
   `NotifySpent` (`:282`). bitcoind's `NotifySpent`
   (`bitcoind_client.go:403`) writes `watchedOutPoints` through
   `updateWatchedFilters` (`:1516`). neutrino's `NotifySpent`
   (`chain/neutrino.go:701`) returns nil, which is finding N1 (#1621).
4. **Clear.** TLA+ sets `watched` to FALSE on `Fail`, `Restart`, the
   catch-up gap in `AdvScan`, and the disconnect branch of
   `PreCommitEvent`. bitcoind's `watchedOutPoints` survives a
   resubscription, so TLA+ over-approximates misses here
   (`tla/syncer/README.md`, "What I would model next").
5. **Heal at live-mode entry.** `runSyncStep` calls
   `broadcastUnminedTxns` (`wallet_syncer.go:1002`, called at `:969`)
   before setting `inLiveMode`. Each Published unmined row goes to
   `handleRebroadcast` (`wallet/tx_publisher.go:118`) and `checkMempool`
   (`:450`). On this tree a missing-inputs result changes no row; #1631
   adds `invalidateDeadUnminedTx` on a separate branch. TLA+ `AdvSynced`
   (`SyncerLifecycle.tla:530`) marks `P` dead only when `HealPass` is set,
   and Lean `Store.rebroadcast` (`Store.lean:362`) applies
   `Store.shouldInvalidate` (`:357`).

## Transaction row status

A `transactions` row has a status and an optional block height, and the
pair is the row's state. The Lean `Status` (`Store.lean:35`) has four of
the five SQL values; Orphaned (4) is coinbase-only and out of scope. The
SQL constraint `check_confirmed_published` (`000006_transactions.up.sql:96`)
allows a block height only with status Published, so "Mined" below is
always Published.

```mermaid
stateDiagram-v2
    state "Pending, unmined" as Pend
    state "Published, unmined" as PubU
    state "Published, mined" as Mined
    state "Replaced, unmined" as Repl
    state "Failed, unmined" as Fail

    [*] --> Pend: CreateTx with caller status<br/>(no Lean step)
    [*] --> PubU: recordUnmined<br/>mempoolStepD_inv
    [*] --> Mined: recordMined, new row<br/>blockTxStepD_inv
    [*] --> PubU: Broadcast records before send<br/>author, no_self_double_spend
    Pend --> PubU: handleExistingTx, promoteBatchDuplicate<br/>(no Lean step)
    Pend --> Mined: checkReuseCreateTx<br/>(no Lean row)
    PubU --> Mined: checkReuseCreateTx confirm<br/>blockTxStepD_inv
    Pend --> Repl: handleTxConflicts root<br/>(no Lean row)
    PubU --> Repl: handleTxConflicts root<br/>handleConflicts_inv
    PubU --> Fail: handleTxConflicts descendant<br/>handleConflicts_inv
    PubU --> Fail: invalidate, #1631 verdict<br/>verdict_dead, rebroadcast_inv
    PubU --> Fail: stale verdict after a disconnect<br/>stale_verdict_after_disconnect_fails_live_payment
    Repl --> PubU: Variant B only, edge replay on disconnect<br/>revive_fails_child (experiment)
    Repl --> Mined: checkReuseCreateTx reuse<br/>blockTxStepD_inv
    Fail --> Mined: checkReuseCreateTx reuse<br/>heal_on_confirm
    Mined --> PubU: disconnect trigger, height range<br/>disconnect_keeps_status
    PubU --> [*]: DeleteUnminedTx root<br/>removeE
    Pend --> [*]: DeleteUnminedTx root<br/>removeE
    Repl --> [*]: DeleteUnminedTx descendant<br/>removeE
    Fail --> [*]: DeleteUnminedTx descendant<br/>removeE
```

Read the diagram with three rules it cannot show.

- **Confirmed rows are stable.** `Store.recordMined` (`Store.lean:325`) is
  a no-op on a row that already has a block, and `Store.handleConflicts`
  touches only unmined rows. `Inv0.conf` records that every mined row is
  Published and on the chain. Go's `recordMinedE` (`Store.lean:441`)
  returns `ErrTxAlreadyExists` for a row confirmed in another block;
  `recordMined_ok` (`lean/Formal/Wallet/Errors.lean:87`) shows that branch
  and the reuse-path conflict check are unreachable while `Inv0.conf`
  holds.
- **Delete is a hard delete.** `removeE` (`Store.lean:478`) transcribes
  `DeleteUnminedTxWithOps`: the root must be unmined with a live status,
  and every unmined descendant goes with it whatever its status.
- **A foreign row needs an anchor.** On branch `foreign-anchor`, every
  transaction-graph write ends by deleting each eligible unmined row that
  creates and spends no credit and is neither on an owned branch nor a
  direct conflicter of one (`Store.prune`). `runMBA_anchored`
  (`lean/Formal/Wallet/Anchor.lean`) shows no such row survives any applied
  trace, so every unmined row the store lists is one the watch set can see
  confirm.
- **A disconnect keeps every status.** The trigger clears `block_height`
  and keeps `tx_status` for non-coinbase rows
  (`000006_transactions.up.sql:166-171`). A row the disconnected block had
  Replaced stays Replaced while its transaction is live again, and
  `has_invalid_parent` (`queries/tx_inputs.sql:58`) then refuses its
  children. `disconnect_keeps_status` and `invalidParent_refuses`
  (`lean/Formal/Wallet/Reorg.lean:39`, `:48`) state this, and the traces
  `replacement_disconnected_payment_stays_replaced` and
  `replacement_disconnected_revived_spend_phantom`
  (`lean/Formal/Wallet/Scenarios.lean:660`, `:697`) show the result. Go's
  `invalidateRollbackDescendants` (`txstore_common.go:1919`) fails
  descendants of orphaned coinbase roots only, which Lean does not model.
- **Reuse is unconditional.** `checkReuseCreateTx`
  (`txstore_common.go:1057`) lets a block confirmation take any
  non-coinbase unmined row to Published, Replaced and Failed included
  (`:1087-1090`). Lean `recordMined` does the same. A Failed descendant of
  the reused row is not revisited; `parent_dropped_child_stays_failed_after_heal`
  (`Scenarios.lean:574`) is that trace.

Lean never creates Pending. Both Lean inserts write Published, so the
Pending transitions are Go-only: a caller passes `TxStatusPending` to
`CreateTx`, and `handleExistingTx` (`wallet/tx_publisher.go:690`) or
`promoteBatchDuplicate` (`wallet/internal/db/sqlite/txstore_batch.go:246`)
promotes it. The Lean theorems therefore say nothing about a Pending row
until it is promoted or confirmed. kvdb has no Replaced or Failed state at
all: wtxmgr deletes the row and its descendants, so on kvdb those two
states are "absent".

## Storage

The Lean `Store` is a list of `Row` values, and each SQL view is a function
over that list. It keeps only the columns the views read. The schema below
marks the keys the Lean model relies on: one row per `tx_hash`
(`Store.find`), inputs keyed by spending row, credits keyed by outpoint.

```mermaid
erDiagram
    transactions ||--o{ tx_inputs : "Tx.ins"
    transactions ||--o{ utxos : "Tx.ownedOutPoints"
    transactions ||--o| eligible_transactions : "Store.eligible filter"
    transactions {
        int id PK "Row identity"
        blob tx_hash UK "Tx.id, uidx_transactions_hash"
        int block_height "Row.block, NULL is unmined"
        int tx_status "Row.status, 0 to 3 modeled"
        bool is_coinbase "not modeled"
    }
    tx_inputs {
        int tx_id PK "spending row, FK cascade"
        int input_index PK
        blob prev_tx_hash "OutPoint.txid, no FK"
        int prev_output_index "OutPoint.idx"
    }
    utxos {
        int id PK
        int tx_id FK "funding row"
        int output_index UK "with tx_id, OutPoint.idx"
        int amount "TxOut.value"
        int address_id FK "owned script"
    }
    eligible_transactions {
        int wallet_id "VIEW, not a table"
        int id "rows with tx_status IN (0, 1), recursive CTE"
    }
```

`tx_inputs.prev_tx_hash` has no foreign key because a prevout can name a
transaction the wallet never recorded; Lean `Tx.ins` likewise holds foreign
outpoints. `eligible_transactions` (`000006_transactions.up.sql:208`) is a
view, not a table: a row is eligible when its status is 0 or 1 and either
it is mined or no unmined ancestor is ineligible or conflicts a confirmed
row. Lean `Store.eligible` (`Store.lean:96`) computes the same walk with
fuel bounded by the row count. "Spent" is never stored; a credit is spent
when an eligible or mined row's `tx_inputs` claims it (`Store.claimed`).

The kvdb backend stores the same facts in wtxmgr buckets
(`wtxmgr/db.go:63-72`) and one side bucket. README.md section 3 has the
full mapping; this table lists the equivalents for the three tables and
the view.

| SQL | kvdb | Difference |
| --- | --- | --- |
| `transactions`, mined | `t` (`bucketTxRecords`) | keyed by txid and block |
| `transactions`, unmined | `m` (`bucketUnmined`) | |
| `transactions.tx_status = 0` | `db-tx-status` (`wallet/internal/db/kvdb/txstore.go:32`) | Published is the absence of an entry |
| `tx_status` 2 or 3 | none | the row is deleted |
| `tx_inputs` | `d` (`bucketDebits`), `mi` (`bucketUnminedInputs`) | only spends of wallet credits |
| `utxos` | `c`, `mc` (`bucketCredits`, `bucketUnminedCredits`), `u` (`bucketUnspent`) | spentness is stored |
| `eligible_transactions` | none | eligibility is "still present" |

Each `Store.ApplyTxBatch` call is one database transaction. On SQLite the
write goes through `WriteWithCache` (`wallet/internal/db/cache.go:622`),
which takes the per-wallet writer semaphore before `Begin`. kvdb's
`ApplyTxBatch` (`wallet/internal/db/kvdb/txstore.go:327`) is one
`walletdb.Update` and does not call `ApplyBatchTxWithOps`, so the Lean
store transcribes the SQL path only.

## Proof structure

The Lean results compose into one run theorem and one safety theorem, and
each top theorem names the hypotheses it still needs. The first diagram
shows the path from the invariants to `runD_safe`. Hexagons are
hypotheses; rectangles are theorems.

```mermaid
flowchart TB
    cd{{"CreditDelivery"}}
    bd{{"BranchDelivery"}}
    cb{{"CoversBranches rule<br/>covers_allUnmined, covers_ownedBranch,<br/>covers_ownedBranchConflicts"}}
    cl{{"Closed"}}
    ms["mempoolStepD_inv"]
    hc["handleConflicts_inv"]
    bt["blockTxStepD_inv"]
    st["stepD_inv<br/>Event.basic only"]
    rd["runD_inv"]
    ri["run_inv"]
    ns["Inv0.not_spent"]
    us["Inv0.utxos_safe<br/>needs OwnedLive"]
    ol["Inv.ownedLive_of_closed"]
    ss["Inv.spendable_safe"]
    rs["runD_safe"]

    cd --> ms
    hc --> bt
    bd --> bt
    ms --> st
    bt --> st --> rd
    cb -- "ruleDelivery_branch" --> ri
    rd --> ri
    ns --> us
    cl --> ol --> us
    us --> ss
    rd --> rs
    ss --> rs
    bd --> rs
    cl --> rs
```

`Inv0` (`lean/Formal/Wallet/StoreInv.lean:150`) is the part of the
invariant that holds under any delivery covering wallet credits. `Inv`
(`:175`) adds `main`: an eligible unmined row on an owned branch has no
confirmed conflict. That field needs `BranchDelivery` (`:121`), which is
why the block step needs it and the mempool step needs only
`CreditDelivery` (`:117`). `runD_safe`
(`lean/Formal/Wallet/Safety.lean:261`) takes three hypotheses:
`BranchDelivery`, every event satisfying `Event.basic`
(`lean/Formal/Wallet/BlockInv.lean:752`, which excludes every event but
mempool, block and drop), and `Closed` (`Safety.lean:41`) on the final state.
`Closed` gives `OwnedLive` (`Safety.lean:208`) through
`Inv.ownedLive_of_closed`; `OwnedLive` is the weaker hypothesis that
`Inv0.utxos_safe` actually uses.

`confirmed_exact` (`lean/Formal/Wallet/Exact.lean`) is the second run
theorem, and it needs the least: block delivery covering the credits, any
mempool delivery, and every event except `missedDisconnect`, disconnects to
any depth included. Its invariant `XInv` ties each confirmed row to a chain
index inside its block's range, which is what makes a disconnect exact.

The second diagram covers the results outside `runD_inv`: the #1631
verdict, the balance lemmas and the reorg facts. None of them is a run
theorem.

```mermaid
flowchart TB
    pp{{"ParentsPooled"}}
    po{{"PoolOk"}}
    ol{{"OwnedLive"}}
    bd{{"BranchDelivery"}}
    vd["verdict_dead<br/>Inv0"]
    ii["invalidate_inv"]
    ri["rebroadcast_inv"]
    sr["stepD_rebroadcast_inv"]
    vc["verdict_complete<br/>WInv"]
    hoc["heal_on_confirm<br/>uses invalidate_then_confirm,<br/>blockTxStepD_inv"]
    nd["Inv0.spendable_nodup,<br/>specUtxos_nodup"]
    be["balance_eq_of_views<br/>needs equal spendable views"]
    uv["utxoValue_le<br/>uses Inv0.utxos_safe"]
    rg["disconnect_keeps_status,<br/>invalidParent_refuses,<br/>confirmedConflict_refuses"]
    cf{{"Inv0.conf"}}
    rmo["recordMined_ok<br/>block path never errors"]
    rus["recordUnmined_swallow"]

    pp --> vd --> ri
    ii --> ri --> sr
    po --> vc
    bd --> hoc
    nd --> be
    ol --> uv
    cf --> rmo
    xi["XInv0.step, XInv0.run<br/>any mempool delivery"]
    ce["confirmed_exact"]
    be2["blockErr_none"]
    cd2{{"CreditDelivery<br/>blocks only"}}
    cd2 --> xi
    xi --> ce
    xi --> be2
    rmo --> be2
    nsd["no_self_double_spend"]
    rbb["rbf_bounds<br/>uses descendantsF_unmined"]
    xi -. "same walk lemmas" .- rbb
    sv["stale_verdict_inv<br/>basic events only"]
    rd["run_dead"]
    vd --> sv
    rd --> sv
    rvm["runV_master<br/>harness runs master"]
    ddd["derive_dead<br/>Variant A, no verdicts"]
    rvm -. "experiment" .- ddd
    kx{{"KX, KInv0<br/>kvdb records"}}
    ii0["import_inv0, import_xinv0"]
    ice["import_confirmed_exact"]
    kx --> ii0 --> ice
    xi --> ice
```

`verdict_dead` (`lean/Formal/Wallet/Rebroadcast.lean:209`) is the
soundness half: a missing-inputs verdict on a row whose recorded parents
are confirmed means the transaction is dead, given `ParentsPooled`
(`:202`). `verdict_complete` (`:389`) is the converse, given `PoolOk`
(`:385`). `heal_on_confirm` (`:354`) shows a wrong verdict is undone when
the transaction confirms, provided no live unmined row spends it. The
balance lemmas live in `lean/Formal/Wallet/Balance.lean`:
`balance_eq_of_views` (`:135`) needs the two spendable views to have the
same members, and `utxoValue_le` (`:174`) needs `OwnedLive`. The reorg
facts in `Reorg.lean` have no invariant hypothesis; they state what a
disconnect does, and the Scenarios traces show that `Inv` does not survive
it. `stale_verdict_inv` (`lean/Formal/Wallet/Interleave.lean:104`) extends
`verdict_dead` to a verdict applied after later mempool, block and drop
events, through `run_dead` (`:85`); a disconnect breaks it
(`stale_verdict_after_disconnect_fails_live_payment`,
`lean/Formal/Wallet/Scenarios.lean:1061`). `derive_dead` (`lean/Formal/Wallet/Derive.lean:267`) is an experiment:
with the conflict pass replaced by the identity, no row ever has a
non-live status without a verdict, so `Inv0.dead` survives any disconnect;
`runV_master` (`:135`) shows the harness runs master unchanged. `import_inv0` and `import_xinv0` (`lean/Formal/Wallet/Import.lean:220`,
`:312`) carry the kvdb forms of `Inv0` and `XInv0` across a row-copy
import, and `import_confirmed_exact` (`:332`) then reuses `XInv0.run`.

## Migration: fingerprint layouts

The migration lane models one imported kvdb account's fingerprint as the
structure `KvFp` (`lean/Formal/Migration/Accounts.lean:52`): the native
waddrmgr field, an optional side-bucket value, and LF's omission marker.
Lean has no named states for it. The diagram labels the layouts each
writer leaves: Present (a four-byte side-bucket value), Omitted (LF's
marker), and Absent (no side-bucket entry, so only the native field
remains).

```mermaid
stateDiagram-v2
    state "Present<br/>fpBucket = some enc32 v" as Present
    state "Omitted<br/>fpBucket = none, omitted" as Omitted
    state "Absent, native v<br/>fpBucket = none" as AbsentV
    state "Absent, native 0<br/>fpBucket = none" as Absent0
    state "Empty marker<br/>fpBucket = some []" as Empty

    [*] --> Present: writeNew (some v),<br/>writeLF (some v)
    [*] --> AbsentV: writeOld v, v != 0
    [*] --> Absent0: writeOld 0 (lnd remote signer),<br/>writeNew none
    [*] --> Omitted: writeLF none
    [*] --> Empty: writeEmptyMarker none<br/>(rejected, ADR 0021)
```

The readers, not the writers, decide what each layout means, and upgrades
never rewrite the layout (`kvdbGate_same`,
`lean/Formal/Migration/MigrateDriver.lean:221`). Present reads as `v`
under every reader. AbsentV reads as `v` under `readNew` and `readLF`.
Absent0 is the S1 case: `readNew` returns `none` (`s1_counterexample`,
`Accounts.lean:191`) while `readLF` returns `some 0` (`upgrade_lf`,
`:194`), and `upgrade_new_iff` (`:181`) states that `readNew` is right
exactly when the fingerprint is non-zero. Omitted reads as `none` under
`readLF` and, after a downgrade, as `some 0` under `readNew`
(`downgrade_lf_to_new`, `:227`). Empty fails `readNew` with `badWidth`
(`downgrade_empty_marker_breaks`, `:240`), which is why ADR 0021 rejected
it. `readNew` is `resolveImportedMasterFingerprint` in
`wallet/internal/db/kvdb/accountstore_fingerprints.go:106`; `readLF` is on
branch `legacy-fingerprint`.

## Concurrency

Lean assumes one event at a time; TLA+ supplies the order. The table lists
each goroutine that reaches the store or the filter and how the models
treat it.

| Goroutine | Owns | In the models |
| --- | --- | --- |
| `syncer.run` (`wallet/wallet_syncer.go:890`), started by `runSyncLoop` | `inLiveMode`, `pendingTxNotifications`, every chain-driven store write | TLA+ `SyncerNext`, one process; Lean `Sys.stepD` per write |
| account rescan worker (`wallet/account_rescan.go:102`) | the rescan cursor; no store write | TLA+ `RsWorker` |
| block fetcher in `fetchBlockChunks` (`wallet_syncer.go:1704`) | block download; no store write | folded into `AdvScan` |
| `handleReq`, one per request (`wallet/controller.go:1039`) | `CreateTx`, `UpdateTx`, `DeleteUnminedTx`, leases, labels | not modeled; `handleRebroadcast` appears as part of `AdvSynced` |
| bitcoind `ntfnHandler`, `ConcurrentQueue.run` (`chain/queue.go:54`) | `watchedOutPoints` under `watchMtx`; the notification queue | TLA+ `Mine`, `Publish`, `ntfnQ` |
| neutrino `notificationHandler` (`chain/neutrino.go:1023`) | rescan notifications | P `ChainService` machine |

**What Lean treats as atomic.** Each event, and each block transaction
inside a block fold, is applied to the store the previous step produced,
and delivery reads the pre-step state. In Go this holds for chain-driven
writes because they come from one goroutine and each `ApplyTxBatch` is one
database transaction. Lean does not check it; `Run.lean` says the TLA+
lane discharges it, and README.md section 6 states the narrower claim that
TLA+ exercises it.

**What TLA+ treats as atomic.** Each syncer function between two blocking
points is one step, and `checkRollback` and a disconnect are atomic
against the backend (`tla/syncer/README.md`, "Abstractions"). The backend is not atomic
with the syncer: `Publish` interleaves with every syncer action, which is
how both T1 and the A1 overflow arise.

**Request goroutines are outside both models.** `handleReq` goroutines
write the same store as the syncer, serialised only by the per-wallet
writer semaphore in `WriteWithCache`. Each such write is still one
transaction, but no model includes a wallet-authored `CreateTx`, a
`DeleteUnminedTx` or a Pending row interleaved with chain events.
`broadcastUnminedTxns` itself waits on `handleRebroadcast` through
`sendReq`, so the #1631 verdict runs on a request goroutine while the
syncer blocks.

**Backend delivery is asymmetric.** A full block buffer stops the
subscription and, on master, the wallet. A full mempool buffer drops the
event silently. TLA+ models both; Lean has no notion of a dropped event
other than `Delivery` returning false.

## Known gaps

This document repeats none of README.md section 6; read it for the open
items. The gaps specific to this map are:

- **Undischarged hypotheses.** `Closed` and `OwnedLive` (needed by
  `runD_safe`, `Inv.spendable_safe`, `utxoValue_le`), `ParentsPooled`
  (`verdict_dead`, `rebroadcast_inv`), `PoolOk` (`verdict_complete`), and
  equal spendable views (`balance_eq_of_views`) are assumed. No step is
  proved to maintain any of them. `CoversBranches` is proved for three
  rules and has no theorem for `creditsOnly` or `ownedOnly`.
- **Events outside the run theorem.** `Event.basic` excludes `.disconnect`
  and `.rebroadcast`, so `runD_inv` covers no reorg and no verdict pass.
- **TLA+ names.** `StoreApplyBlock` and `StoreApplyBatch` are comments in
  `SyncerLifecycle.tla`, not operators, and no Lean definition carries any
  of the TLA+ store names. The correspondence is by comment.
- **Other branches.** `invalidateDeadUnminedTx` (#1631), `watchTxInputs`
  (#1632) and LF's `readAccountMasterFingerprint` are not in this tree.
  The diagrams mark them, and their model actions (`HealPass`,
  `Register`, `readLF`) describe code this document could not read.
- **Wallet vectors.** `scripts/EmitWalletVectors.lean` emits three of the
  five watch rules, and no Go test reads the output.
- **Status coverage.** Pending, Orphaned, labels and leases are outside the
  wallet lane. The kvdb transaction store appears only in
  `TxStoreLifecycle.tla` and the late-notice comparison.
- **Not re-derived.** TLC and P result counts quoted in the model READMEs
  were not rerun for this document.
