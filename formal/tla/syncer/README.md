# SyncerLifecycle: the syncer, its controller, and chain event delivery

A TLA+ model of btcwallet's new chain syncer (`wallet/wallet_syncer.go`), the
async account rescan worker (`wallet/account_rescan.go`), the controller's
retry loop (`wallet/controller.go`), and the chain event stream that feeds
them (`chain/chain_events.go`). It checks two classes of bug that tests
cover poorly: the syncer stopping or stalling the wallet (liveness), and
changes in the order events reach the store (safety). The constant `Version`
selects btcwallet master (`"master"`, be578bdda, the code lnd 0.22 embeds)
or the sync-burst fix (`"pr1629"`, `.worktrees/sync-burst`, PR #1629, ADR
0020), which differ only in how the controller treats a block buffer
overflow.

The neighbouring `../TxStoreLifecycle.tla` models what the tx store does with
each event; this model only orders the events and abstracts the store.

## Files

| File | Purpose |
|---|---|
| `SyncerLifecycle.tla` | The spec (plain TLA+), written to be read top to bottom: every action and property is preceded by prose that says what it models and cites the code as file:line. |
| `MC_master.cfg` | master: split channels, honest `GetBestBlock`. |
| `MC_pr1629.cfg` | PR #1629, otherwise the same. |
| `MC_master_lag.cfg`, `MC_pr1629_lag.cfg` | `GetBestBlock` may answer one block behind the tip, twice (the DST's `bestLag`). |
| `MC_master_single.cfg`, `MC_pr1629_single.cfg` | Ablation: one ordered queue for block and mempool events. |
| `MC_master_buf2.cfg`, `MC_pr1629_buf2.cfg` | 2-slot block buffer instead of 1. |
| `MC_pr1629_rescan.cfg` | One targeted account rescan, no mempool tx (A2). |
| `MC_pr1629_restart.cfg` | One wallet process restart, no mempool tx. |
| `MC_watch.cfg`, `MC_watch_1632.cfg`, `MC_watch_1631.cfg`, `MC_watch_1632_1631.cfg` | Watch-set race: PR #1629 with a 2-slot buffer and one reorg, without and with PR #1632 (`WatchInputs`) and PR #1631 (`HealPass`). |
| `run.sh` | One TLC run per (cfg, property), so every violation has its own shortest trace. |

Common bounds: chain height 3, 4 blocks ever mined, 2 tip disconnects,
reconnects of earlier blocks allowed, no process restarts, `Thresh = 1`,
mempool buffer 1.

## Store steps and the Lean model

The store is abstract: the wallet's committed block chain `wchain` (its
synced-to tip is the last element) and whether the mempool tx P is recorded.
Every store call is one atomic action whose effect on the tx graph is the
Lean tx-graph step function listed for it in the table below, so the two
models compose:
this one fixes the order and atomicity of store calls and the liveness of
the loop around them; the Lean model fixes what each call does.

| Action | Code | Lean step |
|---|---|---|
| `StoreApplyBatch` (`CommitBatch`) | `ApplyScanBatch` via `putSyncBatch` `wallet_syncer.go:1391` | apply batch |
| `StoreApplyBlock` (in `ProcC`) | `applyStoreTxBatch` with a new tip via `putBlockNotifications` `wallet_syncer.go:1158-1165` | apply block |
| `StoreRewind` (in `ProcD`, `RollbackTo`) | `DisconnectBlock` `wallet_syncer.go:3781`, store `DisconnectBlockWithOps` `db/txstore_common.go:1990-2134` | disconnect |
| `StoreApplyMempoolTx` | `putTxNotifications` via `processMempoolTx` `wallet_syncer.go:2616-2639` | conflict handling for an unconfirmed insert |

## Abstractions

- Blocks get fresh ids when mined and keep them; a reorg is one or more tip
  disconnects followed by mining or by reconnecting an earlier block, so
  re-reorgs back onto a stale branch are covered. Branch depth is bounded by
  the height bound.
- The backend emits native notifications into an ordered queue `ntfnQ` when
  its chain changes; `Publish` delivers the head to the current subscription
  later. A notification published while no subscription is open is lost, as
  in the code; one still queued when a subscription opens reaches it.
- `GetBestBlock` reads the backend chain atomically. In the `_lag` configs it
  may answer one block behind the tip; the budget of lagged answers is two,
  so the backend is eventually honest. Every other chain read
  (`GetBlockHashes`, `GetBlockHash`, block fetches) sees the current chain.
- Each syncer function between two blocking points is one atomic step: the
  `advanceChainSync` call (one `GetBestBlock`, the gap decision, the batch
  fetch and the continuity check), the pre-commit event check, the commit,
  each `select` case, each drain iteration. A batch covers the whole gap
  (the code caps batches; the model's gaps are at most 3).
- `checkRollback` and the disconnect path are atomic against the backend.
  The code proves ancestry against one captured tip and fails with an error
  if the tip moved (`verifyDisconnectAncestry` `wallet_syncer.go:3597-3640`);
  that error takes the ordinary retry path, which the model already has.
- Buffers are scaled: 100 block slots become 1 or 2, 1000 mempool slots
  become 1, the 6-block subscription threshold becomes 1. The overflow
  condition ("more unconsumed block events than slots") is independent of
  the number.
- One wallet, one subscription at a time. Source shutdown, chain client
  restarts, RPC failures, `IsCurrent` waits, notification flushing to tx
  subscribers, and the rebroadcast contents are not modeled. RPC failures
  and watch-refresh failures all take the ordinary retry path. Watch
  registration is modeled only for P's foreign input F (see Watch-set
  delivery below).
- The account rescan worker scans one batch ending at the backend block at
  the end height; the start height is 1. The rescan admission check
  (`validateSynced`) is on the environment action.
- The mempool tx P and its conflict: P's notification is emitted once while
  no block on the backend chain confirms its conflict; any later block may
  confirm the conflict.

## Code map

Paths are relative to the btcwallet root, line numbers on master be578bdda.
PR #1629 changes only `controller.go:290` (the overflow exclusion) and the
deferred `dropAccountRescan` at `wallet_syncer.go:896`.

| Model action | Code |
|---|---|
| `Mine`, `Reconnect`, `DisconnectTip` | backend; notification order per subscriber `chain/chain_events.go:784-823` |
| `MempoolArrive` | backend mempool accept, `publishMempoolTx` `chain/chain_events.go:826-842` |
| `Publish` | `chainEventStream.publish` `chain/chain_events.go:845-859`; block send retires the subscriber with `ErrEventSubscriptionBufferFull` when full (`:755-768`, `l.close` `:327-335` keeps buffered items readable); mempool send drops when full (`:770-782`) |
| `InitSync` | `run` `wallet_syncer.go:890-905` -> `initChainSync` `:562-582` -> `checkRollback` `:617-729` (rewind to the highest match at or below min(synced, best)) |
| `AdvTipMismatch` | `ensureSyncedAtTip` `:2248-2253` (`ErrStateChanged`), or a retired subscription `:2264-2270` |
| `AdvOpenSub` | `ensureSyncedAtTip` `:2253-2263` -> `openSubscription` `:377-416`, returns false so the next step re-checks the tip |
| `AdvSynced` | `ensureSyncedAtTip` `:2272-2287`, then `broadcastUnminedTxns` `:969` and `inLiveMode = true` `:974` |
| `AdvScan` | `advanceChainSync` `:2189-2241`: gap above the threshold retires the subscription and sets Syncing `:2219-2222`; `scanBatch` `:2313-2381` with `verifyScanBatchContinuity` `:2355` falling back to `checkRollback` |
| `PreCommitClosed`, `PreCommitClear`, `PreCommitEvent` | `putSyncBatch` `:1355` -> `checkForRollbackBeforeCommit` `:2701-2745` (one non-blocking read: a disconnect is applied and aborts with `ErrStateChanged`, a connect is held and applied by `processBlockEventBeforeSync` `:2553-2586`, which never advances the tip) |
| `CommitBatch` | `putSyncBatch` `:1378-1406` (Syncing while a relevant batch refreshes watches) |
| `WaitClosed` | `waitForEvent` `:2747-2764` (fails closed before reading buffered events) -> `handleSubClosed` `:2653-2671` |
| `WaitBlock` | `waitForNextEvent` `:2784-2789` -> `processBlockEvent` `:2588-2611` -> `putBlockNotifications` `:1125-1176` (a height more than one ahead is dropped and live mode exits `:1142-1146`; a wrong parent exits live mode `:1158-1162`) or `disconnectBlock` `:3695-3721` -> `reconcileDisconnect` `:3724-3764` -> `findDisconnectFork` `:3454-3519` -> `applyDisconnect` `:3767-3795` |
| `WaitMem` | `waitForNextEvent` `:2791-2796` -> `processMempoolTx` `:2616-2639` |
| `WaitScanReq` | `:2808-2809` -> `handleScanReq` `:2674-2696` -> `handleAccountRescan` `account_rescan.go:279-305` |
| `RsWorker` | `startAccountRescan` `account_rescan.go:87-116`, `runAccountRescanLoop` `:154-190` |
| `WaitRsRes`, `DrainOne`, `DrainDoneR` | `handleAccountRescanResult` `account_rescan.go:311-347` -> `drainBlockEvents` `:601-636` -> `verifyAccountRescanBlockCanonical` `:353-400` -> `commitAccountRescanBatch` `:513-555` or `cancelAccountRescan` `:136-150` |
| `WaitRsFin`, `DrainDoneC` | `completeAccountRescan` `account_rescan.go:443-509`, `nextTailStart` `:423-441`, `recordAccountRescanReorg` `:403-418` |
| `Fail` | `run` error exit `wallet_syncer.go:908-926` with deferred `closeSubscription` `:893` and `stopAccountRescan` `:896`; `runSyncLoop` `controller.go:261-309`: `ErrEventSubscriptionClosed` -> `fatalStopChan` `:290-302` (master: always; PR #1629: unless the cause is `ErrEventSubscriptionBufferFull`), anything else -> `waitForBackoff` `:307-312` |
| `Backoff` | `waitForBackoff` `controller.go:330-354`, then a new `run` |
| `RescanRequest` | `submitRescanRequest` `controller.go:808-813` (`validateSynced`, `state.go:280-297`) |
| `Register` | PR #1632 (`unmined-input-watch`): `watchTxInputs` `wallet_syncer.go:516` (called at `:1499`) -> `WatchOutputs` -> `NotifySpent` `chain/bitcoind_client.go:403`, filter update `updateWatchedFilters` `:1516` |
| Heal in `AdvSynced` | PR #1631 (`unmined-missing-inputs`): `broadcastUnminedTxns` `wallet_syncer.go:969` -> `handleRebroadcast` `tx_publisher.go:120-175`, `isMissingInputsErr` `:162`, `invalidateDeadUnminedTx` `:524` |
| Filter in `Mine`, `Reconnect` | `filterBlock` `chain/bitcoind_client.go:1282` reads the watched set when the block connects |
| A2 gate | `validateSynced` in `CreateTransaction` `tx_creator.go:731`, `FundPsbt` `psbt_manager.go:1013`, `Rescan` `controller.go:812` |

## Properties

Stated generically: none names the overflow, the lag, or a specific trace.

| Name | Kind | Statement |
|---|---|---|
| `WalletChainLinked` | safety | The store is a parent-linked chain from genesis, so every commit extended the committed tip and the store is a branch the backend once had. |
| `IdleSyncedAtTip` | safety | When the syncer is idle (live, subscribed, every notification delivered and drained, no rescan work), it is Synced at the backend tip. |
| `IdleTipOnChain` | safety | When idle, the synced-to block is on the backend's current chain. |
| `SyncedNotBehindReceived` | safety | When idle and Synced, every block the syncer received a connect event for that is still on the chain is in the store. |
| `NoSpuriousRewind` | safety | No rewind removes a block that is on the backend's current chain. |
| `NoStaleMempoolApply` | ordering | P is never recorded unmined after the store committed a block confirming its conflict. |
| `NoStaleMempoolApplyLive` | ordering | Same, with the conflict block committed from a live event (the T1 shape). |
| `SyncedNotCatchingUp` | A2 | Synced is never reported while a catch-up batch is being committed. |
| `AtTipAvailable` | A2 | Live at the backend tip implies Synced (CreateTransaction admitted). |
| `NoRescanDropped`, `NoRescanDroppedOnRetry` | A2 | An accepted account rescan is never cancelled by a run exit (by any exit / by a non-overflow exit). |
| `NoPhantom` | watch set | The store never commits a block confirming C while it still holds P as a live claim, i.e. delivery covered the outpoint P put in the watch set. |
| `NoPhantomUnregistered`, `NoPhantomUnseen` | watch set | `NoPhantom` restricted to a C block mined after P was committed but before its registration landed / before P was committed. |
| `HealOnLiveEntry` | watch set | Right after live-mode entry there is no phantom (action property). |
| `NotPermanentlyStopped` | liveness | `[]<>(pc # "Stopped")`. |
| `EventuallySyncedAtTip` | liveness | `<>[](Synced /\ store tip = backend tip /\ not stopped)`; also covers convergence after every reorg, since the environment is bounded and eventually quiet. |
| `AlwaysEventuallyAvailable` | liveness | `[]<>(st = "Synced")`. |
| `EventuallyHealed` | liveness | `[]<>~Phantom`. |

Fairness: weak fairness on the syncer (as one process), on `Publish`, and on
the rescan worker. Environment actions (mining, reorgs, restarts, rescan
requests, mempool arrival) have no fairness and are bounded, so every
behavior ends with a quiet backend; the lag budget is bounded too, so
`GetBestBlock` is eventually honest.

## Watch-set delivery (PR #1632, PR #1631)

The Lean tx-graph model takes delivery as a parameter `D ⊇ relevant(watchSet)`.
This extension checks whether the real delivery satisfies that.

P is an incoming payment that spends a foreign outpoint F; C, a competitor
that pays only the sender, spends F too. Only a watch on F makes C relevant.

- `watched`: F is in the chain client's filter for the current
  subscription. `AdvOpenSub` sets it from the store's watch set
  (`refreshLiveWatches`); retiring the subscription clears it.
- `regPending`/`Register`: with `WatchInputs` (PR #1632), recording P
  through `applyStoreTxBatch` calls `watchTxInputs`
  (`unmined-input-watch` `wallet/wallet_syncer.go:516`, called at `:1499`),
  whose `WatchOutputs` -> `NotifySpent` (`chain/bitcoind_client.go:403`,
  filter update `:1516`) lands in a separate step. The syncer takes no
  other step in between (it is still inside `applyStoreTxBatch`), but the
  backend keeps mining.
- The backend filter reads `watched` at block time: `Mine`/`Reconnect` stamp
  the C block's notification with `r = watched` (the client filters in
  `filterBlock` `chain/bitcoind_client.go:1282`). A live commit learns C only
  when `r` is set (`LearnC`).
- Catch-up scans match against the store's own watch set at scan time
  (`StoreWatchesF`), so a batch commit learns C whenever P is a live claim
  and PR #1632 is in.
- `HealPass` (PR #1631): at live-mode entry (`AdvSynced`, the
  `broadcastUnminedTxns` call at `wallet_syncer.go:969`) the rebroadcast
  fails P when `checkMempool` reports F spent, i.e. C is on the backend chain
  (`unmined-missing-inputs` `wallet/tx_publisher.go:120-175`,
  `invalidateDeadUnminedTx` `:524`).

`Phantom` = the store committed a block that confirms C while it still holds
P as a live claim.

| Property | watch | watch_1632 | watch_1631 | watch_1632_1631 |
|---|---|---|---|---|
| `WalletChainLinked` | holds | holds | holds | holds |
| `NoPhantom` | **V** (10) | **V** (10) | **V** (10) | **V** (10) |
| `NoPhantomUnregistered` | holds | **V** (11) | holds | **V** (11) |
| `NoPhantomUnseen` | **V** (10) | **V** (10) | **V** (10) | **V** (10) |
| `HealOnLiveEntry` | **V** (15) | **V** (16) | holds | holds |
| `EventuallyHealed` | **V** (18) | **V** (15) | **V** (17) | **V** (15) |
| `EventuallySyncedAtTip` | holds | holds | holds | holds |

| Config | Distinct states |
|---|---|
| watch | 281745 |
| watch_1632 | 320990 |
| watch_1631 | 284700 |
| watch_1632_1631 | 322616 |

Readings:

1. **No: live delivery does not satisfy `D ⊇ relevant(watchSet)`.** The live
   filter applies the watch set as of block time at the chain client, which
   trails the store's watch set by a window that opens when P enters the
   backend mempool and closes when `NotifySpent` returns. A C block mined in
   that window is delivered without C, and nothing redelivers it (a block is
   filtered once; only a reorg or a rescan revisits it). With PR #1632 TLC
   finds both halves of the window:
   - *unseen* (`NoPhantomUnseen`, 10 states): P's mempool notification is
     still in `MempoolTxns` (or not yet published) when C is mined; the
     syncer applies the C block first (split channels), then P. This is the
     T1 ordering shape with the conflict filtered out, so the store's
     conflict check (ADR 0018, kvdb #1626) has nothing to reject P with.
   - *unregistered* (`NoPhantomUnregistered`, 11 states): P is committed,
     C is mined before `NotifySpent` lands, the block arrives with `r` false.
   Without PR #1632 (`MC_watch`, `MC_watch_1631`) F is never watched, so
   every live C is missed (issue 1620); `NoPhantomUnregistered` holds there
   only because no registration exists.
2. Catch-up scans satisfy it against the watch set at scan time: a batch
   reads the store's watch set, so with PR #1632 a C block scanned while P
   is a live claim is always learned. A C block scanned before P was
   recorded is still missed, since F was not in the watch set yet and no
   later step revisits that block; that is the unseen window again.
3. **PR #1631 heals at the next live-mode entry, always**:
   `HealOnLiveEntry` holds with `HealPass` and fails without it.
4. **`EventuallyHealed` fails in every configuration**, including PR #1632
   plus PR #1631: after the phantom forms, the wallet stays in live mode
   and nothing re-enters it. Ordinary connects keep live mode
   (`putBlockNotifications` `wallet_syncer.go:1158-1165`), so the heal pass
   runs only after a disconnect, a forward gap, a sync error and retry, a
   subscription overflow (PR #1629), a deferred rescan, or a process
   restart. The fairness assumption that makes healing hold is "live-mode
   re-entry happens infinitely often", which the code does not provide; on
   a quiet chain with no reorgs the phantom persists until the next restart.
   A heal that also ran when a live connect commits, or on a timer, would
   make the property hold under the model's existing fairness.

So for the Lean side: take `D ⊇ relevant(watchSet at block time)` for live
delivery and `D ⊇ relevant(watchSet)` for catch-up, and treat the phantom
as healed only by an explicit heal step whose occurrence is an assumption,
not a consequence of fairness.

## Findings

Configurations without `_lag` model btcd and bitcoind faithfully: their
`GetBestBlock` reads the node's tip over RPC, and a block event is emitted
after the tip moved, so `GetBestBlock` is never behind the event stream. The
`_lag` configs assume a backend whose `GetBestBlock` can trail its own event
stream (the DST's `bestLag`); no backend was shown to do this.

### A1 found generically on master, gone with PR #1629

`NotPermanentlyStopped`, `EventuallySyncedAtTip` and
`AlwaysEventuallyAvailable` all fail on `MC_master` (13 states) and hold on
`MC_pr1629` over the full space. The shortest master trace:

```
 2 InitSync                               wallet at genesis
 3 Mine / 4 DisconnectTip                 notifications C(1), D(1) queued in the client
 6 AdvOpenSub      sub=open               ensureSyncedAtTip opens a subscription
 7 Publish         blkQ=<<C(1)>>          the stale notifications reach it
 8 Publish         sub=closed, full       BufCap exceeded: ErrEventSubscriptionBufferFull
 9 AdvTipMismatch  pc=Stopped             handleSubClosed -> controller.go:290 fatal stop
10.. Mine, Publish                        backend alive, wallet never returns
```

The overflow does not need live mode: here it lands in the window between
`openSubscription` and the next tip check (`wallet_syncer.go:2253-2263`),
fed by notifications the chain client generated before the subscription
existed. With a 2-slot buffer (`MC_master_buf2`) the stop trace is the same
length (13 states). On PR #1629 the same overflow takes the backoff path; the restarted
run's `checkRollback` and catch-up reach the tip.

### Ordering (T1)

`NoStaleMempoolApplyLive` fails on master and PR #1629 in 10 states: P's
notification waits in `MempoolTxns`, C's block arrives on `BlockEvents`, the
`select` (`wallet_syncer.go:2784-2796`) takes the block first, then applies
P. With one ordered queue (`_single`) the property still fails, but only in
two shapes that do not consume events out of publication order:

- through the catch-up path (11 states): the batch scan reads C's block
  from the chain before P's notification, published earlier, is delivered;
  the store reads the chain directly, ahead of the queue.
- through a reorg the wallet skips (15 states): C(1), D(1), M, C(1) in
  queue order; the D is a no-op because block 1 is canonical again when it
  is processed, so the store keeps block 1 and then applies M.

So a single ordered queue removes the out-of-order delivery but not the
T1 shape. What makes T1 harmless is the store rejecting a P whose conflict
it already holds (SQL `ErrTxInputConflict`, kvdb #1626), not the queue.

### A2: when transactions cannot be created

`CreateTransaction` and `FundPsbt` require exactly Synced. The model
reaches a non-Synced state in these situations (reachable-state breakdown
from a full dump of `MC_pr1629_rescan` with one reorg):

| Situation | Code | Wallet at tip? |
|---|---|---|
| Backend sync and first catch-up after every (re)start, BackendSyncing | `initChainSync` `:566` | either |
| Retry backoff and the rollback check after any run error (Syncing) | `run` `:923`, `controller.go:307` | either |
| Large-gap catch-up (Syncing) | `:2219-2222` | behind |
| A disconnect that leaves the tip off the source tip | `disconnectBlock` `:3705-3716`, `reconcileDisconnect` `:3749` | either |
| A catch-up batch with relevant txs while subscribed | `putSyncBatch` `:1383` | behind |
| A whole targeted account rescan (Rescanning), plus each rescan batch commit (Syncing) | `handleAccountRescan` `account_rescan.go:301`, `commitAccountRescanBatch` `:522` | **at tip** |
| Stopped (master only, after A1) | `controller.go:290` | either |

`AtTipAvailable` fails only with a rescan (`MC_pr1629_rescan`, 9 states: a
rescan starts at the tip and the wallet refuses transactions until it
finishes). Without rescans it holds on every honest config, and
`AlwaysEventuallyAvailable` holds on PR #1629: every non-Synced period ends.

The converse gap: `SyncedNotCatchingUp` fails (11 states on every config).
A catch-up of up to `syncStateSwitchThreshold` (6) blocks after a live-mode
exit keeps whatever state the wallet had, so a Synced wallet stays Synced and
admits `CreateTransaction` while it fetches and commits missing blocks
(`advanceChainSync` sets Syncing only above the threshold, `:2219`). The
trace: a stale disconnect exits live mode without changing state
(`disconnectBlock` `:3701`, state Synced because the tip equals the source),
a block is mined, the syncer batch-scans it while still Synced. Coin
selection in that window can miss up to six blocks of history.

Rescans are also dropped by run exits (`NoRescanDroppedOnRetry`, 15 states
on `MC_pr1629_rescan`; the trace uses only code master shares): a reorg that leaves the backend shorter than the
wallet's tip makes `ensureSyncedAtTip` return `ErrStateChanged`
(`:2248-2253`), the run exits through backoff, and `stopAccountRescan`
cancels the accepted rescan with no caller to tell. ADR 0020 already notes
this for the overflow retry (and PR #1629 logs it); the model shows it for
an ordinary reorg on master as well.

### New, conditional on a lagging `GetBestBlock`

All three need `GetBestBlock` to answer below a block the syncer already
saw. They do not occur in the honest configs, where `IdleSyncedAtTip`,
`SyncedNotBehindReceived`, `NoSpuriousRewind` and `EventuallySyncedAtTip`
hold over the full space.

- **L1, stuck one block behind (known from the DST).** `IdleSyncedAtTip`
  fails in 6 states: a block's notification is published before the
  subscription opens; two lagged answers make `ensureSyncedAtTip` open the
  subscription and then report Synced at the old tip. Nothing re-reads the
  tip in live mode, so `EventuallySyncedAtTip` fails too (on PR #1629 as
  well, 11 states): the wallet waits for the next block. It is never
  stopped, though: `NotPermanentlyStopped` holds on `MC_pr1629_lag`.
- **L2, Synced behind a block it already received.**
  `SyncedNotBehindReceived` fails in 11 states:

  ```
   5 AdvOpenSub     lagged answer: subscription opens at height 0
   6 AdvScan        honest answer: batch <<1>>
   7 Mine 2 / 8 Publish   C(2) buffered
   9 PreCommitEvent  checkForRollbackBeforeCommit takes C(2) and holds it
  10 CommitBatch     store at 1; held C(2) is above the tip and dropped
  11 AdvSynced       lagged answer says 1: Synced at 1, live, C(2) consumed
  ```

  `checkForRollbackBeforeCommit` (`:2701-2745`) consumes one connect and
  `processBlockEventBeforeSync` drops it for being above the tip
  (`:2575-2577`), relying on the next `GetBestBlock`. That drop is
  intended and unit-tested
  (`TestProcessBlockEventBeforeSyncSkipsAboveTipAndDetachedBranch`,
  `wallet_syncer_test.go:10616`); the model shows its dependence on an
  honest `GetBestBlock`.
- **L3, checkRollback rewinds canonical blocks.** `NoSpuriousRewind` fails
  in 9 states: a lagged answer below the committed tip makes
  `ensureSyncedAtTip` fail with `ErrStateChanged`; on retry,
  `checkRollbackBatch` (`:655-729`) sees a backend shorter than the tip and
  rewinds to the backend's height, deleting canonical blocks that catch-up
  then rescans. The code cannot tell a lagging tip from a shorter chain;
  `TestCheckRollbackShorterTip` (`wallet_syncer_test.go:1015`) feeds the
  same RPC answers and asserts this rewind. Harmless for correctness, but it
  turns any lag into rescanning.

No other new violation was found. In particular, with an honest backend the
store is always a linked branch, never idles off the backend chain, never
rewinds a canonical block, and (PR #1629) always converges after any reorg.

## What I would model next

- Multiple wallets on one chain client (ADR 0017 isolation: one slow
  subscriber must not stall siblings) and the stream-level vs client-level
  watch index split (the client's watched set is cumulative across
  subscriptions; the stream's is per subscription).
- The `pendingTxNotifications` flush and tx subscribers (ADR 0016).
- A heal step on live connects or a timer, to check the proposed fix for
  `EventuallyHealed`.
- Neutrino's `GetBestBlock` against its rescan notifications, to settle
  whether any real backend has the lag the L1 to L3 findings need.
- A P model was not built: the properties are buffer-size parametric and
  TLC covers them exhaustively at small bounds, and "how often" questions
  need a timing model rather than random schedules.

## How to run

```
WORKERS=6 ./run.sh <out-dir> MC_master.cfg MC_pr1629.cfg ...
```

`run.sh` makes one TLC run per (cfg, property), each with its own
`-metadir`, and prints one line per run. The results above come from TLC
2.19 on OpenJDK 17: `MC_master`, `MC_pr1629`, `_single` and `_lag` locally,
the rest on a 32-core Linux host (`WORKERS=8 XMX=3g`).
The traces above list only the variables each step changes.

## Results

TLC 2.19, one run per cell. **V** (n) is a violation with an n-state shortest trace; `-` means the property is not checked in that config.

| Property | master | pr1629 | master_buf2 | pr1629_buf2 | master_single | pr1629_single | master_lag | pr1629_lag | pr1629_rescan | pr1629_restart |
|---|---|---|---|---|---|---|---|---|---|---|
| `WalletChainLinked` | holds | holds | holds | holds | holds | holds | holds | holds | holds | holds |
| `IdleSyncedAtTip` | holds | holds | holds | holds | holds | holds | **V** (6) | **V** (6) | holds | holds |
| `IdleTipOnChain` | holds | holds | holds | holds | holds | holds | holds | holds | holds | holds |
| `SyncedNotBehindReceived` | holds | holds | holds | holds | holds | holds | **V** (11) | **V** (11) | holds | holds |
| `NoSpuriousRewind` | holds | holds | holds | holds | holds | holds | **V** (9) | **V** (9) | holds | holds |
| `NoStaleMempoolApply` | **V** (10) | **V** (10) | **V** (10) | **V** (10) | **V** (11) | **V** (11) | **V** (10) | **V** (10) | holds | - |
| `NoStaleMempoolApplyLive` | **V** (10) | **V** (10) | **V** (10) | **V** (10) | **V** (15) | **V** (15) | **V** (10) | **V** (10) | holds | - |
| `SyncedNotCatchingUp` | **V** (11) | **V** (11) | **V** (11) | **V** (11) | **V** (11) | **V** (11) | **V** (11) | **V** (11) | **V** (11) | **V** (11) |
| `AtTipAvailable` | holds | holds | holds | holds | holds | holds | holds | holds | **V** (9) | holds |
| `NotPermanentlyStopped` | **V** (13) | holds | **V** (13) | holds | **V** (11) | holds | **V** (11) | holds | holds | holds |
| `EventuallySyncedAtTip` | **V** (13) | holds | **V** (14) | holds | **V** (13) | holds | **V** (9) | **V** (11) | holds | holds |
| `AlwaysEventuallyAvailable` | **V** (13) | holds | **V** (13) | holds | **V** (11) | holds | **V** (11) | holds | holds | holds |
| `NoRescanDropped` | - | - | - | - | - | - | - | - | **V** (14) | - |
| `NoRescanDroppedOnRetry` | - | - | - | - | - | - | - | - | **V** (15) | - |

| Config | Distinct states |
|---|---|
| master | 4172113 |
| pr1629 | 4466321 |
| master_buf2 | 4294862 |
| pr1629_buf2 | 4393562 |
| master_single | 4230730 |
| pr1629_single | 4439501 |
| master_lag | 23511348 |
| pr1629_lag | 25114193 |
| pr1629_rescan | 2027731 |
| pr1629_restart | 226372 |
