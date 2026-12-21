# TLA+ models: the tx store and the syncer

This directory holds two TLA+ models. Start with `../README.md`, which
explains how they fit with the Lean and P models: Lean proves what one store
step does to the transaction graph, and these models check the order in
which the Go code can make those steps happen.

- `TxStoreLifecycle.tla` (this section): the kvdb transaction store under
  reorgs, restarts and the unmined-tx rebroadcast. It backs #1620 (F1
  below) and T1 (#1625, finding 4 below).
- `syncer/SyncerLifecycle.tla` (last section): the syncer, its controller
  and chain event delivery. It backs A1 (#1627, #1629), T1 ordering, and
  the watch-set questions of #1631 and #1632.

## TxStoreLifecycle: the wallet tx store under reorgs, restarts and rebroadcast

A TLA+ model of the btcwallet transaction store (wtxmgr behind the kvdb
Store, which is what lnd uses by default) against a chain with reorgs, a
backend mempool, wallet restarts, and the unmined-tx rebroadcast. The constant
`Version` selects v0.18.1 (`"old"`) or v0.19.0 (`"new"`, master be578bdda)
wherever the two differ. The model decides the two auditor findings on dead
unmined transactions (`.notes/audit/03-sync-reorg-txstore.md` F1 and
`.notes/audit/05-publish-rbf-history.md` F2) and checks the rest of the same
state machine.

Paths: NEW is the btcwallet main checkout at be578bdda; OLD is
`.worktrees/old-v0181` (tag v0.18.1). The SQL stores are out of scope.

### Files

| File | Purpose |
|---|---|
| `TxStoreLifecycle.tla` | The spec (plain TLA+). |
| `MC_old.cfg` | v0.18.1, ordered notification queue (btcd). |
| `MC_new.cfg` | v0.19.0, mempool-tx events may be applied after a later block event. |
| `MC_new_ordered.cfg` | Ablation: v0.19.0 with in-order events, isolates F1 from the reorder. |
| `MC_old_reorder.cfg` | Ablation: v0.18.1 if its queue could reorder (bitcoind ZMQ; unverified). |
| `MC_old_norestart.cfg`, `MC_new_ordered_norestart.cfg` | Ablation: no restarts, ordered events; isolates the block-processing conflict path for the equivalence check. |
| `run.sh` | Runs TLC once per (cfg, invariant) so each violation has its own shortest trace. |

All six configs use `Txs = {T, Ts, Tw, D, P, Ps, P2}`, `MaxHeight = 3`,
`MaxReorgs = 2`, `MaxRestarts = 2`.

### The tx graph

Outpoints `X`, `Y`, `F` exist at genesis. The wallet owns `X`, `C`, `Q`, `Q2`.

| Tx | Inputs | Outputs | Author | Wallet-relevant |
|---|---|---|---|---|
| T  | X, Y | C | wallet (Y from a cooperating party, as in an lnd sweep with a wallet fee input) | yes |
| Ts | Y | Zs | third party | no |
| Tw | X | Zw | wallet | yes |
| D  | C | Zd | wallet (child of T) | yes |
| P  | F | Q | third party (incoming payment) | yes |
| Ps | F | Zp | third party (sender double-spend away from us) | no |
| P2 | F | Q2 | third party (sender replacement that still pays us) | yes |

A tx is *dead* on the active chain if a different tx on that chain spends one
of its inputs, or a parent is dead (`Dead` in the spec). `DeadRel` is the same
with the confirmed conflict restricted to wallet-relevant txs.

### Abstractions

- One tx per block; every mined block gets a fresh id. A reorg is a tip
  disconnect followed by ordinary mining; branch length is not modeled.
- Backend mempool: rejects a conflict with any mempool tx (no RBF), a spend of
  an input spent on chain, and a missing input. A disconnected block's tx
  returns to the mempool (btcd and bitcoind both do this); the re-add may or
  may not raise a mempool-tx event (bitcoind ZMQ `rawtx` fires on re-add; not
  checked for btcd), so the model takes both.
- Miners mine any valid tx that was ever published, so a tx our node rejected
  can still confirm. Third parties may publish their txs at any time.
- Relevance is static: a tx is relevant iff it spends or pays a wallet-owned
  outpoint. Both versions match outputs by script and inputs by watched
  outpoint (`wtxmgr/tx.go:1236` `OutputsToWatch` includes credits spent by
  unmined txs), which agrees with this rule for every tx above.
- Backend replies collapse to accept / already-in-mempool / already-confirmed /
  reject. In OLD every non-accept, non-in-mempool reply leads to removal; in
  NEW none does on the rebroadcast path, so finer error classes do not change
  either version's behavior here.
- Wallet-authored txs: both versions preflight (OLD through lnd's
  `TestMempoolAccept` before `wallet.PublishTransaction`, per auditor 05;
  NEW `checkMempool`) and record only on acceptance, so a rejected authoring
  attempt is a stutter. The non-mapped send-failure retention (auditor 05 F1)
  is not modeled.
- Coinbases, locks/leases, labels, notifications to subscribers, and the SQL
  stores are not modeled.
- Crash loses pending mempool events and any in-flight rebroadcast round.
  Mempool replay at subscription open is not modeled (lost events only hide
  txs, they cannot create a dead record).

### Action to code map

| Action | OLD (v0.18.1) | NEW (v0.19.0) | Same? |
|---|---|---|---|
| `InsertMined` (block tx applied) | `chainntfns.go:112-140` -> `addRelevantTx` `:620-630` -> `InsertTxCheckIfExists` -> `insertMinedTx` | `processBlockEvent` `wallet_syncer.go:2588` -> `putBlockNotifications` `:1125` -> kvdb `ApplyTxBatch` `kvdb/txstore.go:327` -> `InsertConfirmedTx` `:669` -> `insertMinedTx` `wtxmgr/tx.go:502-623` | yes; `removeDoubleSpends` `wtxmgr/unconfirmed.go:68-111` and `removeConflict` `:117-168` unchanged |
| `InsertUnmined` (mempool-tx event) | `chainntfns.go:122-126` -> `addRelevantTx` -> `insertMemPoolTx` `wtxmgr/unconfirmed.go:16-61` (no conflict check) | `processMempoolTx` `wallet_syncer.go:2616-2639` -> kvdb `applyUnconfirmedLegacyTx` `kvdb/txstore.go:758-790` -> `InsertUnconfirmedTx` `wtxmgr/tx.go:465` -> `insertMemPoolTx` | yes for the store; `isStaleMempoolTxErr` `wallet_syncer.go:2643` expects `ErrTxInputConflict`, which only the SQL path returns (`db/txstore_common.go:1297-1316`) |
| `BlockEventAllowed` (event order) | one channel, `chainntfns.go:74-75` | `select` over `BlockEvents` and `MempoolTxns`, `wallet_syncer.go:2783-2796`; `chain/chain_events.go:79-103` documents the two channels as independently delivered | no |
| `WalletDisconnect` / `RollbackTip` | `disconnectBlock` `chainntfns.go:282` -> `rollbackBlockHistory` `:335-350` -> `Rollback`; startup `wallet.go:487-547` | `disconnectBlock` `wallet_syncer.go:3695` -> kvdb `DisconnectBlock` `kvdb/txstore.go:2511` -> `RollbackBlockHistory` `wtxmgr/tx.go:1767` -> `Rollback` `:767-870` | same store effect; NEW also leaves live mode (`wallet_syncer.go:3701`) and so rebroadcasts again |
| `WalletAuthor` | `reliablyPublishTransaction` `wallet.go:3991-4070` (after lnd preflight) | `broadcastTx` `tx_publisher.go:343-384` | equivalent on acceptance |
| `ResendBegin` | `rescanProgressHandler` `rescan.go:217-225` -> `go resendUnminedTxs` `wallet.go:3333-3346` (`UnminedTxs`, dependency order `wtxmgr/unconfirmed.go:168-171`) | `runSyncStep` `wallet_syncer.go:955-972` -> `broadcastUnminedTxns` `:1002-1009` | OLD runs concurrently with block handling; NEW blocks the syncer (`SyncerFree`) |
| `ResendOne` | `publishTransaction` `wallet.go:4072-4152`: in-mempool keep `:4085-4087`; already known/confirmed -> `RemoveUnminedTx` `:4089-4107`; any other error -> `RemoveUnminedTx` `:4109-4130` | `handleRebroadcast` `tx_publisher.go:118-191`: re-read, skip unless still unmined `:123-147`; `checkMempool` `:450-499`; `publishTx` `:962-1006`; error only logged `wallet_syncer.go:1011-1016` | no (the F1 difference) |
| `RemoveConflict` | `RemoveUnminedTx` `wtxmgr/tx.go:490` -> `removeConflict` | same function (reached only from explicit delete paths) | yes |

### Properties

| Name | Statement |
|---|---|
| `TypeOK` | Types. |
| `MinedMatchesChain` | At quiescence, store-mined = relevant txs on the active chain. |
| `SpendableNotDeadStrict` (a) | At every quiescent point, no spendable wallet output was created by a dead tx. |
| `SpendableNotDead` (a) | Same, but only after a full rebroadcast round at the current tip (the restart form). |
| `NoLockByDead` (b) | After a full rebroadcast round at the current tip, no wallet output is claimed by a dead unmined tx. |
| `RelevantConflictRemoved` (c) | At quiescence (no restart needed), no unmined tx is dead by a wallet-relevant confirmed conflict. |
| `NoPhantomSpendable` (e) | At quiescence, no output listed as spendable is spent by a tx in the mempool or on chain. |
| `NoRemoveLive` (f) | The rebroadcast never removes a tx that is not dead (could still confirm, or already confirmed). |

*Quiescent*: online, wallet view equals the active chain, no pending mempool
events, no rebroadcast round pending or in progress. Liveness is stated as
these invariants at quiescent points rather than as temporal properties.

### How to run

TLC here is TLA+ Tools 2.19 (2024-08-08) on OpenJDK 17:

```
JAVA=/opt/homebrew/opt/openjdk@17/bin/java TLA_JAR=~/tools/tla2tools.jar WORKERS=4 \
  TOGETHER="<invariants expected to hold>" ./run.sh <out-dir> MC_old.cfg ...
```

`run.sh` gives each invariant not named in `TOGETHER` its own TLC run (so a
violation comes with its own shortest, breadth-first counterexample), and runs
the `TOGETHER` invariants in one run over the full state space. Each run gets
its own `-metadir`. The commands actually run for the results below:

```
O=<scratch>/run4; ./run.sh $O MC_new.cfg              # every invariant separately
O=<scratch>/run6
TOGETHER="MinedMatchesChain SpendableNotDead NoLockByDead RelevantConflictRemoved" ./run.sh $O MC_old.cfg
TOGETHER="MinedMatchesChain RelevantConflictRemoved NoPhantomSpendable NoRemoveLive" ./run.sh $O MC_new_ordered.cfg
TOGETHER="MinedMatchesChain SpendableNotDead NoLockByDead NoPhantomSpendable NoRemoveLive" ./run.sh $O MC_old_reorder.cfg
TOGETHER="..." ./run.sh $O MC_new.cfg                 # for SpendableNotDeadStrict only
O=<scratch>/run7
TOGETHER="MinedMatchesChain SpendableNotDead NoLockByDead" ./run.sh $O MC_old.cfg   # a cfg copy with only those three invariants (not kept in the tree)
TOGETHER="MinedMatchesChain RelevantConflictRemoved NoPhantomSpendable NoRemoveLive" ./run.sh $O MC_old_norestart.cfg MC_new_ordered_norestart.cfg
O=<scratch>/run8
TOGETHER="MinedMatchesChain SpendableNotDead NoLockByDead" ./run.sh $O MC_old_reorder.cfg   # likewise, an untracked copy with only those three
```

`<scratch>` was this session's scratchpad. Two earlier iterations were
discarded: one had an operator-precedence bug in the `removedLive` update, and
one identified blocks by their tx, which let the wallet skip a
disconnect/reconnect of a block holding the same tx and produced a spurious
OLD violation of `RelevantConflictRemoved`.

### Results

Bounds: 7 txs, `MaxHeight = 3`, `MaxReorgs = 2`, `MaxRestarts = 2` (0 in the
`_norestart` configs). "holds" means TLC exhausted the reachable state space
with no violation; "VIOLATED" runs stop at the first (shortest) counterexample,
so their state counts are partial.

| Invariant | MC_old | MC_new | MC_new_ordered | MC_old_reorder |
|---|---|---|---|---|
| `MinedMatchesChain` | holds | holds | holds | not established (both runs that included it stopped on another invariant) |
| `SpendableNotDeadStrict` (a, strict) | VIOLATED (6 steps) | VIOLATED | VIOLATED | VIOLATED |
| `SpendableNotDead` (a, after restart) | **holds** | **VIOLATED** (9 steps) | **VIOLATED** (9 steps) | VIOLATED (10 steps) |
| `NoLockByDead` (b) | **holds** | **VIOLATED** (9 steps) | **VIOLATED** (9 steps) | not run |
| `RelevantConflictRemoved` (c) | VIOLATED (15 steps, OLD resend race) | VIOLATED (6 steps, event reorder) | holds | VIOLATED (6 steps) |
| `NoPhantomSpendable` (e) | VIOLATED (9 steps, OLD resend race) | holds | holds | not run |
| `NoRemoveLive` (f) | VIOLATED (7 steps) | holds | holds | VIOLATED |

| Config | Invariants | Result | Distinct states | Generated | Depth | Time |
|---|---|---|---|---|---|---|
| MC_old (hold group) | MinedMatchesChain, SpendableNotDead, NoLockByDead | no error | 20,186,957 | 107,078,212 | 34 | 4m40s |
| MC_new (each alone) | MinedMatchesChain / NoPhantomSpendable / NoRemoveLive | no error | 7,204,420 | 35,491,644 | 28 | ~2m30s each |
| MC_new_ordered (hold group) | MinedMatchesChain, RelevantConflictRemoved, NoPhantomSpendable, NoRemoveLive | no error | 3,460,283 | 15,537,313 | - | - |
| MC_old_norestart | MinedMatchesChain, RelevantConflictRemoved, NoPhantomSpendable, NoRemoveLive | no error | 290,363 | 1,539,691 | - | - |
| MC_new_ordered_norestart | same | no error | 612,137 | 2,331,050 | - | - |

Readings:

1. **F1 / auditor-05 F2 confirmed.** NEW violates (a) and (b) after a full
   restart rebroadcast; OLD satisfies both over its whole reachable space
   (20.2M states). The difference survives the ordering ablation
   (MC_new_ordered), so it is the rebroadcast policy, not the event reorder.
2. **Equivalence where expected.** With no restarts and ordered events, OLD
   and NEW both satisfy `RelevantConflictRemoved`, `NoPhantomSpendable`,
   `NoRemoveLive` and `MinedMatchesChain` (the `_norestart` rows): a confirmed
   wallet-relevant conflict removes the loser and its descendants in both, via
   the unchanged `insertMinedTx`/`removeDoubleSpends`. Reorg rollback to
   unmined and re-confirmation keep the mined set exact in all six configs.
3. **The strict form of (a) fails in both versions**: between a non-relevant
   double spend and the next restart, OLD also lists the dead tx's outputs.
   OLD's cleanup is restart-gated, not immediate.
4. **New finding (NEW, kvdb):** `RelevantConflictRemoved` fails in NEW because
   a mempool-tx event can be applied after the block that confirmed its
   relevant conflict, and kvdb's unconfirmed insert has no conflict check. NEW
   then never removes it (F1). See the counterexample below.
5. **OLD-only races** (`NoRemoveLive`, `NoPhantomSpendable`, and OLD's
   `RelevantConflictRemoved` trace) come from v0.18.1's resend goroutine
   running concurrently with block handling and deleting on "already
   confirmed" or on a mempool-conflict rejection. v0.19.0 does not have them.

### Counterexamples

Notation: `chain=<<"Ts"#1>>` is a chain of one block (id 1) holding Ts;
`store=T:u D:m` means T unmined and D mined in the wallet store; only changed
variables are shown per step.

#### F1 confirmed: NEW keeps a dead wallet spend forever (`NoLockByDead`, MC_new and MC_new_ordered)

```
 2 WalletAuthor           store=T:u  mempool={"T"}          wallet spends X (+ foreign Y)
 3 ThirdPartyBroadcast    published={"T","Ts"}              Ts spends only Y
 4 Mine                   chain=<<"Ts"#1>>  mempool={}      T evicted, now dead
 5 WalletConnect          wview=<<"Ts"#1>>                  Ts not relevant: store unchanged
 6 Crash / 7 Start
 8 ResendBegin            resendQ={"T"}  settled=TRUE
 9 ResendOne              resendQ={}                        rejected, only logged
   final: store=T:u, X spent by dead T: locked until manual removal
```

This is the auditor's no-reorg variant. The reorg variant (T confirmed, block
disconnected, Ts mined on the new branch) ends in the same store state, since
`Rollback` returns T to unmined exactly as before step 4. OLD at step 9 calls
`RemoveUnminedTx(T)`; `MC_old` proves `NoLockByDead` over the whole space.

#### F1 scenario B: phantom incoming credit (`SpendableNotDead`, MC_new)

```
 2 Crash / 3 Start
 4 ThirdPartyBroadcast    mempool={"P"}  notif={"P"}        incoming payment to Q
 5 ThirdPartyBroadcast    published={"P","Ps"}              sender double-spends F
 6 Mine                   chain=<<"Ps"#1>>  mempool={}
 7 WalletConnect          wview=<<"Ps"#1>>                  Ps not relevant
 8 ResendBegin            settled=TRUE
 9 WalletMempoolEvent     store=P:u                         stale event applied late
   final: Q listed as spendable; its creator P is dead
```

With ordered events (MC_new_ordered) the shortest `SpendableNotDead` trace is
the scenario-A trace above (T's change C is listed as spendable); the
P/Ps variant with P recorded before Ps confirms is the same shape.

#### New finding: a stale mempool event resurrects a tx that lost to a relevant conflict (`RelevantConflictRemoved`, MC_new)

```
 2 ThirdPartyBroadcast    mempool={"P"}  notif={"P"}        P pays Q, event queued
 3 ThirdPartyBroadcast    published={"P","P2"}              sender's replacement, pays Q2
 4 Mine                   chain=<<"P2"#1>>  mempool={}
 5 WalletConnect          store=P2:m                        removeDoubleSpends: P not stored yet
 6 WalletMempoolEvent     store=P:u P2:m                    insertMemPoolTx has no conflict check
   final: Q listed as spendable though F is spent by confirmed P2; no restart removes it in NEW
```

By the same mechanism (not in the model's tx set): the wallet's own RBF pair,
where the replacement confirms, `removeDoubleSpends` drops the original, and the
original's queued mempool event re-inserts it; and a reorg in which the backend re-adds the old tx to its mempool
(bitcoind ZMQ `rawtx`) while the replacement branch confirms a relevant
conflict: NEW processes the disconnect, catches up by scanning, rebroadcasts,
and only then drains the buffered `MempoolTxns` (the subscription stays open
when the catch-up gap is at most 6 blocks, `wallet_syncer.go:2216-2222`; a
larger gap closes it and drops the buffer). `processMempoolTx`'s comment
(`wallet_syncer.go:2612-2615`) says a superseded tx is "ignored", which relies
on `ErrTxInputConflict`; kvdb never returns it.

With `ReorderTxEvents = FALSE` (MC_new_ordered, MC_new_ordered_norestart) the
property holds over the full space, so the block-processing conflict path is
equivalent to OLD; the violation needs the cross-channel reorder.
`MC_old_reorder` reproduces the identical trace for OLD, which would then heal
it at the next restart.

#### OLD-only: rebroadcast races block processing (`NoRemoveLive`, `NoPhantomSpendable`, MC_old)

```
 2 WalletAuthor           store=T:u  mempool={"T"}
 3 Crash / 4 Start
 5 ResendBegin            resendQ={"T"}                     snapshot in the resend goroutine
 6 Mine                   chain=<<"T"#1>>                   T confirms before it is resent
 7 ResendOne              store=-  removedLive=TRUE         "already confirmed" -> RemoveUnminedTx
```

`NoPhantomSpendable` extends this with a disconnect of that block before the
wallet applies it: the tx is back in the mempool but gone from the store, so
its wallet input is listed as spendable. A second OLD path (found by
`MC_old-together` for `RelevantConflictRemoved`): the resend removes T and its
child D while D's mempool event is still queued; the event then re-inserts D
as an orphan, which a later relevant conflict of T does not clean up (D is not
a direct conflict). Both are narrow races in v0.18.1 that its next restart
heals, and v0.19.0 removes them (its rebroadcast never deletes and blocks the
syncer). Mempool-conflict rejections are a non-race cause of `NoRemoveLive`
in OLD: T is dropped while a conflicting tx sits unconfirmed in the mempool.

### Gaps and assumptions not checked

- Not run: `NoLockByDead` and `NoPhantomSpendable` on `MC_old_reorder`, and
  `MinedMatchesChain` on that config. The ablation describes OLD only if its
  queue could reorder, which was not verified (btcd uses one queue; OLD's
  bitcoind ZMQ path was not traced).
- SQL stores (SQLite, Postgres) are not modeled. Their `CreateTx` validates
  confirmed conflicts (`db/txstore_common.go:1297-1316`), so finding 4 likely
  does not apply there; F1's retention policy is shared code and likely does.
- Neutrino (no mempool events, no preflight) is not modeled.
- RBF acceptance in the mempool, wallet-side RBF pairs, mempool eviction,
  mempool-event drops when `MempoolTxns` is full, lnd's sweeper
  `RemoveDescendants` and `walletrpc.RemoveTransaction`, and lnd's own
  rebroadcaster are not modeled. The sweeper may clean some F1 sweep cases.
- Whether btcd raises a mempool-tx notification for a reorg re-add was not
  checked; the model allows both.
- OLD's `Rescan` RPC also triggers `resendUnminedTxs`; only the startup path is
  modeled.
- Liveness ("eventually unlocked") is expressed as invariants at quiescent
  points after a rebroadcast round, not as temporal properties under
  fairness.
- Bounds are small (3 blocks, 2 disconnects, 2 restarts, 7 txs); the
  violations found are short (6-15 steps), well inside them.

## SyncerLifecycle: the syncer, the controller and event delivery

`syncer/SyncerLifecycle.tla` models one wallet's sync goroutine
(`runSyncStep`, `advanceChainSync`, the batch scan, `ensureSyncedAtTip`,
`waitForNextEvent`, the disconnect path and the async account rescan), the
controller that retries or stops it (`runSyncLoop`, `wallet/controller.go`),
and the chain event stream that feeds it (`chain/chain_events.go`). The
store is abstract: the committed block chain plus one mempool transaction
`P` that spends a foreign outpoint `F`, and its conflict `C`. Each store
step is one atomic action whose effect on the transaction graph is the Lean
step of the same name (`../lean/Formal/Wallet/Run.lean`). Every action's
comment in the spec cites the Go function and line it transcribes.

Constants select the code under test: `Version` (`"master"` or `"pr1629"`),
`SplitChannels` (separate block and mempool channels, or one ordered queue
as an ablation), `WatchInputs` (#1632) and `HealPass` (#1631). Buffer sizes,
thresholds and bounds are small on purpose; the configs set them.

| Config | What it checks |
|---|---|
| `MC_master`, `MC_pr1629` | Sync safety and liveness on master and on #1629. |
| `*_single` | Ablation with one ordered event queue. |
| `*_buf2`, `*_lag` | A 2-slot block buffer; lagging `GetBestBlock` answers. |
| `MC_pr1629_rescan`, `MC_pr1629_restart` | An account rescan (A2); a process restart. |
| `MC_watch`, `MC_watch_1632`, `MC_watch_1631`, `MC_watch_1632_1631` | The phantom-coin properties under each combination of #1632 and #1631. |

Properties: `WalletChainLinked`, `IdleSyncedAtTip`, `IdleTipOnChain`,
`SyncedNotBehindReceived` and `NoSpuriousRewind` are sync safety.
`NoStaleMempoolApply` and `NoStaleMempoolApplyLive` are the T1 ordering.
`NoPhantom`, `NoPhantomUnregistered`, `NoPhantomUnseen`, `HealOnLiveEntry`
and `EventuallyHealed` are the watch set. `NotPermanentlyStopped`,
`EventuallySyncedAtTip` and `AlwaysEventuallyAvailable` are liveness. The
spec labels its properties S1 to S5, A2, O1, O2, W1 to W5 and L1 to L3.
Those labels are local to the spec; its S1 and L1 are not the S1 and L1
issues in `../README.md`.

Results from a run of `syncer/run.sh` on this tree (TLC 2.19, 4 workers).
Only the properties below were run; the others have no recorded result.

| Config | Property | Result |
|---|---|---|
| `MC_master` | `NotPermanentlyStopped` | VIOLATED (13 states) |
| `MC_pr1629` | `NotPermanentlyStopped` | holds (4,466,321 states, 181 s) |
| `MC_master`, `MC_pr1629` | `NoStaleMempoolApply`, `NoStaleMempoolApplyLive` | VIOLATED (10 states) |
| all four `MC_watch*` | `NoPhantom`, `NoPhantomUnseen`, `EventuallyHealed` | VIOLATED (10 to 15 states) |
| `MC_watch`, `MC_watch_1631` | `NoPhantomUnregistered` | holds |
| `MC_watch_1632`, `MC_watch_1632_1631` | `NoPhantomUnregistered` | VIOLATED (11 states) |
| `MC_watch`, `MC_watch_1632` | `HealOnLiveEntry` | VIOLATED (15, 16 states) |
| `MC_watch_1631`, `MC_watch_1632_1631` | `HealOnLiveEntry` | holds |

Readings: #1629 removes the permanent stop. The stale-mempool ordering is
reachable on both versions, so rejecting the late write is the store's job
(T1, #1626). No watch configuration prevents every phantom, and none heals
it eventually without a further live-mode entry; #1631 heals it at the next
one.

Run it from `syncer/`:

```
JAVA=/path/to/java TLA_JAR=/path/to/tla2tools.jar WORKERS=4 \
  ONLY="NotPermanentlyStopped" ./run.sh <out-dir> MC_master.cfg MC_pr1629.cfg
```

`ONLY` restricts the run to the named properties; without it every
invariant and property in each cfg gets its own TLC run.
