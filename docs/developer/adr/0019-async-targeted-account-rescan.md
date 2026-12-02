# ADR 0019: Non-Blocking Async Account Rescan

## Status

- **Status:** Accepted
- **Date:** 2026-12-01

## Relationships

- **Amends:** [ADR 0004](./0004-targeted-rescan-vs-rewind.md) so targeted
  account rescans invoked via `Rescan` run historical fetching off the live
  syncer loop while keeping commits and watch refreshes serialized with live
  chain events.
- **Supersedes:** None.
- **Amended by:** None.
- **Superseded by:** None.

## 1. Problem

Targeted account rescanning executes synchronously on the Wallet's single live
chain-event worker. While an account rescan runs:

- Live block and mempool tx processing stalls for the entire Wallet until
  historical fetching finishes.
- Under per-Wallet bounded block subscriptions (ADR 0017), stalling live block
  consumption overflows the bounded buffer and retires the subscription.

Targeted account rescans invoked via the `Rescan` API must not block live chain
event processing.

## 2. Context

[ADR 0004](./0004-targeted-rescan-vs-rewind.md) introduced targeted rescans so
recovering specific accounts avoids rewinding the Wallet's global synced tip.
[ADR 0005](./0005-no-auto-rescan-on-import.md) amended ADR 0004 so callers
request rescans explicitly while recovery watches wallet-wide addresses and
UTXOs and scopes derivation horizons to requested accounts.

Running account rescans synchronously on the live event loop simplified write
ordering before bounded per-Wallet subscriptions existed, but leaves live
events unread during slow historical block and compact-filter fetches.

### Constraints

- Live block connects and mempool txns must continue draining while targeted
  account rescans invoked via the `Rescan` API run.
- Concurrent batch RPCs on `btcd` and `bitcoind` must not serialize catch-up
  requests behind an in-flight historical rescan POST or share a mutable batch
  queue (satisfied by prerequisite PR #1561 isolating batch RPC calls per
  caller via `batchClientPool`).
- Live blocks arriving mid-rescan must not miss payments to newly derived
  lookahead addresses.
- A second queued scan request must wait rather than being dropped while an
  account rescan is active.
- Teardown must cancel and join background scan work deterministically on
  Wallet shutdown.
- Committed scan batches preserve [ADR
  0016](./0016-wallet-transaction-subscriptions.md) commit-then-notify-then-
  refresh ordering so a watch-refresh failure never drops notifications for
  durably committed txns, and indeterminate database commits are never
  replayed.
- Wallet-wide rescan admission (ADR 0004 Section 3) stays unchanged;
  per-account tx admission is deferred as future work.
- Subscription buffer overflow preserves the parent branch's no-replay discard
  policy.
- Pre-commit buffered disconnect draining and orphan/reorged tail detection
  (#1556) and end-of-rescan reorg reconciliation (#1557) are implemented
  without modifying disconnect rollback semantics beyond recording the applied
  fork height on any active account rescan.

## 3. Decision

Run account-rescan historical fetching in a single background goroutine owned
directly by `syncer`, separating off-loop read-only fetches from serialized
syncer-side commits while keeping the syncer's normal single-shot event loop:

- **Single actor ownership inside `syncer`:** The `syncer` already owns the
  store, chain config, live subscription, watch refresh, and sync-state
  transitions. Keeping async account rescanning as a cohesive set of private
  methods on `syncer` (in `wallet/account_rescan.go`) with a single nullable
  `activeAccountRescan` handle avoids a leaky wrapper boundary, avoids
  duplicating or re-plumbing read-only scan helpers, and keeps control flow
  flat and linear.
- **Off-loop historical fetching with one-way delivery:** One background worker
  performs read-only state loading, chain fetches, filter matching, and batch
  payload construction for `startHeight..endHeight`, streaming value-only batch
  payloads back to the syncer over an unbuffered result channel and stopping
  via context cancellation at the batch loop boundary. Communication from
  syncer to worker is cancellation-only, eliminating bidirectional resume
  deadlocks structurally.
- **Single-shot `waitForEvent` on the normal syncer loop:** `waitForEvent`
  remains single-shot and selects over `sub.BlockEvents()`,
  `sub.MempoolTxns()`, `activeAccountRescan.results` (when an account rescan is
  active) or `scanReqChan` (when idle), and `ctx.Done()`. Live block events
  always flow directly into `processBlockEvent`, and `runSyncStep` ->
  `advanceChainSync` handles forward gaps, competing-branch next blocks, and
  disconnects through its single existing path while `ensureSyncedAtTip`
  preserves `syncStateRescanning` whenever `activeAccountRescan != nil`.
- **Serialized syncer-side writes and ADR 0016 notification ordering:** All
  store commits, tx notifications, watch refreshes, and block-event reads
  remain serialized on the syncer goroutine. `commitAccountRescanBatch`
  preserves the base `ApplyScanBatch` -> `notifyTx` -> `refreshLiveWatches`
  order matching `putSyncBatch` and ADR 0016.
- **Mid-rescan live-block coverage:** When the worker finishes its target
  height cleanly and closes its result stream, the syncer drains already
  buffered `BlockEvents()` via `drainBlockEvents`, reads `SyncedTo` directly
  from the store, and launches a follow-up tail scan over
  `endHeight+1..SyncedTo` if live blocks advanced past `endHeight` before
  restoring `Synced`.
- **Uniform no-replay teardown:** On normal completion, worker or commit error,
  subscription closure/overflow, or `syncer.run` exit, a single teardown method
  (`stopAccountRescan`) cancels and unconditionally joins the active worker
  without retaining a pending replay request. Indeterminate commits and
  watch-refresh failures revoke readiness for watch recovery without replaying
  the batch; ordinary worker fetch or commit errors are logged and clear the
  active scan.

## 4. Rationale

Separating read-only historical fetching from serialized syncer-side writes
inside `syncer` with a single-shot `waitForEvent` resolves live-event
starvation with minimal surface area:

- Live block connects and mempool txns keep draining while slow historical
  block or compact-filter RPCs run in the background, and prerequisite PR #1561
  ensures concurrent catch-up batch RPCs on `btcd` and `bitcoind` never stall
  behind or race with an in-flight historical rescan POST.
- Reusing the normal syncer loop eliminates duplicate continuity checks and
  inner-loop exit flags, keeping subscription teardown, block notification
  persistence, disconnect handling, and existing scan helpers unchanged from
  the base branch.
- Refactoring `waitForEvent` into a persistent steady-state live-mode loop for
  general multi-block bursts is a general syncer improvement cleanly separated
  into a follow-up PR rather than coupled to account rescanning.
- Leaving pre-commit disconnect checks, tail reorg detection (#1556), and
  end-of-rescan self-reconciliation (#1557) in stacked follow-up PRs keeps the
  initial async account rescan foundation focused.

## 5. Alternatives Considered

### Synchronous Overflow Deferral

Deferring interrupted targeted rescans when a bounded subscription overflows
would prevent target loss on overflow, but would still leave live block and
mempool processing blocked for the entire scan.

### Direct Worker Commits with Shared Locks

Letting a background worker commit batches and refresh watches directly under
shared mutexes and epoch counters introduces lock and signal coordination
complexity across the syncer. Keeping commits serialized through the syncer
actor avoids shared-state locking while keeping write ordering deterministic.

### Dedicated Active-Rescan Inner Event Loop

Maintaining a separate active-rescan loop inside `waitForEvent` to stay on the
subscription across non-gap live blocks duplicates the normal syncer's block
continuity checks and adds loop-exit flags only during rescans. Fixing the
underlying `btcd`/`bitcoind` batch-client concurrency bug first (PR #1561) lets
account rescanning reuse the single-shot `waitForEvent` path directly, while
general live-mode looping is addressed cleanly for all syncer operation in a
dedicated follow-up PR.

### Separate Scanner Struct Owned by `syncer` or `Wallet`

Introducing a standalone scanner struct — either as a sibling dispatched by
`Wallet` or as a sub-component owned by `syncer` — still requires every batch
commit, watch refresh, readiness transition, and completion drain to serialize
with `syncer`. A `Wallet`-dispatched sibling adds a three-way coordination
triangle (`Wallet <-> scanner <-> syncer`), while a `syncer`-owned wrapper adds
forwarding boilerplate and requires extracting read-only scan helpers without
decoupling the commit or watch lifecycle. Keeping `activeAccountRescan`
directly on `syncer` stays honest about the coupling today and leaves clean
room to extract a coordinator once concurrent rescanners or per-account
admission define a real independent boundary.

## 6. Consequences

### Positive

- Eliminates account-rescan live-event stalls and buffer-overflow pressure
  without new mutexes, atomics, public APIs, wrapper structs, or storage
  changes.
- Keeps subscription teardown, block notification persistence, disconnect
  handling, and existing scan helpers unchanged from the base branch.
- Preserves deterministic write ordering, ADR 0016 tx notification semantics,
  and clean shutdown teardown across SQLite and PostgreSQL.

### Negative and Risks

- Pre-commit invalid-tail aborts (#1556) stop the active rescan locally without
  auto-replaying the rejected batch, while post-commit disconnects (#1557)
  lower `safeHeight` and reconcile replacement blocks at clean completion.
- Unexpected transient `syncer.run` exits stop an in-flight account rescan
  without auto-replaying it on restart.
- Wallet-wide rescanning admission remains in place until per-account admission
  is designed separately.
- While a batch is committing on the syncer goroutine, the worker may begin one
  read-only RPC for the following batch that is discarded if the commit fails;
  tail extensions over mid-scan live blocks reload already-persisted scan
  horizons from the local store.

## 7. Implementation Overview

- **Components and seam:** A single nullable `activeAccountRescan` field on
  `syncer` and a dedicated `wallet/account_rescan.go` file hold the background
  worker launch, loop, single teardown method, batch commit, completion/tail-
  scan logic, and buffered block-event drain. Shared `verifyScanBatchContinuity`
  in `wallet/wallet_syncer.go` enforces `PrevBlock` continuity across regular
  and account rescans.
- **Data flow:** Accepted targeted requests whose start height is at or below
  `SyncedTo` launch one off-loop worker scanning `startHeight..SyncedTo` that
  validates `PrevBlock` continuity and backend endpoint hashes via
  `GetBlockHash`, streams value-only store batch payloads back on a single
  unbuffered result channel, and closes it on completion. Persistent live-mode
  `waitForEvent` handles live events, mempool txns, and worker results through
  the normal syncer loop, drains buffered block events (routing remaining
  buffered events through `processBlockEventBeforeSync` once a disconnect
  revokes readiness to `Syncing`), validates each batch canonically against
  local `SyncedTo` and `ListSyncedBlocks` (zero chain RPCs on the live loop),
  preserves disconnect-revoked `Syncing` readiness across commits, hands off
  requests starting above `SyncedTo` to catch-up by exiting live mode and
  marking `Syncing` while keeping the live subscription open, reconciles
  recorded post-commit disconnects via `safeHeight` / `nextTailStart` (#1557),
  and otherwise validates `lastCommitted` canonically before anchoring any
  forward tail pass to `lastCommitted`.
- **Compatibility and validation:** No public RPC or storage schema changes are
  introduced. Final verification runs on the composed base including
  prerequisite PR #1561 and covers race-enabled unit tests alongside repeated,
  shuffled `controller_rescan` integration suites across `btcd`, `bitcoind`,
  and `neutrino` on SQLite, PostgreSQL, and KVDB.

## 8. References

- [ADR 0004: Targeted Rescan vs. Global
  Rewind](./0004-targeted-rescan-vs-rewind.md)
- [ADR 0005: Explicit Rescan on Import](./0005-no-auto-rescan-on-import.md)
- [ADR 0016: Wallet Transaction
  Subscriptions](./0016-wallet-transaction-subscriptions.md)
- [ADR 0017: Direct Wallet Chain Subscriptions](./0017-manager-chain-routing.md)
