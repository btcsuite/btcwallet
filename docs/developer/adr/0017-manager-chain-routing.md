# ADR 0017: Direct Wallet Chain Subscriptions

## Status

- **Status:** Accepted
- **Date:** 2026-11-28

## Relationships

- **Amends:** [ADR 0006](0006-wtxmgr-sql-schema.md) for Wallet-owned block
  identity and references, and [ADR 0015](0015-sql-shared-chain-ownership.md)
  for direct Wallet subscriptions, sync-lifecycle watch ownership,
  Wallet-owned history and rollback, and Manager-owned single-Wallet fatal
  shutdown on subscription loss.
- **Supersedes:** None.
- **Amended by:** None.
- **Superseded by:** None.

## 1. Problem

Wallets need ordered chain events to advance separate checkpoints and recover
independently without blocking each other or overloading bounded live delivery
during historical catch-up. Installing a watch can also race with block arrival
or concurrent address creation, so each Wallet needs a gap-free handoff between
historical catch-up and live streaming.

## 2. Context

The caller owns one chain client and its connection. Previously, Manager read
the single native notification stream, matched events in a shared router, and
forwarded work to Wallets. Manager also owns Wallet membership and Store
lifetime. Each Wallet owns its processing, txns, checkpoint, and historical
recovery.

### Constraints

- The caller owns the chain client's lifetime and any legacy notification
  drain.
- Each Wallet receives strictly ordered block lifecycle events independently of
  unconfirmed mempool traffic.
- A slow or catching-up Wallet must not stall or disconnect sibling Wallets.
- KVDB keeps its isolated single-Wallet scope and background initialization.
  See [ADR 0015](0015-sql-shared-chain-ownership.md#36-lease-and-scope).

## 3. Decision

The chain client supplies per-Wallet subscriptions and shares native address
and outpoint watch interests across active subscriptions, releasing a
subscription's interests when it closes. Each subscription separates two
bounded streams:

- An **ordered block stream** delivers connected and disconnected block
  notifications in chain order. If a subscriber's block buffer overflows, the
  chain client retires only that subscription so sibling Wallets are never
  stalled.
- A **best-effort mempool stream** delivers unconfirmed tx notifications. Under
  mempool bursts, excess notifications are dropped rather than delaying or
  closing the ordered block stream.

Each Wallet scopes its live subscription to the synced phase rather than
holding it open across backend sync, large-gap historical catch-up, retry
backoff, or full rewind:

- Small-gap catch-up while already synced and targeted rescans retain the
  active live subscription and refresh watches on commit; if the block stream
  overflows or closes during such a scan, the Wallet discards the stale batch,
  clears the retired subscription, and exits the sync run.
- When historical catch-up reaches the chain tip, the Wallet opens a
  subscription, installs its persisted watch set, and confirms tip continuity
  and subscription liveness before entering the synced state.
- New watch registrations apply directly to the active subscription when
  synced and propagate subscription errors to callers. When no subscription is
  open, persisted addresses are covered by subsequent scan batches and by the
  watch set installed upon reaching the tip; handling addresses created
  mid-batch during catch-up or rescan is deferred to a dedicated follow-up.
  Pre-existing history for imported keys continues to follow
  [ADR 0005](0005-no-auto-rescan-on-import.md).
- On unexpected subscription closure observed while relying on an active live
  subscription, the syncer retires its subscription and returns
  `ErrEventSubscriptionClosed` to the controller loop, which routes a
  single-Wallet fatal stop signal to Manager's actor loop so only the affected
  Wallet stops cleanly while sibling Wallets remain unaffected. When the
  wrapped cause is a block-stream buffer overflow
  (`chain.ErrEventSubscriptionBufferFull`), the syncer still aborts without
  committing past dropped events, and the controller restarts the sync loop
  with backoff so the Wallet catches up from persisted state and opens a fresh
  subscription at the tip. Retiring an existing subscription to enter large-gap
  catch-up or full rewind simply cancels it and catches up from persisted
  state.
- Decoupling targeted account rescans from the single live-event goroutine so
  account rescans do not block live block processing or other accounts'
  operations is deferred to a dedicated follow-up.

Manager starts, publishes, and joins Wallets without routing chain events or
draining the legacy notification stream. On stop, Manager stops and joins all
Wallet workers before closing Store. The chain client stays with its caller.

```mermaid
flowchart LR
    C["Caller-owned chain client (shared native watches)"]
    D["Shared Store"]
    subgraph M["Manager"]
        L["Start, publish, and join Wallets"]
    end
    subgraph W["Each Wallet"]
        S["Catch up, subscribe at tip, watch, and recover"]
    end
    L -->|"start and join"| S
    C -->|"ordered block and best-effort mempool streams"| S
    S -->|"subscribe at tip and install watches"| C
    S -->|"own history and checkpoint"| D
    L -->|"close after workers exit"| D
```

SQL block observations are keyed by Wallet and height. Confirmation, birthday,
and checkpoint references carry the same Wallet identity. Each Wallet advances
its checkpoint in stream order and atomically rewinds its own history on
disconnect. Canonical observations below a disconnect remain valid even when
the saved checkpoint lags.

## 4. Rationale

Scoping live subscriptions to the synced phase eliminates bounded-buffer
pressure during initial block download, large-gap catch-up, and full rescans
while keeping watch installation gap-free at the tip handoff. Separating
ordered block delivery from best-effort mempool delivery prevents mempool
spikes from forcing block resyncs. Wallet-owned history lets Wallets advance
and rewind independently without Manager-wide coordination.

## 5. Alternatives Considered

### Keep Manager as the single reader

Native notifications arrive on one shared stream. Reading once in Manager and
forwarding to bounded Wallet inboxes requires central routing and couples slow
Wallets to the shared dispatch loop.

### Keep subscriptions open for the full Wallet lifetime

Enrolling a subscription during startup before backend sync and historical
catch-up forces buffering and draining across catch-up, retry backoff, and full
rewinds, exposing wallets to avoidable block-stream overflows during normal
historical synchronization.

### Shared history with Manager-wide reconciliation

A shared history required aggregate coordination to rewind independently
advancing Wallets. Wallet-owned history removes that coordination at the cost
of duplicating block metadata, while each Wallet still handles local fork
detection.

### Shared block tree keyed by hash

A shared table can retain competing blocks at the same height while each Wallet
rewinds its own references, but Wallets still need Wallet-local observations to
recover out-of-order history, reducing storage savings and adding joins.

## 6. Consequences

### Positive

- Each Wallet matches events, manages its own subscription lifecycle, and
  recovers independently. A rewind or block-stream overflow affects only that
  Wallet: on block-stream overflow, the syncer retires its subscription and the
  controller retries into batch catch-up; on unexpected subscription closure,
  the controller routes single-Wallet shutdown through Manager's actor loop
  while sibling Wallets keep running.
- Initial block download, large-gap historical catch-up, and full rescans run
  with zero live subscription buffer pressure.
- Mempool bursts drop best-effort notifications without disrupting ordered
  block processing.

### Negative and Risks

- Matching an event in more than one Wallet can repeat filtering work.
- Storage grows with the sum of the Wallets' retained block histories.
- Before callers activate the legacy notification API, the client retains only
  a small bounded batch of startup notifications and drops later legacy
  entries; callers that opt into the legacy API remain responsible for draining
  it.

## 7. Implementation Overview

- **Chain layer**: Provides per-Wallet split block/mempool subscriptions,
  shared reference-counted watch indices, and independent legacy notification
  handling.
- **Wallet layer**: Removes Manager's shared router and legacy notification
  drain; each Wallet's sync worker owns sync-scoped subscription lifecycle,
  split event handling, and subscription retirement returning
  `ErrEventSubscriptionClosed` to the controller loop, which retries the sync
  loop on `chain.ErrEventSubscriptionBufferFull` and otherwise routes
  single-Wallet teardown to Manager's actor loop.
- **Storage layer**: Stores Wallet-scoped SQL block observations,
  confirmations, and checkpoints with atomic per-Wallet rewind.

## 8. References

- [ADR 0015: Manager lifecycle and SQL shared-chain
  ownership](0015-sql-shared-chain-ownership.md).
- [ADR 0006: SQL schema](0006-wtxmgr-sql-schema.md).
- [ADR 0005: No auto-rescan on import](0005-no-auto-rescan-on-import.md).
- [ADR 0004: Targeted recovery](0004-targeted-rescan-vs-rewind.md).
