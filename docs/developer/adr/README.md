# Architecture Decision Records (ADRs)

This directory contains [Architecture Decision Records (ADRs)](https://github.com/joelparkerhenderson/architecture-decision-record) for the `btcwallet` project. ADRs are short, focused documents that capture significant architectural decisions, their context, the options considered, and their consequences.

ADRs serve as a historical log of important design choices, providing context for future development and helping new contributors understand the rationale behind the system's architecture.

## Authoring ADRs

Copy [the ADR template](./template.md) to a file named
`NNNN-short-title.md`, using the next available four-digit number and a concise
kebab-case title. Replace every instructional comment, complete every section,
wrap Markdown near 80 columns, and add the ADR to the index below.

Each ADR has exactly one decision status:

- `Proposed`: under discussion and not authoritative.
- `Accepted`: approved and authoritative for the current architecture.
- `Rejected`: considered but not approved.
- `Deprecated`: no longer authoritative and not replaced by one specific ADR.
- `Superseded`: fully replaced by the ADR named in `Superseded by`.

Implementation progress is not a decision status. Record it in the
implementation overview or references instead. ADRs written before this
template that omit a status are treated as `Accepted` unless a relationship
link says otherwise. The legacy `Accepted and Implemented` wording is also
equivalent to `Accepted`.

Use `Amends` for a compatible, partial change. The earlier ADR remains
`Accepted` and links back with `Amended by`. Use `Supersedes` when a new ADR
fully replaces an earlier decision. The earlier ADR then becomes `Superseded`
and links back with `Superseded by`. Add both sides of either relationship in
the same change. When relating a legacy ADR, add its normalized status and
relationship metadata, but do not rewrite its historical decision body.

## Existing ADRs

- [ADR 0001: Multi-Wallet Architecture](./0001-multi-wallet-architecture.md) - Decides on the architecture for managing multiple distinct wallets and networks within a single daemon instance.
- [ADR 0002: Controller-Syncer-State
  Architecture](./0002-controller-syncer-architecture.md)
  is the historical Controller/Syncer/State decision superseded by ADR 0015.
- [ADR 0003: Optimistic CFilter Batch Scanning](./0003-optimistic-cfilter-batching.md) - Optimizes BIP 157/158 Compact Filter synchronization using optimistic batch scanning.
- [ADR 0004: Targeted Rescan vs. Global
  Rewind](./0004-targeted-rescan-vs-rewind.md) introduces targeted rescans in
  place of global rewinds; amended by ADR 0005 for explicit import recovery,
  by ADR 0015 for SQL targeted-rescan ownership, and by ADR 0019 for async
  off-loop account-rescan fetching.
- [ADR 0005: Explicit Rescan on Import](./0005-no-auto-rescan-on-import.md)
  requires callers to initiate historical recovery after imports and amends
  ADR 0004's import trigger and target scope.
- [ADR 0006: Wallet Transaction Manager SQL
  Schema](./0006-wtxmgr-sql-schema.md) defines the relational `wtxmgr` schema.
  ADR 0015 amends it for shared SQL block identity, ADR 0017 amends it for
  Wallet-owned block identity and references, and ADR 0018 amends it for input
  relationships and competing transaction history.
- [ADR 0007: XChaCha20-Poly1305 Encryption](./0007-xchacha20-poly1305-encryption.md) - Replaces XSalsa20-Poly1305 with XChaCha20-Poly1305 for encrypting private key material.
- [ADR 0008: Integration Test Framework](./0008-integration-test-framework.md) - Defines a modular integration test framework for chain and database backend permutations.
- [ADR 0009: Single-Passphrase Encryption Model](./0009-single-passphrase-encryption.md) - Adopts a single-passphrase model that encrypts private data only while keeping public wallet metadata in plaintext.
- [ADR 0010: Keyvault Encryption Layer](./0010-keyvault-encryption-layer.md) -
  Defines a keyvault for each wallet. The keyvault owns lock state, secret
  lifetime, encryption, and every private-key use.
- [ADR 0011: No `used` Column on the Addresses Table](./0011-no-addresses-used-column.md) - Records the decision that the SQL backend derives address used-ness from the utxos table (monotonic by ADR 0006's soft-delete schema) rather than persisting a separate column. The kvdb backend continues to use waddrmgr's legacy sticky-bit because wtxmgr deletes credit records on reorg.
- [ADR 0012: Wallet Root Mode and Account Custody](./0012-wallet-level-watch-only-uniformity.md)
  preserves immutable root mode while permitting imported XPub accounts
  alongside local signing accounts, using provenance and output spendability.
- [ADR 0013: Normalized Account and Address Identity](./0013-normalized-account-address-identity.md) - Normalizes SQL account/address identity around nullable account numbers, derived-address path rows, and accountless raw imports.
- [ADR 0014: Durable SQL Database Identity](./0014-sql-database-identity.md) -
  Defines the durable role-wallet identity and identity-first initialization
  order for SQLite and PostgreSQL.
- [ADR 0015: Manager Lifecycle and SQL Shared-Chain
  Ownership](./0015-sql-shared-chain-ownership.md) supersedes ADR 0002, applies
  aggregate lifecycle and admission to every maintained Manager, and assigns
  SQL shared-chain ownership.
- [ADR 0016: Wallet Transaction
  Subscriptions](./0016-wallet-transaction-subscriptions.md) defines
  best-effort Wallet notifications with bounded subscriber queues.
- [ADR 0017: Direct Wallet Chain Subscriptions](./0017-manager-chain-routing.md)
  defines direct per-Wallet `EventSubscription` streams with split
  `BlockEvents()` / `MempoolTxns()` channels, sync-lifecycle watch ownership,
  and Wallet-owned block history and rollback. It amends ADRs 0006 and 0015.
- [ADR 0018: Recording Competing
  Transactions](./0018-unconfirmed-transaction-candidates.md) retains competing
  history with indexed inputs and derives spend availability. SQL implementation
  is provided by PR1512/PR1516; precise unconfirmed restoration remains open.
  ADR 0022 amends it to deliver confirmed competitors of foreign inputs.
- [ADR 0019: Non-Blocking Async Account
  Rescan](./0019-async-targeted-account-rescan.md) moves account-rescan
  fetching into a single background worker owned by `syncer` with single-shot
  event waiting so live block and mempool processing continues uninterrupted.
  It amends ADR 0004.
- [ADR 0022: Watching Inputs of Unmined
  Transactions](./0022-watch-unmined-transaction-inputs.md) adds the foreign
  inputs of the owned branch (unmined transactions that create or spend a
  credit, plus their recorded unmined ancestors) to the live and catch-up
  watch sets, so a confirmed competitor reaches the ADR 0018 conflict rule. It
  amends ADR 0018.
- [ADR 0023: A Functional Core for the Transaction
  Lifecycle](./0023-functional-core-transaction-state-machine.md) moves the
  transaction lifecycle's decisions into a pure state machine,
  `txgraph.Step(State, Event) -> (State, []Effect)`, transcribed from the Lean
  model and kept in a Goose-translatable Go subset, with an imperative shell
  that reads views and performs the effects.
