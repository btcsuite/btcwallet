# ADR 0022: Watching Inputs of Unmined Transactions

## Status

- **Status:** Accepted
- **Date:** 2026-12-10

## Relationships

- **Amends:** [ADR 0018](0018-unconfirmed-transaction-candidates.md) for the
  delivery of confirmed competitors that spend foreign inputs.
- **Supersedes:** None.
- **Amended by:** None.
- **Superseded by:** None.

> **Addendum (2026-12-11):** Section 9 replaces the script derivation that
> Section 3 and Section 6 describe for `ListOutputsToWatch`. A foreign input
> now carries its spent script only when the input determines it, and a
> compact filter catch-up reads every block while it watches a foreign input
> without one.

## 1. Problem

ADR 0018 decides what happens once a competitor confirms: direct conflicts
become Replaced and their descendants become Failed. The SQL stores apply that
rule to every retained input claim, including inputs whose parent the wallet
does not own, and the legacy kvdb store removes the same conflicts. The rule
only runs when the competitor reaches the store, though.

Suppose a payer sends the wallet T1, which spends the payer's coin F:0. The
payer then replaces T1 with T2, which spends F:0 again and pays only the
payer. T2 neither pays a wallet address nor spends a wallet credit, so no
backend filter selects it. The wallet keeps T1 as an unconfirmed credit that
can never confirm. On kvdb the phantom is spendable by coin selection, and no
recovery exists short of removing the transaction by hand
([issue 1620](https://github.com/btcsuite/btcwallet/issues/1620)).

The decision is which outpoints the wallet watches, so a confirmed competitor
for a foreign input is delivered to the store while the wallet is live and
during catch-up.

## 2. Context

[ADR 0017](0017-manager-chain-routing.md) gives each Wallet one chain
subscription. When catch-up reaches the tip, the Wallet installs the watch set
read by `LoadWatchSet`, and later registrations go directly to the active
subscription. Catch-up scans match blocks against the outpoints read by
`ListOutputsToWatch`, using BIP158 filters when the backend serves them. A
BIP158 filter covers the script of each spent output, not the outpoint, so a
filter scan needs that script to select a block.

Before this decision both reads held only wallet credits: unspent, leased, or
spent only by unmined transactions. The syncer does not gate relevance, so any
transaction the backend delivers reaches `ApplyTxBatch`, and a confirmed
competitor that only spends a watched outpoint is recorded and triggers the
ADR 0018 rule.

The Bitcoin Core client matches every input against its watched outpoints for
mempool and block transactions, and answers a new outpoint watch by
redelivering the mempool spender of that outpoint. The btcd client registers
outpoints in btcd's transaction filter. The Neutrino client watches only
scripted outputs
([PR 1621](https://github.com/btcsuite/btcwallet/pull/1621)), so live
Neutrino subscriptions skip scriptless foreign inputs while catch-up scans
match them using scripts derived from their spending inputs.

### Constraints

- Store contracts and the conflict rule of ADR 0018 stay as they are.
- kvdb, SQLite and PostgreSQL must agree on the watched outpoints.
- A watch must not depend on owning the parent transaction.
- The Bitcoin Core redelivery must not turn input registration into a loop.

## 3. Decision

Both watch reads also return the foreign inputs of the owned branch. A foreign
input is one that spends no wallet credit. The owned branch holds:

- every eligible unmined transaction the wallet owns, meaning it creates a
  credit or spends one, and
- every recorded unmined transaction with a live status that an owned branch
  transaction spends from, walked up through its unmined parents.

An eligible unmined transaction is Pending or Published, has no block, and is
eligible under ADR 0018, so inputs of confirmed, Replaced and Failed
transactions are not watched. Inputs that spend a wallet credit keep the
credit's existing watch. A transaction recorded only because it spends a
watched foreign input, such as a competitor, is not on the branch unless an
owned transaction descends from it.

- `LoadWatchSet` returns each such outpoint once, from the same snapshot as the
  addresses and credits.
- `ListOutputsToWatch` returns each claim, with the script derived from the
  spending input's signature script or witness. The derivation covers P2PKH,
  P2SH, P2WPKH and P2WSH spends. For other spends the script is missing or does
  not match, and only a full-block scan matches the outpoint.
- When the syncer records an unconfirmed transaction from the mempool stream
  and the store reports it owned, it registers the foreign inputs of that
  transaction and of its recorded unmined ancestors on the active
  subscription. It skips outpoints already registered on that subscription,
  which ends the Bitcoin Core redelivery after one round.

A confirmed competitor is recorded through the existing path. It has no wallet
credits and no wallet inputs, so it appears in history with zero value.

A foreign transaction, one that creates and spends no credit, stays recorded as
unmined only while an owned-branch transaction anchors it: it is on the owned
branch, or it shares an input with a transaction on it. Every write that
changes the transaction graph ends by deleting the unmined foreign transactions
without an anchor, in the same database transaction, on kvdb, SQLite and
PostgreSQL. The writes that end an anchor are a disconnect or manual rewind
that unmines a competitor whose claimant stays Replaced (or, on kvdb, removed),
the rebroadcast verdict, a confirmed spend of the claimant's other input, a
delete, and a late mempool notice that records the competitor after its
claimant is gone. Kept as unmined, such a row would never be delivered when it
confirms, and the wallet would list a confirmed transaction as unmined and
rebroadcast it forever. Deleting it leaves the history a replay of the chain
would record. The deleted row's label and its replacement edge go with it, so a
payment it had replaced stays Replaced with no recorded replacer. The rule is
one step that every write runs rather than a check per write, so a write added
later cannot reintroduce the stale row; the Lean model proves that it leaves no
coin view and no part of the watch set changed
(`formal/lean/Formal/Wallet/Anchor.lean` on branch `formal-models`).

## 4. Rationale

Watching the input is the smallest change that delivers the competitor. The
conflict rule, the store contracts and the relevance policy stay as they are,
and every backend that honors outpoint watches is covered at once. Deriving the
script from the input keeps BIP158 catch-up working for the common spend
types without storing parent outputs the wallet never owned.

The branch is the smallest set that is sound for the wallet's coins. A formal
model of the transaction graph and the candidate rules (`Formal/Wallet` in the
diff harness, `Scenarios.lean`) settles the choice:

- Watching the foreign inputs of every eligible unmined transaction records
  transactions that have no wallet-adjacent input at all
  (`cascade_growth_20`). Each replacement hop `{B(i-1), B(i)}` off a watched
  input is recorded, its inputs are watched, and the next hop is delivered in
  turn. Growth alone does not separate the rules, since a payer who keeps
  replacing a payment to the wallet grows every rule, master included. What
  separates them is that these hop rows touch no credit and no owned branch,
  yet stay eligible: before the last hop confirms, only the second-to-last
  becomes Replaced, and hops `c1` through `c(n-2)` stay valid in the watch
  query and are rebroadcast on every entry into live mode. They never change
  any coin's status. Under the owned branch the same cascade records only the
  payment and the first hop.
- Watching only the inputs of owned transactions is unsound
  (`u3_depth1_unsound`). The payer pays the wallet with `t0 {A, B2}`,
  replaces it with `d1 {A, B1}`, which is recorded because `A` is watched, and
  pays the wallet again from `d1`'s change with `t3 {d1:0}`. When `B2` and
  then `B1` confirm elsewhere, `t3` is dead, but `B1` was never watched, so
  `t3` stays a phantom coin. The branch watches `B1` because `t3` descends
  from `d1`.

Once a claimant confirms or ends, its inputs leave the set on the next load.

## 5. Alternatives Considered

### Alternative: Query the backend for spent status

`gettxout` without the mempool reports whether an output is in the UTXO set.
A missing output is either spent or never confirmed, and the answer does not
name the spender, so it cannot authorize the ADR 0018 rule. It also needs a new
`chain.Interface` method.

### Alternative: Apply the conflict without recording the competitor

This keeps zero-value rows out of history, but it changes the store contracts
and needs a separate path for conflict handling. Recording the competitor
reuses the existing rule, and a later change can mark or hide such rows if
history consumers need it.

### Alternative: Also watch the direct conflicters of the branch

Watching the inputs of rows that directly conflict an owned branch row keeps
the recorded set within two hops and makes one more case exact: a direct
conflicter of the payment that dies because its other input is spent on
chain. Without it the store understates that case (the payment's coin stays
marked conflicted, never the other way) until the rebroadcast cleanup in
btcsuite/btcwallet#1631 runs. The smaller rule was chosen for the smaller
change.

### Alternative: Clean up on rebroadcast rejection only

Marking a transaction Failed when the backend reports missing inputs covers
existing phantoms and the reorg case, but only when the wallet enters live
mode. A long-running wallet keeps the phantom until then. That cleanup is a
separate change and complements this one.

## 6. Consequences

### Positive

- A confirmed replacement of an incoming payment ends the phantom while the
  wallet is live, on btcd and Bitcoin Core with every store.
- Catch-up after downtime finds the same competitor, including through BIP158
  filters for the common spend types.

### Negative and Risks

- Each recorded competitor adds a zero-value transaction to history. An
  unconfirmed competitor is also recorded, rebroadcast like other Published
  transactions, and becomes Replaced or removed if the claimant confirms.
- Neutrino catch-up already loads derived output scripts from
  `ListOutputsToWatch` for compact filter matching (except P2TR key-path and
  uncompressed-key P2PKH spends, whose derived scripts do not match the
  output). Live Neutrino foreign-input watching remains uncovered because
  `LoadWatchSet` and the live syncer emit foreign inputs with nil `PkScript`,
  and `EventSubscription.WatchOutputs` forwards only scripted outputs to
  Neutrino's spend watcher (from btcsuite/btcwallet#1621); live Neutrino
  coverage requires deriving scripts for foreign inputs there as well.
- The live path registers a claimant's inputs only after the store commits
  it. If the competitor confirms between the backend emitting the claimant
  and that registration, its block is filtered without the input, and
  catch-up does not read that block again. The rebroadcast cleanup in
  btcsuite/btcwallet#1631, which fails an unmined transaction whose inputs
  the backend reports spent, is the backstop for this window.
- Competitors that confirmed before the claimant was recorded, and the reorg
  variant, are not covered by watching alone.
- No watch rule covers a payment that dies through a foreign unconfirmed
  parent the wallet never recorded (`u2_all_unsound`): the payer's parent `p`
  is replaced on chain, so the payment's watched prevout `p:0` is never spent.
  Only the rebroadcast cleanup in btcsuite/btcwallet#1631 removes that
  phantom.
- A direct conflicter of the payment that dies through its other input leaves
  the payment's coin marked conflicted until that cleanup runs.
- On Bitcoin Core, an owned mempool transaction with a foreign input is
  delivered twice: registering its inputs makes `NotifySpent` find it as the
  mempool spender of those inputs and redeliver it. The second write is
  idempotent, and the round settles because its inputs are already in
  `liveOutPoints`.
- The live registration set grows with recorded owned mempool transactions
  until the subscription closes.
- The syncer reads each recorded mempool transaction back from the store, plus
  one read per foreign input to find recorded parents.

## 7. Implementation Overview

The SQL watch queries gain a recursive `owned_branch` CTE, seeded from the
eligible unmined rows that have a `utxos` row or spend one, and walking up
through unmined parents with a live status via `tx_inputs`. An arm over
`tx_inputs` of the branch rows then returns the prevouts that are not wallet
credits. The kvdb store applies the same walk to the legacy unmined
transactions, using its credit set to decide ownership. After each successful
unconfirmed write, the syncer reads each recorded transaction with
`GetTxDetail`, and for an owned one walks its unmined parents the same way. It
tracks the outpoints already registered on its current subscription. A
disconnect that rewinds history reloads the whole watch set on the open
subscription, so a payment that first arrived confirmed and is unmined by a
reorg has its inputs registered as well. Bitcoin Core's `NotifySpent` fetches
and redelivers each mempool spender once per call, since the spender of a
recorded transaction's inputs is that transaction itself. Store conformance
tests compare kvdb with SQLite and PostgreSQL, including the replacement
cascade and the U3 trace, and end-to-end cases replace an incoming payment
while the wallet is live and while it is stopped.

## 8. References

- [ADR 0017: Direct Wallet Chain Subscriptions](0017-manager-chain-routing.md).
- [ADR 0018: Recording Competing
  Transactions](0018-unconfirmed-transaction-candidates.md).
- [Issue 1620](https://github.com/btcsuite/btcwallet/issues/1620).
- [PR 1621](https://github.com/btcsuite/btcwallet/pull/1621) for Neutrino
  script-carrying watches.
- [PR 1631](https://github.com/btcsuite/btcwallet/pull/1631) for failing
  unmined transactions whose inputs the backend reports spent.
- The wallet transaction-graph model in `formal/lean/Formal/Wallet` of the
  diff harness, with the `cascade_growth_20`, `u3_depth1_unsound` and
  `u2_all_unsound` theorems in `Scenarios.lean`.

## 9. Addendum: Scripts of Foreign Inputs

- **Date:** 2026-12-11
- **Issue:** [Issue 1654](https://github.com/btcsuite/btcwallet/issues/1654).

### Problem

Section 3 derived the script of a foreign input with
`txscript.ComputePkScript`. That function guesses: a witness that is not
P2WPKH is read as P2WSH of its last element, and a signature script whose
last push is not a compressed key is read as P2SH. The guess is wrong for
P2TR key-path and script-path spends, uncompressed-key P2PKH spends and
P2PK spends. A compact filter commits to the scripts of spent outputs, so
with a wrong script the catch-up never fetches the block where a competitor
spends the input, commits that block as scanned, and keeps the dead
claimant (and, after the anchor rule, any recorded competitor) as unmined.
The syncer DST found this with seed `5bba6224...5d` in sqlite/cfilter mode.

### Decision

1. `db.WatchInput` derives a script only where a valid input determines it,
   and otherwise returns none. The derivation adds the two cases the witness
   fixes: a P2TR script-path spend, whose leaf script and control block give
   the output key, and an uncompressed-key P2PKH spend, which pays the hash
   of the key as given. A P2TR key-path spend, a P2PK or bare multisig
   spend, an input with no signature script and no witness (such as
   pay-to-anchor), and any shape no valid spend has, such as a P2WSH witness
   script that does not parse, get no script.
2. A compact filter scan reads every block, one at a time, while it still
   watches an outpoint without a script. Once a processed block spends that
   outpoint the scan stops watching it, and the rest of the batch goes back
   to filter matching. A full-block scan is unchanged, since it matches the
   outpoint directly.

### Rationale

A wrong script fails silently, while a missing one is visible to the scan,
which can then read the blocks itself. Reading every block until the input is spent closes
the gap for every shape at once, and its cost is bounded by how long the
claimant stays unmined during a catch-up, which is usually a few blocks.

Storing the prevout script would avoid the extra block reads, but the
wallet does not have it at the point it records most claimants. An incoming
payment arrives as a bare transaction, `Broadcast` and the PSBT finalizer
hand the store only the wire transaction, Neutrino serves no prevouts, and
the stores have no column for them, so the change would touch the schema
and the record path of all three stores. A recorded parent would give the
exact script for an input inside the owned branch, but the common case, a
payer's confirmed coin, has no recorded parent. The rebroadcast verdict of
btcsuite/btcwallet#1631 is not a substitute: it is not available on
Neutrino, and it removes the claimant only at the next live entry.

### Consequences

- A compact filter catch-up finds the competitor of every foreign input,
  including P2TR key-path spends.
- While an unmined owned-branch transaction with an underivable foreign
  input exists, catch-up fetches one block at a time until that input is
  spent. If it stays unspent to the tip, the whole catch-up reads full
  blocks, one request per block. Account rescans load the same inputs, so a
  rescan from the birthday reads every block while such a payment is
  outstanding. A phantom whose foreign input is never spent, such as the
  `u2_all_unsound` case, keeps every catch-up and rescan on full blocks
  until the btcsuite/btcwallet#1631 cleanup or the user removes it, and on
  Neutrino only the user can.
- Live Neutrino watching of foreign inputs is still uncovered, as Section 6
  records.
- The derivation reads a public key by its length and first byte, as
  `ComputePkScript` does, so a P2SH redeem script of two pushes or a P2WSH
  witness script of one argument with the encoding of a compressed key is
  read as one. A taproot spend with a leaf version other than
  tapscript, which is non-standard, is read as P2WSH.
