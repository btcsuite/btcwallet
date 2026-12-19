# Bugs found by the verification tooling

This file is kept identical on #1646 (formal models), #1647 (syncer DST) and
#1649 (differential harness); edit all three.

It lists every real bug the verification work around the v0.19.0 release
found: the old/new differential harness, the syncer DST, the Lean models
and their vectors, the TLA+ and P models, the rapid Lean-oracle property
test, the lnd itest differential, the performance benchmarks, and plain
code audit and review. Each bug appears once, under the method that found
it first; the last column names the other methods that also caught it.

Severity is for lnd running on v0.19.0. "Versions" says where the bug
lives: v0.18.1, v0.19.0, or an unmerged PR. Accepted behaviour changes and
harness artifacts are not bugs and are summarized at the end.

## Differential harness and fuzzer (old v0.18.1 against new)

| ID | Bug | Severity | Versions | Status | Also caught by |
|---|---|---|---|---|---|
| F3 | Imported xpub accounts report the xpub's account index as their number, so two imports in one scope collide and a by-number selector resolves to the default account | low | v0.19.0 | open, #1644 | |
| #1643 | `AllocateNextKey` children aren't watched until the next live subscription, so a payment to one in that window is missed and its block is committed as scanned | low | v0.18.1, v0.19.0 | open, #1643 | |
| F14 | lnd signs wallet P2TR key-spend inputs with explicit `SIGHASH_ALL` (65-byte signatures) instead of `SIGHASH_DEFAULT`, adding a weight unit per input and an on-chain fingerprint | low | lnd on v0.19.0 | open, lnd#11784 | |
| F18 | Same root cause as F14: at the relay floor, the extra weight unit leaves a send one sat short of btcd's minimum relay fee on new only | low | lnd on v0.19.0 | open, lnd#11784 | |
| L1 | lnd's `InternalKeyForAddr` builds a `KeyLocator` from `AddressInfo` derivation `Account`, which is now 0 instead of `0x80000000`, so a BIP86 delivery key resolves to a 1017 key; today's only consumer reads the public key | low (latent) | lnd on v0.19.0 | not filed | |
| B1 | btcd 0.24.2 skips mempool double-spend eviction while not current, so a catching-up node keeps conflicting txns; v0.18.1 re-learns the stale loser from it as a phantom unconfirmed spend | low | btcd; v0.18.1 wallet side | not filed (btcd); new wallet is correct | |

## Syncer DST

| ID | Bug | Severity | Versions | Status | Also caught by |
|---|---|---|---|---|---|
| D1 | A competitor recorded only because it spends a watched foreign input goes back to unmined when a reorg or resync rewinds its block; when it confirms again no watch matches, so the wallet lists a confirmed tx as unmined forever and rebroadcasts it at every live entry (balances unaffected) | medium | unmerged #1632 | fixed by #1655 (stacked on #1632, merges with it), with the anchor invariant proved in Lean (`runMBA_anchored`, `runMBA_watched` on #1646); seeds held in `TestSyncerDSTKnownFailures` (#1647) | Lean model (model-side result below) |
| CF1 | Compact filter catch-up derives a foreign input's spent script from its witness, which is wrong for P2TR and uncompressed-key P2PKH spends, so the block where a competitor spends that input is never fetched and the claimant stays unmined (ADR 0022 notes the gap) | medium | unmerged #1632 | open, #1654 | |

## Lean model and its vectors

| ID | Bug | Severity | Versions | Status | Also caught by |
|---|---|---|---|---|---|
| K1 | kvdb: after a confirmed replacement is reorged out, a child of the deleted loser is recorded again (`insertMemPoolTx` has no parent check) and its coin counts as spendable although it's contested | low | v0.19.0 (kvdb) | open, #1653 | rapid oracle |
| K2 | kvdb: after a missed disconnect, `insertMinedTx` records a second confirmed spend of a foreign input next to the stale one; the SQL stores refuse it | low | v0.19.0 (kvdb) | open, #1653 | |
| M1 | kvdb: children of seed-derived accounts report master fingerprint 0 while the account reports the real root | low | v0.18.1, v0.19.0 (kvdb) | fixed, #1633 by #1634 (merged) | |
| A11 | `CalcSatPerKVByte` computes `fee*1000` unchecked before the max-rate check, so an absurd sat/vbyte input wraps to a small rate | low | v0.19.0 | not filed | code review |
| CE1 | v0.18.1 under-estimates the fee when the change output pushes the output count across the 253-output varint boundary | low | v0.18.1 | fixed in v0.19.0 | |
| D1 (model) | Model-side result for the DST's D1. The raw owned-branch model strands the competitor too (`d1_raw_strands_competitor`, `d1_raw_late_notice_strands_competitor` in `Scenarios.lean`). `Anchor.lean` adds the anchor invariant (a foreign row exists only while a live owned-branch row anchors it) and proves the anchored step keeps it on every trace without a missed disconnect, disconnects, verdicts, deletes and sends included (`runMBA_anchored`, `runMBA_watched`, `runDA_inv`, `runDA_safe`, `runDA_watched`, `anchored_prune`, `Inv.prune`, `XInv.prune`), and that it lists nothing stale on the D1 traces (`d1_anchored_no_stale`, `d1_anchored_keeps_live_competitor`, `d1_anchored_late_notice`) | medium | unmerged #1632 | proved on #1646; the Go fix is #1655 | syncer DST (first finder) |
| W1 | #1632's first watch rule (watch the inputs of every unmined tx) grows without bound under an RBF cascade, and plain depth 1 leaves a phantom coin through a recorded non-owned parent | medium | unmerged #1632 (earlier revision) | fixed in #1632 by the owned-branch rule (ADR 0022) | |

## TLA+ and P models

| ID | Bug | Severity | Versions | Status | Also caught by |
|---|---|---|---|---|---|
| T1 | kvdb: a mempool notification for a tx that lost to a confirmed double spend, read after the winner's block, re-inserts the loser as an unmined spend (phantom unconfirmed coin) | medium | v0.19.0 (kvdb) | fixed, #1625 by #1626 (merged) | syncer DST |
| N1b | The first revision of the neutrino spend watch fix missed a re-confirmation after a one-block reorg detached the recorded spend | high | unmerged #1621 (earlier revision) | fixed in #1621 before merge | |
| T2 | Neutrino: a spend confirmed before a restart and reorged out after it isn't in the outpoint watch set, so its re-confirmation is missed | medium | v0.18.1, v0.19.0 | fixed by #1621 (merged) | |

## Rapid Lean-oracle property test

| ID | Bug | Severity | Versions | Status | Also caught by |
|---|---|---|---|---|---|
| K3 | kvdb: `CreateTx` records an authored tx that spends a wallet credit a confirmed tx already spent, and marks its other inputs spent, so a good coin leaves the UTXO set until the send fails | low | v0.19.0 (kvdb) | fixed by #1626 (merged); no longer reproduces on master | |

## lnd itest differential

133 lnd itests on three backends and three databases, old against new (1,995
runs, then 798 on the fix stack), found no wallet divergence. It found one
integration bug:

| ID | Bug | Severity | Versions | Status | Also caught by |
|---|---|---|---|---|---|
| I1 | #1621 changed the exported `chain.EventSubscription.WatchOutputs` signature, which breaks lnd's build at its `noChainEventSub` stub | low | btcwallet master | open, lnd#11785 | |

## Performance benchmarks

| ID | Bug | Severity | Versions | Status | Also caught by |
|---|---|---|---|---|---|
| PF1 | The `owned_branch` CTE evaluates `eligible_transactions` a second time, so the SQL watch-set loaders get 13-108% slower | medium | unmerged #1632 | open, #1639; fix in #1655 (stacked on #1632) | |
| PF2 | kvdb `LeaseOutput` and `ReleaseOutput` build the whole UTXO set to check one outpoint: 31µs on v0.18.1, 67ms on v0.19 at 10k UTXOs | medium | v0.19.0 (kvdb) | open, #1639, fix #1640 (open) | |
| PF3 | kvdb `CreateTransaction` and `FundPsbt` with an explicit coin list are 5-7x slower than v0.18.1 | medium | v0.19.0 (kvdb) | open, #1639, fix #1641 (open) | |
| PF4 | kvdb `ListTxns` is 28-37% slower, mostly from deriving and validating private keys on ownership reads | low | v0.19.0 (kvdb) | open, #1639 | |
| PF5 | Peak memory during catch-up is about 14x higher than v0.18.1 (66MB to about 1GB), from unbounded block batches | medium | v0.19.0 | open, #1639 | |

## Code audit and review

| ID | Bug | Severity | Versions | Status | Also caught by |
|---|---|---|---|---|---|
| U1 | Dead unmined txns are never pruned when their competitor isn't wallet-relevant: a replaced-away incoming payment stays as a phantom unconfirmed coin that coin selection can pick | high | v0.19.0 | open, #1620; fixes #1631 and #1632 (open) | differential harness, TLA+ model, Lean model, syncer DST |
| R1 | After a btcd websocket reconnect the tx filter isn't reloaded while the syncer keeps advancing, so every later deposit is missed and a restart doesn't recover them | high | v0.19.0 | open, fix #1539 with btcd#2697 (open) | differential harness |
| N1 | Neutrino never watches outpoints held before a restart, so a confirmed spend that pays nothing back to the wallet is never recorded | high | v0.19.0 | fixed, #1619 by #1621 (merged) | P model |
| P1 | On a pruned bitcoind, catch-up fetches blocks with raw `getblock` and no peer fallback, so it never completes | high | v0.19.0 | fixed, #1623 by #1624 (merged) | |
| S1 | Remote-signer watch-only wallets created by v0.18.1 (imported accounts with fingerprint 0) can't derive signing info, so their coins can't be spent | high | v0.19.0 (kvdb) | fixed, #1628 by #1630 (merged) | differential harness, Lean migration vectors |
| A1 | Overflowing the 100-event block buffer stops the wallet for good | high | v0.19.0 | fixed, #1627 by #1629 (merged) | syncer DST (blind) |
| A4 | kvdb wallets don't watch the change of `FundPsbt` and `CreateTransaction` at authoring, so a PSBT published outside lnd leaves its change unwatched | medium | v0.19.0 (kvdb) | fixed, #1636 by #1638 (merged) | fuzzer, syncer DST |
| A12 | A disconnect seen mid-batch makes the sync loop back off exponentially, and the backoff only resets after ten stable minutes, so routine reorgs delay sync by minutes | medium | v0.19.0 | open, #1637 | fuzzer |
| A6 | The `lightninglabs/migrate` SQLite driver maps any `Version()` error to `NilVersion` and then writes version 1 as dirty, so the wallet won't open until the table is fixed by hand | low | v0.18.1, v0.19.0 (shared with lnd) | open, fix belongs in the migrate fork | Lean migration model |
| B2 | btcd's "failed to validate input" maps to `ErrScriptVerifyFlag`, so the publisher deletes a tx even when it's consensus-valid (v0.18.1 removed on any rejection) | low | v0.19.0 | not filed | |

## Not bugs

Accepted behaviour changes, each waived in the harness with a written
reason: `FetchTx` returns `(nil, nil)` for an unknown tx,
`GetTransactionDetails` reports block time, `ListAddresses` counts leased
outputs, P2TR `FundPsbt` inputs drop the legacy BIP32 derivation field,
`ListAccounts` reports the real fingerprint and drops the 1017 pseudo
account, the imported tapscript compressed flag, last-unused address
ordering, the one vbyte smaller fee from the fixed witness count estimate
(F2), `FinalizePsbt` dropping `NonWitnessUtxo` on segwit inputs (F1), leases
on spent outputs (F6), error mapping and precedence differences (F4, F5,
F8), nanosecond lease expiry (F9 to F13), and on the fix stack the root
fingerprint on kvdb children (F15) and the immediate drop of a replaced
payment (F16). Three design questions from the Lean model (user delete of
an accepted tx, a retained child of an evicted parent, authored change
listed before the send) are in #1645. F17 and the fuzzer's other stops were
btcd test-environment or harness artifacts, fixed in the harness.

## Summary

| Method | Bugs found first |
|---|---:|
| Differential harness and fuzzer | 6 |
| Syncer DST | 2 |
| Lean model and its vectors | 6 |
| TLA+ and P models | 3 |
| Rapid Lean-oracle property test | 1 |
| lnd itest differential | 1 |
| Performance benchmarks | 5 |
| Code audit and review | 10 |
