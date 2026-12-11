# Syncer deterministic simulation test

The syncer DST runs the production `Manager`, `Wallet`, controller loop and
syncer against a scripted chain backend inside a `testing/synctest` bubble.
A seed drives the whole run, so any failure it reports replays exactly from
its hex string. This document covers what the DST checks, what it can't,
how to run it, and how to extend it.

The code lives in three files:

- `dst_chain_test.go`: the simulated backend, a scripted block tree that
  implements `chain.Interface` and `chain.EventSubscription`.
- `dst_harness_test.go`: the runner, the ops, the model and the checker.
- `dst_test.go`: the entry points, the corpus and the known failures.

## What runs for real

Everything above `chain.Interface` is production code: wallet creation from
a seed, address derivation, coin selection, `CreateTransaction`,
`FundPsbt`, `Broadcast`, leases, rescans, the controller's retry loop, the
syncer's catch-up, live mode, reorg handling and rebroadcast, all of it over
the real kvdb (bbolt) and SQLite stores. The seed's mode byte picks the
store and the scan method (full blocks or BIP 158 filters).

The simulated backend keeps the production contracts that matter for the
wallet: the 100-event block buffer and its overflow retirement, best-effort
mempool delivery into a 1000-entry buffer, outpoint and script watches with
auto-indexing of matched outputs, Bitcoin Core reject strings and
`MapRPCErr`, mempool eviction of conflicts and their descendants, and
displaced txns returning to the mempool after a reorg. Filters are real
BIP 158 filters built from the blocks.

The runner drives one op per step, then waits for the bubble to go idle,
so the interleaving of ops and backend events is a function of the seed.
Same-instant ordering that production leaves to map iteration (the
rebroadcast order, the mempool order a miner sees) is canonicalized in the
harness, never in production. The syncer's own select between its block
and mempool channels stays random; the checker treats a mempool record
still unread when a block arrives as delivered after it, and the
double-run sample catches any trace that depends on it.

## What it checks

After every op, once the wallet has converged on the canonical tip, the
checker compares the wallet against a model derived from the canonical
chain:

- every mined wallet tx sits in the same block on the canonical chain, and
  every canonical tx that pays or spends a wallet output is recorded as
  mined;
- the wallet's confirmed UTXOs are exactly the canonical unspent wallet
  outputs, less those claimed by an active unmined wallet tx;
- no active unmined tx is confirmed, conflicts with a canonical spend the
  wallet can see (one that touches its coins or that it recorded), or
  descends from such a loser;
- no active unmined tx survives a missing-inputs verdict the backend
  computed after its conflicting spend confirmed and then delivered,
  unless a parent the wallet recorded is still unconfirmed (the
  rebroadcast cleanup contract of btcwallet#1631). On kvdb, a mempool
  record delivered after the verdict re-records the tx, so there only a
  verdict newer than the last delivery counts.

A replaced payment the wallet stops listing is correct: the model only
asks for canonical outputs, so a payment whose replacement confirmed simply
drops out of it. Two unmined claimants of one input are also correct, since
ADR 0018 keeps every unconfirmed claimant until a competitor confirms.

A heal phase then turns every fault off and waits, in bounded virtual
time, for the wallet to converge. It never restarts the wallet. It first
waits without mining, so a wallet that needs a new block to notice the tip
fails, and only then mines one block. About one swarm seed in 16 (picked
by its hash, or every seed with `-dst.double`) runs twice, and the two
traces, including the final state, must match.

## What it can't check

The DST stops at `chain.Interface`. It does not run the bitcoind, btcd or
Neutrino clients, so client bugs such as the pruned-block fallback of
btcwallet#1624 are checked only against the client's contract. It doesn't
validate scripts or signatures, so a FundPsbt result is published unsigned.
It doesn't cover PostgreSQL or the RPC servers, and its fake witnesses
mean filter scans can never derive the script of a foreign input, so it
exercises the btcwallet#1631 backstop for that case more than a real wallet
would.

The checker ignores unconfirmed balances, except through the verdict check
above. An unmined phantom the backend never refuses, such as an incoming
payment whose replacement confirmed while no watch covered it and no
rebroadcast has happened since, passes.

The stale-verdict race in the rebroadcast cleanup (a missing-inputs reply
that arrives after a reorg brought the tx's inputs back) has a fault, a
stall that holds the first refusing TestMempoolAccept reply, but the swarm
rarely reaches it: the wallet must hold a doomed unmined tx at a live entry
while the stall is armed, and the cleanup removes such a tx at the first
entry; over 360,000 seeds it was armed 20,584 times and held a reply 35
times. A held reply also splits the wallet's map-ordered rebroadcast loop
across steps, so with two or more doomed txns, or two conflicting claimants
on either side of the stall, such a seed can show up as `NONDET`.

Three named excuses cover known gaps. Each matches one state, each use is
counted, and the swarm logs the first 50 seeds of each kind:

- `lagged-best-block`: the wallet trusted a `GetBestBlock` answer that lagged
  the tip after the last block was published, so only the next block can
  reveal the tip. This is backend policy, not a wallet bug.
- `kvdb-external-input-loser`: on kvdb, a mempool loser whose contested
  input belongs to the sender, delivered (or still unread) after the
  winner's block. wtxmgr indexes only spends of wallet outputs, so
  btcwallet#1626 can't reject it, and btcwallet#1632 watches its input only
  once it's recorded, after the winner confirmed. The btcwallet#1631
  cleanup removes it at the next entry into live mode, and the excuse ends
  once the backend refuses it.
- `kvdb-dead-descendant`: on kvdb, a child delivered (or still unread)
  after the block that killed its parent. wtxmgr removed the parent and
  keeps no record to check the child against; the SQL stores reject the
  write. Like the previous excuse, it ends once the backend refuses the
  child.

## Running it

The corpus runs every regression and smoke seed twice and compares traces.
It's part of `go test ./wallet`:

```
go test ./wallet -run '^TestSyncerDSTCorpus$'
go test ./wallet -run '^TestSyncerDSTKnownFailures$'
```

`TestSyncerDSTKnownFailures` holds minimized seeds of open production bugs.
Each must still fail with its recorded message, so when a fix lands the test
says so and the seed moves to the corpus.

A swarm draws seeds from a generator seed. Without `-dst.keepgoing` it stops
at the first failure and prints the seed:

```
go test ./wallet -run '^TestSyncerDSTSwarm$' -dst.swarm=20000 -dst.seed=1 \
	-dst.keepgoing -v
```

The swarm logs `FAILSEED` and `NONDET` lines as it goes, `PROGRESS` every
500 runs, and at the end a `MODE` line per store and scan method (runs,
passes, failures, excused runs, double runs, nondeterministic runs), an
`EXCUSE` count per kind and an `OP` count per trace line kind. The op
counts show whether a fault class fires at all. `-dst.log` prints the trace
of every swarm run.

Replay one seed with its trace, and add `-dst.prodlog=debug` to interleave
the wallet's own logs, or `-dst.double` to check it for determinism:

```
go test ./wallet -run '^TestSyncerDSTReplay$' -dst.replay=0006000001060215 \
	-v -dst.prodlog=debug
```

Each run builds its databases under `TMPDIR`, and on a laptop the fsyncs
dominate. A RAM disk makes a run CPU bound and about six times faster:

```
diskutil erasevolume APFS dstram $(hdiutil attach -nomount ram://4194304)
TMPDIR=/Volumes/dstram go test ./wallet -run '^TestSyncerDSTSwarm$' ...
```

Each swarm process uses one core (the harness pins `GOMAXPROCS(1)`), so a
campaign runs one process per generator seed.

## Seed format

Byte 0 selects the mode: `byte % 4` picks kvdb/full, kvdb/cfilter,
sqlite/full or sqlite/cfilter. Bytes 1 and 2 are a little-endian fault mask
with one bit per class. Each further byte, up to 40, is an op: `byte % 16`
selects it and `byte / 16` is its argument. An op whose class is masked off
does something honest instead, usually mining a block, so every seed keeps
moving. The run's generator is seeded from the hash of the raw seed, so
changing any byte, the mask included, changes every draw.

| Op | Action | Class |
|---:|---|---|
| 0 | new address | |
| 1 | deposit through the mempool | |
| 2 | mine 1 to 3 blocks | |
| 3 | deposit in a block, sometimes a coinbase | |
| 4 | wallet send, via Broadcast or published externally | send, external |
| 5 | reorg, loud, quiet or skipping | reorg, quietReorg |
| 6 | confirmed double spend, or mempool replacement | conflict, replace |
| 7 | block burst past the event buffer | burst |
| 8 | hold or release mempool notifications | reorder |
| 9 | RPC failures, a stalled RPC, or a late acceptance verdict | rpc, replace |
| 10 | lagging best block, or a pruned backend | lag, pruned |
| 11 | restart, with blocks or a reorg while down | restart |
| 12 | source shutdown and restart | sourceClose |
| 13 | lease or release an output | |
| 14 | targeted rescan or full resync | rescan |
| 15 | sleep, rawtx copies of blocks, relay or expire a tx | rawTx, replace |

The fault bits, from bit 0: send, reorg, conflict, burst, reorder, rpc, lag,
restart, sourceClose, rescan, rawTx, quietReorg, dupConnect, replace,
external, pruned. dupConnect has no op of its own: it redelivers a recent or
stale block after one mine in four.

## Adding a fault

A fault enters through a production boundary, never by writing wallet
state. Most go into the simulated backend: give `simChain` a field, consult
it in the `chain.Interface` method it affects, and clear it in `heal` unless
it models a lasting property of the backend (a pruned node stays pruned).

Then give it a class bit and an op. Bits 0 to 15 are all taken, so a new
fault joins an existing class or takes an argument range of an existing op.
Gate it on its class and draw from the generator only when the class is on,
so seeds without it decode as before. Record a trace line for it, check
that the swarm's `OP` counts show it firing, and run the corpus to make sure
existing seeds keep their meaning. If an existing seed changes, re-encode it
and check that it still fails on the code before its fix.

The last step is the recall check: revert the fix the fault was built for
in a scratch worktree and run the generic swarm with `-dst.seed=1`. A fault
that only finds its bug through a hand-written seed is worth less than one
the swarm finds blind.

## What it has found

The bugs every verification method found, this one included, are listed
in [verification_findings.md](../docs/developer/verification_findings.md).

Two bugs were found blind, by the generic swarm before their fixes
existed, on an earlier version of the harness:

- A1 (btcwallet#1627, fixed by btcwallet#1629): a burst of more than 100
  blocks overflowed the block event buffer and the controller stopped the
  wallet for good. Found in 4, 10, 5 and 3 runs on generator seeds 1 to 4.
- T1 (btcwallet#1625, fixed by btcwallet#1626): on kvdb, a mempool
  notification for a send that lost to a confirmed double spend arrived
  after the block and put the loser back as an unconfirmed spend. Found at
  run 393 of generator seed 3.

On the current harness, the generic swarm on generator seed 1 finds each
fix's bug blind once the fix is reverted: A1 at run 4, the btcwallet#1631
cleanup at run 23 (the verdict check), btcwallet#1638 at run 431 (kvdb
misses the spend of externally published change) and T1 at run 7503. A
revert of btcwallet#1632 isn't seen in 8000 runs, since the btcwallet#1631
cleanup removes the phantoms it leaves at the next live entry.

A run of the stack the night of 2026-12-11 also found a regression in
btcwallet#1632, which `TestSyncerDSTKnownFailures` holds on all four
modes: a competitor the wallet recorded only because it spent a watched
foreign input goes back to unmined when a reorg or a resync rewinds its
block, and when the new chain confirms it again no watch matches it, so
the wallet lists a confirmed tx as unmined for good and rebroadcasts it at
every live entry. The rollback paths are `wtxmgr.Store.Rollback` on kvdb
and `RewindWallet`/`DisconnectBlock` in
`wallet/internal/db/sqlite/txstore_rollback.go`.

That run covered 360,000 seeds on the final harness, six generator seeds
of 60,000 each, plus about 115,000 on earlier versions of the night's
harness:

| Mode | Runs | Pass | Fail | Excused | Double runs | Nondet |
|---|---:|---:|---:|---:|---:|---:|
| kvdb/full | 90,352 | 82,944 | 432 | 6,976 | 5,613 | 1 |
| kvdb/cfilter | 89,872 | 82,365 | 473 | 7,034 | 5,440 | 1 |
| sqlite/full | 89,675 | 82,413 | 419 | 6,843 | 5,690 | 0 |
| sqlite/cfilter | 90,101 | 82,578 | 523 | 7,000 | 5,606 | 0 |

All but one of the 1,847 failures were the btcwallet#1632 regression. The
other was a harness bookkeeping gap in the verdict check, now fixed. The
excuses fired 28,076 times for `lagged-best-block`, 123 for
`kvdb-external-input-loser` and 8 for `kvdb-dead-descendant`. Of the two
nondeterministic seeds, one differs only in which rebroadcasts the backend
logged (`0511e5...0705`, the wallet's map-ordered rebroadcast) and the
other in whether a late kvdb loser is excused (`10a718...c8a5`, the
syncer's random select); both pass.
