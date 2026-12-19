# Lean wallet conformance

These tests check the real stores against a Lean model of the wallet's
transaction lifecycle. The model lives on the `formal-models` branch under
`formal/lean/Formal/Wallet/`: `Store.lean` transcribes the SQL store's
writes and views, and `Run.lean` the syncer's block and mempool steps. Its
README (`formal/lean/README.md`) is the long-form guide to what it proves.
The tests here are the bridge from those proofs to the Go code: a theorem
about a Lean function says something about the wallet only if the wallet
computes the same thing.

There are two consumers, both in `wallet/`:

- `lean_wallet_conformance_test.go` replays fixed vectors the model emits;
- `lean_wallet_oracle_test.go` is a rapid property test that generates its
  own traces and asks the compiled model for the expected result.

## The vector tests

`wallet/testdata/lean_wallet_vectors.json` is the model's output on its
named scenarios: for each trace and watch rule, every step's watch set
before the event, the transactions delivered, and after the event the rows,
the UTXO and spendable views and the balance. `TestLeanWalletConformance`
feeds each trace to a fresh wallet on kvdb, SQLite and PostgreSQL and
compares every field at every step. `TestLeanWalletLateNotice` covers the
late mempool notices, and `TestLeanWalletBlockErrors` the block-path errors
after a missed disconnect. The minimal traces the oracle test found are kept
in `wallet/testdata/lean_wallet_oracle_cases.json` and replayed the same way,
so a finding stays covered without the oracle.

Master implements the model's `creditsOnly` watch rule. Traces under the
other rules need the foreign-input watch arm of btcwallet#1632 and are
skipped here; the `lean-wallet-conformance-1632` branch replays them on top
of that PR.

`leanKnownDivergences` lists every step where a store is expected to
differ from the model, each with a reason. A listed divergence that no
longer occurs fails the test, so the list is an exact account rather than a
growing pile of excuses.

```shell
go test ./wallet -run 'TestLeanWallet(Conformance|LateNotice|BlockErrors)'
```

`LEAN_PG_DSN` adds PostgreSQL; without it those subtests skip. To
regenerate the vectors, on the `formal-models` branch:

```shell
cd formal/lean
lake build && lake env lean --run scripts/EmitWalletVectors.lean \
	> ../../wallet/testdata/lean_wallet_vectors.json
```

## The oracle property test

`TestLeanWalletOracle` draws traces over the model's whole event alphabet
(mempool and block deliveries, disconnects, missed disconnects, drops,
rebroadcast verdicts, authored sends and their results, removes), weighted
toward the interleavings that found bugs before: a replacement then a
disconnect, a parent dying with a child, a stale verdict. For each trace it
runs the `wallet-oracle` executable to get the model's record of every
step, replays the trace against the real store with the same comparison as
the vector tests, and lets rapid shrink any divergence it can't explain.

Build the oracle on the `formal-models` branch and point the test at it:

```shell
cd formal/lean
lake build wallet-oracle
LEAN_WALLET_ORACLE=$PWD/.lake/build/bin/wallet-oracle \
	go test ./wallet -run TestLeanWalletOracle -rapid.checks=10000
```

The test is skipped when `LEAN_WALLET_ORACLE` is unset, so a build without
Lean stays green. `LEAN_PG_DSN` adds PostgreSQL here too.

## Known divergences

SQLite and PostgreSQL match the model on every step of every vector and of
every oracle trace we have run. kvdb is a different design: it keeps no
Failed or Replaced history, so its rows differ after an invalidation or a
confirmed replacement while its coins and balance agree. The test accepts
those history-only steps. Beyond them there are three kvdb gaps:

- K1: after a confirmed replacement is reorged out, a child of the deleted
  loser can be recorded again (`insertMemPoolTx` has no parent check), and
  its coin counts as spendable although the model marks it contested.
- K2: after a missed disconnect, `insertMinedTx` records a second confirmed
  spend of a foreign input next to the stale one, which the SQL stores
  refuse with `ErrTxInputConflict`. It needs an upstream fault the syncer's
  guards should prevent.
- K3: kvdb's `CreateTx` recorded an authored tx that spends a wallet credit
  a confirmed tx already spends, and marked its other inputs spent, so a
  good coin left the UTXO set until the send failed. The oracle test found
  it. btcwallet#1626 closed it: kvdb now refuses the write with
  `ErrTxInputConflict` like the SQL stores, so the K3 vector steps match the
  model and K3 is no longer an accepted shape.

All three are kvdb-only and low severity, since kvdb is deprecated and the
SQL stores get each case right.
