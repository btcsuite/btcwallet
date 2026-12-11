# difftest

`difftest` compares lnd's wallet behavior before and after lnd adopted the
rewritten btcwallet. The same driver source is built twice, once inside an
lnd tree from before the adoption (`walletdiff_old`) and once inside a tree
from after it (`walletdiff_new`). Each build is a process that serves lnd's
`WalletController`, `SecretKeyRing` and `Signer` over JSON lines.

The tests start one btcd node, open a wallet in each process from the same
seed, send both the same operations, and compare the answers:

- successful results are compared as canonical JSON;
- failures are compared by the error sentinels they match, not message text;
- a difference that is an intended behavior change is accepted only through a
  normalizer or waiver that states why, and it is still written to
  `divergences.json` in the work directory.

Two versions of one module cannot be linked into one binary, which is why each
version runs in its own process.

## Running

```sh
LND_OLD=/path/to/lnd-before LND_NEW=/path/to/lnd-after \
OUT=/tmp/walletdiff ./difftest/run.sh -run TestWalletDiffBasic
```

`btcd` must be on `PATH`. `OUT` keeps each run's wallets, driver logs and the
divergence report.

## Fuzzing

`TestWalletDiffFuzz` runs a seeded random sequence of lnd-level operations
(addresses, deposits, mining, sends, PSBT flows, leases, labels, key
derivation, imports, restarts and reorgs) against both wallets and compares
their state after every step.

```sh
WALLETDIFF_SEED=42 WALLETDIFF_STEPS=200 LND_OLD=... LND_NEW=... \
OUT=/tmp/walletdiff ./difftest/run.sh -run TestWalletDiffFuzz
```

The seed is logged when it is not set. Each step draws from its own
generator seeded by the seed and the step number, so `WALLETDIFF_ONLY=3,7,12`
replays only those steps with the same choices, which is how a failing
sequence is minimized. The run stops at the first divergence no waiver
explains (`WALLETDIFF_CONTINUE=1` keeps going) and dumps both wallets' coins,
leases and known transactions to `actions.log`; `WALLETDIFF_DUMP=1` dumps them
at the end of a passing run too. `fuzz-report.json` holds the seed, the action
log and every divergence.

## Testing a fix stack

`WALLETDIFF_FIXED=1` says the new driver is built on btcwallet with the open
fixes applied. The waivers and fuzz steering for the bugs those fixes cover
(ledger U1, N1, R1, P1, S1, A1, A4/F7 and T1) are then off: the dead-unmined,
PSBT-external and reconnect scenarios compare without their waivers, the
fuzzer lets either wallet publish first, a dead unmined transaction new keeps
for more than thirty seconds fails the run, and a new wallet that is still
behind six minutes past A12's backoff fails it as well. Intended changes and
bugs with no fix yet (A12, old's B1) keep their waivers.

## Setting up the lnd trees

The harness never builds lnd itself; it drops the driver into two lnd
checkouts and builds a binary inside each, so each driver links the
btcwallet that tree's `go.mod` resolves. `run.sh` copies `driver/*.go` into
`$LND/cmd/walletdiffdriver` in each tree, builds it with the
`walletdiff_old` or `walletdiff_new` tag, and runs the scenarios with the
`walletdiff` tag. The tag keeps the package out of a plain `go test ./...`,
since it needs lnd and a `btcd` binary.

The reference points for the v0.18.1 to v0.19.0 comparison were:

- old: lnd `cad7abb780`, the first parent of the merge of lnd#11719,
  which pins btcwallet `v0.18.1`;
- new: lnd master `4abb0a82c8`, which pins btcwallet `v0.19.0`.

A worktree of each is enough:

```sh
git -C ~/lnd worktree add ../lnd-walletdiff-old cad7abb780
git -C ~/lnd worktree add ../lnd-walletdiff-new 4abb0a82c8
LND_OLD=~/lnd-walletdiff-old LND_NEW=~/lnd-walletdiff-new \
OUT=/tmp/walletdiff ./difftest/run.sh -run 'TestWalletDiff(Basic|Upgrade)'
```

To test btcwallet changes, point the new tree at a local checkout with a
`replace github.com/btcsuite/btcwallet => /path/to/btcwallet` in its
`go.mod` (plus any submodules the change touches), and set
`WALLETDIFF_FIXED=1` when the checkout carries the fix stack.

## Scenarios

| Test | What it drives |
|---|---|
| `TestWalletDiffBasic` | addresses, deposits, sends, PSBT funding and signing, leases, labels, key derivation, ECDH and signing |
| `TestWalletDiffUpgrade` | an old lnd `wallet.db` opened by new lnd, then reopened by old |
| `TestWalletDiffWatchOnlyUpgrade` | the same for a remote-signer watch-only wallet (S1) |
| `TestWalletDiffSeedRestore` | old and new each restore the seed of a wallet old built history on |
| `TestWalletDiffBlockBurst` | a burst of blocks past the 100-event subscription buffer (A1) |
| `TestWalletDiffReorg` | a second btcd forks the chain, including a confirmed spend that loses to a competitor |
| `TestWalletDiffReorgBackoff` | reorgs during catch-up and the sync loop's growing retry backoff (A12) |
| `TestWalletDiffDeadUnmined` | an incoming payment replaced away by its sender (U1, btcwallet#1620) |
| `TestWalletDiffPsbtExternal` | a wallet-funded PSBT published outside lnd (A4, btcwallet#1638) |
| `TestWalletDiffReconnect` | a TCP proxy severs the btcd websocket (R1, btcwallet#1539) |
| `TestWalletDiffFuzz` | the seeded random sequence described above |

## Waivers

A divergence passes only through a normalizer or a waiver with a written
reason. There are three kinds:

- intended changes, such as `GetTransactionDetails` reporting block time,
  `FetchTx` returning `(nil, nil)` for an unknown tx, `ListAddresses`
  counting leased outputs, the real master fingerprint in `ListAccounts`,
  and the one vbyte smaller fee estimate from the fixed witness count;
- bugs with an open fix, waived through `waiveUnfixed`, so
  `WALLETDIFF_FIXED=1` turns them into failures;
- bugs with no fix yet (A12) and old-side bugs (B1, btcd keeping a stale
  double spend in its mempool while it catches up), which keep their
  handling either way.

Every waived divergence still lands in `divergences.json` with its reason,
so a run's report lists exactly what was accepted.

## What it found

The full list of bugs from every verification method, this harness
included, is in
[verification_findings.md](../docs/developer/verification_findings.md).

Against v0.19.0 the harness reproduced U1 (btcwallet#1620), R1
(btcwallet#1539), S1 (btcwallet#1628), A1 (btcwallet#1627) and the
neutrino outpoint watch gap (btcwallet#1619), and it turned up the
latent `InternalKeyForAddr` key family change on the lnd side.

The fix stack soak ran new lnd on master plus the open fixes (#1631, #1632,
#1638 and #1539 with btcd#2697) against old lnd on v0.18.1, with
`WALLETDIFF_FIXED=1`, 300 fuzz steps per seed and ten workers. It first
replayed the 73 seeds that had failed in earlier runs, then ran 2,009 new
seeds. 1,960 passed in full and 45 ended on a known divergence: 33 old-side
B1 publishes from before the harness skipped them, 9 old-side dead unmined
txns and 3 A12 stalls that recovered after the backoff. The four non-zero
exits were two harness gaps (since fixed), one send at the relay floor that
only old gets relayed (waived as a fee estimate difference) and one btcd
start flake that passed on rerun. No fixed bug fired again, and there was no
dead unmined tx and no stopped wallet on the new side: zero unexplained
divergences.
