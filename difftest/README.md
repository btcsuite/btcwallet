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
