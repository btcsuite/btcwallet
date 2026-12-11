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
