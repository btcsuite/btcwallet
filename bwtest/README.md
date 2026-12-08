# bwtest

`bwtest` contains the integration test harness used by `itest`.

## Overview

The harness provides:

- A shared miner (btcd) that produces blocks for all test cases.
- A configurable chain backend under test (`btcd`, `bitcoind`, `neutrino`).
- Per-subtest resources:
  - A fresh `chain.Interface` instance.
  - A fresh wallet database instance.
- Cleanup that keeps tests isolated:
  - Stops wallets created by the test.
  - Requires the miner mempool to be empty on success.

## Logs

Each test run creates a per-run log directory under `itest/test-logs`.

- Backend logs are flattened into `miner.log` and `chain_backend.log`.
- Wallet logs are written per test case as `wallet-<testname>.log`.

## Backends

Chain backends are implemented in separate files:

- `bwtest/btcd.go`
- `bwtest/bitcoind.go`
- `bwtest/neutrino.go`

The `bitcoind` backend uses ZMQ for block/tx notifications.

## Wallet Helpers

`bwtest` owns wallet creation, funding and lock policy so component tests do
not each define their own. `(*HarnessTest).NewWallet` takes a `WalletFixture`
describing what the case needs and returns the wallet with what funding
produced:

```go
func testFoo(t *bwtest.HarnessTest) {
	w, funding := t.NewWallet(bwtest.WalletFixture{
		AddrType: waddrmgr.WitnessPubKey,
		Amounts:  []btcutil.Amount{oneBTC, twoBTC},
		Unlocked: true,
	})

	// Now add tests that need a wallet with two spendable coins.
}
```

`WalletFixture` carries the funding address type, funding amounts, whether to
unlock, and whether to leave the wallet unstarted. Its zero value returns a
started, locked wallet. `WatchOnly` creates a rootless `ModeShell` watch-only
wallet.
`Seed` supplies a known seed for spendable wallets; nil and empty retain random
seed generation. It cannot be combined with watch-only setup.
`h.SeedFromTestName()` returns a test-name-derived seed without creating a
wallet. Repeated calls within a test return the same seed; different test names
use different seeds to avoid sharing funded addresses on the same chain.
`InitialAccounts` seeds a watch-only shell wallet; a non-empty slice implies
watch-only even when `WatchOnly` is false, and nil and empty slices are
equivalent. A case that selects funded coins derives its key scope from the
same `AddrType` with `KeyScope()`, so the funded scope has one authority.
`MaxConnections` bounds the SQL connection pool so a case can make operations
wait for each other through the pool; zero keeps the store default, kvdb
ignores it, and `ReloadWallet` reopens with the default pool.

`NewWallet` privately records the configuration needed to reload its wallet.
Pass that wallet to `(*HarnessTest).ReloadWallet(w)` when a component test needs
to reopen it. A successful reload consumes the old generation and returns a
fresh, registered, started, but locked replacement pointer from the same
persistent store. Use the returned pointer for a later reload.

`WalletFunding` reports the coins in `WalletOutpoints`, in the order of the
requested amounts, and whatever the funding transaction paid elsewhere in
`ForeignOutpoints`. It also reports the funding transaction itself as `Tx`, with
the block that confirmed it as `Block` and `BlockHeight`; all three are nil or
zero when the fixture funded nothing. The wallet did not author that
transaction, so a case describing how the wallet reports a received transaction
cannot reconstruct it from the amounts it asked for.

Two convenience wrappers remain for cases that need nothing else:

- `(*HarnessTest).CreateEmptyWallet`
- `(*HarnessTest).CreateFundedWallet`

Funding is also available on its own through `(*HarnessTest).FundWallet` and
`(*HarnessTest).FundWalletOfType`, and addresses through
`(*HarnessTest).NewWalletAddress` and `(*HarnessTest).NewWalletAddressOfType`.

`(*HarnessTest).FundUnimportedAccount` funds history a wallet has not seen: it
pays a test-name-derived account, confirms the payment, and only then imports
that account into a watch-only wallet. Live sync has already passed the paying
block, so only `Resync` or `Rescan` can credit the payment. It returns the
imported account's `AccountScope` as a `Rescan` target with the usual
`WalletFunding`, whose `WalletOutpoints` the wallet owns once a scan credits
them.

`(*HarnessTest).HoldChainScan` lets a case act while a historical scan is in
flight. It wraps the harness chain client, so call it before
`NewWalletManager`. `HoldAt(startHeight)` holds the next block-hash fetch
that starts at that height. `AssertEntered` waits until that fetch is held,
and `Release` lets it continue. Live blocks reach Wallets through their event
subscriptions and never take that fetch, so other Wallets keep syncing while
one scan is held. The test context also ends the hold, so a failed case can
still stop its Wallets. The wrapper hides the concrete client type, so Wallet
startup does not set a Neutrino client's birthday start time; do not use the
hold in a case that depends on it.

`(*HarnessTest).CreateTestAccount` creates a named sequential account when
account creation is fixture setup rather than the behavior under test. The
wallet must already be started and unlocked. The helper fails the current test
if creation fails or returns no account number, and it leaves lock state
unchanged.

Manager-focused tests should continue to create wallets through the Manager API
directly and register each one with `(*HarnessTest).RegisterWallet(manager, w)`
before starting it. They may register multiple wallets under one manager. At
teardown, the harness stops all registered wallets before closing each manager
once. Raw `RegisterWallet` entries are not reloadable. `ReloadWallet` is limited
to a wallet created by `NewWallet` that is the only registered wallet on its
manager, because reloading closes and replaces that manager.

## Signed Transactions

`(*HarnessTest).SignSpend` authors and signs a transaction from a wallet's own
coins. It takes a `SpendFixture` naming the inputs and the outputs, and returns
the signed transaction:

```go
tx := t.SignSpend(w, bwtest.SpendFixture{
	Inputs:  []wire.OutPoint{funding.WalletOutpoints[0]},
	Outputs: []wire.TxOut{{Value: amount, PkScript: pkScript}},
})
```

The inputs and outputs are used verbatim, in the order given, and every input is
final. Unlike `CreateTransaction` no coin selection, change or output policy is
applied, so a case can author a transaction the network is required to reject —
a dust payment, a fee the relay will not carry — which is what publication tests
need. Cases that mean to test coin selection or change should use
`CreateTransaction` instead.

The wallet must be started, synced and unlocked, and it must own every named
input.

To build a rejected output without writing down an amount that drifts from
policy, `(*HarnessTest).DustThreshold` returns the smallest amount an output
paying a given script may carry; anything below it is dust.

## Chain Backend Capabilities

Not every backend answers every question. `ChainBackend.SupportsMempoolAcceptance`
reports whether the backend under test runs the mempool acceptance check, and
each backend answers for the client it constructs so the answer cannot drift
from the implementation. Neutrino is a light client with no mempool and reports
the check as unimplemented instead of returning a verdict, so cases reach it as
`t.Backend.SupportsMempoolAcceptance()` and assert a definite result on both
sides of the split rather than skipping a backend.

## Fast Scrypt

`bwtest` sets `waddrmgr.DefaultScryptOptions` to `waddrmgr.FastScryptOptions` via
an `init()` function. Any package that imports `bwtest` (including `itest`)
automatically benefits from faster key derivation, avoiding CPU exhaustion and
timeouts — especially when running with `-race`.

## Competing Miner Branches

`SpawnTempMiner` returns a temporary miner synchronized to the harness miner's
exact best hash and height, then disconnected for isolated branch mining.
`ConnectToMiner` reconnects it. After reconnecting a longer competing branch,
call `WaitForMinerTip` with that branch's known winning hash and height before
`AssertWalletSynced`. This prevents the Wallet boundary from succeeding while
the harness miner still reports the losing tip. Wallet-owned reads after the
synchronization boundary are asserted directly without retries.

## Bitcoin Core Wallet Oracle

`NewBitcoindWallet` creates an independent watch-only Core wallet connected to
this harness's shared miner, regardless of the wallet's selected chain backend.
The harness owns the daemon and joins its RPC client during test cleanup.
`ImportBitcoindWalletScripts` imports public fixture scripts and rescans their
history. `AssertBitcoindWalletSynced` waits for Core's processed tip to match the
miner's exact hash; it does not retry observations from the wallet under test.
Oracle logs remain in a `core-wallet` subdirectory of the run's log directory.
