# Benchmark reproducibility

Use the [methodology](methodology.md) for comparison scope, the
[datasets guide](datasets.md) for shared fixture layouts and prebuilt `v1`
archives, and the [record template](template.md) for results. Run evidence
owns actual commands, source revisions, dates, orders and exceptions.

## Shared node datasets

These are the populated Wallet sizes for every shared case. The
[case builder](../../../wallet/internal/bwtest/bench_cases.go) fixes the seed,
accounts, address/key paths and normalized transaction history across backends.

| Parameter | smoke | small-node | medium-node | large-node |
| --- | ---: | ---: | ---: | ---: |
| Initial 1 BTC deposits | 1 | 1 | 10 | 100 |
| Channels | 20 | 100 | 1,000 | 10,000 |
| Cooperative closes | 18 | 98 | 980 | 9,800 |
| Force closes | 2 | 2 | 20 | 200 |
| Pending HTLCs at force close | 20 | 20 | 200 | 2,000 |
| Derived scoped accounts | 260 | 260 | 260 | 260 |
| Ordinary payment/change addresses | 43 | 203 | 2,030 | 20,300 |
| Channel keys | 121 | 601 | 6,001 | 60,001 |
| Total address/key records | 164 | 804 | 8,031 | 80,301 |
| Wallet transaction records | 44 | 204 | 2,040 | 20,400 |
| Final confirmed tip | 42 | 202 | 2,020 | 20,200 |
| Final spendable P2TR outputs (UTXOs) | 21 | 101 | 1,010 | 10,100 |
| Final owned value (sat) | 97,913,654 | 89,636,054 | 896,360,540 | 8,963,605,400 |

The 260 derived accounts comprise four ordinary default accounts (one per
BIP44/49/84/86 scope) and 256 scope 1017 key-family accounts. Reserved imported
pseudo-accounts exposed by legacy APIs are excluded. Ordinary addresses include
receiving, change and closing/sweep branches; they exclude channel keys.
`NumAddresses` is that ordinary-address count. Total address/key records include
both categories; an API's filters determine which records it returns.

`AddressBatches` defines nine allocation groups: three ordinary
address branches and six channel key families. Families 0–4 allocate one key
per channel; family 5 includes one extra unused index-zero allocation per Wallet
to match [lnd's revocation producer][lnd-revocation]. This models the reference
node's key usage and does not change btcwallet's production allocator.

New fixtures are checked after seeding and before saving: account count,
committed branch allocation counters, ordinary-address total, transaction total
and current UTXO count. Transaction checks include confirmed and unconfirmed
records. These checks are outside measurement and do not repeat for cached
restores; they do not enumerate every address or calculate its balance.

Larger cases repeat the observed one-deposit history with fixed accounts and
distinct scripts, outpoints, contracts and ordered timestamps. Transactions are
unsigned; foreign contracts preserve types and ownership without channel replay.
Each confirmed record has one distinct synthetic block height, so height-range
reads see one Wallet transaction per block and the tip equals the confirmed
record count. Each deposit retains two unconfirmed force closes and one unused
ordinary address. This ordering does not reproduce real block packing, maturity
or mining cadence. Real lnd may combine sweeps or choose other fee inputs; these
model sizes do not predict user populations.

## Docker environment

The reference setup uses an Apple M1 Max host (`arm64`) with Docker 29.6.2
and `linux/arm64` benchmark containers. This identifies the reference setup,
not every historical collection. Keep each collection's actual CPU model,
benchmark GOOS/GOARCH, Docker version and source revisions in its run evidence.
Hardware details stay here and in that evidence; API reports link here.

Compare backends on the same host and architecture within a collection. Other
measured platforms can use separate collection records and matched baselines.
Keep their samples separate. Both absolute values and ratios can change across
CPUs and architectures; a speedup factor applies to its measured environment.

| Component | Image and settings |
| --- | --- |
| Wallet client | `golang:1.27.3-bookworm`; 1 CPU, 4 GiB for reads or 16 GiB for start-to-synced, no swap, GOMAXPROCS=1, CGO=0, `-buildvcs=false -trimpath -p=1`. |
| Bitcoin Core (startup only) | `lightninglabs/bitcoin-core:30`, version 30.2, digest `sha256:844f2a308e243ce3aa3df7918bd2fe230259419280f7826a62b896510ad3dcbd`, 1 CPU, 12 GiB, no swap, regtest, `-disablewallet -txindex -blockfilterindex=1 -mocktime=2100000000`, RPC/ZMQ. |
| PostgreSQL | `postgres:18-alpine`, version 18.4; 1 CPU, 1 GiB, same-host bridge TCP, `fsync=on`. |
| SQLite | Embedded in the client; WAL, native `synchronous=FULL`, foreign keys, 5s busy timeout. Both SQL pools use the normal 25-connection limit. |

PostgreSQL has an additional server quota outside the Wallet client limits:
client 1 CPU plus server 1 CPU, while embedded backends share the client's
1 CPU. These are CPU-time limits, not dedicated cores. Server work still enters
`ns/op`; see the [measurement boundary](methodology.md#measurement-boundary).
The containers communicate on the same Docker host/VM. This measures local
bridge transport; it does not simulate off-host PostgreSQL network latency.

Earlier collections used Testcontainers' `fsync=off` default. The fixture now
keeps native durable synchronization enabled. Preserve each historical run's
settings and measured source identity. These read results do not measure durable
write throughput.

The [runner](../../../scripts/benchmark.sh) pins the client digest to
`sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0`.
The [PostgreSQL setup](../../../wallet/bench/setup_postgres_test.go) pins the
server digest to
`sha256:9a8afca54e7861fd90fab5fdf4c42477a6b1cb7d293595148e674e0a3181de15`.
Source is read-only. Database storage is inside the Docker VM; build/module
caches use `/tmp/go-build-cache/benchmark` on the host.

## Full read collection

The read reports use the pinned Docker environment above. Both kvdb
implementations use fixture version 2. Each sample restores a private copy of
its saved snapshot.

Repeated results use the median of eight serial samples per backend by
default. Repeated-item and List methods use a three-second target by
default. Different-item and not-found groups use 50 measured calls and
a separate untimed first call.

`ListAddresses` uses eight samples for small-node, four for medium-node,
and one diagnostic sample for large-node. The
[listing schedule](#listaddresses-collection) gives the call counts and
run order.

## Full write collection

Reproducing the published write reports requires a worktree checked out at their
exact measured revision (`54b2a026a2b095fdd3341e198422141b2949be29`, collected
on `master` revision `d47a89b96bcabef60de787258c1a4aa84331cb8e`) against an
isolated Docker fixture volume (`btcwallet-write-bench-d47a89b96`), keeping
saved snapshots read-only across private restorations. The kvdb snapshots
(`lnd-wallet/v2/kvdb`) were reused from the prebuilt `v1` archive
(`lnd-wallet-v2-kvdb.tar.gz`), while the SQLite (`3a8d0188...`) and PostgreSQL
(`882c8bcb...`) snapshots were seeded once at that measured revision because
migration `000010_drop_outputs_to_watch` changed both SQL schema keys beyond the
published `v1` SQL archives. Verify that `HEAD` equals the exact measured
revision and that the checkout's SQLite and PostgreSQL schema keys match the
saved snapshot directories before launching (to seed missing SQL snapshots or
avoid regenerating existing ones):

```sh
(
  set -e
  test "$(git rev-parse HEAD)" = "54b2a026a2b095fdd3341e198422141b2949be29"
  sqlite_key=$(cat wallet/internal/sql/sqlite/bootstrap/*.sql \
    wallet/internal/sql/sqlite/migrations/*.sql \
    | shasum -a 256 | cut -d ' ' -f 1)
  pg_key=$(cat wallet/internal/sql/pg/bootstrap/*.sql \
    wallet/internal/sql/pg/migrations/*.sql \
    | shasum -a 256 | cut -d ' ' -f 1)
  vol="${BENCH_FIXTURE_VOLUME:-btcwallet-write-bench-d47a89b96}"
  docker run --rm -v "$vol:/fixtures:ro" alpine sh -ec \
    "test -f '/fixtures/lnd-wallet/v1/$sqlite_key/sqlite/small-node.db' && \
     test -f '/fixtures/lnd-wallet/v1/$pg_key/postgres/small-node.db'"
)
```

- **Small-node and medium-node (`db=all`):** `db=all` automatically expands to
  all eight four-backend rotations (`LKPS KPSL PSLK SLKP PKLS KLSP LSPK SPKL`)
  for the nine legacy-matched APIs, and all six three-backend permutations
  (`KPS PSK SKP KSP SPK PKS`) for `allocate-next-key` and
  `delete-unconfirmed-tx`.
- **Large-node (scalar backend invocations):** Because `db=all` always expands
  to 8 or 6 passes regardless of case, `large-node` runs explicit scalar
  `db=<backend>` invocations across the four-pass prefix (`LKPS KPSL PSLK SLKP`,
  16 runs per legacy-matched API) or three-pass prefix (`KPS PSK SKP`, 9 runs
  for maintained-only APIs), placing each backend in every position once:

```sh
for round in "legacy kvdb postgres sqlite" "kvdb postgres sqlite legacy" \
             "postgres sqlite legacy kvdb" "sqlite legacy kvdb postgres"; do
  for backend in $round; do
    BENCH_FIXTURE_VOLUME=btcwallet-write-bench-d47a89b96 \
      make bench method=broadcast db="$backend" case=large-node duration=20x
  done
done
```

- **Sampling counts:** Reset-free `label-tx` uses the default `3s` target.
  All ten callback-bearing write APIs (`broadcast`, `new-address`,
  `allocate-next-key`, `lease-output`, `release-output`, `create-transaction`,
  `fund-psbt`, `delete-unconfirmed-tx`, `new-account`, `import-account`) run
  with fixed `duration=20x` across all backends (1 untimed warmup plus 20
  measured calls per sample) so untimed `fsync` resets and KVDB account scans
  stay bounded near baseline.
- **Run manifest verification:** Each invocation records wall-clock start/end
  and elapsed seconds, rotation order, actual `N`, printed `HEAD` SHA, and
  pre/post fixture volume checksums before aggregating unrounded medians.

## Run and repeat

Run from the repository root with Docker available, including its socket for
PostgreSQL Testcontainers. These read fixtures need no live Bitcoin node.
The shared regression-genesis mock supplies startup responses.

### Select a benchmark

Explicit `BENCH_PACKAGE` and `BENCH_CASE` inputs select an exact package and
pattern together. This example compiles without running a workload:

```sh
# An explicit empty benchmark pattern builds the package without a workload.
BENCH_PACKAGE=./wallet BENCH_CASE='^$' \
  make bench method=compile-only db=kvdb case=smoke
```

Installed read consumers can use `list-unspent`, `get-utxo`, `list-addresses`,
`get-address-info`, `get-tx`, `list-txns`, `get-account` or `list-accounts`.
Installed write consumers can use `broadcast`, `new-address`,
`allocate-next-key`, `lease-output`, `release-output`, `create-transaction`,
`fund-psbt`, `label-tx`, `delete-unconfirmed-tx`, `new-account` or
`import-account`. Select `db=legacy|kvdb|sqlite|postgres` (`allocate-next-key`
and `delete-unconfirmed-tx` reject `db=legacy`). Explicit inputs take
precedence and select one leaf; collection shortcuts require an installed
method selector.

Use one affected backend and the default `smoke` case during development.
Complete review and obtain run approval before full preparation or measurement.

```sh
# Replace the method label to check another installed read consumer.
method=list-unspent
make bench method="$method" db=sqlite case=smoke duration=1x
```

SQL uses SQLite by default; `db=postgres` selects `test_db_postgres`.
Both builds use one `Benchmark<API>` entrypoint and
`RunSQLBenchmark(b, prepare)`. Shared node data comes from
`bwtest.NodeBenchmarkWorkload`, `NodeBenchmarkAddressBatch` and
`NodeBenchmarkCases`; method consumers own native requests and read callbacks.

On a cache miss, both SQL builds generate the shared fixture in memory
and bulk-load it. They save the native snapshot before opening the Wallet
used by the benchmark.

### Different-item and not-found reads

Use `Different` or `NotFound` for GetAddressInfo, GetTx, GetUtxo and GetAccount.
Each measured call uses a different input. The untimed first call uses a
separate extra input. Inputs are prepared before timing; the benchmark does
not cycle through them or generate them during measured calls.

These cases require a fixed call count. For example, `duration=10x` makes ten
measured calls and needs eleven inputs, including warmup. Existing-item runs
fail before timing if there are not enough items. A time target such as `3s`
is rejected because it can request more items than the saved Wallet contains.
Repeated-item and List benchmarks still support time targets.

```sh
# Read ten different existing transactions from the saved SQLite smoke data.
BENCH_PACKAGE=./wallet/bench \
  BENCH_CASE='^BenchmarkGetTxDifferent$/^smoke$' \
  make bench method=get-tx-different db=sqlite case=smoke duration=10x
```

For a missing transaction, replace `Different` with `NotFound`. For the kvdb
suite, use `BENCH_PACKAGE=./wallet` and the
`^BenchmarkGetTxDifferentAPI$/^matched$/^smoke$/^0-Before$` pattern for legacy,
or `1-After` for maintained kvdb. Use the same fixed count on every backend.
The other Get APIs use the corresponding method name in these selectors.

### Collect timing results

Select full cases explicitly and preserve raw output with the run evidence.

```sh
# Preserve stdout/stderr and keep each run under its recorded label.
method=list-unspent
run_label=read-baseline
mkdir -p /tmp/btcwallet-bench/"$run_label"
make bench method="$method" db=all \
  case="small-node medium-node large-node" duration=3s \
  out=/tmp/btcwallet-bench/"$run_label" \
  2>&1 | tee /tmp/btcwallet-bench/"$run_label"/timing.log
```

Each invocation restores private storage, starts and unlocks a fresh Wallet,
prepares the request and calls it once before measurement. The first `b.Loop`
resets time/allocation counts; loop exit stops timing before cleanup. Whole
command time includes build/setup/shutdown and is not API latency. See the
[measurement boundary](methodology.md#measurement-boundary) for interpretation.

## Serial schedule and collection record

Use `db=all` to collect repeated timings across all four backends. The method
must have matching kvdb and SQL benchmark consumers installed; this framework
provides their shared setup and measurement helpers.

```sh
# Collect eight serial passes for one case with the installed API benchmarks.
make bench method=list-unspent db=all case=small-node duration=3s
```

Leave `profile`, `BENCH_PACKAGE` and `BENCH_CASE` unset for this collection.
The runner applies the following schedule automatically; the letters are
notation, not command inputs. L=legacy kvdb, K=maintained kvdb, P=PostgreSQL
and S=SQLite:

`LKPS KPSL PSLK SLKP PKLS KLSP LSPK SPKL`

Each group is one serial pass: `LKPS` runs legacy kvdb, maintained kvdb,
PostgreSQL and SQLite in that order. Eight passes produce eight samples per
backend, or 32 benchmark invocations per case. Each backend occupies every
position twice. Save raw output as shown in the
[timing command](#collect-timing-results); aggregation follows the
[template](template.md).

Each benchmark excludes setup and makes an untimed first read. Go's `b.Loop`
controls timing and iterations within that invocation. These controls cannot
remove differences in host conditions between backend runs. Serial execution
avoids resource competition; rotating positions spreads possible early/late
effects from host load and cache state. This collection policy reduces possible
order bias. It does not guarantee unbiased results or equal native API work.
Single-backend runs do not use this schedule.

The configured schedule does not establish which order retained samples used.
Keep actual orders, accepted/excluded attempts and group membership in evidence;
do not combine separate collections into a claimed contemporary balanced run.
Pause competing builds/measurements during collection and retain affected
attempts.

Smoke defaults to `1x`; full reads default to a `3s` target. A duration is not
a hard timeout or a guarantee of multiple calls. Inspect actual N and keep
fixed-count policies and single-call diagnostics identifiable in evidence and
API Notes. Follow the [template](template.md) when aggregating accepted groups.

### ListAddresses collection

Use `make bench method=list-addresses db=all case=small-node duration=3s`
for the eight small-node passes.

For medium-node, run one scalar invocation per backend in each of the
first four serial orders (`LKPS KPSL PSLK SLKP`). Each backend occupies
each position once. Four passes reduce the runtime of the medium-node
collection. Run each invocation with
`make bench method=list-addresses db=<backend> case=medium-node duration=5x`.

For the large-node diagnostic, use `LKPS` once with one untimed warmup
and one measured call per backend. From the repository root, copy the
runner and extend only its test watchdog so it can complete slow reads.

```sh
# Preserve the runner and the benchmark source used for the measurement.
large_runner=$(mktemp)
sed 's/-test.timeout=20m/-test.timeout=2h/' scripts/benchmark.sh > "$large_runner"
mkdir -p /tmp/btcwallet-bench/list-addresses-large
for backend in legacy kvdb postgres sqlite; do
  bash "$large_runner" list-addresses "$backend" large-node '' 1x \
    /tmp/btcwallet-bench/list-addresses-large
done
rm "$large_runner"
```

The address-only (`IncludeDetails: false`) series measures only the
maintained backends, because legacy kvdb has no address-only mode. With
K=maintained kvdb, P=PostgreSQL and S=SQLite, small-node runs one
three-second pass in each of the six orders
`KPS PSK SKP KSP SPK PKS`, so each backend occupies every position twice.
Medium-node runs the first three orders with `duration=5x`, so each backend
occupies each position once. Large-node runs `KPS` once with `duration=1x`
through the extended runner above. Select each leaf explicitly:

```sh
# Maintained kvdb selects 1-After; the SQL backends share ./wallet/bench.
BENCH_PACKAGE=./wallet \
  BENCH_CASE='^BenchmarkListAddressesNoDetailsAPI$/^matched$/^<case>$/^1-After$' \
  make bench method=list-addresses-no-details db=kvdb case=<case> \
  duration=<duration>
BENCH_PACKAGE=./wallet/bench \
  BENCH_CASE='^BenchmarkListAddressesNoDetails$/^<case>$' \
  make bench method=list-addresses-no-details db=<postgres|sqlite> \
  case=<case> duration=<duration>
```

## Persisted fixture reuse

The volume `btcwallet-bench-fixtures`, mounted at `/fixtures`, saves datasets
across methods and executable revisions. Missing data is prepared once; every
invocation restores private storage, including the first. Keep this volume
between performance changes.

See the [datasets guide](datasets.md#dataset-families-and-reuse-policy) for
compatibility paths and rebuild rules across both SQL and kvdb backends. For
historical kvdb read snapshots, version 2 keeps default account 0 and creates
key-family accounts 1–255 explicitly, whereas version 1 could overwrite
account 0 and omit family 255; version 1 saved files and historical
measurements keep their original identity and do not carry the new count
guarantee. Direct Go runs without `BTCWALLET_BENCH_FIXTURE_DIR` use temporary
data.

Setup logs distinguish preparation and restoration. Reused runs should restore
without preparing; retain saved-file hashes, sizes and modification times in
evidence to check that reuse left them unchanged.

## Artifacts and profiles

Profiles use separate invocations after setup and the untimed first call,
before cleanup. They explain measured work and never supply unprofiled result
tables. Select one backend/case or use `db=all profile=all` for installed leaves.

CPU and heap captures run separately so CPU-profiler work and allocations do
not enter the heap delta. Each diagnostic can also use its own duration.

```sh
# Reuse the saved data, then capture only the prepared API workload.
method=list-unspent
run_label=read-profiles
for backend in legacy kvdb postgres sqlite; do
  make bench method="$method" db="$backend" case=small-node \
    profile=cpu duration=15s out=/tmp/btcwallet-bench/"$run_label"
  make bench method="$method" db="$backend" case=small-node \
    profile=mem duration=3s out=/tmp/btcwallet-bench/"$run_label"
done
```

Artifacts use `<out>/<method>/<case>/<backend>/<timing|cpu|mem>/`.
Retain stdout/stderr for completed, failed and excluded attempts in evidence.

| Invocation | Files |
| --- | --- |
| All executed benchmarks | `benchmark.test` |
| CPU | `cpu.pprof` |
| Heap | `heap-before.pprof`, `heap-after.pprof` |

Subtract the post-setup/first-read baseline `heap-before.pprof` from
`heap-after.pprof` with `go tool pprof -base`. Inspect `alloc_space` for new
allocation traffic and `inuse_space` for retained-heap change. Each snapshot
uses one explicit GC and the same sampling policy. The runner prints analysis
after cleanup. Go memory metrics cover the Wallet client, including normal
client work; they exclude PostgreSQL server memory.

## Data source: an lnd node

The reference observed the funding node's btcwallet, separately from the peer,
lnd channel database and chain inventory:

1. Confirm a 1 BTC deposit and open 100 public anchor channels to one peer.
   Each has 500,000 sat capacity and sends 100,000 sat to the peer; successive
   change funds the next channel.
2. Close 98 channels cooperatively. In each remaining channel, hold ten
   outgoing 10,000-sat HTLCs, then force-close with positive balances on both
   sides. Advance CSV/CLTV maturity through balance and HTLC resolution.
3. Capture account/address/transaction/UTXO RPCs at each stage, then inspect
   the stopped wallet's address records. Record pending anchor sweeps separately.

The fee estimate was 2,500 sat/kw. Settled off-chain payments do not add a
Wallet transaction or ordinary address per payment. Internal channel keys use
scope 1017 and separate families; contract use does not mark them as ordinary
used addresses.

### Observed reference

The experiment used native macOS arm64 and Go 1.27.3 to establish data shape,
not Docker API latency. Its local experiment commit is
`804ac54201c40adb1466617dba9676f6307bfc9d`, based on lnd
`1a359d4aa1e58daad2c3c5ade1ff3f415f91ac1b`, btcwallet
`16cfb4483d1f618bae04dbe9206584bf4ee2e72d` and btcd v0.26.0.
It is not in upstream lnd; these commands require that experiment checkout.
Normal benchmarks reuse saved model data instead.

```sh
# Build the experiment harness and keep its raw RPC data and stopped snapshots.
export GOTOOLCHAIN=go1.27.3
export LND_WALLET_REFERENCE_DIR=/absolute/path/to/reference-output
make build-itest backend=btcd GOCC=/opt/homebrew/opt/go/bin/go
# Select only the one-deposit channel scenario in the prepared harness.
make itest-only backend=btcd dbbackend=bbolt \
  icase=wallet_channel_reference timeout=30m GOCC=/opt/homebrew/opt/go/bin/go
```

| Funding wallet data | Funded | 100 channels open | Closes resolved |
| --- | ---: | ---: | ---: |
| Regular scoped accounts | 260 | 260 | 260 |
| Accounts with address/key records | 1 | 8 | 8 |
| Ordinary addresses | 1 | 101 | 203 |
| Ordinary addresses marked used | 1 | 101 | 202 |
| Channel keys, all unmarked as used | 0 | 601 | 601 |
| Wallet transaction records | 1 | 101 | 204 |
| Confirmed spendable UTXOs | 1 | 1 | 101 |

Four ordinary default accounts and 256 scope 1017 accounts make the 260 regular
accounts; five imported pseudo-accounts are separate. The final addresses are
one BIP84 receiving, 100 BIP86 change and 102 BIP86 external addresses. Key
families 0–4 have 100 keys each; family 5 has 101 because lnd skips index zero.

The 204 transactions are one deposit, 100 openings, 100 closes and three sweeps.
Two force-close records stay unconfirmed after resolution. Sweeps combine
both local balances and 20 HTLC timeout inputs, using one cooperative output
for fees, then combine the 20 second-stage outputs. The 101 final UTXOs are one
funding change, 97 cooperative returns and three sweeps, totaling 89,636,054 sat.
Two uneconomical 330-sat anchors remain pending, outside the spendable count.

## Prepare and save data

On a cache miss, [SQL setup](../../../wallet/bench/setup_test.go) generates
the shared wallet rows in memory. SQLite inserts the rows in one transaction.
PostgreSQL copies the rows in one transaction, aligns the sequences and runs
`ANALYZE`. Setup starts the Wallet and uses `AssertNodeBenchmarkWallet` to
check the fixture counts before saving the native snapshot.

[Kvdb setup](../../../wallet/benchmark_helpers_test.go) uses its native Manager
and scoped bulk allocator, then Store writes with confirmed-tip progression.
Both use the shared case definition; SQL preparation does not call the kvdb
suite. Legacy and maintained kvdb share the same saved database per size.

Close all database users before saving. Kvdb/SQLite save closed files;
PostgreSQL saves a custom `pg_dump` archive. Analyze each private PG restore
before Wallet startup so timed reads have planner statistics. Preparation and
restoration remain outside timing.

[lnd-revocation]: https://github.com/lightningnetwork/lnd/blob/1a359d4aa1e58daad2c3c5ade1ff3f415f91ac1b/lnwallet/revocation_producer.go#L23-L33

## Startup chain dataset

Startup reuses the shared Wallet account, address, key, and transaction
lifecycles from [Shared node datasets](#shared-node-datasets) and
[Observed reference](#observed-reference) with controlled block placement. See
[Chain synchronization](methodology.md#chain-synchronization) for comparison
scope.

Starting unfunded Wallet state:

- Pre-allocates the selected case's accounts, ordinary addresses (BIP84
  receiving, BIP86 change/closing), and unused scope-1017 channel keys with zero
  recovery lookahead, using the `small-node`, `medium-node`, or `large-node`
  inventory matching the case's Wallet size (`smoke` uses `small-node`).
- Starts at the common base height 104 with no transaction history; each native
  Wallet discovers its transactions from Bitcoin Core blocks.
- Kvdb allocates metadata through its scoped address manager, while SQL
  bulk-loads the same genesis metadata via the shared read-fixture loaders.

Nonzero workload graph:

- Uses the [observed small-node lifecycle](#observed-reference) breakdown (one
  deposit, 100 openings, 98 cooperative closes, two force closes, three sweeps;
  204 transactions producing 101 spendable outputs) and repeats it 10x for
  `medium-node` and 100x for `large-node` per
  [Shared node datasets](#shared-node-datasets).
- Transaction shapes: 1-to-2 openings and cooperative closes, 1-to-14
  commitments, a 2-to-1 balance sweep, a 21-to-21 timeout/fee sweep, and a
  20-to-1 final sweep.
- Foreign-only force parents (two per deposit) need not appear as discovered
  Wallet records.

| Dataset | Background tx/block | Hit blocks | Small wallet | Medium wallet | Large wallet |
| --- | ---: | ---: | --- | --- | --- |
| Coinbase only | 0 (empty target) | 0 | `empty` (0 txns) | `medium-empty` (0 txns) | `large-empty` (0 txns) |
| 0%-hit | 6,000 (11 trimmed to 4,000) | 0 | `hits-0` (0 txns) | `medium-hits-0` (0 txns) | `large-hits-0` (0 txns) |
| 0.1%-hit | 6,000 (11 trimmed to 4,000) | 1 | `hits-1` (204 txns) | `medium-hits-1` (2,040 txns, trimmed) | — (>4M WU alone) |
| 1%-hit | 6,000 (11 trimmed to 4,000) | 10 | `small-node` (204 txns) | `medium-hits-10` (2,040 txns) | `large-hits-10` (20,400 txns, trimmed) |
| 10%-hit | 6,000 (11 trimmed to 4,000) | 100 | `hits-100` (204 txns) | `medium-node` (2,040 txns) | `large-node` (20,400 txns) |

- **Matrix and current coverage**: Every cell catches up over 1,000 blocks
  (heights 105..1,104). Backticked names are the 14 runner case IDs in the
  current collection (98 measured configurations across seven backend/sync-mode
  combinations per dataset). Only `Large 0.1%-hit` is excluded: placing all
  20,400 modeled Wallet transactions into one hit block weighs about 13.8M WU
  for the modeled Wallet history alone, so removing background traffic cannot
  make it fit within Bitcoin's 4,000,000 WU consensus block-weight limit.
- **Hit-rate and Wallet-size comparisons**: Within each Wallet size, nonzero
  hit rates distribute the same Wallet transaction history in dependency order
  across 1, 10, or 100 hit blocks (204 txns for small, 2,040 for medium, 20,400
  for large, scaling payment/change addresses and transaction volume 10x and
  100x per [Shared node datasets](#shared-node-datasets); see
  [Startup v1 shared targets and baselines](datasets.md#startup-v1-shared-targets-and-baselines)
  for the mod-10 hit-block index schedules). Hit rates count blocks with actual
  Wallet matches, not transaction fractions, compact-filter positives, or
  foreign-only parents.
- **Coinbase-only controls (`empty`, `medium-empty`, `large-empty`)**: Mine
  1,000 blocks containing only coinbase transactions (no unrelated traffic or
  Wallet transactions) for each Wallet size, kept separate from the populated
  hit-rate comparison.
- **Development sanity case (`smoke`)**: Mines 10 populated catch-up blocks
  (heights 105..114, 6,000 background tx/block) with all 204 small-Wallet
  transactions in catch-up block 5 (height 109); used for quick local checks,
  not the 14 measured datasets.
- **Block assembly and background load**: Before mining, the fixture assigns
  modeled Wallet transactions to hit blocks in dependency order. Populated
  blocks normally carry 6,000 unrelated P2WPKH-to-P2WSH payments (~3.66M WU,
  ~1.4 MB) followed by any scheduled Wallet transactions, approximating the
  [mainnet reference window](https://mempool.space/api/v1/blocks/973183)
  (heights 973169..973183, ~3.99M WU, 1.58 MB median). In `medium-hits-1` and
  `large-hits-10`, each hit block carries 2,040 modeled Wallet txns (~1.38M WU),
  so those 11 hit blocks cap background at 4,000 payments (at most 3,816,000 WU
  per hit block). Held payments move into the next catch-up block (replacing
  their lanes' next payments), so every untrimmed block keeps 6,000 payments;
  because all 11 populated cases share the populated target chain, every
  populated wallet scans the same 989 untrimmed blocks and 11 trimmed blocks
  (5,978,000 background payments alongside all 47,532 modeled case txns).
- **Simplifications**: Controlled placement compresses the observed 731-block
  lnd lifecycle and substitutes tagged P2WSH witnesses for Lightning CSV/CLTV
  contracts, omitting mainnet script variety and contract timing.

### Prepare and reuse the startup fixture

- **Common base and shared targets**: Build-only base preparation runs when
  generating either a missing regtest target or a missing height-104 wallet
  baseline (for example, after a SQL schema refresh), and local wallet baseline
  preparation emits the base-104 hash. When both the shared target and wallet
  baseline are already cached or restored from prebuilt `v1` archives,
  `chain/base` is skipped and the run emits only `startup target:`. See
  [Startup v1 shared targets and baselines](datasets.md#startup-v1-shared-targets-and-baselines)
  for target construction details.
- **Fixture isolation and layout**: Each sample restores a private copy from the
  active Docker volume (default `btcwallet-bench-fixtures`, overridable via
  `BENCH_FIXTURE_VOLUME`). See
  [Compatibility paths and volume isolation](datasets.md#compatibility-paths-and-volume-isolation)
  for storage paths and [Prebuilt distribution](datasets.md#prebuilt-distribution)
  for published `v1` archives and reuse rules.
- **Timeouts**: Allow 20 minutes for untimed preparation and 30 minutes for the
  measured sample (1-hour command timeout). Inspect block weights, bytes, and
  placement separately from timing runs.

To record the base-104 hash when running kvdb leaf selectors or reusing saved
fixtures, inspect a writable private copy of the saved target outside timing
with the fixture volume mounted read-only:

```sh
# Query height 104 and the target tip from a private copy without mutating
# the saved fixture volume. Set target to smoke, empty, or populated.
target=smoke
docker run --rm --entrypoint sh -e TARGET="$target" \
  -v "${BENCH_FIXTURE_VOLUME:-btcwallet-bench-fixtures}:/fixtures:ro" \
  lightninglabs/bitcoin-core:30@sha256:844f2a308e243ce3aa3df7918bd2fe230259419280f7826a62b896510ad3dcbd \
  -ec 'cp -a "/fixtures/start-to-synced/v1/bitcoin-30.2/chain/$TARGET/target" \
      /tmp/chain
    bitcoind -regtest -server -datadir=/tmp/chain -disablewallet \
      -listen=0 -mocktime=2100000000 -daemonwait
    bitcoin-cli -regtest -datadir=/tmp/chain -rpcwait getblockhash 104
    bitcoin-cli -regtest -datadir=/tmp/chain getbestblockhash
    bitcoin-cli -regtest -datadir=/tmp/chain stop'
```

### Run startup benchmarks

Run these commands from a checkout that includes the startup runner cases and
entrypoints; [start_to_synced.md](start_to_synced.md) records the measured
source revisions for each group of cases. Select one backend and case per
invocation. The case in the benchmark pattern must match `case=`. Repeat a
smoke command to reuse its saved fixture.

```sh
BENCH_PACKAGE=./wallet/bench \
BENCH_CASE='^BenchmarkStartToSynced$/^smoke$' \
  make bench method=start-to-synced db=sqlite case=smoke duration=1x \
  out=/tmp/btcwallet-bench/startup-smoke
```

For kvdb, use `./wallet` with `^BenchmarkStartToSynced$/^smoke$/^Legacy$`
for `db=legacy` or `^BenchmarkStartToSynced$/^smoke$/^KVDB$` for `db=kvdb`.
For PostgreSQL, use the SQLite package and pattern with `db=postgres`.
For a full case, substitute any of the 14 matrix case IDs above for `smoke`:
`empty`, `hits-0`, `hits-1`, `small-node`, `hits-100`, `medium-empty`,
`medium-hits-0`, `medium-hits-1`, `medium-hits-10`, `medium-node`,
`large-empty`, `large-hits-0`, `large-hits-10`, or `large-node`. Keep separate
output roots and logs for each sample.

For forced compact filters, use
`^BenchmarkStartToSyncedCFilters$/^smoke$/^KVDB$` in `./wallet`, or
`^BenchmarkStartToSyncedCFilters$/^smoke$` in `./wallet/bench`. Both modes
restore the same fixtures and use the same resources.

```sh
BENCH_PACKAGE=./wallet/bench \
BENCH_CASE='^BenchmarkStartToSyncedCFilters$/^smoke$' \
  make bench method=start-to-synced db=sqlite case=smoke duration=1x \
  out=/tmp/btcwallet-bench/startup-cfilters
```

Capture profiles in separate 1x invocations. Use `profile=mem` for a heap
capture.

```sh
BENCH_PACKAGE=./wallet/bench \
BENCH_CASE='^BenchmarkStartToSynced$/^small-node$' \
  make bench method=start-to-synced db=sqlite case=small-node \
  profile=cpu duration=1x out=/tmp/btcwallet-bench/startup-profiles
```

## Matched sync-mode protocol

- **Configurations**: Compare legacy rescan (`BenchmarkStartToSynced`) with
  both full-block (`BenchmarkStartToSynced`) and forced compact-filter
  (`BenchmarkStartToSyncedCFilters`) modes on maintained kvdb, SQLite, and
  PostgreSQL using the same chain, Wallet baselines, and resource limits (seven
  configurations per dataset; 98 measured configurations across the 14 current
  datasets).
- **Sampling**: Run one unprofiled `1x` startup per dataset, backend, and sync
  mode, running configurations serially on the same host and fixtures. The read
  API suite keeps its eight-sample
  [serial schedule](#serial-schedule-and-collection-record). Measured startup
  result tables are published in [start_to_synced.md](start_to_synced.md).
- **Output census**: After timing, each sample logs its unspent outpoints and
  satoshi values. Sort by outpoint and verify identical sets across
  configurations matching the spendable UTXO count and owned value in
  [Shared node datasets](#shared-node-datasets): 0 outputs and 0 sat for all
  coinbase-only and `0%-hit` controls (`empty`, `hits-0`, `medium-empty`,
  `large-empty`, `medium-hits-0`, `large-hits-0`), the `small-node` column for
  `smoke`, `hits-1`, `small-node`, and `hits-100`, the `medium-node` column for
  `medium-hits-1`, `medium-hits-10`, and `medium-node`, and the `large-node`
  column for `large-hits-10` and `large-node`.
- **Run evidence**: Record preparation and measured revisions, base-104 and
  target hashes, raw logs, executable hashes, run order, and exclusions. Each
  leaf logs `startup target:`; for kvdb leaves or reused fixtures, query the
  base-104 hash outside timing with the
  [private-copy inspection command](#prepare-and-reuse-the-startup-fixture)
  and confirm its tip matches `startup target:`.
