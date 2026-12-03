# Benchmark methodology

Wallet reads are the priority because writes occur less often. This suite
measures repeated read operations alongside separate startup synchronization
lifecycle benchmarks described under
[Chain synchronization](#chain-synchronization).

## How the suites connect

The existing [wallet suite](../../../wallet/utxo_manager_benchmark_test.go)
compares legacy and maintained kvdb APIs. The independent
[SQL suite](../../../wallet/bench) measures SQLite and PostgreSQL. This
separation lets the kvdb suite be removed when kvdb is retired.

All four implementations use the same logical dataset and matched queries.
Compare completed native operations with the same or comparable responses.
Each API report describes its request, native semantics and material response
differences; shared data alone does not establish equal API work.

## Dataset rationale

The shared cases model an observed lnd channel-wallet lifecycle, including
funding, channel closes and resolution sweeps. Larger cases repeat that
normalized history. Related dimensions grow together, so these are model
sizes rather than measured user populations or isolated UTXO-count studies.
See the [data source](reproducibility.md#data-source-an-lnd-node) and
[dataset census](reproducibility.md#shared-node-datasets).

## Measurement boundary

Provisioning, restoration, startup, unlock, request preparation, one first
read and cleanup are outside measurement. Excluding the first read prevents
first-use cache work from consuming a duration target. Timed calls complete
the native API operation, including normal database I/O.

Each invocation issues one read at a time. `ns/op` is end-to-end call latency:
it includes PostgreSQL server execution under its fixed quota and transport
between the client and server. The current setup uses a local Docker bridge;
additional network latency from an off-host database is not simulated.

`B/op`, `allocs/op` and CPU/heap profiles cover only the Wallet's Go process.
PostgreSQL server resources are provisioned separately. This compares Wallet
client resources with a fixed server environment; it does not compare equal
total deployment costs. See the
[environment](reproducibility.md#docker-environment) for the client and server
limits.

## Get queries

Get benchmarks cover a repeated existing item, different existing items and
items that are not found. In the last two cases, each measured call uses a
different input. Prepare one separate input for the untimed first call.
Use a fixed number of calls that fits the saved data, with no cycling through
items. See the [run instructions](reproducibility.md#different-item-and-not-found-reads).

## Serial comparisons

Run implementations serially so they do not compete for CPU, memory and
storage. Rotate their positions to reduce order bias from host load and cache
state. Balanced positions do not prove equal native API work or remove all
measurement bias.

See [reproducibility](reproducibility.md) for execution and profiling, and the
[record template](template.md) for aggregation and ratio instructions.

## Chain synchronization

Startup-to-synced measures a fresh native Wallet discovering a prepared chain
from an unfunded baseline to a fixed target tip. It uses the
[startup dataset](reproducibility.md#startup-chain-dataset), holding the chain,
starting metadata, background load, chain source, and completion condition fixed
across implementations.

Fixture preparation, storage restoration, chain-source construction, and
teardown stay outside measurement. There is no read warmup. Timing covers
startup, durable Wallet loading, and synchronization until public status
observes readiness at the configured target height and hash.

Legacy runs native rescan. Maintained kvdb, SQLite, and PostgreSQL each run
separate forced full-block and compact-filter modes against the same restored
baseline and chain target; forced compact filters fail rather than falling back
to automatic selection. Compact-filter positives may include false positives and
do not change the dataset's actual hit rate.

A hit block contains at least one Wallet-relevant transaction. The startup
matrix defines four hit rates across 1,000 populated catch-up blocks — `0%-hit`
(0 blocks), `0.1%-hit` (1 block), `1%-hit` (10 blocks), and `10%-hit` (100
blocks) — across small, medium, and large Wallets, plus a separate coinbase-only
control (1,000 blocks with only coinbase transactions). The measured fixture
adds a fixed background payment count to every populated block with no
block-weight padding or trimming, so cells that exceed Bitcoin's 4,000,000 WU
block-weight limit under that fixed background load (or from modeled Wallet
transactions alone) are excluded from the current matrix. Over 1,000 blocks
(about one week on mainnet), those hit-block rates represent an idle wallet
(`0%-hit`), occasional activity (`0.1%-hit`), daily personal or small-node
activity (`1%-hit`), and a busy routing, merchant, or service wallet
(`10%-hit`), as model workloads rather than measured user populations. The
current collection measures seven datasets (49 configurations across legacy
rescan and both sync modes on the three maintained backends): all four populated
hit rates plus the coinbase-only control on the small Wallet (placing the same
204 Wallet transactions across `0.1%-hit`, `1%-hit`, and `10%-hit` to isolate
hit-block density with fixed Wallet work, while `0%-hit` serves as the populated
zero-match baseline), and `10%-hit` on medium and large Wallets to scale Wallet
size on a fixed block schedule.

Each measured startup configuration runs as one unprofiled `1x` startup under
fixed [startup resources](reproducibility.md#docker-environment), with CPU and
heap profiles captured in separate invocations; the read API suite keeps its
eight-sample serial schedule. See
[reproducibility](reproducibility.md#run-startup-benchmarks) for the seven
measured datasets, fixture layout, commands, and output verification.
