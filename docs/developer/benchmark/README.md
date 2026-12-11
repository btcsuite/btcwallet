# Benchmarks

This directory covers Wallet read and startup synchronization benchmarks,
their datasets, and how to collect and report results. Run `make bench` from
the repository root. See the [read commands](reproducibility.md#run-and-repeat)
and [startup commands](reproducibility.md#run-startup-benchmarks).

---

## 📐 Methodology

Read and startup sync scope, suite boundaries, and comparison principles.

**[➡️ Read the Methodology](./methodology.md)**

---

## 🔁 Reproducibility

Commands, environment, saved datasets and diagnostic artifacts.

**[➡️ Run and Repeat Benchmarks](./reproducibility.md)**

---

## 📦 Datasets

Prebuilt [`v1` releases][datasets-dist], Docker volume paths, and isolated
local preparation commands.

**[➡️ Browse Benchmark Datasets](./datasets.md)**

---

## 📊 Record Template

A short API report with measured sources, results and comparison notes.

**[➡️ Use the Record Template](./template.md)**

---

## API reports

- [ListUnspent](list_unspent.md)
- [GetUtxo](get_utxo.md)
- [ListAddresses](list_addresses.md)
- [GetAddressInfo](get_address_info.md)
- [GetTx](get_tx.md)
- [ListTxns](list_txns.md)
- [GetAccount](get_account.md)
- [ListAccounts](list_accounts.md)

## Startup-to-synced

Startup-to-synced benchmarks define a 1,000-block catch-up matrix across
`0%-hit`, `0.1%-hit`, `1%-hit`, and `10%-hit` on small, medium, and large
Wallets plus coinbase-only controls for each size. Only `Large 0.1%-hit` is
excluded because its 20,400 modeled Wallet txns exceed Bitcoin's 4,000,000 WU
block-weight limit on their own; `Medium 0.1%-hit` and `Large 1%-hit` fit by
trimming background payments in their hit blocks. The current collection
measures all 14 feasible datasets (98 configurations: one unprofiled `1x` run
per dataset, backend, and sync mode).

| Dataset | Commands | Results |
| --- | --- | --- |
| [Startup matrix and cases](reproducibility.md#startup-chain-dataset) | [Run startup benchmarks](reproducibility.md#run-startup-benchmarks) | [Startup to synced](start_to_synced.md) |

[datasets-dist]: ./datasets.md#prebuilt-distribution

## v0.18.1 comparison

A second set of benchmarks compares v0.19 against v0.18.1 on the calls lnd
makes into the wallet. They reuse the read fixtures above, so no new dataset
is needed.

| Benchmark | Package | What it times |
| --- | --- | --- |
| `BenchmarkPerfWatch` | `./wallet/bench` | `LoadWatchSet` and `ListOutputsToWatch` on SQL, with 0, 1,000 and 5,000 extra unmined txns recorded as chains ten deep |
| `BenchmarkPerfWatchKVDB` | `./wallet` | the same loaders on kvdb |
| `BenchmarkPerfAPI` | `./wallet/bench` | lnd-level ops (`ListUnspent`, a `CreateTransaction` dry run, `FundPsbt`, `NewAddress`, `GetTx`, `ListTxns`, lease plus release) and `Open` |
| `BenchmarkPerfUnlock` | `./wallet/bench` | `Unlock` then `Lock` on a fresh wallet with the production scrypt parameters |

The startup-to-synced benchmarks also log the database size after each
sample (`perf db size bytes`), so one run gives both timing and on-disk
growth.

The SQL benchmarks run through `make bench` with an explicit package and
pattern, for example:

```shell
make bench method=perfcmp db=sqlite case=medium-node \
	BENCH_PACKAGE=./wallet/bench \
	BENCH_CASE='^BenchmarkPerfAPI$/^medium-node/'
```

Outside Docker, point `BTCWALLET_BENCH_FIXTURE_DIR` at a prepared fixture
directory and run `go test -run NONE -bench` on the package directly. Set
`PERFCMP_KVDB=1` to run `BenchmarkPerfAPI` and `BenchmarkPerfUnlock` on the
kvdb fixture instead of SQL, and add `-tags test_db_postgres` for
PostgreSQL. Two knobs help on shared hosts: `BTCWALLET_BENCH_SERVER_CPUSET`
pins the PostgreSQL and bitcoind containers to a cpuset, and
`BTCWALLET_BENCH_PG_CONTAINER_IP=1` reaches PostgreSQL by container IP when
published Docker ports are unreachable.

The v0.18.1 side lives on the `perf-compare-v0181` branch of
`Roasbeef/btcwallet`, with the same request values and target selection, so
`benchstat` can compare the two outputs row by row. The results, and the kvdb
regressions they found (lease and release scanning every UTXO,
`CreateTransaction` and `FundPsbt` 5-7x slower, `ListTxns` 28-37% slower,
and peak catch-up memory about 14x higher), are in
[btcwallet#1639](https://github.com/btcsuite/btcwallet/issues/1639).
