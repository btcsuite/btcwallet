# Broadcast

Broadcast a 1-in/2-out version-2 spend tx with a 64-byte placeholder witness on
a live-synced mempool stub (legacy: `PublishTransaction`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.01× faster, PostgreSQL is 2.22× slower,
  and SQLite is 1.14× faster.
- **medium-node:** maintained kvdb is within 1% of baseline, PostgreSQL is
  3.26× slower, and SQLite is 3.35× slower.
- **large-node:** maintained kvdb is 1.35× slower, PostgreSQL is 19.04× slower,
  and SQLite is 39.27× slower.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (204 txns, 101 UTXOs)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,885,294 | ⚪ 1.00 | 36,510 | ⚪ 1.00 | 578 | ⚪ 1.00 |
| Maintained kvdb | 3,834,702 | 🟢 1.01 | 50,879 | 🔴 1.39 | 790 | 🔴 1.37 |
| PostgreSQL | 8,610,512 | 🔴 2.22 | 224,976 | 🔴 6.16 | 1,962 | 🔴 3.39 |
| SQLite | 3,422,851 | 🟢 1.14 | 227,966 | 🔴 6.24 | 2,524 | 🔴 4.37 |

### medium-node (2,040 txns, 1,010 UTXOs)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,056,965 | ⚪ 1.00 | 43,860 | ⚪ 1.00 | 760 | ⚪ 1.00 |
| Maintained kvdb | 4,068,400 | 🔴 1.00 | 60,818 | 🔴 1.39 | 1,116 | 🔴 1.47 |
| PostgreSQL | 13,237,545 | 🔴 3.26 | 2,208,583 | 🔴 50.35 | 18,442 | 🔴 24.27 |
| SQLite | 13,584,640 | 🔴 3.35 | 2,178,986 | 🔴 49.68 | 20,824 | 🔴 27.40 |

### large-node (20,400 txns, 10,100 UTXOs)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,145,063 | ⚪ 1.00 | 49,304 | ⚪ 1.00 | 835 | ⚪ 1.00 |
| Maintained kvdb | 5,580,527 | 🔴 1.35 | 64,240 | 🔴 1.30 | 1,184 | 🔴 1.42 |
| PostgreSQL | 78,914,842 | 🔴 19.04 | 25,959,055 | 🔴 526.52 | 182,129 | 🔴 218.12 |
| SQLite | 162,782,650 | 🔴 39.27 | 25,989,721 | 🔴 527.14 | 202,691 | 🔴 242.74 |

## Notes

- **API contract differences:** The legacy `PublishTransaction` path stores the
  unmined tx record and publishes through the attached chain client without
  post-write readback reconciliation. The modern `Broadcast` path runs
  preflight mempool acceptance, extracts and filters owned output scripts,
  writes the tx and input claims before network relay, and reconciles retained
  unconfirmed witness bytes after recording.
- **Optimization focus:** On SQL backends, latency and allocation traffic scale
  linearly with the wallet UTXO count (225–228 KB at small-node, 2.2 MB at
  medium-node, and 26.0 MB at large-node) because each tx write reloads the
  full wallet UTXO cache inside the same write tx. Maintained kvdb keeps
  constant O(1) memory (51–64 KB) across sizes; switching SQL UTXO cache
  maintenance from full reloads to incremental updates is the primary
  optimization target.
