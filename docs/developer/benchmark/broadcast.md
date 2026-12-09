# Broadcast

Broadcast a 1-in/2-out version-2 spend tx with a 64-byte placeholder witness on
a live-synced mempool stub (legacy: `PublishTransaction`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.11× slower, PostgreSQL is 2.24× slower,
  and SQLite is 1.10× slower.
- **medium-node:** maintained kvdb is 1.07× slower, PostgreSQL is 3.67× slower,
  and SQLite is 3.89× slower.
- **large-node:** maintained kvdb is 1.01× slower, PostgreSQL is 16.56× slower,
  and SQLite is 33.20× slower.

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
| Legacy kvdb | 3,393,100 | ⚪ 1.00 | 36,699 | ⚪ 1.00 | 599 | ⚪ 1.00 |
| Maintained kvdb | 3,757,165 | 🔴 1.11 | 59,066 | 🔴 1.61 | 920 | 🔴 1.54 |
| PostgreSQL | 7,589,159 | 🔴 2.24 | 228,506 | 🔴 6.23 | 1,971 | 🔴 3.29 |
| SQLite | 3,746,237 | 🔴 1.10 | 232,630 | 🔴 6.34 | 2,560 | 🔴 4.28 |

### medium-node (2,040 txns, 1,010 UTXOs)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,400,010 | ⚪ 1.00 | 44,039 | ⚪ 1.00 | 780 | ⚪ 1.00 |
| Maintained kvdb | 3,652,834 | 🔴 1.07 | 63,354 | 🔴 1.44 | 1,246 | 🔴 1.60 |
| PostgreSQL | 12,494,424 | 🔴 3.67 | 2,225,807 | 🔴 50.54 | 18,451 | 🔴 23.66 |
| SQLite | 13,210,212 | 🔴 3.89 | 2,197,070 | 🔴 49.89 | 20,859 | 🔴 26.74 |

### large-node (20,400 txns, 10,100 UTXOs)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,643,306 | ⚪ 1.00 | 49,348 | ⚪ 1.00 | 850 | ⚪ 1.00 |
| Maintained kvdb | 3,669,794 | 🔴 1.01 | 64,981 | 🔴 1.32 | 1,332 | 🔴 1.57 |
| PostgreSQL | 60,327,803 | 🔴 16.56 | 26,123,725 | 🔴 529.38 | 182,138 | 🔴 214.41 |
| SQLite | 120,970,420 | 🔴 33.20 | 26,155,273 | 🔴 530.02 | 202,725 | 🔴 238.64 |

## Notes

- **API contract differences:** The legacy `PublishTransaction` path stores the
  unmined tx record and publishes through the attached chain client without
  post-write readback reconciliation. The modern `Broadcast` path runs
  preflight mempool acceptance, extracts and filters owned output scripts,
  writes the tx and input claims before network relay, and reconciles retained
  unconfirmed witness bytes after recording. On post-anchor-pruning wallets, the
  untimed warmup pass also removes unanchored unmined force-close rows before
  measured iterations begin.
- **Optimization focus:** On SQL backends, latency and allocation traffic scale
  linearly with the wallet UTXO count (229–233 KB at `small-node`, 2.2 MB at
  `medium-node`, and 26.1–26.2 MB at `large-node`) because each tx write runs
  `settleTxGraph` and reloads the full wallet UTXO cache inside the write tx.
  Maintained kvdb keeps constant O(1) memory (59–65 KB) and 3.65–3.76 ms across
  sizes; switching SQL UTXO cache maintenance from full reloads to incremental
  updates is the primary optimization target.
