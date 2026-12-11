# ReleaseOutput

Release an existing one-hour UTXO lease lock on the target spendable outpoint
(legacy: `ReleaseOutputDeprecated`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.13× faster, PostgreSQL is 1.11× faster,
  and SQLite is 1.62× faster.
- **medium-node:** maintained kvdb is 1.79× slower, PostgreSQL is 1.06× faster,
  and SQLite is 1.42× faster.
- **large-node:** maintained kvdb is 7.74× slower, PostgreSQL is 1.69× faster,
  and SQLite is 2.62× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (101 UTXOs, 204 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,786,232 | ⚪ 1.00 | 8,456 | ⚪ 1.00 | 64 | ⚪ 1.00 |
| Maintained kvdb | 2,470,190 | 🟢 1.13 | 154,159 | 🔴 18.23 | 1,936 | 🔴 30.25 |
| PostgreSQL | 2,506,564 | 🟢 1.11 | 2,568 | 🟢 3.29 | 48 | 🟢 1.33 |
| SQLite | 1,717,198 | 🟢 1.62 | 4,910 | 🟢 1.72 | 80 | 🔴 1.24 |

### medium-node (1,010 UTXOs, 2,040 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,210,784 | ⚪ 1.00 | 8,680 | ⚪ 1.00 | 88 | ⚪ 1.00 |
| Maintained kvdb | 3,956,036 | 🔴 1.79 | 1,802,562 | 🔴 207.67 | 34,158 | 🔴 388.16 |
| PostgreSQL | 2,084,684 | 🟢 1.06 | 2,568 | 🟢 3.38 | 48 | 🟢 1.83 |
| SQLite | 1,553,436 | 🟢 1.42 | 4,604 | 🟢 1.89 | 80 | 🟢 1.10 |

### large-node (10,100 UTXOs, 20,400 txns)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,429,046 | ⚪ 1.00 | 8,760 | ⚪ 1.00 | 88 | ⚪ 1.00 |
| Maintained kvdb | 34,274,146 | 🔴 7.74 | 23,035,410 | 🔴 2629.61 | 485,965 | 🔴 5522.33 |
| PostgreSQL | 2,613,134 | 🟢 1.69 | 2,568 | 🟢 3.41 | 49 | 🟢 1.80 |
| SQLite | 1,688,296 | 🟢 2.62 | 4,404 | 🟢 1.99 | 80 | 🟢 1.09 |

## Notes

- **API contract differences:** Legacy `ReleaseOutputDeprecated` removes the
  lock entry directly by outpoint in `wtxmgr`. Maintained `ReleaseOutput`
  deletes the matching lock under the modern lease contract; maintained kvdb
  incurs the same O(UTXOs) store-level UTXO scan overhead seen in
  `LeaseOutput`, whereas SQL deletes the indexed lease row directly.
- **Optimization focus:** SQLite (1.42×–2.62× faster than legacy kvdb) and
  PostgreSQL (1.06×–1.69× faster) keep constant 2.6–4.9 KB allocations at
  `large-node`, while maintained kvdb reaches 34.27 ms and 23.0 MB (7.74×
  slower than legacy).
