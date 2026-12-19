# ReleaseOutput

Release an existing one-hour UTXO lease lock on the target spendable outpoint
(legacy: `ReleaseOutputDeprecated`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.09× faster, PostgreSQL is 1.25× faster,
  and SQLite is 1.37× faster.
- **medium-node:** maintained kvdb is 1.14× slower, PostgreSQL is 1.33× slower,
  and SQLite is 1.15× faster.
- **large-node:** maintained kvdb is 1.18× faster, PostgreSQL is 1.18× slower,
  and SQLite is 1.16× faster.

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
| Legacy kvdb | 3,068,787 | ⚪ 1.00 | 8,456 | ⚪ 1.00 | 64 | ⚪ 1.00 |
| Maintained kvdb | 2,825,529 | 🟢 1.09 | 12,640 | 🔴 1.49 | 156 | 🔴 2.44 |
| PostgreSQL | 2,459,182 | 🟢 1.25 | 2,568 | 🟢 3.29 | 48 | 🟢 1.33 |
| SQLite | 2,245,391 | 🟢 1.37 | 4,722 | 🟢 1.79 | 80 | 🔴 1.24 |

### medium-node (1,010 UTXOs, 2,040 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,640,322 | ⚪ 1.00 | 8,680 | ⚪ 1.00 | 88 | ⚪ 1.00 |
| Maintained kvdb | 1,865,386 | 🔴 1.14 | 13,676 | 🔴 1.58 | 259 | 🔴 2.94 |
| PostgreSQL | 2,186,170 | 🔴 1.33 | 2,568 | 🟢 3.38 | 48 | 🟢 1.83 |
| SQLite | 1,422,907 | 🟢 1.15 | 4,631 | 🟢 1.87 | 79 | 🟢 1.11 |

### large-node (10,100 UTXOs, 20,400 txns)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,876,492 | ⚪ 1.00 | 8,760 | ⚪ 1.00 | 88 | ⚪ 1.00 |
| Maintained kvdb | 1,585,578 | 🟢 1.18 | 14,256 | 🔴 1.63 | 284 | 🔴 3.23 |
| PostgreSQL | 2,207,839 | 🔴 1.18 | 2,568 | 🟢 3.41 | 49 | 🟢 1.80 |
| SQLite | 1,616,493 | 🟢 1.16 | 4,416 | 🟢 1.98 | 81 | 🟢 1.09 |

## Notes

- **API contract differences:** Legacy `ReleaseOutputDeprecated` removes the
  lock entry directly by outpoint in `wtxmgr`. Maintained `ReleaseOutput`
  deletes the matching lock under the modern lease contract; maintained kvdb
  gates release via an O(1) point lookup, whereas SQL deletes the indexed
  lease row directly.
- **Optimization focus:** All four backends now scale O(1) across node sizes
  (1.42–3.07 ms): maintained kvdb runs at 1.59–2.83 ms (12.6–14.3 KB),
  PostgreSQL keeps constant 2.6 KB allocations (3.3×–3.4× smaller than legacy
  and 4.9×–5.6× smaller than maintained kvdb), and SQLite stays at 4.4–4.7 KB
  (1.15×–1.37× faster than legacy kvdb).
