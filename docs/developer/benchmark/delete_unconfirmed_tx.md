# DeleteUnconfirmedTx

Remove a seeded unconfirmed spend tx and release its input claims (maintained
backends only; legacy kvdb has no counterpart, excluding `RemoveDescendants`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Maintained kvdb** baseline:

- **small-node:** PostgreSQL is 2.28× slower and SQLite is 1.84× slower.
- **medium-node:** PostgreSQL is 4.77× slower and SQLite is 6.35× slower.
- **large-node:** PostgreSQL is 27.83× slower and SQLite is 65.71× slower.

## Benchmark Results

- **Baseline:** Maintained kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (204 txns, 101 UTXOs)

Six serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 1,915,236 | ⚪ 1.00 | 12,648 | ⚪ 1.00 | 147 | ⚪ 1.00 |
| PostgreSQL | 4,364,530 | 🔴 2.28 | 214,337 | 🔴 16.95 | 1,804 | 🔴 12.27 |
| SQLite | 3,530,256 | 🔴 1.84 | 212,980 | 🔴 16.84 | 2,204 | 🔴 15.00 |

### medium-node (2,040 txns, 1,010 UTXOs)

Six serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 2,002,202 | ⚪ 1.00 | 15,538 | ⚪ 1.00 | 259 | ⚪ 1.00 |
| PostgreSQL | 9,556,780 | 🔴 4.77 | 2,251,833 | 🔴 144.92 | 18,503 | 🔴 71.44 |
| SQLite | 12,706,424 | 🔴 6.35 | 2,235,326 | 🔴 143.86 | 20,900 | 🔴 80.70 |

### large-node (20,400 txns, 10,100 UTXOs)

Three serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 1,970,918 | ⚪ 1.00 | 20,544 | ⚪ 1.00 | 301 | ⚪ 1.00 |
| PostgreSQL | 54,842,754 | 🔴 27.83 | 26,522,913 | 🔴 1291.03 | 184,354 | 🔴 612.47 |
| SQLite | 129,507,846 | 🔴 65.71 | 26,722,063 | 🔴 1300.72 | 206,728 | 🔴 686.80 |

## Notes

- **API contract differences:** Legacy `RemoveDescendants` has distinct
  confirmation-rollback semantics and is excluded by scope, so `Maintained
  kvdb` serves as the baseline without inventing legacy metrics. On SQL
  backends, deleting an unconfirmed tx reloads the full wallet UTXO cache
  inside the same write tx.
- **Optimization focus:** Maintained kvdb stays constant near 1.9–2.0 ms and
  13–21 KB, whereas PostgreSQL climbs to 54.84 ms (27.83× slower) and SQLite
  climbs to 129.51 ms (65.71× slower) at `large-node`, allocating ~26.5–26.7 MB
  per call due to that full-wallet UTXO cache reload inside the write tx.
