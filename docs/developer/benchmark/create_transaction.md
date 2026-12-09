# CreateTransaction

Author a spend tx and persist its internal change address (`DryRun: false`,
coin selection largest, `MinConfs: 1`, one 100,000-sat P2TR output, 10 sat/vB)
on the default BIP86 account (legacy: `CreateSimpleTx`, `dryRun: false`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.36× slower, PostgreSQL is 1.18× slower,
  and SQLite is 1.95× faster.
- **medium-node:** maintained kvdb is 4.53× slower, PostgreSQL is 1.05× slower,
  and SQLite is 1.14× slower.
- **large-node:** maintained kvdb is 7.71× slower, PostgreSQL is 1.22× slower,
  and SQLite is 1.86× slower.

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
| Legacy kvdb | 7,124,192 | ⚪ 1.00 | 309,328 | ⚪ 1.00 | 4,329 | ⚪ 1.00 |
| Maintained kvdb | 9,692,640 | 🔴 1.36 | 1,726,885 | 🔴 5.58 | 33,551 | 🔴 7.75 |
| PostgreSQL | 8,375,859 | 🔴 1.18 | 81,528 | 🟢 3.79 | 526 | 🟢 8.23 |
| SQLite | 3,655,788 | 🟢 1.95 | 93,061 | 🟢 3.32 | 880 | 🟢 4.92 |

### medium-node (1,010 UTXOs, 2,040 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 10,846,077 | ⚪ 1.00 | 2,581,204 | ⚪ 1.00 | 54,165 | ⚪ 1.00 |
| Maintained kvdb | 49,164,082 | 🔴 4.53 | 20,679,637 | 🔴 8.01 | 508,028 | 🔴 9.38 |
| PostgreSQL | 11,346,308 | 🔴 1.05 | 598,828 | 🟢 4.31 | 2,359 | 🟢 22.96 |
| SQLite | 12,316,347 | 🔴 1.14 | 608,496 | 🟢 4.24 | 2,720 | 🟢 19.91 |

### large-node (10,100 UTXOs, 20,400 txns)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 64,334,799 | ⚪ 1.00 | 32,130,690 | ⚪ 1.00 | 767,258 | ⚪ 1.00 |
| Maintained kvdb | 495,758,686 | 🔴 7.71 | 207,423,054 | 🔴 6.46 | 6,256,424 | 🔴 8.15 |
| PostgreSQL | 78,330,110 | 🔴 1.22 | 5,724,284 | 🟢 5.61 | 20,646 | 🟢 37.16 |
| SQLite | 119,507,091 | 🔴 1.86 | 5,734,222 | 🟢 5.60 | 21,007 | 🟢 36.52 |

## Notes

- **API contract differences:** Neither API stores the authored spend tx itself;
  both run coin selection over eligible BIP86 inputs and persist only the
  derived internal change address. Legacy `CreateSimpleTx` (`dryRun: false`)
  also signs and script-validates the selected inputs inside the measured call,
  whereas maintained `CreateTransaction` (`DryRun: false`) returns an unsigned
  tx, so the Legacy kvdb baseline includes input signing and script validation
  that maintained rows do not perform.
- **Optimization focus:** PostgreSQL (78.33 ms, 5.7 MB at `large-node`) and
  SQLite (119.51 ms, 5.7 MB) use 5.6× less memory than legacy kvdb (32.1 MB)
  and 36× less than maintained kvdb (207.4 MB, 495.76 ms). Inspect
  eligible-UTXO marshaling in maintained `ListUnspent` feeding coin selection
  on SQL and kvdb.
