# LabelTx

Overwrite an existing transaction label in place on a seeded tx hash,
alternating two equal-length labels (legacy: `LabelTransaction(...,
overwrite=true)`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.11× faster, PostgreSQL is 1.61× faster,
  and SQLite is 1.63× faster.
- **medium-node:** maintained kvdb is 1.06× faster, PostgreSQL is 1.48× faster,
  and SQLite is 1.86× faster.
- **large-node:** maintained kvdb is 1.19× faster, PostgreSQL is 1.50× faster,
  and SQLite is 1.85× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (204 txns, 101 UTXOs)

Eight serial samples per backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,989,518 | ⚪ 1.00 | 11,576 | ⚪ 1.00 | 135 | ⚪ 1.00 |
| Maintained kvdb | 1,795,400 | 🟢 1.11 | 11,818 | 🔴 1.02 | 146 | 🔴 1.08 |
| PostgreSQL | 1,233,114 | 🟢 1.61 | 2,818 | 🟢 4.11 | 53 | 🟢 2.55 |
| SQLite | 1,217,802 | 🟢 1.63 | 4,682 | 🟢 2.47 | 88 | 🟢 1.53 |

### medium-node (2,040 txns, 1,010 UTXOs)

Eight serial samples per backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,773,312 | ⚪ 1.00 | 12,520 | ⚪ 1.00 | 235 | ⚪ 1.00 |
| Maintained kvdb | 1,678,905 | 🟢 1.06 | 12,715 | 🔴 1.02 | 237 | 🔴 1.01 |
| PostgreSQL | 1,201,450 | 🟢 1.48 | 2,818 | 🟢 4.44 | 53 | 🟢 4.43 |
| SQLite | 951,038 | 🟢 1.86 | 4,670 | 🟢 2.68 | 88 | 🟢 2.67 |

### large-node (20,400 txns, 10,100 UTXOs)

Four serial samples per backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,742,041 | ⚪ 1.00 | 12,840 | ⚪ 1.00 | 249 | ⚪ 1.00 |
| Maintained kvdb | 1,465,527 | 🟢 1.19 | 13,033 | 🔴 1.02 | 251 | 🔴 1.01 |
| PostgreSQL | 1,165,144 | 🟢 1.50 | 2,826 | 🟢 4.54 | 54 | 🟢 4.61 |
| SQLite | 939,890 | 🟢 1.85 | 4,680 | 🟢 2.74 | 90 | 🟢 2.77 |

## Notes

- **API contract differences:** Legacy `LabelTransaction` updates the label
  bucket in `wtxmgr`. Maintained `LabelTx` validates the byte length and
  executes an in-place `UpdateTx` label mutation that bypasses the SQL UTXO
  cache reload because labels never alter spendable outputs.
- **Optimization focus:** SQLite (1.63×–1.86× faster) and PostgreSQL
  (1.48×–1.61× faster) beat both kvdb implementations across all node sizes
  with constant 2.8–4.7 KB allocations.
