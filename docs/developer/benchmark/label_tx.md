# LabelTx

Overwrite an existing transaction label in place on a seeded tx hash,
alternating two equal-length labels (legacy: `LabelTransaction(...,
overwrite=true)`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.09× slower, PostgreSQL is 1.35× faster,
  and SQLite is 1.33× faster.
- **medium-node:** maintained kvdb is 1.07× faster, PostgreSQL is 1.53× faster,
  and SQLite is 1.71× faster.
- **large-node:** maintained kvdb is 1.06× faster, PostgreSQL is 1.52× faster,
  and SQLite is 1.70× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (204 txns, 101 UTXOs)

Eight serial samples per backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,660,471 | ⚪ 1.00 | 11,576 | ⚪ 1.00 | 135 | ⚪ 1.00 |
| Maintained kvdb | 1,814,192 | 🔴 1.09 | 11,819 | 🔴 1.02 | 146 | 🔴 1.08 |
| PostgreSQL | 1,234,475 | 🟢 1.35 | 2,818 | 🟢 4.11 | 53 | 🟢 2.55 |
| SQLite | 1,252,778 | 🟢 1.33 | 4,689 | 🟢 2.47 | 88 | 🟢 1.53 |

### medium-node (2,040 txns, 1,010 UTXOs)

Eight serial samples per backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,622,143 | ⚪ 1.00 | 12,520 | ⚪ 1.00 | 235 | ⚪ 1.00 |
| Maintained kvdb | 1,514,816 | 🟢 1.07 | 12,715 | 🔴 1.02 | 237 | 🔴 1.01 |
| PostgreSQL | 1,059,910 | 🟢 1.53 | 2,818 | 🟢 4.44 | 53 | 🟢 4.43 |
| SQLite | 948,900 | 🟢 1.71 | 4,674 | 🟢 2.68 | 88 | 🟢 2.67 |

### large-node (20,400 txns, 10,100 UTXOs)

Four serial samples per backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,715,977 | ⚪ 1.00 | 12,842 | ⚪ 1.00 | 249 | ⚪ 1.00 |
| Maintained kvdb | 1,614,778 | 🟢 1.06 | 13,034 | 🔴 1.01 | 251 | 🔴 1.01 |
| PostgreSQL | 1,132,096 | 🟢 1.52 | 2,826 | 🟢 4.54 | 54 | 🟢 4.61 |
| SQLite | 1,011,833 | 🟢 1.70 | 4,681 | 🟢 2.74 | 90 | 🟢 2.77 |

## Notes

- **API contract differences:** Legacy `LabelTransaction` updates the label
  bucket in `wtxmgr`. Maintained `LabelTx` validates the byte length and
  executes an in-place `UpdateTx` label mutation that bypasses the SQL UTXO
  cache reload because labels never alter spendable outputs.
- **Optimization focus:** SQLite (1.33×–1.71× faster) and PostgreSQL
  (1.35×–1.53× faster) beat both kvdb implementations across all node sizes
  with constant 2.8–4.7 KB allocations.
