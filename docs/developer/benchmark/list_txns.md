# ListTxns

List the full confirmed and unmined wallet tx history (heights `0` to `-1`, no
account filter).
Measured source: `612ddfe25e409a01311e6226e25b20ce14bc0de5`.
[Methodology](methodology.md) and
[reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 2.36× slower, SQLite is 1.11× faster, and
  PostgreSQL is 1.13× faster.
- **medium-node:** maintained kvdb is 2.09× slower, SQLite is 1.74× faster, and
  PostgreSQL is 2.28× faster.
- **large-node:** maintained kvdb is 2.03× slower, SQLite is 2.03× faster, and
  PostgreSQL is 3.37× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,629,046 | ⚪ 1.00 | 1,159,488 | ⚪ 1.00 | 26,632 | ⚪ 1.00 |
| Maintained kvdb | 3,840,835 | 🔴 2.36 | 2,003,190 | 🔴 1.73 | 44,941 | 🔴 1.69 |
| PostgreSQL | 1,437,240 | 🟢 1.13 | 718,446 | 🟢 1.61 | 6,942 | 🟢 3.84 |
| SQLite | 1,461,862 | 🟢 1.11 | 780,719 | 🟢 1.49 | 9,227 | 🟢 2.89 |

### medium-node (2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 25,669,724 | ⚪ 1.00 | 16,317,806 | ⚪ 1.00 | 512,700 | ⚪ 1.00 |
| Maintained kvdb | 53,555,986 | 🔴 2.09 | 26,564,014 | 🔴 1.63 | 799,017 | 🔴 1.56 |
| PostgreSQL | 11,250,205 | 🟢 2.28 | 7,207,363 | 🟢 2.26 | 72,513 | 🟢 7.07 |
| SQLite | 14,766,274 | 🟢 1.74 | 8,269,784 | 🟢 1.97 | 94,907 | 🟢 5.40 |

### large-node (20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 325,814,027 | ⚪ 1.00 | 150,396,842 | ⚪ 1.00 | 5,560,540 | ⚪ 1.00 |
| Maintained kvdb | 661,558,632 | 🔴 2.03 | 257,145,410 | 🔴 1.71 | 8,631,982 | 🔴 1.55 |
| PostgreSQL | 96,609,065 | 🟢 3.37 | 76,976,837 | 🟢 1.95 | 728,944 | 🟢 7.63 |
| SQLite | 160,398,828 | 🟢 2.03 | 83,847,930 | 🟢 1.79 | 952,991 | 🟢 5.83 |

## Notes

- **API contract differences:** Legacy returns tx summaries grouped by block
  plus a separate unmined list, with account numbers for owned inputs and
  outputs. The modern API returns a flat list of decoded `TxDetail` values
  without account numbers, while stores resolve owned-edge account names to
  support account filtering; legacy ratios reflect these differences.
- **Optimization focus:** Both SQL backends now outperform legacy kvdb across
  all dataset sizes, while maintained kvdb carries owned-edge account-name
  resolution overhead; inspect remaining SQLite row-decoding and result
  conversion allocations as history sizes grow.
