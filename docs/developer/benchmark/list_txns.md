# ListTxns

List the full confirmed and unmined wallet tx history (heights `0` to `-1`, no
account filter).
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.04× faster, PostgreSQL is 1.39× faster,
  and SQLite is 1.24× faster.
- **medium-node:** maintained kvdb is 1.18× slower, PostgreSQL is 2.28× faster,
  and SQLite is 1.85× faster.
- **large-node:** maintained kvdb is 1.27× slower, PostgreSQL is 3.32× faster,
  and SQLite is 2.16× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,206,958 | ⚪ 1.00 | 1,165,344 | ⚪ 1.00 | 27,354 | ⚪ 1.00 |
| Maintained kvdb | 1,159,083 | 🟢 1.04 | 1,567,330 | 🔴 1.34 | 35,851 | 🔴 1.31 |
| PostgreSQL | 871,136 | 🟢 1.39 | 718,423 | 🟢 1.62 | 6,942 | 🟢 3.94 |
| SQLite | 973,202 | 🟢 1.24 | 780,989 | 🟢 1.49 | 9,228 | 🟢 2.96 |

### medium-node (2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 18,483,204 | ⚪ 1.00 | 16,334,368 | ⚪ 1.00 | 514,772 | ⚪ 1.00 |
| Maintained kvdb | 21,901,787 | 🔴 1.18 | 19,465,890 | 🔴 1.19 | 663,720 | 🔴 1.29 |
| PostgreSQL | 8,107,172 | 🟢 2.28 | 7,207,211 | 🟢 2.27 | 72,513 | 🟢 7.10 |
| SQLite | 9,996,879 | 🟢 1.85 | 8,270,838 | 🟢 1.97 | 94,908 | 🟢 5.42 |

### large-node (20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 233,804,092 | ⚪ 1.00 | 150,117,723 | ⚪ 1.00 | 5,524,154 | ⚪ 1.00 |
| Maintained kvdb | 296,762,216 | 🔴 1.27 | 212,652,500 | 🔴 1.42 | 7,250,224 | 🔴 1.31 |
| PostgreSQL | 70,341,994 | 🟢 3.32 | 76,975,298 | 🟢 1.95 | 728,942 | 🟢 7.58 |
| SQLite | 107,999,942 | 🟢 2.16 | 83,844,958 | 🟢 1.79 | 952,987 | 🟢 5.80 |

## Notes

- **API contract differences:** Legacy returns tx summaries grouped by block
  plus a separate unmined list, with account numbers for owned inputs and
  outputs. The modern API returns a flat list of decoded `TxDetail` values
  without account numbers, so legacy ratios include these differences.
- **Store work:** Maintained kvdb resolves the owning account of each wallet
  credit and debit inside its store read to support the optional account
  filter, even when no filter is set and the payload omits account fields.
- **Optimization focus:** Compare maintained kvdb against legacy kvdb and the
  SQL backends under the modern payload; inspect owner resolution, row
  decoding, and result conversion.
