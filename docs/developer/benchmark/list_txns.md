# ListTxns

List the complete confirmed and unmined Wallet transaction history. Query
heights 0 and -1 with no account filter.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

### Benchmark Results

Baseline: Legacy kvdb.

🟢 below baseline · 🔴 above baseline · ⚪ baseline/equal.

#### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,724,534 | ⚪ 1.00 | 1,159,655 | ⚪ 1.00 | 26,637 | ⚪ 1.00 |
| Maintained kvdb | 863,046 | 🟢 2.00 | 790,341 | 🟢 1.47 | 13,652 | 🟢 1.95 |
| PostgreSQL | 2,324,941 | 🔴 1.35 | 877,685 | 🟢 1.32 | 9,153 | 🟢 2.91 |
| SQLite | 2,524,689 | 🔴 1.46 | 946,583 | 🟢 1.23 | 11,645 | 🟢 2.29 |

#### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 26,878,922 | ⚪ 1.00 | 16,246,816 | ⚪ 1.00 | 503,854 | ⚪ 1.00 |
| Maintained kvdb | 11,955,662 | 🟢 2.25 | 9,495,233 | 🟢 1.71 | 249,049 | 🟢 2.02 |
| PostgreSQL | 16,810,159 | 🟢 1.60 | 9,183,364 | 🟢 1.77 | 94,318 | 🟢 5.34 |
| SQLite | 47,578,931 | 🔴 1.77 | 10,325,360 | 🟢 1.57 | 120,557 | 🟢 4.18 |

#### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 370,204,629 | ⚪ 1.00 | 150,409,206 | ⚪ 1.00 | 5,560,999 | ⚪ 1.00 |
| Maintained kvdb | 185,832,185 | 🟢 1.99 | 104,849,998 | 🟢 1.43 | 2,774,306 | 🟢 2.00 |
| PostgreSQL | 177,493,021 | 🟢 2.09 | 101,899,209 | 🟢 1.48 | 946,499 | 🟢 5.88 |
| SQLite | 2,284,506,158 | 🔴 6.17 | 109,760,316 | 🟢 1.37 | 1,211,333 | 🟢 4.59 |

### Note

Legacy returns transaction summaries grouped by block and a separate unmined
list, with account numbers for owned inputs and outputs. The modern API returns
a flat list of `TxDetail` values with decoded output and ownership details, but
omits those account numbers. Legacy ratios include these differences. For future
optimization, use maintained kvdb with the same history and full modern results.
Inspect SQLite's large `IN` parameter lists, row decoding and result conversion.
