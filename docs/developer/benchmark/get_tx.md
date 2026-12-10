# GetTx

Look up a wallet tx by hash (a confirmed 1-input, 2-output cooperative-close
tx).
Measured source: `612ddfe25e409a01311e6226e25b20ce14bc0de5`.
[Methodology](methodology.md) and
[reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (same tx):** maintained kvdb is 1.44× slower, SQLite is
  4.84× slower, and PostgreSQL is 39.6× slower.
- **Distinct lookups (50 unique txns):** maintained kvdb is 1.84× faster,
  SQLite is 2.57× slower, and PostgreSQL is 11.7× slower.
- **Missing keys (50 not-found lookups):** maintained kvdb is 1.27× faster,
  SQLite is 1.74× slower, and PostgreSQL is 5.45× slower.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### Repeated lookup (same tx)

Look up the same confirmed tx hash repeatedly.

#### small-node (204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,031 | ⚪ 1.00 | 4,097 | ⚪ 1.00 | 94 | ⚪ 1.00 |
| Maintained kvdb | 6,743 | 🔴 1.34 | 4,064 | 🟢 1.01 | 81 | 🟢 1.16 |
| PostgreSQL | 365,099 | 🔴 72.57 | 4,963 | 🔴 1.21 | 75 | 🟢 1.25 |
| SQLite | 37,297 | 🔴 7.41 | 6,576 | 🔴 1.61 | 156 | 🔴 1.66 |

#### medium-node (2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 7,858 | ⚪ 1.00 | 5,616 | ⚪ 1.00 | 183 | ⚪ 1.00 |
| Maintained kvdb | 9,022 | 🔴 1.15 | 4,768 | 🟢 1.18 | 154 | 🟢 1.19 |
| PostgreSQL | 330,926 | 🔴 42.11 | 4,967 | 🟢 1.13 | 76 | 🟢 2.41 |
| SQLite | 39,242 | 🔴 4.99 | 6,598 | 🔴 1.17 | 157 | 🟢 1.17 |

#### large-node (20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 8,268 | ⚪ 1.00 | 5,128 | ⚪ 1.00 | 198 | ⚪ 1.00 |
| Maintained kvdb | 11,868 | 🔴 1.44 | 5,008 | 🟢 1.02 | 168 | 🟢 1.18 |
| PostgreSQL | 327,048 | 🔴 39.56 | 4,999 | 🟢 1.03 | 79 | 🟢 2.51 |
| SQLite | 39,976 | 🔴 4.84 | 6,622 | 🔴 1.29 | 161 | 🟢 1.23 |

### Distinct lookups (50 unique txns)

Look up 50 distinct confirmed tx hashes (one call per tx).

#### small-node (204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,364 | ⚪ 1.00 | 4,104 | ⚪ 1.00 | 94 | ⚪ 1.00 |
| Maintained kvdb | 7,331 | 🔴 1.37 | 4,064 | 🟢 1.01 | 81 | 🟢 1.17 |
| PostgreSQL | 333,825 | 🔴 62.23 | 4,922 | 🔴 1.20 | 75 | 🟢 1.26 |
| SQLite | 47,035 | 🔴 8.77 | 8,472 | 🔴 2.06 | 158 | 🔴 1.67 |

#### medium-node (2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 8,650 | ⚪ 1.00 | 5,670 | ⚪ 1.00 | 186 | ⚪ 1.00 |
| Maintained kvdb | 11,159 | 🔴 1.29 | 4,777 | 🟢 1.19 | 153 | 🟢 1.21 |
| PostgreSQL | 305,826 | 🔴 35.36 | 4,970 | 🟢 1.14 | 78 | 🟢 2.38 |
| SQLite | 54,336 | 🔴 6.28 | 9,556 | 🔴 1.69 | 163 | 🟢 1.14 |

#### large-node (20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 29,574 | ⚪ 1.00 | 5,123 | ⚪ 1.00 | 198 | ⚪ 1.00 |
| Maintained kvdb | 16,030 | 🟢 1.84 | 5,017 | 🟢 1.02 | 169 | 🟢 1.17 |
| PostgreSQL | 347,302 | 🔴 11.74 | 4,962 | 🟢 1.03 | 79 | 🟢 2.51 |
| SQLite | 76,142 | 🔴 2.57 | 9,549 | 🔴 1.86 | 164 | 🟢 1.21 |

### Missing keys (50 not-found lookups)

Look up 50 distinct tx hashes absent from the wallet (one call per hash).

#### small-node (204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,598 | ⚪ 1.00 | 1,264 | ⚪ 1.00 | 25 | ⚪ 1.00 |
| Maintained kvdb | 4,823 | 🔴 3.02 | 1,170 | 🟢 1.08 | 27 | 🔴 1.08 |
| PostgreSQL | 66,544 | 🔴 41.63 | 1,900 | 🔴 1.50 | 34 | 🔴 1.36 |
| SQLite | 17,564 | 🔴 10.99 | 3,577 | 🔴 2.83 | 67 | 🔴 2.68 |

#### medium-node (2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,753 | ⚪ 1.00 | 1,597 | ⚪ 1.00 | 50 | ⚪ 1.00 |
| Maintained kvdb | 6,524 | 🔴 1.37 | 1,509 | 🟢 1.06 | 52 | 🔴 1.04 |
| PostgreSQL | 56,752 | 🔴 11.94 | 1,899 | 🔴 1.19 | 34 | 🟢 1.47 |
| SQLite | 18,178 | 🔴 3.82 | 3,632 | 🔴 2.27 | 67 | 🔴 1.34 |

#### large-node (20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 12,000 | ⚪ 1.00 | 1,626 | ⚪ 1.00 | 54 | ⚪ 1.00 |
| Maintained kvdb | 9,437 | 🟢 1.27 | 1,537 | 🟢 1.06 | 56 | 🔴 1.04 |
| PostgreSQL | 65,390 | 🔴 5.45 | 1,899 | 🔴 1.17 | 34 | 🟢 1.59 |
| SQLite | 20,852 | 🔴 1.74 | 3,634 | 🔴 2.23 | 67 | 🔴 1.24 |

## Notes

- **API contract differences:** Legacy returns a raw tx summary with account
  numbers for owned inputs and outputs. The modern API returns decoded
  `TxDetail` values (outputs, previous-outpoint ownership, value, weight, fee
  rate, and status) without account numbers, so legacy ratios include these
  differences.
- **Optimization focus:** Compare SQL against maintained kvdb under the modern
  `TxDetail` payload; investigate remaining SQLite row-decoding allocations and
  PostgreSQL point-query round-trip latency.
