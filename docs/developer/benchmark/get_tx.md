# GetTx

Look up a wallet tx by hash (a confirmed 1-input, 2-output cooperative-close
tx).
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (same tx):** maintained kvdb is 1.31× slower, SQLite is
  3.35× slower, and PostgreSQL is 20.7× slower.
- **Distinct lookups (50 unique txns):** maintained kvdb is 1.02× faster,
  SQLite is 3.61× slower, and PostgreSQL is 12.9× slower.
- **Missing keys (50 not-found lookups):** maintained kvdb is 1.61× slower,
  SQLite is 3.87× slower, and PostgreSQL is 30.2× slower.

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
| Legacy kvdb | 4,006 | ⚪ 1.00 | 4,115 | ⚪ 1.00 | 96 | ⚪ 1.00 |
| Maintained kvdb | 4,445 | 🔴 1.11 | 4,064 | 🟢 1.01 | 81 | 🟢 1.19 |
| PostgreSQL | 134,859 | 🔴 33.67 | 3,608 | 🟢 1.14 | 56 | 🟢 1.71 |
| SQLite | 17,198 | 🔴 4.29 | 4,504 | 🔴 1.09 | 96 | ⚪ 1.00 |

#### medium-node (2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,780 | ⚪ 1.00 | 5,587 | ⚪ 1.00 | 179 | ⚪ 1.00 |
| Maintained kvdb | 5,606 | 🔴 1.17 | 4,720 | 🟢 1.18 | 148 | 🟢 1.21 |
| PostgreSQL | 118,176 | 🔴 24.72 | 3,616 | 🟢 1.55 | 57 | 🟢 3.14 |
| SQLite | 18,659 | 🔴 3.90 | 4,497 | 🟢 1.24 | 97 | 🟢 1.85 |

#### large-node (20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,702 | ⚪ 1.00 | 5,124 | ⚪ 1.00 | 197 | ⚪ 1.00 |
| Maintained kvdb | 7,480 | 🔴 1.31 | 4,984 | 🟢 1.03 | 165 | 🟢 1.19 |
| PostgreSQL | 117,960 | 🔴 20.69 | 3,624 | 🟢 1.41 | 58 | 🟢 3.40 |
| SQLite | 19,083 | 🔴 3.35 | 4,512 | 🟢 1.14 | 99 | 🟢 1.99 |

### Distinct lookups (50 unique txns)

Look up 50 distinct confirmed tx hashes (one call per tx).

#### small-node (204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,481 | ⚪ 1.00 | 4,116 | ⚪ 1.00 | 96 | ⚪ 1.00 |
| Maintained kvdb | 5,046 | 🔴 1.45 | 4,064 | 🟢 1.01 | 81 | 🟢 1.19 |
| PostgreSQL | 153,304 | 🔴 44.04 | 3,546 | 🟢 1.16 | 56 | 🟢 1.72 |
| SQLite | 26,265 | 🔴 7.55 | 4,786 | 🔴 1.16 | 96 | 🟢 1.01 |

#### medium-node (2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,616 | ⚪ 1.00 | 5,655 | ⚪ 1.00 | 184 | ⚪ 1.00 |
| Maintained kvdb | 10,225 | 🔴 1.82 | 4,770 | 🟢 1.19 | 153 | 🟢 1.21 |
| PostgreSQL | 140,457 | 🔴 25.01 | 3,572 | 🟢 1.58 | 58 | 🟢 3.18 |
| SQLite | 29,289 | 🔴 5.22 | 5,418 | 🟢 1.04 | 99 | 🟢 1.86 |

#### large-node (20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 10,554 | ⚪ 1.00 | 5,110 | ⚪ 1.00 | 197 | ⚪ 1.00 |
| Maintained kvdb | 10,378 | 🟢 1.02 | 4,990 | 🟢 1.02 | 165 | 🟢 1.19 |
| PostgreSQL | 136,520 | 🔴 12.94 | 3,560 | 🟢 1.44 | 58 | 🟢 3.40 |
| SQLite | 38,064 | 🔴 3.61 | 5,406 | 🔴 1.06 | 99 | 🟢 1.99 |

### Missing keys (50 not-found lookups)

Look up 50 distinct tx hashes absent from the wallet (one call per hash).

#### small-node (204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 914 | ⚪ 1.00 | 1,264 | ⚪ 1.00 | 25 | ⚪ 1.00 |
| Maintained kvdb | 2,310 | 🔴 2.53 | 1,169 | 🟢 1.08 | 27 | 🔴 1.08 |
| PostgreSQL | 91,741 | 🔴 100.36 | 1,795 | 🔴 1.42 | 31 | 🔴 1.24 |
| SQLite | 10,910 | 🔴 11.94 | 3,468 | 🔴 2.74 | 66 | 🔴 2.64 |

#### medium-node (2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,166 | ⚪ 1.00 | 1,590 | ⚪ 1.00 | 49 | ⚪ 1.00 |
| Maintained kvdb | 4,394 | 🔴 2.03 | 1,502 | 🟢 1.06 | 51 | 🔴 1.04 |
| PostgreSQL | 104,080 | 🔴 48.05 | 1,795 | 🔴 1.13 | 31 | 🟢 1.58 |
| SQLite | 12,072 | 🔴 5.57 | 3,642 | 🔴 2.29 | 66 | 🔴 1.35 |

#### large-node (20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,506 | ⚪ 1.00 | 1,625 | ⚪ 1.00 | 54 | ⚪ 1.00 |
| Maintained kvdb | 5,632 | 🔴 1.61 | 1,536 | 🟢 1.06 | 56 | 🔴 1.04 |
| PostgreSQL | 106,040 | 🔴 30.25 | 1,794 | 🔴 1.10 | 31 | 🟢 1.74 |
| SQLite | 13,570 | 🔴 3.87 | 3,640 | 🔴 2.24 | 66 | 🔴 1.22 |

## Notes

- **API contract differences:** Legacy returns a raw tx summary with account
  numbers for owned inputs and outputs. The modern API returns decoded
  `TxDetail` values (outputs, previous-outpoint ownership, value, weight, fee
  rate, and status) without account numbers, so legacy ratios include these
  differences.
- **Optimization focus:** Compare SQL against maintained kvdb under the modern
  `TxDetail` payload; SQL reads the tx and its owned edges in one query, so
  inspect PostgreSQL's round trip and SQLite's row decoding.
