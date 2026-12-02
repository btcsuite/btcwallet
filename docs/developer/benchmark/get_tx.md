# GetTx

Read the cooperative-close transaction selected by GetUtxo; it has one input
and two outputs.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

### Benchmark Results

Baseline: Legacy kvdb.

🟢 below baseline · 🔴 above baseline · ⚪ baseline/equal.

#### Repeated existing item

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 6,443 | ⚪ 1.00 | 4,096 | ⚪ 1.00 | 94 | ⚪ 1.00 |
| Maintained kvdb | 8,157 | 🔴 1.27 | 4,128 | 🔴 1.01 | 82 | 🟢 1.15 |
| PostgreSQL | 771,427 | 🔴 119.73 | 8,275 | 🔴 2.02 | 131 | 🔴 1.39 |
| SQLite | 185,172 | 🔴 28.74 | 11,388 | 🔴 2.78 | 252 | 🔴 2.68 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 10,395 | ⚪ 1.00 | 5,545 | ⚪ 1.00 | 174 | ⚪ 1.00 |
| Maintained kvdb | 10,795 | 🔴 1.04 | 4,760 | 🟢 1.16 | 146 | 🟢 1.19 |
| PostgreSQL | 1,390,788 | 🔴 133.80 | 8,290 | 🔴 1.49 | 132 | 🟢 1.32 |
| SQLite | 225,002 | 🔴 21.65 | 11,386 | 🔴 2.05 | 253 | 🔴 1.45 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 10,878 | ⚪ 1.00 | 5,129 | ⚪ 1.00 | 198 | ⚪ 1.00 |
| Maintained kvdb | 13,592 | 🔴 1.25 | 5,072 | 🟢 1.01 | 169 | 🟢 1.17 |
| PostgreSQL | 1,464,039 | 🔴 134.59 | 8,309 | 🔴 1.62 | 134 | 🟢 1.48 |
| SQLite | 215,894 | 🔴 19.85 | 11,417 | 🔴 2.23 | 257 | 🔴 1.30 |

#### Different existing items

Read different cooperative-close transaction hashes once each.

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 12,831 | ⚪ 1.00 | 4,124 | ⚪ 1.00 | 95 | ⚪ 1.00 |
| Maintained kvdb | 9,804 | 🟢 1.31 | 4,128 | 🔴 1.00 | 82 | 🟢 1.16 |
| PostgreSQL | 737,392 | 🔴 57.47 | 8,317 | 🔴 2.02 | 131 | 🔴 1.38 |
| SQLite | 182,951 | 🔴 14.26 | 14,014 | 🔴 3.40 | 254 | 🔴 2.67 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 20,793 | ⚪ 1.00 | 5,599 | ⚪ 1.00 | 180 | ⚪ 1.00 |
| Maintained kvdb | 12,915 | 🟢 1.61 | 4,809 | 🟢 1.16 | 151 | 🟢 1.19 |
| PostgreSQL | 1,351,271 | 🔴 64.99 | 8,348 | 🔴 1.49 | 134 | 🟢 1.34 |
| SQLite | 245,784 | 🔴 11.82 | 14,300 | 🔴 2.55 | 259 | 🔴 1.44 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 49,018 | ⚪ 1.00 | 5,108 | ⚪ 1.00 | 198 | ⚪ 1.00 |
| Maintained kvdb | 30,555 | 🟢 1.60 | 5,081 | 🟢 1.01 | 170 | 🟢 1.16 |
| PostgreSQL | 1,526,359 | 🔴 31.14 | 8,341 | 🔴 1.63 | 134 | 🟢 1.48 |
| SQLite | 271,476 | 🔴 5.54 | 14,296 | 🔴 2.80 | 259 | 🔴 1.31 |

#### Not found

Read a different transaction hash absent from the wallet on each call.

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,915 | ⚪ 1.00 | 1,264 | ⚪ 1.00 | 25 | ⚪ 1.00 |
| Maintained kvdb | 7,764 | 🔴 2.66 | 1,169 | 🟢 1.08 | 27 | 🔴 1.08 |
| PostgreSQL | 921,075 | 🔴 316.03 | 4,096 | 🔴 3.24 | 68 | 🔴 2.72 |
| SQLite | 209,474 | 🔴 71.87 | 6,535 | 🔴 5.17 | 143 | 🔴 5.72 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,050 | ⚪ 1.00 | 1,589 | ⚪ 1.00 | 49 | ⚪ 1.00 |
| Maintained kvdb | 18,308 | 🔴 2.02 | 1,500 | 🟢 1.06 | 51 | 🔴 1.04 |
| PostgreSQL | 772,550 | 🔴 85.36 | 4,103 | 🔴 2.58 | 69 | 🔴 1.41 |
| SQLite | 188,433 | 🔴 20.82 | 6,538 | 🔴 4.12 | 144 | 🔴 2.94 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 7,380 | ⚪ 1.00 | 1,626 | ⚪ 1.00 | 54 | ⚪ 1.00 |
| Maintained kvdb | 12,700 | 🔴 1.72 | 1,537 | 🟢 1.06 | 56 | 🔴 1.04 |
| PostgreSQL | 303,733 | 🔴 41.16 | 4,104 | 🔴 2.52 | 69 | 🔴 1.28 |
| SQLite | 123,644 | 🔴 16.75 | 6,683 | 🔴 4.11 | 144 | 🔴 2.67 |

### Note

Legacy returns a transaction summary with raw data and account numbers for owned
inputs and outputs. The modern API returns decoded `TxDetail` values with output
details, previous-outpoint ownership, value, weight, fee rate and status, but
omits those account numbers. Legacy ratios include these differences. Future
work should preserve the modern payload and compare with maintained kvdb.
Investigate SQLite statement preparation and PostgreSQL metadata and ownership
query round trips.
