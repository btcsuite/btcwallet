# GetAddressInfo

Read metadata for the P2TR address of the cooperative return selected by
GetUtxo.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

### Benchmark Results

Baseline: Legacy kvdb.

🟢 below baseline · 🔴 above baseline · ⚪ baseline/equal.

#### Repeated existing item

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,294 | ⚪ 1.00 | 1,545 | ⚪ 1.00 | 36 | ⚪ 1.00 |
| Maintained kvdb | 27,520 | 🔴 12.00 | 6,376 | 🔴 4.13 | 126 | 🔴 3.50 |
| PostgreSQL | 194,084 | 🔴 84.61 | 4,556 | 🔴 2.95 | 56 | 🔴 1.56 |
| SQLite | 106,288 | 🔴 46.33 | 4,488 | 🔴 2.91 | 96 | 🔴 2.67 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,972 | ⚪ 1.00 | 2,393 | ⚪ 1.00 | 55 | ⚪ 1.00 |
| Maintained kvdb | 30,905 | 🔴 10.40 | 8,288 | 🔴 3.46 | 191 | 🔴 3.46 |
| PostgreSQL | 243,411 | 🔴 81.92 | 4,566 | 🔴 1.91 | 57 | 🔴 1.04 |
| SQLite | 122,744 | 🔴 41.31 | 4,503 | 🔴 1.88 | 98 | 🔴 1.78 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,300 | ⚪ 1.00 | 1,665 | ⚪ 1.00 | 56 | ⚪ 1.00 |
| Maintained kvdb | 33,780 | 🔴 10.24 | 7,000 | 🔴 4.21 | 202 | 🔴 3.61 |
| PostgreSQL | 256,858 | 🔴 77.84 | 4,575 | 🔴 2.75 | 58 | 🔴 1.04 |
| SQLite | 120,441 | 🔴 36.50 | 4,519 | 🔴 2.71 | 99 | 🔴 1.77 |

#### Different existing items

Read different P2TR addresses of existing cooperative returns once each.

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,035 | ⚪ 1.00 | 1,513 | ⚪ 1.00 | 35 | ⚪ 1.00 |
| Maintained kvdb | 29,333 | 🔴 7.27 | 6,385 | 🔴 4.22 | 126 | 🔴 3.60 |
| PostgreSQL | 272,792 | 🔴 67.61 | 4,489 | 🔴 2.97 | 56 | 🔴 1.60 |
| SQLite | 116,172 | 🔴 28.79 | 5,266 | 🔴 3.48 | 96 | 🔴 2.74 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,845 | ⚪ 1.00 | 2,340 | ⚪ 1.00 | 53 | ⚪ 1.00 |
| Maintained kvdb | 32,848 | 🔴 8.54 | 8,274 | 🔴 3.54 | 191 | 🔴 3.59 |
| PostgreSQL | 308,884 | 🔴 80.33 | 4,513 | 🔴 1.93 | 57 | 🔴 1.08 |
| SQLite | 128,682 | 🔴 33.47 | 5,367 | 🔴 2.29 | 99 | 🔴 1.87 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,009 | ⚪ 1.00 | 1,629 | ⚪ 1.00 | 54 | ⚪ 1.00 |
| Maintained kvdb | 34,010 | 🔴 6.79 | 6,939 | 🔴 4.26 | 200 | 🔴 3.70 |
| PostgreSQL | 332,574 | 🔴 66.40 | 4,506 | 🔴 2.77 | 58 | 🔴 1.07 |
| SQLite | 142,151 | 🔴 28.38 | 5,356 | 🔴 3.29 | 99 | 🔴 1.83 |

#### Not found

Read a different valid P2TR address absent from the wallet on each call.

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,367 | ⚪ 1.00 | 3,224 | ⚪ 1.00 | 78 | ⚪ 1.00 |
| Maintained kvdb | 29,586 | 🔴 3.16 | 5,162 | 🔴 1.60 | 99 | 🔴 1.27 |
| PostgreSQL | 330,496 | 🔴 35.28 | 3,498 | 🔴 1.08 | 36 | 🟢 2.17 |
| SQLite | 126,270 | 🔴 13.48 | 4,793 | 🔴 1.49 | 84 | 🔴 1.08 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 11,182 | ⚪ 1.00 | 4,527 | ⚪ 1.00 | 131 | ⚪ 1.00 |
| Maintained kvdb | 18,502 | 🔴 1.65 | 6,465 | 🔴 1.43 | 152 | 🔴 1.16 |
| PostgreSQL | 268,593 | 🔴 24.02 | 3,498 | 🟢 1.29 | 36 | 🟢 3.64 |
| SQLite | 110,764 | 🔴 9.91 | 4,837 | 🔴 1.07 | 84 | 🟢 1.56 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 16,459 | ⚪ 1.00 | 3,824 | ⚪ 1.00 | 138 | ⚪ 1.00 |
| Maintained kvdb | 23,705 | 🔴 1.44 | 5,762 | 🔴 1.51 | 159 | 🔴 1.15 |
| PostgreSQL | 272,361 | 🔴 16.55 | 3,498 | 🟢 1.09 | 36 | 🟢 3.83 |
| SQLite | 137,240 | 🔴 8.34 | 4,861 | 🔴 1.27 | 84 | 🟢 1.64 |

### Note

Legacy returns a managed-address object without reading all its metadata methods
in the benchmark. The modern API builds an `AddressInfo` value with address
type, public key and available derivation metadata. The legacy ratios include
this difference in work. Future SQL optimization should retain the modern
snapshot and use maintained kvdb as the reference. Inspect point query cost and
metadata mapping.
