# GetAddressInfo

Look up metadata for a wallet P2TR address (address type, public key, and
derivation path).
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (same address):** maintained kvdb is 10.2× slower, SQLite
  is 36.5× slower, and PostgreSQL is 77.8× slower.
- **Distinct lookups (50 unique addresses):** maintained kvdb is 6.79× slower,
  SQLite is 28.4× slower, and PostgreSQL is 66.4× slower.
- **Missing keys (50 not-found lookups):** maintained kvdb is 1.44× slower,
  SQLite is 8.34× slower, and PostgreSQL is 16.6× slower.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### Repeated lookup (same address)

Look up the same confirmed P2TR address repeatedly.

#### small-node (203 ordinary addresses, 804 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,294 | ⚪ 1.00 | 1,545 | ⚪ 1.00 | 36 | ⚪ 1.00 |
| Maintained kvdb | 27,520 | 🔴 12.00 | 6,376 | 🔴 4.13 | 126 | 🔴 3.50 |
| PostgreSQL | 194,084 | 🔴 84.61 | 4,556 | 🔴 2.95 | 56 | 🔴 1.56 |
| SQLite | 106,288 | 🔴 46.33 | 4,488 | 🔴 2.91 | 96 | 🔴 2.67 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,972 | ⚪ 1.00 | 2,393 | ⚪ 1.00 | 55 | ⚪ 1.00 |
| Maintained kvdb | 30,905 | 🔴 10.40 | 8,288 | 🔴 3.46 | 191 | 🔴 3.46 |
| PostgreSQL | 243,411 | 🔴 81.92 | 4,566 | 🔴 1.91 | 57 | 🔴 1.04 |
| SQLite | 122,744 | 🔴 41.31 | 4,503 | 🔴 1.88 | 98 | 🔴 1.78 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,300 | ⚪ 1.00 | 1,665 | ⚪ 1.00 | 56 | ⚪ 1.00 |
| Maintained kvdb | 33,780 | 🔴 10.24 | 7,000 | 🔴 4.21 | 202 | 🔴 3.61 |
| PostgreSQL | 256,858 | 🔴 77.84 | 4,575 | 🔴 2.75 | 58 | 🔴 1.04 |
| SQLite | 120,441 | 🔴 36.50 | 4,519 | 🔴 2.71 | 99 | 🔴 1.77 |

### Distinct lookups (50 unique addresses)

Look up 50 distinct confirmed P2TR addresses (one call per address).

#### small-node (203 ordinary addresses, 804 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,035 | ⚪ 1.00 | 1,513 | ⚪ 1.00 | 35 | ⚪ 1.00 |
| Maintained kvdb | 29,333 | 🔴 7.27 | 6,385 | 🔴 4.22 | 126 | 🔴 3.60 |
| PostgreSQL | 272,792 | 🔴 67.61 | 4,489 | 🔴 2.97 | 56 | 🔴 1.60 |
| SQLite | 116,172 | 🔴 28.79 | 5,266 | 🔴 3.48 | 96 | 🔴 2.74 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,845 | ⚪ 1.00 | 2,340 | ⚪ 1.00 | 53 | ⚪ 1.00 |
| Maintained kvdb | 32,848 | 🔴 8.54 | 8,274 | 🔴 3.54 | 191 | 🔴 3.59 |
| PostgreSQL | 308,884 | 🔴 80.33 | 4,513 | 🔴 1.93 | 57 | 🔴 1.08 |
| SQLite | 128,682 | 🔴 33.47 | 5,367 | 🔴 2.29 | 99 | 🔴 1.87 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,009 | ⚪ 1.00 | 1,629 | ⚪ 1.00 | 54 | ⚪ 1.00 |
| Maintained kvdb | 34,010 | 🔴 6.79 | 6,939 | 🔴 4.26 | 200 | 🔴 3.70 |
| PostgreSQL | 332,574 | 🔴 66.40 | 4,506 | 🔴 2.77 | 58 | 🔴 1.07 |
| SQLite | 142,151 | 🔴 28.38 | 5,356 | 🔴 3.29 | 99 | 🔴 1.83 |

### Missing keys (50 not-found lookups)

Look up 50 distinct valid P2TR addresses absent from the wallet (one call per
address).

#### small-node (203 ordinary addresses, 804 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,367 | ⚪ 1.00 | 3,224 | ⚪ 1.00 | 78 | ⚪ 1.00 |
| Maintained kvdb | 29,586 | 🔴 3.16 | 5,162 | 🔴 1.60 | 99 | 🔴 1.27 |
| PostgreSQL | 330,496 | 🔴 35.28 | 3,498 | 🔴 1.08 | 36 | 🟢 2.17 |
| SQLite | 126,270 | 🔴 13.48 | 4,793 | 🔴 1.49 | 84 | 🔴 1.08 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 11,182 | ⚪ 1.00 | 4,527 | ⚪ 1.00 | 131 | ⚪ 1.00 |
| Maintained kvdb | 18,502 | 🔴 1.65 | 6,465 | 🔴 1.43 | 152 | 🔴 1.16 |
| PostgreSQL | 268,593 | 🔴 24.02 | 3,498 | 🟢 1.29 | 36 | 🟢 3.64 |
| SQLite | 110,764 | 🔴 9.91 | 4,837 | 🔴 1.07 | 84 | 🟢 1.56 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 16,459 | ⚪ 1.00 | 3,824 | ⚪ 1.00 | 138 | ⚪ 1.00 |
| Maintained kvdb | 23,705 | 🔴 1.44 | 5,762 | 🔴 1.51 | 159 | 🔴 1.15 |
| PostgreSQL | 272,361 | 🔴 16.55 | 3,498 | 🟢 1.09 | 36 | 🟢 3.83 |
| SQLite | 137,240 | 🔴 8.34 | 4,861 | 🔴 1.27 | 84 | 🟢 1.64 |

## Notes

- **API contract differences:** The legacy path returns a managed-address
  object without invoking all metadata methods. The modern API populates an
  `AddressInfo` value with address type, public key, and available derivation
  metadata, so legacy ratios reflect this difference in work.
- **Optimization focus:** Compare SQL against maintained kvdb under the modern
  `AddressInfo` snapshot; inspect point-query overhead and metadata mapping.
