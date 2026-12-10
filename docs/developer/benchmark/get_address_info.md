# GetAddressInfo

Look up metadata for a wallet P2TR address (address type, public key, and
derivation path, without the balance lookup).
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (same address):** maintained kvdb is 4.08× slower, SQLite
  is 8.29× slower, and PostgreSQL is 55.4× slower.
- **Distinct lookups (50 unique addresses):** maintained kvdb is 7.60× slower,
  SQLite is 13.3× slower, and PostgreSQL is 62.7× slower.
- **Missing keys (50 not-found lookups):** maintained kvdb is 1.11× faster,
  SQLite is 1.68× slower, and PostgreSQL is 8.76× slower.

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
| Legacy kvdb | 1,552 | ⚪ 1.00 | 1,564 | ⚪ 1.00 | 39 | ⚪ 1.00 |
| Maintained kvdb | 5,374 | 🔴 3.46 | 5,408 | 🔴 3.46 | 103 | 🔴 2.64 |
| PostgreSQL | 119,552 | 🔴 77.01 | 4,640 | 🔴 2.97 | 58 | 🔴 1.49 |
| SQLite | 17,010 | 🔴 10.96 | 4,583 | 🔴 2.93 | 99 | 🔴 2.54 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,757 | ⚪ 1.00 | 2,412 | ⚪ 1.00 | 57 | ⚪ 1.00 |
| Maintained kvdb | 6,235 | 🔴 3.55 | 5,944 | 🔴 2.46 | 160 | 🔴 2.81 |
| PostgreSQL | 113,295 | 🔴 64.48 | 4,648 | 🔴 1.93 | 59 | 🔴 1.04 |
| SQLite | 17,224 | 🔴 9.80 | 4,602 | 🔴 1.91 | 101 | 🔴 1.77 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,048 | ⚪ 1.00 | 1,684 | ⚪ 1.00 | 58 | ⚪ 1.00 |
| Maintained kvdb | 8,349 | 🔴 4.08 | 6,176 | 🔴 3.67 | 172 | 🔴 2.97 |
| PostgreSQL | 113,540 | 🔴 55.44 | 4,656 | 🔴 2.77 | 60 | 🔴 1.03 |
| SQLite | 16,980 | 🔴 8.29 | 4,614 | 🔴 2.74 | 102 | 🔴 1.76 |

### Distinct lookups (50 unique addresses)

Look up 50 distinct confirmed P2TR addresses (one call per address).

#### small-node (203 ordinary addresses, 804 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,271 | ⚪ 1.00 | 1,594 | ⚪ 1.00 | 39 | ⚪ 1.00 |
| Maintained kvdb | 13,095 | 🔴 10.30 | 5,734 | 🔴 3.60 | 107 | 🔴 2.74 |
| PostgreSQL | 135,676 | 🔴 106.75 | 4,912 | 🔴 3.08 | 62 | 🔴 1.59 |
| SQLite | 24,161 | 🔴 19.01 | 5,632 | 🔴 3.53 | 103 | 🔴 2.64 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,802 | ⚪ 1.00 | 2,454 | ⚪ 1.00 | 58 | ⚪ 1.00 |
| Maintained kvdb | 18,902 | 🔴 10.49 | 6,298 | 🔴 2.57 | 164 | 🔴 2.80 |
| PostgreSQL | 102,642 | 🔴 56.96 | 4,931 | 🔴 2.01 | 64 | 🔴 1.09 |
| SQLite | 25,410 | 🔴 14.10 | 5,794 | 🔴 2.36 | 106 | 🔴 1.82 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,106 | ⚪ 1.00 | 1,643 | ⚪ 1.00 | 56 | ⚪ 1.00 |
| Maintained kvdb | 16,000 | 🔴 7.60 | 6,507 | 🔴 3.96 | 176 | 🔴 3.12 |
| PostgreSQL | 132,103 | 🔴 62.71 | 4,928 | 🔴 3.00 | 64 | 🔴 1.13 |
| SQLite | 27,978 | 🔴 13.28 | 5,798 | 🔴 3.53 | 107 | 🔴 1.89 |

### Missing keys (50 not-found lookups)

Look up 50 distinct valid P2TR addresses absent from the wallet (one call per
address).

#### small-node (203 ordinary addresses, 804 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,882 | ⚪ 1.00 | 3,264 | ⚪ 1.00 | 83 | ⚪ 1.00 |
| Maintained kvdb | 6,551 | 🔴 1.34 | 4,034 | 🔴 1.24 | 74 | 🟢 1.12 |
| PostgreSQL | 72,201 | 🔴 14.79 | 3,368 | 🔴 1.03 | 25 | 🟢 3.32 |
| SQLite | 14,139 | 🔴 2.90 | 4,970 | 🔴 1.52 | 89 | 🔴 1.07 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,956 | ⚪ 1.00 | 4,568 | ⚪ 1.00 | 136 | ⚪ 1.00 |
| Maintained kvdb | 7,592 | 🔴 1.27 | 4,401 | 🟢 1.04 | 110 | 🟢 1.24 |
| PostgreSQL | 76,362 | 🔴 12.82 | 3,369 | 🟢 1.36 | 25 | 🟢 5.44 |
| SQLite | 15,614 | 🔴 2.62 | 5,144 | 🔴 1.13 | 89 | 🟢 1.53 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,828 | ⚪ 1.00 | 3,864 | ⚪ 1.00 | 143 | ⚪ 1.00 |
| Maintained kvdb | 8,884 | 🟢 1.11 | 4,634 | 🔴 1.20 | 122 | 🟢 1.17 |
| PostgreSQL | 86,084 | 🔴 8.76 | 3,370 | 🟢 1.15 | 25 | 🟢 5.72 |
| SQLite | 16,537 | 🔴 1.68 | 5,134 | 🔴 1.33 | 89 | 🟢 1.61 |

## Notes

- **API contract differences:** The legacy path returns a managed-address
  object without invoking all metadata methods. The modern API populates an
  `AddressInfo` value with address type, public key, and available derivation
  metadata, so legacy ratios reflect this difference in work.
- **Optimization focus:** Compare SQL against maintained kvdb under the modern
  `AddressInfo` snapshot; inspect point-query overhead and metadata mapping.
