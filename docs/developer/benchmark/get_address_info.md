# GetAddressInfo

Look up metadata for a wallet P2TR address (address type, public key, and
derivation path).
Measured source: `612ddfe25e409a01311e6226e25b20ce14bc0de5`.
[Methodology](methodology.md) and
[reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (same address):** maintained kvdb is 6.11× slower, SQLite
  is 9.12× slower, and PostgreSQL is 56.8× slower.
- **Distinct lookups (50 unique addresses):** maintained kvdb is 10.6× slower,
  SQLite is 16.4× slower, and PostgreSQL is 60.8× slower.
- **Missing keys (50 not-found lookups):** maintained kvdb is 1.33× slower,
  SQLite is 1.95× slower, and PostgreSQL is 9.61× slower.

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
| Legacy kvdb | 2,288 | ⚪ 1.00 | 1,544 | ⚪ 1.00 | 36 | ⚪ 1.00 |
| Maintained kvdb | 11,892 | 🔴 5.20 | 6,848 | 🔴 4.43 | 133 | 🔴 3.69 |
| PostgreSQL | 160,543 | 🔴 70.18 | 4,642 | 🔴 3.01 | 58 | 🔴 1.61 |
| SQLite | 24,843 | 🔴 10.86 | 4,584 | 🔴 2.97 | 99 | 🔴 2.75 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,703 | ⚪ 1.00 | 2,392 | ⚪ 1.00 | 55 | ⚪ 1.00 |
| Maintained kvdb | 13,732 | 🔴 5.08 | 8,280 | 🔴 3.46 | 203 | 🔴 3.69 |
| PostgreSQL | 153,856 | 🔴 56.92 | 4,650 | 🔴 1.94 | 59 | 🔴 1.07 |
| SQLite | 24,732 | 🔴 9.15 | 4,600 | 🔴 1.92 | 101 | 🔴 1.84 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,713 | ⚪ 1.00 | 1,665 | ⚪ 1.00 | 56 | ⚪ 1.00 |
| Maintained kvdb | 16,580 | 🔴 6.11 | 7,616 | 🔴 4.57 | 214 | 🔴 3.82 |
| PostgreSQL | 154,069 | 🔴 56.79 | 4,658 | 🔴 2.80 | 60 | 🔴 1.07 |
| SQLite | 24,748 | 🔴 9.12 | 4,612 | 🔴 2.77 | 102 | 🔴 1.82 |

### Distinct lookups (50 unique addresses)

Look up 50 distinct confirmed P2TR addresses (one call per address).

#### small-node (203 ordinary addresses, 804 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,152 | ⚪ 1.00 | 1,566 | ⚪ 1.00 | 36 | ⚪ 1.00 |
| Maintained kvdb | 32,562 | 🔴 15.13 | 7,174 | 🔴 4.58 | 137 | 🔴 3.75 |
| PostgreSQL | 171,850 | 🔴 79.87 | 4,910 | 🔴 3.13 | 62 | 🔴 1.70 |
| SQLite | 42,998 | 🔴 19.98 | 5,752 | 🔴 3.67 | 104 | 🔴 2.85 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,520 | ⚪ 1.00 | 2,369 | ⚪ 1.00 | 54 | ⚪ 1.00 |
| Maintained kvdb | 34,610 | 🔴 13.73 | 8,628 | 🔴 3.64 | 207 | 🔴 3.80 |
| PostgreSQL | 168,616 | 🔴 66.90 | 4,926 | 🔴 2.08 | 64 | 🔴 1.17 |
| SQLite | 45,459 | 🔴 18.04 | 5,834 | 🔴 2.46 | 107 | 🔴 1.96 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,469 | ⚪ 1.00 | 1,650 | ⚪ 1.00 | 56 | ⚪ 1.00 |
| Maintained kvdb | 36,792 | 🔴 10.61 | 7,940 | 🔴 4.81 | 218 | 🔴 3.93 |
| PostgreSQL | 211,074 | 🔴 60.85 | 4,927 | 🔴 2.99 | 64 | 🔴 1.15 |
| SQLite | 56,924 | 🔴 16.41 | 5,825 | 🔴 3.53 | 107 | 🔴 1.93 |

### Missing keys (50 not-found lookups)

Look up 50 distinct valid P2TR addresses absent from the wallet (one call per
address).

#### small-node (203 ordinary addresses, 804 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 6,898 | ⚪ 1.00 | 3,224 | ⚪ 1.00 | 78 | ⚪ 1.00 |
| Maintained kvdb | 14,060 | 🔴 2.04 | 5,218 | 🔴 1.62 | 100 | 🔴 1.28 |
| PostgreSQL | 119,981 | 🔴 17.39 | 3,368 | 🔴 1.04 | 25 | 🟢 3.12 |
| SQLite | 21,897 | 🔴 3.17 | 5,096 | 🔴 1.58 | 89 | 🔴 1.14 |

#### medium-node (2,030 ordinary addresses, 8,031 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 8,962 | ⚪ 1.00 | 4,528 | ⚪ 1.00 | 131 | ⚪ 1.00 |
| Maintained kvdb | 15,241 | 🔴 1.70 | 6,521 | 🔴 1.44 | 154 | 🔴 1.18 |
| PostgreSQL | 115,581 | 🔴 12.90 | 3,368 | 🟢 1.34 | 25 | 🟢 5.24 |
| SQLite | 24,098 | 🔴 2.69 | 5,128 | 🔴 1.13 | 89 | 🟢 1.47 |

#### large-node (20,300 ordinary addresses, 80,301 total keys)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 13,343 | ⚪ 1.00 | 3,824 | ⚪ 1.00 | 138 | ⚪ 1.00 |
| Maintained kvdb | 17,799 | 🔴 1.33 | 5,818 | 🔴 1.52 | 160 | 🔴 1.16 |
| PostgreSQL | 128,267 | 🔴 9.61 | 3,368 | 🟢 1.14 | 25 | 🟢 5.52 |
| SQLite | 26,004 | 🔴 1.95 | 5,144 | 🔴 1.35 | 89 | 🟢 1.55 |

## Notes

- **API contract differences:** The legacy path returns a managed-address
  object without invoking all metadata methods. The modern API populates an
  `AddressInfo` value with address type, usage status, public key, and
  available derivation metadata, so legacy ratios reflect this difference in
  work.
- **Caching behavior:** Both kvdb backends inherit `waddrmgr`'s bounded
  per-scope LRU caches (`defaultAddrCacheSize = 100,000` managed addresses and
  `defaultPrivKeyCacheSize = 10,000` private keys per scope), keeping all
  fixture keys (`<= 80,301` total) cached after first touch. PostgreSQL and
  SQLite run an uncached `GetAddress` database query per call and reuse only
  an in-memory public-key parse cache.
- **Optimization focus:** Compare SQL against maintained kvdb under the modern
  `AddressInfo` snapshot; inspect point-query round trips and metadata mapping.
