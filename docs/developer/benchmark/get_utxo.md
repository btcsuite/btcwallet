# GetUtxo

Look up a spendable UTXO by outpoint (choosing the lowest tx hash and output
index among 398,070-sat cooperative-close outputs).
Measured source: `612ddfe25e409a01311e6226e25b20ce14bc0de5`.
[Methodology](methodology.md) and
[reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (same outpoint):** maintained kvdb is 2,620× slower,
  PostgreSQL is 7.92× faster, and SQLite is 8.06× faster.
- **Distinct lookups (50 unique outpoints):** maintained kvdb is 928× slower,
  SQLite is 17.3× faster, and PostgreSQL is 17.7× faster.
- **Missing keys (50 not-found lookups):** maintained kvdb is 1.54× faster,
  PostgreSQL is 2.27× faster, and SQLite is 3.68× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### Repeated lookup (same outpoint)

Look up the same confirmed UTXO outpoint repeatedly.

#### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,626 | ⚪ 1.00 | 6,402 | ⚪ 1.00 | 155 | ⚪ 1.00 |
| Maintained kvdb | 168,400 | 🔴 17.49 | 214,109 | 🔴 33.45 | 3,207 | 🔴 20.69 |
| PostgreSQL | 1,841 | 🟢 5.23 | 632 | 🟢 10.13 | 8 | 🟢 19.38 |
| SQLite | 1,564 | 🟢 6.16 | 632 | 🟢 10.13 | 8 | 🟢 19.38 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 12,018 | ⚪ 1.00 | 8,899 | ⚪ 1.00 | 278 | ⚪ 1.00 |
| Maintained kvdb | 2,361,838 | 🔴 196.52 | 2,334,415 | 🔴 262.32 | 58,522 | 🔴 210.51 |
| PostgreSQL | 1,818 | 🟢 6.61 | 632 | 🟢 14.08 | 8 | 🟢 34.75 |
| SQLite | 1,618 | 🟢 7.43 | 632 | 🟢 14.08 | 8 | 🟢 34.75 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 12,889 | ⚪ 1.00 | 7,849 | ⚪ 1.00 | 303 | ⚪ 1.00 |
| Maintained kvdb | 33,767,073 | 🔴 2619.84 | 28,363,820 | 🔴 3613.69 | 728,507 | 🔴 2404.31 |
| PostgreSQL | 1,628 | 🟢 7.92 | 632 | 🟢 12.42 | 8 | 🟢 37.88 |
| SQLite | 1,600 | 🟢 8.06 | 632 | 🟢 12.42 | 8 | 🟢 37.88 |

### Distinct lookups (50 unique outpoints)

Look up 50 distinct confirmed UTXO outpoints (one call per outpoint).

#### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 7,782 | ⚪ 1.00 | 6,325 | ⚪ 1.00 | 153 | ⚪ 1.00 |
| Maintained kvdb | 184,060 | 🔴 23.65 | 214,104 | 🔴 33.85 | 3,207 | 🔴 20.96 |
| PostgreSQL | 1,561 | 🟢 4.99 | 632 | 🟢 10.01 | 8 | 🟢 19.12 |
| SQLite | 1,644 | 🟢 4.74 | 632 | 🟢 10.01 | 8 | 🟢 19.12 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 12,790 | ⚪ 1.00 | 8,923 | ⚪ 1.00 | 278 | ⚪ 1.00 |
| Maintained kvdb | 2,202,838 | 🔴 172.23 | 2,334,351 | 🔴 261.61 | 58,521 | 🔴 210.13 |
| PostgreSQL | 1,790 | 🟢 7.15 | 632 | 🟢 14.12 | 8 | 🟢 34.81 |
| SQLite | 1,700 | 🟢 7.53 | 632 | 🟢 14.12 | 8 | 🟢 34.81 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 37,601 | ⚪ 1.00 | 7,802 | ⚪ 1.00 | 302 | ⚪ 1.00 |
| Maintained kvdb | 34,904,314 | 🔴 928.28 | 28,363,416 | 🔴 3635.40 | 728,506 | 🔴 2412.27 |
| PostgreSQL | 2,124 | 🟢 17.70 | 632 | 🟢 12.34 | 8 | 🟢 37.75 |
| SQLite | 2,179 | 🟢 17.26 | 632 | 🟢 12.34 | 8 | 🟢 37.75 |

### Missing keys (50 not-found lookups)

Look up 50 distinct outpoints from txns absent from the wallet (one call per
outpoint).

#### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,248 | ⚪ 1.00 | 840 | ⚪ 1.00 | 20 | ⚪ 1.00 |
| Maintained kvdb | 7,742 | 🔴 6.20 | 1,168 | 🔴 1.39 | 25 | 🔴 1.25 |
| PostgreSQL | 3,970 | 🔴 3.18 | 616 | 🟢 1.36 | 10 | 🟢 2.00 |
| SQLite | 2,353 | 🔴 1.89 | 616 | 🟢 1.36 | 10 | 🟢 2.00 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,104 | ⚪ 1.00 | 1,173 | ⚪ 1.00 | 45 | ⚪ 1.00 |
| Maintained kvdb | 5,555 | 🔴 2.64 | 1,286 | 🔴 1.10 | 39 | 🟢 1.15 |
| PostgreSQL | 4,187 | 🔴 1.99 | 616 | 🟢 1.90 | 10 | 🟢 4.50 |
| SQLite | 2,430 | 🔴 1.15 | 616 | 🟢 1.90 | 10 | 🟢 4.50 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,996 | ⚪ 1.00 | 1,201 | ⚪ 1.00 | 49 | ⚪ 1.00 |
| Maintained kvdb | 6,470 | 🟢 1.54 | 1,408 | 🔴 1.17 | 44 | 🟢 1.11 |
| PostgreSQL | 4,412 | 🟢 2.27 | 616 | 🟢 1.95 | 10 | 🟢 4.90 |
| SQLite | 2,713 | 🟢 3.68 | 616 | 🟢 1.95 | 10 | 🟢 4.90 |

## Notes

- **API contract differences:** The legacy path combines `FetchOutpointInfo`,
  ownership metadata, and lock lookup using a fixed local chain tip (excluding
  RPC transport), and its confirmation count omits the confirming block. Legacy
  ratios reflect these semantic differences.
- **Caching behavior:** PostgreSQL and SQLite serve UTXO point lookups and
  missing-outpoint checks from an in-memory cache populated at startup and
  updated with wallet commits, without issuing database queries during timed
  calls. Both kvdb implementations still read from the wallet database on each
  call.
- **Optimization focus:** Maintained kvdb still scales linearly with wallet UTXO
  count on hits while SQL lookups execute in memory; inspect maintained kvdb's
  full UTXO scan on hits if kvdb point-read parity remains a goal.
