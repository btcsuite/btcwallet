# GetUtxo

Look up a spendable UTXO by outpoint (choosing the lowest tx hash and output
index among 398,070-sat cooperative-close outputs).
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (same outpoint):** maintained kvdb is 1.27× slower,
  PostgreSQL is 9.33× faster, and SQLite is 9.31× faster.
- **Distinct lookups (50 unique outpoints):** maintained kvdb is 1.88× slower,
  SQLite is 8.58× faster, and PostgreSQL is 8.16× faster.
- **Missing keys (50 not-found lookups):** maintained kvdb is 1.47× slower,
  SQLite is 1.63× faster, and PostgreSQL is 1.07× slower.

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
| Legacy kvdb | 5,860 | ⚪ 1.00 | 6,439 | ⚪ 1.00 | 159 | ⚪ 1.00 |
| Maintained kvdb | 7,094 | 🔴 1.21 | 7,152 | 🔴 1.11 | 162 | 🔴 1.02 |
| PostgreSQL | 1,170 | 🟢 5.01 | 632 | 🟢 10.19 | 8 | 🟢 19.88 |
| SQLite | 1,009 | 🟢 5.81 | 632 | 🟢 10.19 | 8 | 🟢 19.88 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 8,543 | ⚪ 1.00 | 8,888 | ⚪ 1.00 | 276 | ⚪ 1.00 |
| Maintained kvdb | 8,989 | 🔴 1.05 | 8,456 | 🟢 1.05 | 295 | 🔴 1.07 |
| PostgreSQL | 1,168 | 🟢 7.31 | 632 | 🟢 14.06 | 8 | 🟢 34.50 |
| SQLite | 1,011 | 🟢 8.45 | 632 | 🟢 14.06 | 8 | 🟢 34.50 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 10,748 | ⚪ 1.00 | 7,864 | ⚪ 1.00 | 305 | ⚪ 1.00 |
| Maintained kvdb | 13,678 | 🔴 1.27 | 9,216 | 🔴 1.17 | 335 | 🔴 1.10 |
| PostgreSQL | 1,152 | 🟢 9.33 | 632 | 🟢 12.44 | 8 | 🟢 38.12 |
| SQLite | 1,155 | 🟢 9.31 | 632 | 🟢 12.44 | 8 | 🟢 38.12 |

### Distinct lookups (50 unique outpoints)

Look up 50 distinct confirmed UTXO outpoints (one call per outpoint).

#### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 6,272 | ⚪ 1.00 | 6,400 | ⚪ 1.00 | 158 | ⚪ 1.00 |
| Maintained kvdb | 8,748 | 🔴 1.39 | 7,152 | 🔴 1.12 | 162 | 🔴 1.02 |
| PostgreSQL | 1,052 | 🟢 5.96 | 632 | 🟢 10.13 | 8 | 🟢 19.81 |
| SQLite | 1,072 | 🟢 5.85 | 632 | 🟢 10.13 | 8 | 🟢 19.81 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 8,184 | ⚪ 1.00 | 9,027 | ⚪ 1.00 | 283 | ⚪ 1.00 |
| Maintained kvdb | 15,654 | 🔴 1.91 | 8,505 | 🟢 1.06 | 300 | 🔴 1.06 |
| PostgreSQL | 1,161 | 🟢 7.05 | 632 | 🟢 14.28 | 8 | 🟢 35.38 |
| SQLite | 1,160 | 🟢 7.06 | 632 | 🟢 14.28 | 8 | 🟢 35.38 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 11,446 | ⚪ 1.00 | 7,825 | ⚪ 1.00 | 304 | ⚪ 1.00 |
| Maintained kvdb | 21,501 | 🔴 1.88 | 9,215 | 🔴 1.18 | 334 | 🔴 1.10 |
| PostgreSQL | 1,402 | 🟢 8.16 | 632 | 🟢 12.38 | 8 | 🟢 38.00 |
| SQLite | 1,334 | 🟢 8.58 | 632 | 🟢 12.38 | 8 | 🟢 38.00 |

### Missing keys (50 not-found lookups)

Look up 50 distinct outpoints from txns absent from the wallet (one call per
outpoint).

#### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 822 | ⚪ 1.00 | 840 | ⚪ 1.00 | 20 | ⚪ 1.00 |
| Maintained kvdb | 2,718 | 🔴 3.30 | 1,216 | 🔴 1.45 | 26 | 🔴 1.30 |
| PostgreSQL | 2,776 | 🔴 3.38 | 616 | 🟢 1.36 | 10 | 🟢 2.00 |
| SQLite | 1,578 | 🔴 1.92 | 616 | 🟢 1.36 | 10 | 🟢 2.00 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,406 | ⚪ 1.00 | 1,166 | ⚪ 1.00 | 44 | ⚪ 1.00 |
| Maintained kvdb | 3,581 | 🔴 2.55 | 1,335 | 🔴 1.14 | 40 | 🟢 1.10 |
| PostgreSQL | 2,854 | 🔴 2.03 | 616 | 🟢 1.89 | 10 | 🟢 4.40 |
| SQLite | 1,800 | 🔴 1.28 | 616 | 🟢 1.89 | 10 | 🟢 4.40 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,950 | ⚪ 1.00 | 1,200 | ⚪ 1.00 | 49 | ⚪ 1.00 |
| Maintained kvdb | 4,338 | 🔴 1.47 | 1,455 | 🔴 1.21 | 44 | 🟢 1.11 |
| PostgreSQL | 3,153 | 🔴 1.07 | 616 | 🟢 1.95 | 10 | 🟢 4.90 |
| SQLite | 1,809 | 🟢 1.63 | 616 | 🟢 1.95 | 10 | 🟢 4.90 |

## Notes

- **API contract differences:** The legacy path combines `FetchOutpointInfo`,
  ownership metadata, and lock lookup using a fixed local chain tip (excluding
  RPC transport), and its confirmation count omits the confirming block. Legacy
  ratios reflect these semantic differences.
- **Caching behavior:** PostgreSQL and SQLite serve unspent outputs from
  an in-memory view of the wallet's committed outputs, loaded when the
  Store opens and updated with each committed write, so these reads do not
  query the database. Both kvdb implementations read storage on each call.
- **Optimization focus:** Compare maintained kvdb against the SQL backends
  under the modern contract; its point reads stay in microseconds at every
  dataset size but still trail the in-memory SQL view.
