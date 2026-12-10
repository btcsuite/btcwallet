# ListAddresses

List addresses for the default BIP86 account (`TaprootPubKey`), with metadata
and balances (`IncludeDetails: true`) or addresses only
(`IncludeDetails: false`).
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#listaddresses-collection).

## Summary

With details, speed ratios use **Legacy kvdb** as the baseline.

- On **small-node**, maintained kvdb is within 1% of legacy kvdb, SQLite is
  145× faster, and PostgreSQL is 74.8× faster.
- On **medium-node**, maintained kvdb is within 1% of legacy kvdb, SQLite is
  147× faster, and PostgreSQL is 103× faster.
- In the **large-node single-call diagnostic**, maintained kvdb is within 1% of
  legacy kvdb, PostgreSQL is 118× faster, and SQLite is 100× faster.

Without details, speed ratios use **Maintained kvdb** as the baseline, because
legacy kvdb has no address-only mode.

- On **small-node**, SQLite is 817× faster (0.19 ms) and PostgreSQL is 713×
  faster (0.22 ms) than maintained kvdb (158 ms).
- On **medium-node**, PostgreSQL is 638× faster (2.52 ms) and SQLite is 619×
  faster (2.59 ms) than maintained kvdb (1,605 ms).
- In the **large-node single-call diagnostic**, SQLite is 1,098× faster
  (14.49 ms) and PostgreSQL is 953× faster (16.70 ms) than maintained kvdb
  (15,913 ms).

Skipping details barely changes maintained kvdb: its address-only listing is
within 5% of its detailed listing on every dataset (157.7 ms against
150.7 ms on small-node), because it still reads every full managed address
record. SQLite and PostgreSQL drop by 4–11× because they read script-only
pages and skip the balance lookup.

## Benchmark Results

- **Baseline (`IncludeDetails: true`):** Legacy kvdb (`⚪ 1.00`)
- **Baseline (`IncludeDetails: false`):** Maintained kvdb (`⚪ 1.00`; legacy
  kvdb omitted)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

Ratio directions use unrounded values.

### small-node (203 ordinary addresses, 204 txns)

#### Detailed listing (`IncludeDetails: true`)

Eight serial samples per backend with a three-second target.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 151.621 | ⚪ 1.00 | 3,509,498 | ⚪ 1.00 | 55,183 | ⚪ 1.00 |
| Maintained kvdb | 150.655 | 🟢 1.01 | 3,859,918 | 🔴 1.10 | 60,027 | 🔴 1.09 |
| PostgreSQL | 2.026 | 🟢 74.85 | 551,294 | 🟢 6.37 | 6,582 | 🟢 8.38 |
| SQLite | 1.047 | 🟢 144.85 | 509,456 | 🟢 6.89 | 6,013 | 🟢 9.18 |

#### Address-only listing (`IncludeDetails: false`)

Six serial samples per maintained backend with a three-second target.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 157.727 | ⚪ 1.00 | 3,436,417 | ⚪ 1.00 | 51,281 | ⚪ 1.00 |
| PostgreSQL | 0.221 | 🟢 713.49 | 144,853 | 🟢 23.72 | 1,063 | 🟢 48.24 |
| SQLite | 0.193 | 🟢 817.16 | 155,243 | 🟢 22.14 | 1,293 | 🟢 39.66 |

### medium-node (2,030 ordinary addresses, 2,040 txns)

#### Detailed listing (`IncludeDetails: true`)

Four serial samples per backend, five measured calls per sample.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,550.744 | ⚪ 1.00 | 36,554,766 | ⚪ 1.00 | 643,666 | ⚪ 1.00 |
| Maintained kvdb | 1,556.489 | 🔴 1.00 | 40,089,017 | 🔴 1.10 | 733,074 | 🔴 1.14 |
| PostgreSQL | 15.112 | 🟢 102.62 | 6,059,234 | 🟢 6.03 | 69,935 | 🟢 9.20 |
| SQLite | 10.553 | 🟢 146.94 | 5,642,542 | 🟢 6.48 | 63,920 | 🟢 10.07 |

#### Address-only listing (`IncludeDetails: false`)

Three serial samples per maintained backend, five measured calls per sample.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 1,604.586 | ⚪ 1.00 | 35,276,176 | ⚪ 1.00 | 582,483 | ⚪ 1.00 |
| PostgreSQL | 2.516 | 🟢 637.75 | 1,399,113 | 🟢 25.21 | 10,195 | 🟢 57.13 |
| SQLite | 2.591 | 🟢 619.30 | 1,505,928 | 🟢 23.42 | 14,049 | 🟢 41.46 |

### large-node (20,300 ordinary addresses, 20,400 txns)

#### Detailed listing (`IncludeDetails: true`)

Single-call diagnostic: one untimed warmup call and one measured call per
backend.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 16,219.581 | ⚪ 1.00 | 367,972,432 | ⚪ 1.00 | 6,769,185 | ⚪ 1.00 |
| Maintained kvdb | 16,139.968 | 🟢 1.00 | 418,117,032 | 🔴 1.14 | 7,671,197 | 🔴 1.13 |
| PostgreSQL | 137.887 | 🟢 117.63 | 63,740,504 | 🟢 5.77 | 707,553 | 🟢 9.57 |
| SQLite | 162.145 | 🟢 100.03 | 59,611,040 | 🟢 6.17 | 647,022 | 🟢 10.46 |

#### Address-only listing (`IncludeDetails: false`)

Single-call diagnostic: one untimed warmup call and one measured call per
maintained backend.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 15,913.462 | ⚪ 1.00 | 362,769,336 | ⚪ 1.00 | 5,926,469 | ⚪ 1.00 |
| PostgreSQL | 16.697 | 🟢 953.09 | 16,462,992 | 🟢 22.04 | 101,460 | 🟢 58.41 |
| SQLite | 14.495 | 🟢 1097.89 | 17,542,888 | 🟢 20.68 | 142,042 | 🟢 41.72 |

## Notes

- **Legacy kvdb** returns the managed addresses for the selected account
  and pairs them with current balances from a single wallet-wide unspent
  read. The legacy read excludes locked outputs and immature coinbase
  credits. It has no address-only mode, so it is omitted from the
  `IncludeDetails: false` tables.
- **Maintained backends** return addresses for the same account through the
  native wallet API. The timed operation includes all internal address
  pages. KVDB reads the account addresses once per listing and serves its
  pages from that snapshot. PostgreSQL and SQLite use SQL cursor
  pagination.
- **With details**, each entry also carries its address metadata and current
  balance. Maintained balance calculations use scoped unspent credits and
  exclude conflict-affected outputs.
- **Without details**, each entry carries only its address and no backend
  reads balances. PostgreSQL and SQLite select script-only pages, while
  maintained kvdb still reads each full managed address record.
- The large-node tables record one measured call per backend after
  warmup. Their ratios describe those calls.
