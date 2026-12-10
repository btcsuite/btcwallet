# ListAddresses

List addresses and balances for the default BIP86 account (`TaprootPubKey`).
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#listaddresses-collection).

## Summary

Speed ratios use **Legacy kvdb** as the baseline.

- On **small-node**, maintained kvdb is within 1% of legacy kvdb, SQLite is
  145× faster, and PostgreSQL is 74.8× faster.
- On **medium-node**, maintained kvdb is within 1% of legacy kvdb, SQLite is
  147× faster, and PostgreSQL is 103× faster.
- In the **large-node single-call diagnostic**, maintained kvdb is within 1% of
  legacy kvdb, PostgreSQL is 118× faster, and SQLite is 100× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

Ratio directions use unrounded values.

### small-node (203 ordinary addresses, 204 txns)

Eight serial samples per backend with a three-second target.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 151.621 | ⚪ 1.00 | 3,509,498 | ⚪ 1.00 | 55,183 | ⚪ 1.00 |
| Maintained kvdb | 150.655 | 🟢 1.01 | 3,859,918 | 🔴 1.10 | 60,027 | 🔴 1.09 |
| PostgreSQL | 2.026 | 🟢 74.85 | 551,294 | 🟢 6.37 | 6,582 | 🟢 8.38 |
| SQLite | 1.047 | 🟢 144.85 | 509,456 | 🟢 6.89 | 6,013 | 🟢 9.18 |

### medium-node (2,030 ordinary addresses, 2,040 txns)

Four serial samples per backend, five measured calls per sample.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,550.744 | ⚪ 1.00 | 36,554,766 | ⚪ 1.00 | 643,666 | ⚪ 1.00 |
| Maintained kvdb | 1,556.489 | 🔴 1.00 | 40,089,017 | 🔴 1.10 | 733,074 | 🔴 1.14 |
| PostgreSQL | 15.112 | 🟢 102.62 | 6,059,234 | 🟢 6.03 | 69,935 | 🟢 9.20 |
| SQLite | 10.553 | 🟢 146.94 | 5,642,542 | 🟢 6.48 | 63,920 | 🟢 10.07 |

### large-node (20,300 ordinary addresses, 20,400 txns)

Single-call diagnostic: one untimed warmup call and one measured call per
backend.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 16,219.581 | ⚪ 1.00 | 367,972,432 | ⚪ 1.00 | 6,769,185 | ⚪ 1.00 |
| Maintained kvdb | 16,139.968 | 🟢 1.00 | 418,117,032 | 🔴 1.14 | 7,671,197 | 🔴 1.13 |
| PostgreSQL | 137.887 | 🟢 117.63 | 63,740,504 | 🟢 5.77 | 707,553 | 🟢 9.57 |
| SQLite | 162.145 | 🟢 100.03 | 59,611,040 | 🟢 6.17 | 647,022 | 🟢 10.46 |

## Notes

- **Legacy kvdb** returns the managed addresses for the selected account
  and pairs them with current balances from a single wallet-wide unspent
  read. The legacy read excludes locked outputs and immature coinbase
  credits.
- **Maintained backends** return addresses and current balances for the
  same account through the native wallet API with `IncludeDetails`, so
  each entry also carries its address metadata. The timed operation
  includes all internal address pages. KVDB reads the account addresses
  once per listing and serves its pages from that snapshot. PostgreSQL
  and SQLite use SQL cursor pagination. Maintained balance calculations
  use scoped unspent credits and exclude conflict-affected outputs.
- The large-node table records one measured call per backend after
  warmup. Its ratios describe those calls.
