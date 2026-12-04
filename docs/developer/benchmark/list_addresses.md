# ListAddresses

List addresses and balances for the default BIP86 account (`TaprootPubKey`).
Measured source: `6fb766de4e5b104a42342b16791f5517e086bb74`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed ratios use **Legacy kvdb** as the baseline.

- On **small-node**, maintained kvdb is within 1% of legacy kvdb,
  PostgreSQL is 93.1× faster, and SQLite is 183× faster.
- On **medium-node**, maintained kvdb is 4.98× slower, PostgreSQL is
  138× faster, and SQLite is 193× faster.
- In the **large-node single-call diagnostic**, maintained kvdb is
  38.1× slower, PostgreSQL is 220× faster, and SQLite is 185× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

Ratio directions use unrounded values.

### small-node (203 ordinary addresses, 204 txns)

Eight serial samples per backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 340,727,732 | ⚪ 1.00 | 3,493,640 | ⚪ 1.00 | 54,515 | ⚪ 1.00 |
| Maintained kvdb | 341,470,243 | 🔴 1.00 | 4,022,066 | 🔴 1.15 | 62,241 | 🔴 1.14 |
| PostgreSQL | 3,658,707 | 🟢 93.13 | 377,570 | 🟢 9.25 | 3,326 | 🟢 16.39 |
| SQLite | 1,857,228 | 🟢 183.46 | 380,948 | 🟢 9.17 | 5,073 | 🟢 10.75 |

### medium-node (2,030 ordinary addresses, 2,040 txns)

Four serial samples per backend, five measured calls per sample.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,484,614,685 | ⚪ 1.00 | 36,383,198 | ⚪ 1.00 | 633,818 | ⚪ 1.00 |
| Maintained kvdb | 17,339,042,616 | 🔴 4.98 | 181,437,030 | 🔴 4.99 | 3,062,367 | 🔴 4.83 |
| PostgreSQL | 25,292,488 | 🟢 137.77 | 3,528,248 | 🟢 10.31 | 32,601 | 🟢 19.44 |
| SQLite | 18,024,125 | 🟢 193.33 | 3,598,403 | 🟢 10.11 | 54,229 | 🟢 11.69 |

### large-node (20,300 ordinary addresses, 20,400 txns)

Single-call diagnostic: one untimed warmup call and one measured call per
backend.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 37,015,026,392 | ⚪ 1.00 | 366,556,384 | ⚪ 1.00 | 6,709,696 | ⚪ 1.00 |
| Maintained kvdb | 1,409,987,945,101 | 🔴 38.09 | 14,450,563,840 | 🔴 39.42 | 241,859,656 | 🔴 36.05 |
| PostgreSQL | 168,618,500 | 🟢 219.52 | 36,609,952 | 🟢 10.01 | 325,187 | 🟢 20.63 |
| SQLite | 199,989,458 | 🟢 185.08 | 37,334,072 | 🟢 9.82 | 549,454 | 🟢 12.21 |

## Notes

- **Legacy kvdb** returns the managed addresses for the selected account
  and pairs them with current balances from a single wallet-wide unspent
  read. The legacy read excludes locked outputs and immature coinbase
  credits.
- **Maintained backends** return addresses and current balances for the
  same account through the native wallet API. The timed operation
  includes all internal address pages. The maintained balance calculation
  uses scoped unspent credits and excludes conflict-affected outputs.
- The large-node table records one measured call per backend after
  warmup. Its ratios describe those calls.
