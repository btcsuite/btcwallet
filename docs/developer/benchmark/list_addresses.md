# ListAddresses

List addresses and balances for the default BIP86 account (`TaprootPubKey`).
Maintained KVDB was measured at `51118a4653966284059fca975e29edc1d72a911b`.
Legacy KVDB, PostgreSQL, and SQLite were measured at
`6fb766de4e5b104a42342b16791f5517e086bb74`.

The maintained KVDB refresh used the same saved fixtures and sample
counts in a separate collection. The other rows retain the earlier
four-backend collection.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#listaddresses-collection).

## Summary

Speed ratios use **Legacy kvdb** as the baseline.

- On **small-node**, maintained kvdb is 1.05× slower, PostgreSQL is 93.1×
  faster, and SQLite is 183× faster.
- On **medium-node**, maintained kvdb is within 1% of legacy kvdb,
  PostgreSQL is 138× faster, and SQLite is 193× faster.
- In the **large-node single-call diagnostic**, maintained kvdb is 1.08×
  faster, PostgreSQL is 220× faster, and SQLite is 185× faster.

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
| Legacy kvdb | 340.728 | ⚪ 1.00 | 3,493,640 | ⚪ 1.00 | 54,515 | ⚪ 1.00 |
| Maintained kvdb | 358.940 | 🔴 1.05 | 4,019,200 | 🔴 1.15 | 62,239 | 🔴 1.14 |
| PostgreSQL | 3.659 | 🟢 93.13 | 377,570 | 🟢 9.25 | 3,326 | 🟢 16.39 |
| SQLite | 1.857 | 🟢 183.46 | 380,948 | 🟢 9.17 | 5,073 | 🟢 10.75 |

### medium-node (2,030 ordinary addresses, 2,040 txns)

Four serial samples per backend, five measured calls per sample.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,484.615 | ⚪ 1.00 | 36,383,198 | ⚪ 1.00 | 633,818 | ⚪ 1.00 |
| Maintained kvdb | 3,484.387 | 🟢 1.00 | 42,545,501 | 🔴 1.17 | 764,969 | 🔴 1.21 |
| PostgreSQL | 25.292 | 🟢 137.77 | 3,528,248 | 🟢 10.31 | 32,601 | 🟢 19.44 |
| SQLite | 18.024 | 🟢 193.33 | 3,598,403 | 🟢 10.11 | 54,229 | 🟢 11.69 |

### large-node (20,300 ordinary addresses, 20,400 txns)

Single-call diagnostic: one untimed warmup call and one measured call per
backend.

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 37,015.026 | ⚪ 1.00 | 366,556,384 | ⚪ 1.00 | 6,709,696 | ⚪ 1.00 |
| Maintained kvdb | 34,344.151 | 🟢 1.08 | 430,172,496 | 🔴 1.17 | 8,018,909 | 🔴 1.20 |
| PostgreSQL | 168.618 | 🟢 219.52 | 36,609,952 | 🟢 10.01 | 325,187 | 🟢 20.63 |
| SQLite | 199.989 | 🟢 185.08 | 37,334,072 | 🟢 9.82 | 549,454 | 🟢 12.21 |

## Notes

- **Legacy kvdb** returns the managed addresses for the selected account
  and pairs them with current balances from a single wallet-wide unspent
  read. The legacy read excludes locked outputs and immature coinbase
  credits.
- **Maintained backends** return addresses and current balances for the
  same account through the native wallet API. The timed operation
  includes all internal address pages. KVDB reads the account addresses
  once per listing and serves its pages from that snapshot. PostgreSQL
  and SQLite use SQL cursor pagination. Maintained balance calculations
  use scoped unspent credits and exclude conflict-affected outputs.
- The large-node table records one measured call per backend after
  warmup. Its ratios describe those calls.
