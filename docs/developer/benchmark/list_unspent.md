# ListUnspent

List all unspent outputs across all accounts (confirmations `0` through
`2147483647`).
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 2.21× faster, SQLite is 40.4× faster, and
  PostgreSQL is 31.7× faster.
- **medium-node:** maintained kvdb is 1.58× faster, PostgreSQL is 57.1× faster,
  and SQLite is 55.7× faster.
- **large-node:** maintained kvdb is 1.53× faster, SQLite is 68.5× faster, and
  PostgreSQL is 63.9× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 583,714 | ⚪ 1.00 | 476,111 | ⚪ 1.00 | 9,830 | ⚪ 1.00 |
| Maintained kvdb | 264,714 | 🟢 2.21 | 401,232 | 🟢 1.19 | 8,043 | 🟢 1.22 |
| PostgreSQL | 18,415 | 🟢 31.70 | 40,904 | 🟢 11.64 | 214 | 🟢 45.93 |
| SQLite | 14,444 | 🟢 40.41 | 40,904 | 🟢 11.64 | 214 | 🟢 45.93 |

### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 7,150,845 | ⚪ 1.00 | 5,961,496 | ⚪ 1.00 | 162,516 | ⚪ 1.00 |
| Maintained kvdb | 4,514,224 | 🟢 1.58 | 4,564,774 | 🟢 1.31 | 143,522 | 🟢 1.13 |
| PostgreSQL | 125,197 | 🟢 57.12 | 401,084 | 🟢 14.86 | 2,040 | 🟢 79.66 |
| SQLite | 128,276 | 🟢 55.75 | 401,085 | 🟢 14.86 | 2,040 | 🟢 79.66 |

### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 89,827,884 | ⚪ 1.00 | 59,026,860 | ⚪ 1.00 | 1,853,169 | ⚪ 1.00 |
| Maintained kvdb | 58,791,994 | 🟢 1.53 | 53,013,388 | 🟢 1.11 | 1,674,015 | 🟢 1.11 |
| PostgreSQL | 1,405,480 | 🟢 63.91 | 3,982,347 | 🟢 14.82 | 20,296 | 🟢 91.31 |
| SQLite | 1,311,078 | 🟢 68.51 | 3,982,344 | 🟢 14.82 | 20,296 | 🟢 91.31 |

## Notes

- **API contract differences:** Legacy returns text hashes and scripts with BTC
  amounts, orders by tx age, and marks Taproot outputs unspendable. The modern
  API returns typed values and satoshis, orders by amount, and derives
  spendability from wallet custody state (see the [original
  review](https://github.com/btcsuite/btcwallet/pull/1059#discussion_r2418971797);
  current store rows supply that metadata directly without the historical
  `AddressDetails` call pattern).
- **Caching behavior:** PostgreSQL and SQLite serve unspent outputs from
  an in-memory view of the wallet's committed outputs, loaded when the
  Store opens and updated with each committed write, so these reads do not
  query the database. Both kvdb implementations read storage on each call.
- **Optimization focus:** Compare maintained kvdb against the SQL backends
  under the modern contract; inspect per-output decoding and allocations as
  result counts grow.
