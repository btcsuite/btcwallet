# ListUnspent

List all unspent outputs across all accounts (confirmations `0` through
`2147483647`).
Measured source: `612ddfe25e409a01311e6226e25b20ce14bc0de5`.
[Methodology](methodology.md) and
[reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.19× slower, PostgreSQL is 33.6× faster,
  and SQLite is 41.3× faster.
- **medium-node:** maintained kvdb is 1.20× slower, PostgreSQL is 47.7×
  faster, and SQLite is 54.7× faster.
- **large-node:** maintained kvdb is 1.30× slower, SQLite is 62.9× faster, and
  PostgreSQL is 63.2× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 880,692 | ⚪ 1.00 | 474,182 | ⚪ 1.00 | 9,590 | ⚪ 1.00 |
| Maintained kvdb | 1,045,114 | 🔴 1.19 | 601,722 | 🔴 1.27 | 11,288 | 🔴 1.18 |
| PostgreSQL | 26,210 | 🟢 33.60 | 40,905 | 🟢 11.59 | 214 | 🟢 44.81 |
| SQLite | 21,312 | 🟢 41.32 | 40,904 | 🟢 11.59 | 214 | 🟢 44.81 |

### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 10,709,591 | ⚪ 1.00 | 5,925,106 | ⚪ 1.00 | 157,796 | ⚪ 1.00 |
| Maintained kvdb | 12,895,989 | 🔴 1.20 | 7,624,968 | 🔴 1.29 | 186,542 | 🔴 1.18 |
| PostgreSQL | 224,577 | 🟢 47.69 | 401,090 | 🟢 14.77 | 2,040 | 🟢 77.35 |
| SQLite | 195,945 | 🟢 54.66 | 401,090 | 🟢 14.77 | 2,040 | 🟢 77.35 |

### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 127,735,015 | ⚪ 1.00 | 58,865,038 | ⚪ 1.00 | 1,832,903 | ⚪ 1.00 |
| Maintained kvdb | 165,903,860 | 🔴 1.30 | 77,812,528 | 🔴 1.32 | 2,122,194 | 🔴 1.16 |
| PostgreSQL | 2,022,072 | 🟢 63.17 | 3,982,378 | 🟢 14.78 | 20,296 | 🟢 90.31 |
| SQLite | 2,029,960 | 🟢 62.92 | 3,982,384 | 🟢 14.78 | 20,296 | 🟢 90.31 |

## Notes

- **API contract differences:** Legacy returns text hashes and scripts with BTC
  amounts, orders by tx age, and marks Taproot outputs unspendable. The modern
  API returns typed values and satoshis, orders by amount, and derives
  spendability from wallet custody state (see the [original
  review](https://github.com/btcsuite/btcwallet/pull/1059#discussion_r2418971797);
  current store rows supply that metadata directly without the historical
  `AddressDetails` call pattern).
- **Caching behavior:** PostgreSQL and SQLite serve UTXO reads from an
  in-memory cache populated at startup and updated with wallet commits, while
  both kvdb implementations read from the wallet database on each call.
- **Optimization focus:** SQL reads assemble UTXOs in memory after setup;
  compare maintained kvdb's custody and owner lookups against that cache path,
  and inspect slice conversion and sorting allocations as output counts grow.
