# ListUnspent

List all unspent outputs across all accounts (confirmations `0` through
`2147483647`).
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.63× faster, SQLite is 2.17× slower, and
  PostgreSQL is 8.07× slower.
- **medium-node:** maintained kvdb is 1.46× faster, SQLite is 1.21× slower, and
  PostgreSQL is 108.3× slower.
- **large-node:** maintained kvdb is 1.25× faster, SQLite is 1.19× slower, and
  PostgreSQL is 12.3× slower.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,037,192 | ⚪ 1.00 | 474,193 | ⚪ 1.00 | 9,590 | ⚪ 1.00 |
| Maintained kvdb | 635,484 | 🟢 1.63 | 581,605 | 🔴 1.23 | 11,197 | 🔴 1.17 |
| PostgreSQL | 8,367,983 | 🔴 8.07 | 197,142 | 🟢 2.41 | 1,901 | 🟢 5.04 |
| SQLite | 2,251,443 | 🔴 2.17 | 207,372 | 🟢 2.29 | 2,193 | 🟢 4.37 |

### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 12,082,737 | ⚪ 1.00 | 5,915,424 | ⚪ 1.00 | 156,676 | ⚪ 1.00 |
| Maintained kvdb | 8,253,020 | 🟢 1.46 | 7,705,449 | 🔴 1.30 | 179,462 | 🔴 1.15 |
| PostgreSQL | 1,309,011,147 | 🔴 108.34 | 2,067,306 | 🟢 2.86 | 20,238 | 🟢 7.74 |
| SQLite | 14,585,629 | 🔴 1.21 | 2,161,389 | 🟢 2.74 | 22,300 | 🟢 7.03 |

### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 144,686,333 | ⚪ 1.00 | 58,861,683 | ⚪ 1.00 | 1,832,782 | ⚪ 1.00 |
| Maintained kvdb | 115,977,120 | 🟢 1.25 | 72,211,173 | 🔴 1.23 | 2,068,873 | 🔴 1.13 |
| PostgreSQL | 1,777,782,293 | 🔴 12.29 | 24,427,964 | 🟢 2.41 | 202,089 | 🟢 9.07 |
| SQLite | 172,524,367 | 🔴 1.19 | 25,659,640 | 🟢 2.29 | 222,329 | 🟢 8.24 |

## Notes

- **API contract differences:** Legacy returns text hashes and scripts with BTC
  amounts, orders by tx age, and marks Taproot outputs unspendable. The modern
  API returns typed values and satoshis, orders by amount, and derives
  spendability from wallet custody state (see the [original
  review](https://github.com/btcsuite/btcwallet/pull/1059#discussion_r2418971797);
  current store rows supply that metadata directly without the historical
  `AddressDetails` call pattern).
- **Optimization focus:** Compare SQL against maintained kvdb under the modern
  contract; inspect query plans and round trips first, then row decoding as
  result counts grow.
