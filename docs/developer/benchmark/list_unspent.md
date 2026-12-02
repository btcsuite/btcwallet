# ListUnspent

List all unspent outputs across all accounts with confirmations 0..2147483647.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

### Benchmark Results

Baseline: Legacy kvdb.

🟢 below baseline · 🔴 above baseline · ⚪ baseline/equal.

#### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,037,192 | ⚪ 1.00 | 474,193 | ⚪ 1.00 | 9,590 | ⚪ 1.00 |
| Maintained kvdb | 635,484 | 🟢 1.63 | 581,605 | 🔴 1.23 | 11,197 | 🔴 1.17 |
| PostgreSQL | 8,367,983 | 🔴 8.07 | 197,142 | 🟢 2.41 | 1,901 | 🟢 5.04 |
| SQLite | 2,251,443 | 🔴 2.17 | 207,372 | 🟢 2.29 | 2,193 | 🟢 4.37 |

#### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 12,082,737 | ⚪ 1.00 | 5,915,424 | ⚪ 1.00 | 156,676 | ⚪ 1.00 |
| Maintained kvdb | 8,253,020 | 🟢 1.46 | 7,705,449 | 🔴 1.30 | 179,462 | 🔴 1.15 |
| PostgreSQL | 1,309,011,147 | 🔴 108.34 | 2,067,306 | 🟢 2.86 | 20,238 | 🟢 7.74 |
| SQLite | 14,585,629 | 🔴 1.21 | 2,161,389 | 🟢 2.74 | 22,300 | 🟢 7.03 |

#### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 144,686,333 | ⚪ 1.00 | 58,861,683 | ⚪ 1.00 | 1,832,782 | ⚪ 1.00 |
| Maintained kvdb | 115,977,120 | 🟢 1.25 | 72,211,173 | 🔴 1.23 | 2,068,873 | 🔴 1.13 |
| PostgreSQL | 1,777,782,293 | 🔴 12.29 | 24,427,964 | 🟢 2.41 | 202,089 | 🟢 9.07 |
| SQLite | 172,524,367 | 🔴 1.19 | 25,659,640 | 🟢 2.29 | 222,329 | 🟢 8.24 |

### Note

Legacy returns text hashes/scripts and BTC amounts, orders by transaction age
and marks Taproot outputs unspendable. Modern returns typed values and
satoshis, orders by amount and derives spendability from Wallet/custody state.
The [original
review](https://github.com/btcsuite/btcwallet/pull/1059#discussion_r2418971797)
explains why spendability correctness can require more work. Current Store
rows supply that metadata; the historical AddressDetails call pattern does not
describe the current implementation. These ratios compare native API costs.
For future optimization, compare SQL with maintained kvdb under the same
modern result contract. Inspect query plans and round trips first, then row
decoding as results grow.
