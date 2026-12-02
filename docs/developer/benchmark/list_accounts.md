# ListAccounts

List all regular scoped wallet accounts together with their current balances.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 3.14× faster, SQLite is 1.07× slower, and
  PostgreSQL is 3.27× slower.
- **medium-node:** maintained kvdb is 5.06× faster, SQLite is 2.95× faster, and
  PostgreSQL is 9.43× slower.
- **large-node:** maintained kvdb is 5.21× faster, SQLite is 3.18× faster, and
  PostgreSQL is 2.33× slower.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,274,590 | ⚪ 1.00 | 2,140,190 | ⚪ 1.00 | 39,381 | ⚪ 1.00 |
| Maintained kvdb | 1,043,866 | 🟢 3.14 | 876,510 | 🟢 2.44 | 12,010 | 🟢 3.28 |
| PostgreSQL | 10,700,795 | 🔴 3.27 | 461,526 | 🟢 4.64 | 4,222 | 🟢 9.33 |
| SQLite | 3,500,499 | 🔴 1.07 | 497,591 | 🟢 4.30 | 5,843 | 🟢 6.74 |

### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 35,052,709 | ⚪ 1.00 | 23,815,668 | ⚪ 1.00 | 629,361 | ⚪ 1.00 |
| Maintained kvdb | 6,922,007 | 🟢 5.06 | 5,257,182 | 🟢 4.53 | 132,528 | 🟢 4.75 |
| PostgreSQL | 330,415,732 | 🔴 9.43 | 465,852 | 🟢 51.12 | 4,237 | 🟢 148.54 |
| SQLite | 11,885,388 | 🟢 2.95 | 498,018 | 🟢 47.82 | 5,851 | 🟢 107.56 |

### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 402,605,451 | ⚪ 1.00 | 233,677,595 | ⚪ 1.00 | 7,602,424 | ⚪ 1.00 |
| Maintained kvdb | 77,237,577 | 🟢 5.21 | 47,513,503 | 🟢 4.92 | 1,535,867 | 🟢 4.95 |
| PostgreSQL | 939,073,522 | 🔴 2.33 | 463,596 | 🟢 504.05 | 4,255 | 🟢 1786.70 |
| SQLite | 126,774,209 | 🟢 3.18 | 499,173 | 🟢 468.13 | 5,856 | 🟢 1298.23 |

## Notes

- **Caching behavior:** Both kvdb implementations reuse the address-manager
  cache for account keys and metadata across repeated calls, while still
  reading unspent outputs and computing balances on each call.
- **API contract differences:** The legacy path queries accounts across active
  scopes, includes imported aliases, and groups balances by account number
  across scopes. The modern API lists regular scoped accounts; SQL also stores
  the internal-key chain-sync exclusion policy, which kvdb does not persist.
- **Optimization focus:** Compare SQL against maintained kvdb; inspect balance
  aggregation and result mapping.
