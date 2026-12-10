# ListAccounts

List all regular scoped wallet accounts together with their current balances.
Measured source: `612ddfe25e409a01311e6226e25b20ce14bc0de5`.
[Methodology](methodology.md) and
[reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.53× faster, PostgreSQL is 14.9× faster,
  and SQLite is 17.4× faster.
- **medium-node:** maintained kvdb is 1.92× faster, PostgreSQL is 154× faster,
  and SQLite is 168× faster.
- **large-node:** maintained kvdb is 2.37× faster, PostgreSQL is 2,490× faster,
  and SQLite is 2,627× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,646,736 | ⚪ 1.00 | 2,140,247 | ⚪ 1.00 | 39,382 | ⚪ 1.00 |
| Maintained kvdb | 1,728,850 | 🟢 1.53 | 1,155,505 | 🟢 1.85 | 18,947 | 🟢 2.08 |
| PostgreSQL | 178,198 | 🟢 14.85 | 218,016 | 🟢 9.82 | 2,639 | 🟢 14.92 |
| SQLite | 152,136 | 🟢 17.40 | 218,015 | 🟢 9.82 | 2,639 | 🟢 14.92 |

### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 26,468,628 | ⚪ 1.00 | 23,862,111 | ⚪ 1.00 | 634,844 | ⚪ 1.00 |
| Maintained kvdb | 13,801,942 | 🟢 1.92 | 7,217,968 | 🟢 3.31 | 193,566 | 🟢 3.28 |
| PostgreSQL | 171,408 | 🟢 154.42 | 218,016 | 🟢 109.45 | 2,639 | 🟢 240.56 |
| SQLite | 157,823 | 🟢 167.71 | 218,015 | 🟢 109.45 | 2,639 | 🟢 240.56 |

### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 356,804,344 | ⚪ 1.00 | 233,653,953 | ⚪ 1.00 | 7,601,384 | ⚪ 1.00 |
| Maintained kvdb | 150,650,930 | 🟢 2.37 | 64,631,485 | 🟢 3.62 | 2,083,703 | 🟢 3.65 |
| PostgreSQL | 143,302 | 🟢 2489.89 | 218,014 | 🟢 1071.74 | 2,639 | 🟢 2880.40 |
| SQLite | 135,838 | 🟢 2626.69 | 218,014 | 🟢 1071.74 | 2,639 | 🟢 2880.40 |

## Notes

- **Caching behavior:** Both kvdb implementations reuse the address-manager
  cache for account keys and metadata across repeated calls, while still
  reading unspent outputs and computing balances on each call. PostgreSQL and
  SQLite serve account listings and balance totals from an in-memory cache
  populated at startup and updated with wallet commits, keeping latency and
  allocations flat across dataset sizes.
- **API contract differences:** The legacy path queries accounts across active
  scopes, includes imported aliases, and groups balances by account number
  across scopes. The modern API lists regular scoped accounts; SQL also stores
  the internal-key chain-sync exclusion policy, which kvdb does not persist.
- **Optimization focus:** SQL account listings assemble slices from the
  in-memory cache; focus any remaining parity work on maintained kvdb's
  per-call unspent-output balance aggregation.
