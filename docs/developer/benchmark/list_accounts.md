# ListAccounts

List all regular scoped wallet accounts together with their current balances.
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 2.53× faster, SQLite is 21.7× faster, and
  PostgreSQL is 17.5× faster.
- **medium-node:** maintained kvdb is 3.56× faster, SQLite is 190× faster, and
  PostgreSQL is 169× faster.
- **large-node:** maintained kvdb is 4.55× faster, SQLite is 2,969× faster, and
  PostgreSQL is 2,725× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,118,328 | ⚪ 1.00 | 2,149,910 | ⚪ 1.00 | 40,584 | ⚪ 1.00 |
| Maintained kvdb | 837,626 | 🟢 2.53 | 1,010,036 | 🟢 2.13 | 15,917 | 🟢 2.55 |
| PostgreSQL | 121,380 | 🟢 17.45 | 218,012 | 🟢 9.86 | 2,639 | 🟢 15.38 |
| SQLite | 97,546 | 🟢 21.72 | 218,012 | 🟢 9.86 | 2,639 | 🟢 15.38 |

### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 18,752,506 | ⚪ 1.00 | 24,055,994 | ⚪ 1.00 | 658,834 | ⚪ 1.00 |
| Maintained kvdb | 5,264,129 | 🟢 3.56 | 4,877,931 | 🟢 4.93 | 152,587 | 🟢 4.32 |
| PostgreSQL | 110,734 | 🟢 169.35 | 218,012 | 🟢 110.34 | 2,639 | 🟢 249.65 |
| SQLite | 98,600 | 🟢 190.19 | 218,011 | 🟢 110.34 | 2,639 | 🟢 249.65 |

### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 267,135,386 | ⚪ 1.00 | 234,473,700 | ⚪ 1.00 | 7,703,135 | ⚪ 1.00 |
| Maintained kvdb | 58,697,958 | 🟢 4.55 | 50,055,575 | 🟢 4.68 | 1,655,813 | 🟢 4.65 |
| PostgreSQL | 98,019 | 🟢 2725.34 | 218,011 | 🟢 1075.51 | 2,639 | 🟢 2918.96 |
| SQLite | 89,983 | 🟢 2968.73 | 218,011 | 🟢 1075.51 | 2,639 | 🟢 2918.96 |

## Notes

- **Caching behavior:** PostgreSQL and SQLite serve account metadata and
  balances from an in-memory account set and committed-output view, loaded
  when the Store opens and updated with each committed write, so these reads
  do not query the database. Both kvdb implementations reuse the
  address-manager cache for account keys and metadata, while still reading
  unspent outputs and computing balances on each call.
- **API contract differences:** The legacy path queries accounts across active
  scopes, includes imported aliases, and groups balances by account number
  across scopes. The modern API lists regular scoped accounts; SQL also stores
  the internal-key chain-sync exclusion policy, which kvdb does not persist.
- **Optimization focus:** Compare maintained kvdb against the SQL backends;
  inspect its per-call balance aggregation and result mapping.
