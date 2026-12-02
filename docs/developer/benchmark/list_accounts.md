# ListAccounts

List Wallet accounts with their normal balance reads. The modern request
returns all regular scoped accounts.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

### Benchmark Results

Baseline: Legacy kvdb.

🟢 below baseline · 🔴 above baseline · ⚪ baseline/equal.

#### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,274,590 | ⚪ 1.00 | 2,140,190 | ⚪ 1.00 | 39,381 | ⚪ 1.00 |
| Maintained kvdb | 1,043,866 | 🟢 3.14 | 876,510 | 🟢 2.44 | 12,010 | 🟢 3.28 |
| PostgreSQL | 10,700,795 | 🔴 3.27 | 461,526 | 🟢 4.64 | 4,222 | 🟢 9.33 |
| SQLite | 3,500,499 | 🔴 1.07 | 497,591 | 🟢 4.30 | 5,843 | 🟢 6.74 |

#### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 35,052,709 | ⚪ 1.00 | 23,815,668 | ⚪ 1.00 | 629,361 | ⚪ 1.00 |
| Maintained kvdb | 6,922,007 | 🟢 5.06 | 5,257,182 | 🟢 4.53 | 132,528 | 🟢 4.75 |
| PostgreSQL | 330,415,732 | 🔴 9.43 | 465,852 | 🟢 51.12 | 4,237 | 🟢 148.54 |
| SQLite | 11,885,388 | 🟢 2.95 | 498,018 | 🟢 47.82 | 5,851 | 🟢 107.56 |

#### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 402,605,451 | ⚪ 1.00 | 233,677,595 | ⚪ 1.00 | 7,602,424 | ⚪ 1.00 |
| Maintained kvdb | 77,237,577 | 🟢 5.21 | 47,513,503 | 🟢 4.92 | 1,535,867 | 🟢 4.95 |
| PostgreSQL | 939,073,522 | 🔴 2.33 | 463,596 | 🟢 504.05 | 4,255 | 🟢 1786.70 |
| SQLite | 126,774,209 | 🟢 3.18 | 499,173 | 🟢 468.13 | 5,856 | 🟢 1298.23 |

### Note

Both kvdb implementations reuse waddrmgr's cache for regular account keys
and metadata. Each call still reads unspent outputs and calculates balances.
These results include warm native caches from repeated reads.

Legacy uses listAccountsDeprecated: Accounts across active scopes. It includes
imported aliases and assigns balances by account number across scopes. The
modern API lists regular scoped accounts. SQL stores the internal-key
exclusion from chain sync; kvdb cannot store that policy. These native
workflow ratios include those result differences. Future SQL optimization
should use maintained kvdb and inspect balance aggregation and result mapping.
