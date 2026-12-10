# GetAccount

Look up a wallet account by scope and name, including its current balance.
Measured source: `612ddfe25e409a01311e6226e25b20ce14bc0de5`.
[Methodology](methodology.md) and
[reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (default BIP86 account):** maintained kvdb is 1.97× slower,
  PostgreSQL is 37,625× faster, and SQLite is 39,169× faster.
- **Distinct lookups (50 unique accounts):** maintained kvdb is 1.80× slower,
  SQLite is 26,857× faster, and PostgreSQL is 28,482× faster.
- **Missing keys (50 not-found lookups):** maintained kvdb is 10,296× faster,
  PostgreSQL is 19,227× faster, and SQLite is 19,960× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### Repeated lookup (same account)

Look up the default BIP86 account repeatedly.

#### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 473,658 | ⚪ 1.00 | 362,045 | ⚪ 1.00 | 7,411 | ⚪ 1.00 |
| Maintained kvdb | 1,018,023 | 🔴 2.15 | 511,016 | 🔴 1.41 | 10,792 | 🔴 1.46 |
| PostgreSQL | 2,343 | 🟢 202.16 | 984 | 🟢 367.93 | 18 | 🟢 411.72 |
| SQLite | 1,928 | 🟢 245.61 | 984 | 🟢 367.93 | 18 | 🟢 411.72 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,861,391 | ⚪ 1.00 | 4,706,292 | ⚪ 1.00 | 126,504 | ⚪ 1.00 |
| Maintained kvdb | 13,003,104 | 🔴 2.22 | 6,540,164 | 🔴 1.39 | 181,505 | 🔴 1.43 |
| PostgreSQL | 2,238 | 🟢 2619.03 | 984 | 🟢 4782.82 | 18 | 🟢 7028.03 |
| SQLite | 1,986 | 🟢 2950.61 | 984 | 🟢 4782.82 | 18 | 🟢 7028.03 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 76,830,558 | ⚪ 1.00 | 46,664,182 | ⚪ 1.00 | 1,519,773 | ⚪ 1.00 |
| Maintained kvdb | 151,177,090 | 🔴 1.97 | 63,954,133 | 🔴 1.37 | 2,071,640 | 🔴 1.36 |
| PostgreSQL | 2,042 | 🟢 37625.15 | 984 | 🟢 47422.95 | 18 | 🟢 84431.83 |
| SQLite | 1,962 | 🟢 39169.29 | 984 | 🟢 47422.95 | 18 | 🟢 84431.83 |

### Distinct lookups (50 unique accounts)

Look up 50 distinct accounts (one call per account after one untimed warmup
lookup on the first ordinary default account), covering the remaining three
ordinary default accounts and BIP1017 channel-key families 0 (`default`)
through 46 (`act:46`).

#### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 8,760,366 | ⚪ 1.00 | 607,448 | ⚪ 1.00 | 10,069 | ⚪ 1.00 |
| Maintained kvdb | 1,013,144 | 🟢 8.65 | 510,508 | 🟢 1.19 | 10,790 | 🔴 1.07 |
| PostgreSQL | 3,302 | 🟢 2653.05 | 1,008 | 🟢 602.63 | 18 | 🟢 559.39 |
| SQLite | 2,715 | 🟢 3226.65 | 1,008 | 🟢 602.63 | 18 | 🟢 559.39 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 13,874,078 | ⚪ 1.00 | 4,952,477 | ⚪ 1.00 | 129,222 | ⚪ 1.00 |
| Maintained kvdb | 12,890,909 | 🟢 1.08 | 6,539,248 | 🔴 1.32 | 181,503 | 🔴 1.40 |
| PostgreSQL | 2,812 | 🟢 4933.88 | 1,008 | 🟢 4913.17 | 18 | 🟢 7179.03 |
| SQLite | 2,782 | 🟢 4987.09 | 1,008 | 🟢 4913.17 | 18 | 🟢 7179.03 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 84,291,387 | ⚪ 1.00 | 46,917,568 | ⚪ 1.00 | 1,522,808 | ⚪ 1.00 |
| Maintained kvdb | 151,891,002 | 🔴 1.80 | 63,953,803 | 🔴 1.36 | 2,071,638 | 🔴 1.36 |
| PostgreSQL | 2,960 | 🟢 28481.63 | 1,008 | 🟢 46545.21 | 18 | 🟢 84600.47 |
| SQLite | 3,138 | 🟢 26857.22 | 1,008 | 🟢 46545.21 | 18 | 🟢 84600.47 |

### Missing keys (50 not-found lookups)

Look up 50 distinct absent account names in existing key scopes (one call per
name).

#### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 8,701,048 | ⚪ 1.00 | 606,667 | ⚪ 1.00 | 10,059 | ⚪ 1.00 |
| Maintained kvdb | 13,497 | 🟢 644.67 | 1,659 | 🟢 365.68 | 35 | 🟢 287.40 |
| PostgreSQL | 4,127 | 🟢 2108.32 | 460 | 🟢 1317.41 | 10 | 🟢 1005.90 |
| SQLite | 4,210 | 🟢 2066.51 | 460 | 🟢 1317.41 | 10 | 🟢 1005.90 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 14,271,132 | ⚪ 1.00 | 4,952,932 | ⚪ 1.00 | 129,256 | ⚪ 1.00 |
| Maintained kvdb | 7,104 | 🟢 2008.89 | 1,754 | 🟢 2823.79 | 47 | 🟢 2750.14 |
| PostgreSQL | 4,160 | 🟢 3430.97 | 461 | 🟢 10743.89 | 10 | 🟢 12925.65 |
| SQLite | 4,190 | 🟢 3406.40 | 461 | 🟢 10743.89 | 10 | 🟢 12925.65 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 81,206,356 | ⚪ 1.00 | 46,909,576 | ⚪ 1.00 | 1,522,512 | ⚪ 1.00 |
| Maintained kvdb | 7,887 | 🟢 10296.23 | 1,755 | 🟢 26729.10 | 47 | 🟢 32393.86 |
| PostgreSQL | 4,224 | 🟢 19227.27 | 460 | 🟢 102088.30 | 10 | 🟢 152251.15 |
| SQLite | 4,068 | 🟢 19959.78 | 460 | 🟢 101977.34 | 10 | 🟢 152251.15 |

## Notes

- **API contract differences:** The legacy path lists accounts, selects the
  requested account, and maps its total balance to `ConfirmedBalance`. The
  modern API separates confirmed and unconfirmed balances and adds creation
  time and sync policy. Current fixture credits are confirmed, but legacy omits
  modern metadata fields.
- **Caching behavior:** PostgreSQL and SQLite serve account lookups and balances
  from an in-memory cache populated at startup and updated with wallet commits,
  keeping latency and allocations nearly flat across dataset sizes. Both kvdb
  implementations reuse the address-manager cache for metadata while still
  reading unspent outputs to compute balances on hits.
- **Optimization focus:** SQL account lookups run in memory without store
  queries; focus any remaining parity work on maintained kvdb's per-hit
  unspent-output balance aggregation.
