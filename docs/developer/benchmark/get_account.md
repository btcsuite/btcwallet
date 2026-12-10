# GetAccount

Look up a wallet account by scope and name, including its current balance.
Measured source: `6e5923b021471051f6ef957e3a590712d2da6a9e`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`).
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (default BIP86 account):** maintained kvdb is 1.17× slower,
  SQLite is 37,740× faster, and PostgreSQL is 35,140× faster.
- **Distinct lookups (50 unique accounts):** maintained kvdb is 1.02× slower,
  SQLite is 31,885× faster, and PostgreSQL is 27,195× faster.
- **Missing keys (50 not-found lookups):** maintained kvdb is 11,604× faster,
  SQLite is 20,285× faster, and PostgreSQL is 19,655× faster.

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
| Legacy kvdb | 333,759 | ⚪ 1.00 | 363,942 | ⚪ 1.00 | 7,650 | ⚪ 1.00 |
| Maintained kvdb | 247,642 | 🟢 1.35 | 365,552 | 🔴 1.00 | 7,762 | 🔴 1.01 |
| PostgreSQL | 1,482 | 🟢 225.28 | 984 | 🟢 369.86 | 18 | 🟢 425.03 |
| SQLite | 1,228 | 🟢 271.79 | 984 | 🟢 369.86 | 18 | 🟢 425.03 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,873,154 | ⚪ 1.00 | 4,745,258 | ⚪ 1.00 | 131,310 | ⚪ 1.00 |
| Maintained kvdb | 3,549,726 | 🟢 1.09 | 4,200,137 | 🟢 1.13 | 140,532 | 🔴 1.07 |
| PostgreSQL | 1,496 | 🟢 2588.14 | 984 | 🟢 4822.42 | 18 | 🟢 7294.97 |
| SQLite | 1,257 | 🟢 3081.27 | 984 | 🟢 4822.42 | 18 | 🟢 7294.97 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 47,684,502 | ⚪ 1.00 | 46,834,988 | ⚪ 1.00 | 1,540,442 | ⚪ 1.00 |
| Maintained kvdb | 55,968,464 | 🔴 1.17 | 49,377,520 | 🔴 1.05 | 1,643,755 | 🔴 1.07 |
| PostgreSQL | 1,357 | 🟢 35139.65 | 984 | 🟢 47596.53 | 18 | 🟢 85580.11 |
| SQLite | 1,264 | 🟢 37740.01 | 984 | 🟢 47596.53 | 18 | 🟢 85580.11 |

### Distinct lookups (50 unique accounts)

Look up 50 distinct accounts (one call per account after one untimed warmup
lookup on the first ordinary default account), covering the remaining three
ordinary default accounts and BIP1017 channel-key families 0 (`default`)
through 46 (`act:46`).

#### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,735,258 | ⚪ 1.00 | 609,634 | ⚪ 1.00 | 10,316 | ⚪ 1.00 |
| Maintained kvdb | 256,946 | 🟢 18.43 | 365,068 | 🟢 1.67 | 7,760 | 🟢 1.33 |
| PostgreSQL | 1,895 | 🟢 2498.82 | 1,008 | 🟢 604.80 | 18 | 🟢 573.11 |
| SQLite | 1,766 | 🟢 2682.11 | 1,008 | 🟢 604.80 | 18 | 🟢 573.11 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 7,941,364 | ⚪ 1.00 | 4,990,308 | ⚪ 1.00 | 133,984 | ⚪ 1.00 |
| Maintained kvdb | 4,025,812 | 🟢 1.97 | 4,199,538 | 🟢 1.19 | 140,530 | 🔴 1.05 |
| PostgreSQL | 1,962 | 🟢 4048.62 | 1,008 | 🟢 4950.70 | 18 | 🟢 7443.53 |
| SQLite | 1,673 | 🟢 4746.78 | 1,008 | 🟢 4950.70 | 18 | 🟢 7443.53 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 53,710,952 | ⚪ 1.00 | 47,075,156 | ⚪ 1.00 | 1,542,915 | ⚪ 1.00 |
| Maintained kvdb | 54,692,744 | 🔴 1.02 | 49,377,096 | 🔴 1.05 | 1,643,753 | 🔴 1.07 |
| PostgreSQL | 1,975 | 🟢 27195.42 | 1,008 | 🟢 46701.54 | 18 | 🟢 85717.50 |
| SQLite | 1,684 | 🟢 31885.40 | 1,008 | 🟢 46701.54 | 18 | 🟢 85717.50 |

### Missing keys (50 not-found lookups)

Look up 50 distinct absent account names in existing key scopes (one call per
name).

#### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,572,270 | ⚪ 1.00 | 608,808 | ⚪ 1.00 | 10,304 | ⚪ 1.00 |
| Maintained kvdb | 4,836 | 🟢 945.47 | 1,661 | 🟢 366.53 | 36 | 🟢 290.27 |
| PostgreSQL | 2,867 | 🟢 1594.79 | 462 | 🟢 1317.77 | 10 | 🟢 1030.45 |
| SQLite | 2,706 | 🟢 1689.37 | 460 | 🟢 1323.50 | 10 | 🟢 1030.45 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 7,917,060 | ⚪ 1.00 | 4,990,654 | ⚪ 1.00 | 134,020 | ⚪ 1.00 |
| Maintained kvdb | 4,172 | 🟢 1897.44 | 1,754 | 🟢 2845.30 | 47 | 🟢 2851.50 |
| PostgreSQL | 2,739 | 🟢 2890.49 | 461 | 🟢 10825.71 | 10 | 🟢 13402.05 |
| SQLite | 2,964 | 🟢 2671.52 | 461 | 🟢 10825.71 | 10 | 🟢 13402.05 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 56,616,516 | ⚪ 1.00 | 47,081,368 | ⚪ 1.00 | 1,543,222 | ⚪ 1.00 |
| Maintained kvdb | 4,879 | 🟢 11604.12 | 1,754 | 🟢 26834.64 | 47 | 🟢 32834.51 |
| PostgreSQL | 2,880 | 🟢 19655.10 | 459 | 🟢 102573.79 | 10 | 🟢 154322.20 |
| SQLite | 2,791 | 🟢 20285.39 | 460 | 🟢 102239.67 | 10 | 🟢 154322.20 |

## Notes

- **API contract differences:** The legacy path lists accounts, selects the
  requested account, and maps its total balance to `ConfirmedBalance`. The
  modern API separates confirmed and unconfirmed balances and adds creation
  time and sync policy. Current fixture credits are confirmed, but legacy omits
  modern metadata fields.
- **Caching behavior:** PostgreSQL and SQLite serve account metadata and
  balances from an in-memory account set and committed-output view, loaded
  when the Store opens and updated with each committed write, so these reads
  do not query the database. Both kvdb implementations reuse the
  address-manager cache for account keys and metadata, while still reading
  unspent outputs and computing balances on each call.
- **Optimization focus:** Compare maintained kvdb against the SQL backends
  under the modern account snapshot; inspect its per-call balance
  aggregation.
