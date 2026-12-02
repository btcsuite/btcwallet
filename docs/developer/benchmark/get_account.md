# GetAccount

Look up a wallet account by scope and name, including its current balance.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (default BIP86 account):** maintained kvdb is 1.03× faster,
  SQLite matches latency at 1.00, and PostgreSQL is 10.7× slower.
- **Distinct lookups (50 unique accounts):** maintained kvdb is 1.14× faster,
  SQLite is 33.0× faster, and PostgreSQL is 1.37× slower.
- **Missing keys (50 not-found lookups):** maintained kvdb is 13,833× faster,
  SQLite is 809× faster, and PostgreSQL is 555× faster.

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
| Legacy kvdb | 544,130 | ⚪ 1.00 | 362,000 | ⚪ 1.00 | 7,410 | ⚪ 1.00 |
| Maintained kvdb | 456,798 | 🟢 1.19 | 365,227 | 🔴 1.01 | 7,512 | 🔴 1.01 |
| PostgreSQL | 2,363,982 | 🔴 4.34 | 3,432 | 🟢 105.48 | 48 | 🟢 154.36 |
| SQLite | 1,808,443 | 🔴 3.32 | 4,866 | 🟢 74.39 | 113 | 🟢 65.57 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 6,126,031 | ⚪ 1.00 | 4,697,864 | ⚪ 1.00 | 125,423 | ⚪ 1.00 |
| Maintained kvdb | 6,788,357 | 🔴 1.11 | 4,730,182 | 🔴 1.01 | 126,425 | 🔴 1.01 |
| PostgreSQL | 92,499,213 | 🔴 15.10 | 4,797 | 🟢 979.33 | 51 | 🟢 2459.26 |
| SQLite | 8,820,161 | 🔴 1.44 | 4,892 | 🟢 960.32 | 115 | 🟢 1090.63 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 86,221,820 | ⚪ 1.00 | 46,666,058 | ⚪ 1.00 | 1,519,870 | ⚪ 1.00 |
| Maintained kvdb | 84,061,507 | 🟢 1.03 | 46,995,419 | 🔴 1.01 | 1,530,097 | 🔴 1.01 |
| PostgreSQL | 921,371,480 | 🔴 10.69 | 5,920 | 🟢 7882.78 | 81 | 🟢 18763.82 |
| SQLite | 85,882,807 | 🟢 1.00 | 5,177 | 🟢 9014.98 | 118 | 🟢 12880.25 |

### Distinct lookups (50 unique accounts)

Look up 50 distinct accounts (one call per account after one untimed warmup
lookup on the first ordinary default account), covering the remaining three
ordinary default accounts and BIP1017 channel-key families 0 (`default`)
through 46 (`act:46`).

#### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,691,830 | ⚪ 1.00 | 607,757 | ⚪ 1.00 | 10,074 | ⚪ 1.00 |
| Maintained kvdb | 477,357 | 🟢 20.30 | 364,756 | 🟢 1.67 | 7,508 | 🟢 1.34 |
| PostgreSQL | 7,413,054 | 🟢 1.31 | 3,839 | 🟢 158.33 | 49 | 🟢 205.58 |
| SQLite | 929,574 | 🟢 10.43 | 5,718 | 🟢 106.29 | 114 | 🟢 88.36 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 15,820,591 | ⚪ 1.00 | 4,945,288 | ⚪ 1.00 | 128,191 | ⚪ 1.00 |
| Maintained kvdb | 6,762,678 | 🟢 2.34 | 4,727,794 | 🟢 1.05 | 126,385 | 🟢 1.01 |
| PostgreSQL | 18,899,816 | 🔴 1.19 | 4,235 | 🟢 1167.72 | 49 | 🟢 2616.13 |
| SQLite | 1,106,619 | 🟢 14.30 | 6,217 | 🟢 795.45 | 115 | 🟢 1114.70 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 103,729,958 | ⚪ 1.00 | 46,910,948 | ⚪ 1.00 | 1,522,525 | ⚪ 1.00 |
| Maintained kvdb | 91,098,815 | 🟢 1.14 | 46,999,304 | 🔴 1.00 | 1,530,246 | 🔴 1.01 |
| PostgreSQL | 142,471,851 | 🔴 1.37 | 4,580 | 🟢 10242.56 | 54 | 🟢 28458.41 |
| SQLite | 3,146,981 | 🟢 32.96 | 5,874 | 🟢 7986.20 | 115 | 🟢 13239.35 |

### Missing keys (50 not-found lookups)

Look up 50 distinct absent account names in existing key scopes (one call per
name).

#### small-node (260 accounts, 101 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,838,886 | ⚪ 1.00 | 606,241 | ⚪ 1.00 | 10,044 | ⚪ 1.00 |
| Maintained kvdb | 10,920 | 🟢 901.04 | 1,708 | 🟢 354.94 | 36 | 🟢 279.00 |
| PostgreSQL | 159,250 | 🟢 61.78 | 1,787 | 🟢 339.35 | 33 | 🟢 304.36 |
| SQLite | 113,908 | 🟢 86.38 | 3,786 | 🟢 160.15 | 74 | 🟢 135.73 |

#### medium-node (260 accounts, 1,010 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 17,023,438 | ⚪ 1.00 | 4,942,297 | ⚪ 1.00 | 128,093 | ⚪ 1.00 |
| Maintained kvdb | 6,373 | 🟢 2671.39 | 1,803 | 🟢 2741.15 | 48 | 🟢 2668.60 |
| PostgreSQL | 224,823 | 🟢 75.72 | 1,785 | 🟢 2769.57 | 33 | 🟢 3881.61 |
| SQLite | 115,560 | 🟢 147.31 | 3,835 | 🟢 1288.90 | 74 | 🟢 1730.99 |

#### large-node (260 accounts, 10,100 UTXOs)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 94,373,028 | ⚪ 1.00 | 46,920,544 | ⚪ 1.00 | 1,522,946 | ⚪ 1.00 |
| Maintained kvdb | 6,823 | 🟢 13832.62 | 1,802 | 🟢 26038.04 | 48 | 🟢 31728.04 |
| PostgreSQL | 170,109 | 🟢 554.78 | 1,786 | 🟢 26271.30 | 33 | 🟢 46149.88 |
| SQLite | 116,708 | 🟢 808.63 | 3,860 | 🟢 12155.58 | 74 | 🟢 20580.35 |

## Notes

- **API contract differences:** The legacy path lists accounts, selects the
  requested account, and maps its total balance to `ConfirmedBalance`. The
  modern API separates confirmed and unconfirmed balances and adds creation
  time and sync policy. Current fixture credits are confirmed, but legacy omits
  modern metadata fields.
- **Optimization focus:** Compare SQL against maintained kvdb under the modern
  account snapshot; inspect balance aggregation and repeated metadata reads.
