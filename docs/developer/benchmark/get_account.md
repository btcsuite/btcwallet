# GetAccount

Read the default BIP86 account with its normal balance retrieval.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

### Benchmark Results

Baseline: Legacy kvdb.

🟢 below baseline · 🔴 above baseline · ⚪ baseline/equal.

#### Repeated existing item

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 544,130 | ⚪ 1.00 | 362,000 | ⚪ 1.00 | 7,410 | ⚪ 1.00 |
| Maintained kvdb | 456,798 | 🟢 1.19 | 365,227 | 🔴 1.01 | 7,512 | 🔴 1.01 |
| PostgreSQL | 2,363,982 | 🔴 4.34 | 3,432 | 🟢 105.48 | 48 | 🟢 154.36 |
| SQLite | 1,808,443 | 🔴 3.32 | 4,866 | 🟢 74.39 | 113 | 🟢 65.57 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 6,126,031 | ⚪ 1.00 | 4,697,864 | ⚪ 1.00 | 125,423 | ⚪ 1.00 |
| Maintained kvdb | 6,788,357 | 🔴 1.11 | 4,730,182 | 🔴 1.01 | 126,425 | 🔴 1.01 |
| PostgreSQL | 92,499,213 | 🔴 15.10 | 4,797 | 🟢 979.33 | 51 | 🟢 2459.26 |
| SQLite | 8,820,161 | 🔴 1.44 | 4,892 | 🟢 960.32 | 115 | 🟢 1090.63 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 86,221,820 | ⚪ 1.00 | 46,666,058 | ⚪ 1.00 | 1,519,870 | ⚪ 1.00 |
| Maintained kvdb | 84,061,507 | 🟢 1.03 | 46,995,419 | 🔴 1.01 | 1,530,097 | 🔴 1.01 |
| PostgreSQL | 921,371,480 | 🔴 10.69 | 5,920 | 🟢 7882.78 | 81 | 🟢 18763.82 |
| SQLite | 85,882,807 | 🟢 1.00 | 5,177 | 🟢 9014.98 | 118 | 🟢 12880.25 |

#### Different existing items

Read different accounts once each. Use the ordinary default accounts first,
then the BIP1017 channel-key accounts. The scope and name identify an account;
family zero is named `default`, and later families use `act:1` to `act:255`.

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,691,830 | ⚪ 1.00 | 607,757 | ⚪ 1.00 | 10,074 | ⚪ 1.00 |
| Maintained kvdb | 477,357 | 🟢 20.30 | 364,756 | 🟢 1.67 | 7,508 | 🟢 1.34 |
| PostgreSQL | 7,413,054 | 🟢 1.31 | 3,839 | 🟢 158.33 | 49 | 🟢 205.58 |
| SQLite | 929,574 | 🟢 10.43 | 5,718 | 🟢 106.29 | 114 | 🟢 88.36 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 15,820,591 | ⚪ 1.00 | 4,945,288 | ⚪ 1.00 | 128,191 | ⚪ 1.00 |
| Maintained kvdb | 6,762,678 | 🟢 2.34 | 4,727,794 | 🟢 1.05 | 126,385 | 🟢 1.01 |
| PostgreSQL | 18,899,816 | 🔴 1.19 | 4,235 | 🟢 1167.72 | 49 | 🟢 2616.13 |
| SQLite | 1,106,619 | 🟢 14.30 | 6,217 | 🟢 795.45 | 115 | 🟢 1114.70 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 103,729,958 | ⚪ 1.00 | 46,910,948 | ⚪ 1.00 | 1,522,525 | ⚪ 1.00 |
| Maintained kvdb | 91,098,815 | 🟢 1.14 | 46,999,304 | 🔴 1.00 | 1,530,246 | 🔴 1.01 |
| PostgreSQL | 142,471,851 | 🔴 1.37 | 4,580 | 🟢 10242.56 | 54 | 🟢 28458.41 |
| SQLite | 3,146,981 | 🟢 32.96 | 5,874 | 🟢 7986.20 | 115 | 🟢 13239.35 |

#### Not found

Read a different absent account name in an existing scope on each call.

##### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 9,838,886 | ⚪ 1.00 | 606,241 | ⚪ 1.00 | 10,044 | ⚪ 1.00 |
| Maintained kvdb | 10,920 | 🟢 901.04 | 1,708 | 🟢 354.94 | 36 | 🟢 279.00 |
| PostgreSQL | 159,250 | 🟢 61.78 | 1,787 | 🟢 339.35 | 33 | 🟢 304.36 |
| SQLite | 113,908 | 🟢 86.38 | 3,786 | 🟢 160.15 | 74 | 🟢 135.73 |

##### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 17,023,438 | ⚪ 1.00 | 4,942,297 | ⚪ 1.00 | 128,093 | ⚪ 1.00 |
| Maintained kvdb | 6,373 | 🟢 2671.39 | 1,803 | 🟢 2741.15 | 48 | 🟢 2668.60 |
| PostgreSQL | 224,823 | 🟢 75.72 | 1,785 | 🟢 2769.57 | 33 | 🟢 3881.61 |
| SQLite | 115,560 | 🟢 147.31 | 3,835 | 🟢 1288.90 | 74 | 🟢 1730.99 |

##### large-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 94,373,028 | ⚪ 1.00 | 46,920,544 | ⚪ 1.00 | 1,522,946 | ⚪ 1.00 |
| Maintained kvdb | 6,823 | 🟢 13832.62 | 1,802 | 🟢 26038.04 | 48 | 🟢 31728.04 |
| PostgreSQL | 170,109 | 🟢 554.78 | 1,786 | 🟢 26271.30 | 33 | 🟢 46149.88 |
| SQLite | 116,708 | 🟢 808.63 | 3,860 | 🟢 12155.58 | 74 | 🟢 20580.35 |

### Note

The legacy helper lists accounts, selects the requested account and maps its
total balance to `ConfirmedBalance`. The modern API separates confirmed and
unconfirmed balances and adds creation time and sync policy. This fixture's
current credits are confirmed, but legacy omits some modern metadata. For future
optimization, use maintained kvdb's modern snapshot as the reference. Inspect
balance aggregation and repeated metadata reads while preserving the returned
fields.
