# ListAddresses

List addresses and balances. The modern request selects the default BIP86
account with TaprootPubKey address type.
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

### Benchmark Results

Baseline: Legacy kvdb.

🟢 below baseline · 🔴 above baseline · ⚪ baseline/equal.

#### small-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 964,837,042 | ⚪ 1.00 | 153,538,334 | ⚪ 1.00 | 3,397,423 | ⚪ 1.00 |
| Maintained kvdb | 360,731,417 | 🟢 2.67 | 4,446,259 | 🟢 34.53 | 70,924 | 🟢 47.90 |
| PostgreSQL | 15,809,217 | 🟢 61.03 | 628,683 | 🟢 244.22 | 6,192 | 🟢 548.68 |
| SQLite | 7,723,729 | 🟢 124.92 | 635,810 | 🟢 241.48 | 7,978 | 🟢 425.85 |

#### medium-node

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 57,925,815,285 | ⚪ 1.00 | 18,575,932,390 | ⚪ 1.00 | 656,546,132 | ⚪ 1.00 |
| Maintained kvdb | 16,676,652,783 | 🟢 3.47 | 187,324,813 | 🟢 99.16 | 3,195,810 | 🟢 205.44 |
| PostgreSQL | 1,134,491,543 | 🟢 51.06 | 6,228,613 | 🟢 2982.35 | 62,898 | 🟢 10438.27 |
| SQLite | 67,772,246 | 🟢 854.71 | 6,314,814 | 🟢 2941.64 | 84,513 | 🟢 7768.58 |

#### large-node

Single-call diagnostic. Each backend completed one untimed first
call and one measured call.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 6,844,223,029,320 | ⚪ 1.00 | 1,987,653,069,672 | ⚪ 1.00 | 74,193,013,018 | ⚪ 1.00 |
| Maintained kvdb | 1,351,006,120,532 | 🟢 5.07 | 14,502,648,160 | 🟢 137.05 | 243,464,921 | 🟢 304.74 |
| PostgreSQL | 2,718,784,001 | 🟢 2517.38 | 66,185,480 | 🟢 30031.56 | 628,266 | 🟢 118091.72 |
| SQLite | 2,539,221,210 | 🟢 2695.40 | 67,762,128 | 🟢 29332.80 | 852,512 | 🟢 87028.70 |

### Note

Legacy uses listAddressesDeprecated: AccountAddresses plus
TotalReceivedForAddr. It lists account-number matches across scopes and sums
lifetime receipts. The modern API selects BIP86/default and sums current
unspent balances. These native workflow ratios include different result sets
and balance semantics. Future SQL optimization should use maintained kvdb
under the modern contract and inspect pagination and balance aggregation.
