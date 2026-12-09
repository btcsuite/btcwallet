# NewAddress

Derive and persist one new external BIP84 address on the default account
(legacy: `NewAddressDeprecated`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.10× slower, PostgreSQL is 1.27× faster,
  and SQLite is 2.24× faster.
- **medium-node:** maintained kvdb is 1.13× slower, PostgreSQL is 1.49× faster,
  and SQLite is 2.18× faster.
- **large-node:** maintained kvdb is 1.11× slower, PostgreSQL is 1.09× faster,
  and SQLite is 1.89× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (203 ordinary addresses, 260 accounts)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,071,744 | ⚪ 1.00 | 55,128 | ⚪ 1.00 | 631 | ⚪ 1.00 |
| Maintained kvdb | 4,496,423 | 🔴 1.10 | 61,354 | 🔴 1.11 | 751 | 🔴 1.19 |
| PostgreSQL | 3,199,278 | 🟢 1.27 | 19,261 | 🟢 2.86 | 218 | 🟢 2.89 |
| SQLite | 1,818,355 | 🟢 2.24 | 30,920 | 🟢 1.78 | 553 | 🟢 1.14 |

### medium-node (2,030 ordinary addresses, 260 accounts)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,963,207 | ⚪ 1.00 | 60,416 | ⚪ 1.00 | 698 | ⚪ 1.00 |
| Maintained kvdb | 5,611,431 | 🔴 1.13 | 67,046 | 🔴 1.11 | 869 | 🔴 1.25 |
| PostgreSQL | 3,321,320 | 🟢 1.49 | 19,531 | 🟢 3.09 | 218 | 🟢 3.20 |
| SQLite | 2,276,571 | 🟢 2.18 | 28,431 | 🟢 2.13 | 547 | 🟢 1.28 |

### large-node (20,300 ordinary addresses, 260 accounts)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,968,349 | ⚪ 1.00 | 85,355 | ⚪ 1.00 | 775 | ⚪ 1.00 |
| Maintained kvdb | 4,394,316 | 🔴 1.11 | 92,049 | 🔴 1.08 | 947 | 🔴 1.22 |
| PostgreSQL | 3,630,285 | 🟢 1.09 | 19,261 | 🟢 4.43 | 218 | 🟢 3.55 |
| SQLite | 2,097,166 | 🟢 1.89 | 27,623 | 🟢 3.09 | 547 | 🟢 1.42 |

## Notes

- **API contract differences:** Legacy `NewAddressDeprecated` increments the
  address-manager next index by scope and account number inside kvdb. Modern
  `NewAddress` resolves the account selector, enforces watch-only and internal
  constraints, and persists the derived address row alongside the branch
  cursor.
- **Optimization focus:** Both SQLite (1.82–2.28 ms, 1.89×–2.24× faster,
  27.6–30.9 KB) and PostgreSQL (3.20–3.63 ms, 1.09×–1.49× faster, 19.3–19.5 KB)
  outperform legacy and maintained kvdb across all three node sizes and stay
  nearly flat as ordinary addresses grow from 203 to 20,300.
