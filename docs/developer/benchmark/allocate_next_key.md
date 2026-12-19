# AllocateNextKey

Allocate and persist the next external public key on key-family scope 1017
account 0 (maintained backends only; legacy kvdb has no counterpart).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Maintained kvdb** baseline:

- **small-node:** PostgreSQL is 1.74× faster and SQLite is 2.21× faster.
- **medium-node:** PostgreSQL is 1.93× faster and SQLite is 2.81× faster.
- **large-node:** PostgreSQL is 2.40× faster and SQLite is 2.81× faster.

## Benchmark Results

- **Baseline:** Maintained kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (601 channel keys, 260 accounts)

Six serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 4,703,966 | ⚪ 1.00 | 92,440 | ⚪ 1.00 | 746 | ⚪ 1.00 |
| PostgreSQL | 2,708,696 | 🟢 1.74 | 12,704 | 🟢 7.28 | 159 | 🟢 4.69 |
| SQLite | 2,126,234 | 🟢 2.21 | 20,008 | 🟢 4.62 | 342 | 🟢 2.18 |

### medium-node (6,001 channel keys, 260 accounts)

Six serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 4,849,326 | ⚪ 1.00 | 101,535 | ⚪ 1.00 | 928 | ⚪ 1.00 |
| PostgreSQL | 2,516,400 | 🟢 1.93 | 12,819 | 🟢 7.92 | 160 | 🟢 5.80 |
| SQLite | 1,728,049 | 🟢 2.81 | 19,174 | 🟢 5.30 | 344 | 🟢 2.70 |

### large-node (60,001 channel keys, 260 accounts)

Three serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 5,255,592 | ⚪ 1.00 | 112,611 | ⚪ 1.00 | 971 | ⚪ 1.00 |
| PostgreSQL | 2,186,112 | 🟢 2.40 | 12,704 | 🟢 8.86 | 160 | 🟢 6.07 |
| SQLite | 1,870,692 | 🟢 2.81 | 18,847 | 🟢 5.98 | 344 | 🟢 2.82 |

## Notes

- **API contract differences:** Legacy kvdb exposes no scoped channel-key
  `AllocateNextKey` API, so `Maintained kvdb` serves as the baseline without
  inventing legacy metrics. Maintained backends share the same derivation
  contract and store the derived branch key without exposing an address string.
- **Optimization focus:** PostgreSQL (1.74×–2.40× faster, 12.7–12.8 KB) and
  SQLite (2.21×–2.81× faster, 18.8–20.0 KB) outperform maintained kvdb across
  all sizes with 4.6×–8.9× less memory and stay nearly flat from 601 to 60,001
  channel keys.
