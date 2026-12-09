# AllocateNextKey

Allocate and persist the next external public key on key-family scope 1017
account 0 (maintained backends only; legacy kvdb has no counterpart).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Maintained kvdb** baseline:

- **small-node:** PostgreSQL is 1.90× faster and SQLite is 1.69× faster.
- **medium-node:** PostgreSQL is 1.99× faster and SQLite is 2.03× faster.
- **large-node:** PostgreSQL is 3.01× faster and SQLite is 2.20× faster.

## Benchmark Results

- **Baseline:** Maintained kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (601 channel keys, 260 accounts)

Six serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 4,763,166 | ⚪ 1.00 | 92,363 | ⚪ 1.00 | 742 | ⚪ 1.00 |
| PostgreSQL | 2,505,230 | 🟢 1.90 | 12,626 | 🟢 7.32 | 155 | 🟢 4.78 |
| SQLite | 2,821,662 | 🟢 1.69 | 19,625 | 🟢 4.71 | 339 | 🟢 2.19 |

### medium-node (6,001 channel keys, 260 accounts)

Six serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 4,732,372 | ⚪ 1.00 | 101,504 | ⚪ 1.00 | 922 | ⚪ 1.00 |
| PostgreSQL | 2,373,758 | 🟢 1.99 | 12,757 | 🟢 7.96 | 156 | 🟢 5.91 |
| SQLite | 2,329,262 | 🟢 2.03 | 19,035 | 🟢 5.33 | 340 | 🟢 2.71 |

### large-node (60,001 channel keys, 260 accounts)

Three serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 7,821,712 | ⚪ 1.00 | 112,437 | ⚪ 1.00 | 963 | ⚪ 1.00 |
| PostgreSQL | 2,602,248 | 🟢 3.01 | 12,640 | 🟢 8.90 | 156 | 🟢 6.17 |
| SQLite | 3,553,810 | 🟢 2.20 | 18,763 | 🟢 5.99 | 339 | 🟢 2.84 |

## Notes

- **API contract differences:** Legacy kvdb exposes no scoped channel-key
  `AllocateNextKey` API, so `Maintained kvdb` serves as the baseline without
  inventing legacy metrics. Maintained backends share the same derivation
  contract and store the derived branch key without exposing an address string.
- **Optimization focus:** PostgreSQL (1.90×–3.01× faster) and SQLite
  (1.69×–2.20× faster) both outperform maintained kvdb with 5×–9× fewer
  allocations and stay nearly flat as channel keys grow from 601 to 60,001.
