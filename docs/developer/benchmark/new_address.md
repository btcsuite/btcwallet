# NewAddress

Derive and persist one new external BIP84 address on the default account
(legacy: `NewAddressDeprecated`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is within 1% of baseline, PostgreSQL is 1.38×
  faster, and SQLite is 1.40× faster.
- **medium-node:** maintained kvdb is 1.16× slower, PostgreSQL is 1.30× faster,
  and SQLite is 1.57× faster.
- **large-node:** maintained kvdb is 1.60× slower, PostgreSQL is 1.03× faster,
  and SQLite is 2.01× slower.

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
| Legacy kvdb | 4,425,207 | ⚪ 1.00 | 55,114 | ⚪ 1.00 | 631 | ⚪ 1.00 |
| Maintained kvdb | 4,385,732 | 🟢 1.01 | 61,240 | 🔴 1.11 | 744 | 🔴 1.18 |
| PostgreSQL | 3,216,180 | 🟢 1.38 | 21,074 | 🟢 2.62 | 232 | 🟢 2.72 |
| SQLite | 3,165,726 | 🟢 1.40 | 31,704 | 🟢 1.74 | 606 | 🟢 1.04 |

### medium-node (2,030 ordinary addresses, 260 accounts)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,009,006 | ⚪ 1.00 | 60,378 | ⚪ 1.00 | 698 | ⚪ 1.00 |
| Maintained kvdb | 4,648,806 | 🔴 1.16 | 66,894 | 🔴 1.11 | 854 | 🔴 1.22 |
| PostgreSQL | 3,073,550 | 🟢 1.30 | 21,072 | 🟢 2.87 | 232 | 🟢 3.01 |
| SQLite | 2,557,798 | 🟢 1.57 | 30,577 | 🟢 1.97 | 606 | 🟢 1.15 |

### large-node (20,300 ordinary addresses, 260 accounts)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,978,520 | ⚪ 1.00 | 85,288 | ⚪ 1.00 | 775 | ⚪ 1.00 |
| Maintained kvdb | 7,968,520 | 🔴 1.60 | 91,604 | 🔴 1.07 | 928 | 🔴 1.20 |
| PostgreSQL | 4,829,076 | 🟢 1.03 | 20,803 | 🟢 4.10 | 232 | 🟢 3.34 |
| SQLite | 10,008,186 | 🔴 2.01 | 30,188 | 🟢 2.83 | 605 | 🟢 1.28 |

## Notes

- **API contract differences:** Legacy `NewAddressDeprecated` increments the
  address-manager next index by scope and account number inside kvdb. Modern
  `NewAddress` resolves the account selector, enforces watch-only and internal
  constraints, and persists the derived address row alongside the branch
  cursor. Unchanged across node sizes on PostgreSQL, while SQLite large-node
  experienced single-writer database contention or journal checkpoint overhead
  under 4-pass sampling.
- **Optimization focus:** Compare PostgreSQL and SQLite index-cursor update
  cost against maintained kvdb; inspect why SQLite `large-node` increased
  relative to `small-node` and `medium-node` despite constant ~30 KB
  allocations.
