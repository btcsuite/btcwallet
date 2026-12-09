# LeaseOutput

Acquire a one-hour UTXO lease lock on a target spendable outpoint (choosing the
lowest tx hash and output index among 398,070-sat cooperative-close outputs;
legacy: `LeaseOutputDeprecated`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.13× slower, PostgreSQL is 1.04× faster,
  and SQLite is 1.40× faster.
- **medium-node:** maintained kvdb is 2.02× slower, PostgreSQL is 1.03× slower,
  and SQLite is 1.38× faster.
- **large-node:** maintained kvdb is 14.08× slower, PostgreSQL is 1.21× faster,
  and SQLite is 1.61× faster.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (101 UTXOs, 204 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,394,781 | ⚪ 1.00 | 9,432 | ⚪ 1.00 | 89 | ⚪ 1.00 |
| Maintained kvdb | 2,696,544 | 🔴 1.13 | 154,823 | 🔴 16.41 | 1,949 | 🔴 21.90 |
| PostgreSQL | 2,311,921 | 🟢 1.04 | 3,248 | 🟢 2.90 | 62 | 🟢 1.44 |
| SQLite | 1,714,730 | 🟢 1.40 | 4,998 | 🟢 1.89 | 79 | 🟢 1.13 |

### medium-node (1,010 UTXOs, 2,040 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,247,038 | ⚪ 1.00 | 9,784 | ⚪ 1.00 | 128 | ⚪ 1.00 |
| Maintained kvdb | 4,537,400 | 🔴 2.02 | 1,803,365 | 🔴 184.32 | 34,182 | 🔴 267.04 |
| PostgreSQL | 2,315,389 | 🔴 1.03 | 3,363 | 🟢 2.91 | 62 | 🟢 2.06 |
| SQLite | 1,630,204 | 🟢 1.38 | 4,484 | 🟢 2.18 | 78 | 🟢 1.64 |

### large-node (10,100 UTXOs, 20,400 txns)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,357,038 | ⚪ 1.00 | 9,976 | ⚪ 1.00 | 132 | ⚪ 1.00 |
| Maintained kvdb | 33,195,372 | 🔴 14.08 | 23,035,192 | 🔴 2309.06 | 485,991 | 🔴 3681.75 |
| PostgreSQL | 1,949,714 | 🟢 1.21 | 3,248 | 🟢 3.07 | 62 | 🟢 2.13 |
| SQLite | 1,465,554 | 🟢 1.61 | 4,488 | 🟢 2.22 | 78 | 🟢 1.69 |

## Notes

- **API contract differences:** Legacy `LeaseOutputDeprecated` indexes directly
  into `wtxmgr` lock buckets with O(1) memory (~9.4–10.0 KB). Modern
  `LeaseOutput` resolves the unspent UTXO and checks spend/conflict eligibility
  before storing the lease deadline; maintained kvdb scans wallet UTXOs during
  that store lookup while SQL resolves the indexed outpoint row and writes one
  `utxo_leases` row.
- **Optimization focus:** PostgreSQL and SQLite stay constant around 1.47–2.32
  ms and 3.2–5.0 KB across all three sizes, whereas maintained kvdb degrades
  linearly to 33.20 ms and 23.0 MB at `large-node` (14.08× slower than legacy
  kvdb).
