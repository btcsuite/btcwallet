# LeaseOutput

Acquire a one-hour UTXO lease lock on a target spendable outpoint (choosing the
lowest tx hash and output index among 398,070-sat cooperative-close outputs;
legacy: `LeaseOutputDeprecated`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.33× faster, PostgreSQL is 1.02× slower,
  and SQLite is 1.22× faster.
- **medium-node:** maintained kvdb is 1.12× faster, PostgreSQL is 1.18× slower,
  and SQLite is 1.07× faster.
- **large-node:** maintained kvdb is 1.14× faster, PostgreSQL is within 1% of
  baseline, and SQLite is 1.34× faster.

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
| Legacy kvdb | 2,665,562 | ⚪ 1.00 | 9,432 | ⚪ 1.00 | 89 | ⚪ 1.00 |
| Maintained kvdb | 2,008,101 | 🟢 1.33 | 13,536 | 🔴 1.44 | 176 | 🔴 1.98 |
| PostgreSQL | 2,710,649 | 🔴 1.02 | 3,248 | 🟢 2.90 | 62 | 🟢 1.44 |
| SQLite | 2,192,900 | 🟢 1.22 | 4,772 | 🟢 1.98 | 79 | 🟢 1.13 |

### medium-node (1,010 UTXOs, 2,040 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,895,883 | ⚪ 1.00 | 9,785 | ⚪ 1.00 | 128 | ⚪ 1.00 |
| Maintained kvdb | 1,691,569 | 🟢 1.12 | 14,684 | 🔴 1.50 | 291 | 🔴 2.27 |
| PostgreSQL | 2,238,277 | 🔴 1.18 | 3,363 | 🟢 2.91 | 62 | 🟢 2.06 |
| SQLite | 1,768,605 | 🟢 1.07 | 4,587 | 🟢 2.13 | 79 | 🟢 1.62 |

### large-node (10,100 UTXOs, 20,400 txns)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,315,047 | ⚪ 1.00 | 9,976 | ⚪ 1.00 | 132 | ⚪ 1.00 |
| Maintained kvdb | 2,024,558 | 🟢 1.14 | 15,376 | 🔴 1.54 | 320 | 🔴 2.42 |
| PostgreSQL | 2,322,499 | 🔴 1.00 | 3,248 | 🟢 3.07 | 62 | 🟢 2.13 |
| SQLite | 1,726,643 | 🟢 1.34 | 4,475 | 🟢 2.23 | 78 | 🟢 1.70 |

## Notes

- **API contract differences:** Legacy `LeaseOutputDeprecated` indexes directly
  into `wtxmgr` lock buckets with O(1) memory (~9.4–10.0 KB). Modern
  `LeaseOutput` resolves the unspent UTXO and checks spend/conflict eligibility
  before storing the lease deadline; maintained kvdb gates the lookup via an
  O(1) point query, and SQL resolves the indexed outpoint row and writes one
  `utxo_leases` row.
- **Optimization focus:** All four backends scale O(1) across node sizes:
  maintained kvdb stays at 1.69–2.02 ms (13.5–15.4 KB, 1.12×–1.33× faster than
  legacy kvdb), SQLite holds 1.73–2.19 ms (4.5–4.8 KB), and PostgreSQL holds
  2.24–2.71 ms (3.2–3.4 KB), keeping SQL allocations 2.0×–3.1× lower than
  legacy kvdb and 2.8×–4.7× lower than maintained kvdb.
