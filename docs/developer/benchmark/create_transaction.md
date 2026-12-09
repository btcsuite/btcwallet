# CreateTransaction

Author a spend tx and persist its internal change address (`DryRun: false`,
coin selection largest, `MinConfs: 1`, one 100,000-sat P2TR output, 10 sat/vB)
on the default BIP86 account (legacy: `CreateSimpleTx`, `dryRun: false`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.08× faster, PostgreSQL is 2.64× faster,
  and SQLite is 3.66× faster.
- **medium-node:** maintained kvdb is 1.21× slower, PostgreSQL is 3.51× faster,
  and SQLite is 4.45× faster.
- **large-node:** maintained kvdb is 1.30× slower, PostgreSQL is 8.62× faster,
  and SQLite is 9.72× faster.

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
| Legacy kvdb | 7,787,850 | ⚪ 1.00 | 311,033 | ⚪ 1.00 | 4,571 | ⚪ 1.00 |
| Maintained kvdb | 7,214,625 | 🟢 1.08 | 512,736 | 🔴 1.65 | 8,958 | 🔴 1.96 |
| PostgreSQL | 2,954,931 | 🟢 2.64 | 76,506 | 🟢 4.07 | 470 | 🟢 9.72 |
| SQLite | 2,126,464 | 🟢 3.66 | 85,005 | 🟢 3.66 | 699 | 🟢 6.54 |

### medium-node (1,010 UTXOs, 2,040 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 11,517,737 | ⚪ 1.00 | 2,599,865 | ⚪ 1.00 | 56,442 | ⚪ 1.00 |
| Maintained kvdb | 13,943,707 | 🔴 1.21 | 4,765,939 | 🔴 1.83 | 134,405 | 🔴 2.38 |
| PostgreSQL | 3,280,279 | 🟢 3.51 | 593,916 | 🟢 4.38 | 2,303 | 🟢 24.51 |
| SQLite | 2,586,052 | 🟢 4.45 | 601,312 | 🟢 4.32 | 2,535 | 🟢 22.27 |

### large-node (10,100 UTXOs, 20,400 txns)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 66,164,122 | ⚪ 1.00 | 32,321,618 | ⚪ 1.00 | 791,113 | ⚪ 1.00 |
| Maintained kvdb | 85,937,299 | 🔴 1.30 | 54,945,399 | 🔴 1.70 | 1,679,005 | 🔴 2.12 |
| PostgreSQL | 7,671,583 | 🟢 8.62 | 5,719,537 | 🟢 5.65 | 20,590 | 🟢 38.42 |
| SQLite | 6,803,837 | 🟢 9.72 | 5,726,667 | 🟢 5.64 | 20,819 | 🟢 38.00 |

## Notes

- **API contract differences:** Neither API stores the authored spend tx itself;
  both run coin selection over eligible BIP86 inputs and persist only the
  derived internal change address. Legacy `CreateSimpleTx` (`dryRun: false`)
  also signs and script-validates the selected inputs inside the measured call,
  whereas maintained `CreateTransaction` (`DryRun: false`) returns an unsigned
  tx, so the Legacy kvdb baseline includes input signing and script validation
  that maintained rows do not perform.
- **Optimization focus:** At `large-node`, PostgreSQL (7.67 ms, 5.7 MB) and
  SQLite (6.80 ms, 5.7 MB) run 8.62× and 9.72× faster than legacy kvdb (66.16
  ms, 32.3 MB) and 11.2×–12.6× faster than maintained kvdb (85.94 ms, 54.9 MB),
  cutting memory by 5.6× vs legacy kvdb and 9.6× vs maintained kvdb. Remaining
  scaling tracks eligible-UTXO marshaling in `ListUnspent` for coin selection.
