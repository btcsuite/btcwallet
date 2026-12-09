# ImportAccount

Persist a watch-only regtest BIP84 account (`dryRun: false`, `WitnessPubKey`)
from a pre-derived neutered XPub and unique name (legacy:
`ImportAccountDeprecated`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 7.04× slower, PostgreSQL is 6.12× slower,
  and SQLite is 6.21× slower.
- **medium-node:** maintained kvdb is 4.30× slower, PostgreSQL is 5.05× slower,
  and SQLite is 5.38× slower.
- **large-node:** maintained kvdb is 6.18× slower, PostgreSQL is 5.24× slower,
  and SQLite is 5.26× slower.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (260 accounts, 101 UTXOs)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`); KVDB lacks an account delete API, so fixed 20-call runs keep
account counts near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,206,701 | ⚪ 1.00 | 34,186 | ⚪ 1.00 | 290 | ⚪ 1.00 |
| Maintained kvdb | 15,528,677 | 🔴 7.04 | 787,710 | 🔴 23.04 | 9,512 | 🔴 32.80 |
| PostgreSQL | 13,504,725 | 🔴 6.12 | 614,478 | 🔴 17.97 | 6,954 | 🔴 23.98 |
| SQLite | 13,705,471 | 🔴 6.21 | 660,288 | 🔴 19.31 | 9,072 | 🔴 31.28 |

### medium-node (260 accounts, 1,010 UTXOs)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`); KVDB lacks an account delete API, so fixed 20-call runs keep
account counts near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,139,516 | ⚪ 1.00 | 34,628 | ⚪ 1.00 | 353 | ⚪ 1.00 |
| Maintained kvdb | 17,787,302 | 🔴 4.30 | 794,530 | 🔴 22.95 | 10,378 | 🔴 29.40 |
| PostgreSQL | 20,902,914 | 🔴 5.05 | 614,596 | 🔴 17.75 | 6,954 | 🔴 19.70 |
| SQLite | 22,285,944 | 🔴 5.38 | 660,093 | 🔴 19.06 | 9,082 | 🔴 25.73 |

### large-node (260 accounts, 10,100 UTXOs)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`);
KVDB lacks an account delete API, so fixed 20-call runs keep account counts
near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,491,418 | ⚪ 1.00 | 34,677 | ⚪ 1.00 | 352 | ⚪ 1.00 |
| Maintained kvdb | 15,400,267 | 🔴 6.18 | 795,126 | 🔴 22.93 | 10,444 | 🔴 29.63 |
| PostgreSQL | 13,066,984 | 🔴 5.24 | 614,477 | 🔴 17.72 | 6,954 | 🔴 19.73 |
| SQLite | 13,094,473 | 🔴 5.26 | 660,240 | 🔴 19.04 | 9,082 | 🔴 25.76 |

## Notes

- **API contract differences:** Legacy `ImportAccountDeprecated` records the
  imported account entry directly. Modern `ImportAccount` validates
  extended-key constraints and runs `CheckAccountIdentity` across committed
  accounts to reject overlapping XPub branch schemas. KVDB lacks an account
  delete API, so each invocation imports 20 sequential accounts while SQL rolls
  back imported rows outside measurement.
- **Optimization focus:** Maintained kvdb, PostgreSQL, and SQLite cluster
  closely across node sizes (13.07–22.29 ms), 4.30×–7.04× slower than legacy
  kvdb due to the 260-account XPub collision scan; SQL databases still avoid
  kvdb's extra allocation overhead (~614–660 KB vs ~788–795 KB).
