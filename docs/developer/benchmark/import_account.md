# ImportAccount

Persist a watch-only regtest BIP84 account (`dryRun: false`, `WitnessPubKey`)
from a pre-derived neutered XPub and unique name (legacy:
`ImportAccountDeprecated`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 6.61× slower, PostgreSQL is 6.04× slower,
  and SQLite is 6.51× slower.
- **medium-node:** maintained kvdb is 6.64× slower, PostgreSQL is 6.02× slower,
  and SQLite is 6.36× slower.
- **large-node:** maintained kvdb is 6.63× slower, PostgreSQL is 6.05× slower,
  and SQLite is 6.54× slower.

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
| Legacy kvdb | 2,296,312 | ⚪ 1.00 | 34,172 | ⚪ 1.00 | 290 | ⚪ 1.00 |
| Maintained kvdb | 15,182,909 | 🔴 6.61 | 873,496 | 🔴 25.56 | 10,620 | 🔴 36.62 |
| PostgreSQL | 13,873,020 | 🔴 6.04 | 976,299 | 🔴 28.57 | 9,846 | 🔴 33.95 |
| SQLite | 14,945,990 | 🔴 6.51 | 1,136,058 | 🔴 33.25 | 16,398 | 🔴 56.54 |

### medium-node (260 accounts, 1,010 UTXOs)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`); KVDB lacks an account delete API, so fixed 20-call runs keep
account counts near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,199,403 | ⚪ 1.00 | 34,620 | ⚪ 1.00 | 352 | ⚪ 1.00 |
| Maintained kvdb | 14,596,521 | 🔴 6.64 | 882,386 | 🔴 25.49 | 11,477 | 🔴 32.61 |
| PostgreSQL | 13,247,766 | 🔴 6.02 | 976,412 | 🔴 28.20 | 9,846 | 🔴 27.97 |
| SQLite | 13,983,982 | 🔴 6.36 | 1,136,262 | 🔴 32.82 | 16,415 | 🔴 46.63 |

### large-node (260 accounts, 10,100 UTXOs)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`);
KVDB lacks an account delete API, so fixed 20-call runs keep account counts
near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 2,257,706 | ⚪ 1.00 | 34,681 | ⚪ 1.00 | 353 | ⚪ 1.00 |
| Maintained kvdb | 14,964,078 | 🔴 6.63 | 882,272 | 🔴 25.44 | 11,462 | 🔴 32.47 |
| PostgreSQL | 13,668,649 | 🔴 6.05 | 976,298 | 🔴 28.15 | 9,846 | 🔴 27.89 |
| SQLite | 14,758,336 | 🔴 6.54 | 1,136,095 | 🔴 32.76 | 16,415 | 🔴 46.50 |

## Notes

- **API contract differences:** Legacy `ImportAccountDeprecated` records the
  imported account entry directly. Modern `ImportAccount` validates
  extended-key constraints and runs `CheckAccountIdentity` across committed
  accounts to reject overlapping XPub branch schemas. KVDB lacks an account
  delete API, so each invocation imports 20 sequential accounts while SQL rolls
  back imported rows outside measurement.
- **Optimization focus:** Maintained kvdb (14.60–15.18 ms, 873–882 KB),
  PostgreSQL (13.25–13.87 ms, 976 KB), and SQLite (13.98–14.95 ms, 1.14 MB)
  cluster closely across node sizes (6.02×–6.64× slower than legacy kvdb) due
  to the 260-account XPub collision scan and, on SQL, the post-commit account
  cache refresh.
