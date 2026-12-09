# NewAccount

Derive and persist one sequential BIP84 account with a unique pre-formatted
name (legacy: `NextAccount`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 4.29× slower, PostgreSQL is 3.19× slower,
  and SQLite is 3.12× slower.
- **medium-node:** maintained kvdb is 4.36× slower, PostgreSQL is 7.30× slower,
  and SQLite is 3.85× slower.
- **large-node:** maintained kvdb is 4.74× slower, PostgreSQL is 4.16× slower,
  and SQLite is 4.60× slower.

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
| Legacy kvdb | 4,505,832 | ⚪ 1.00 | 59,700 | ⚪ 1.00 | 685 | ⚪ 1.00 |
| Maintained kvdb | 19,318,610 | 🔴 4.29 | 855,655 | 🔴 14.33 | 10,700 | 🔴 15.62 |
| PostgreSQL | 14,363,860 | 🔴 3.19 | 621,230 | 🔴 10.41 | 7,034 | 🔴 10.27 |
| SQLite | 14,071,897 | 🔴 3.12 | 667,234 | 🔴 11.18 | 9,157 | 🔴 13.37 |

### medium-node (260 accounts, 1,010 UTXOs)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`); KVDB lacks an account delete API, so fixed 20-call runs keep
account counts near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 5,414,995 | ⚪ 1.00 | 60,112 | ⚪ 1.00 | 755 | ⚪ 1.00 |
| Maintained kvdb | 23,619,964 | 🔴 4.36 | 856,460 | 🔴 14.25 | 10,828 | 🔴 14.34 |
| PostgreSQL | 39,514,994 | 🔴 7.30 | 621,342 | 🔴 10.34 | 7,034 | 🔴 9.32 |
| SQLite | 20,828,692 | 🔴 3.85 | 667,217 | 🔴 11.10 | 9,166 | 🔴 12.14 |

### large-node (260 accounts, 10,100 UTXOs)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`);
KVDB lacks an account delete API, so fixed 20-call runs keep account counts
near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,130,315 | ⚪ 1.00 | 60,158 | ⚪ 1.00 | 755 | ⚪ 1.00 |
| Maintained kvdb | 19,582,914 | 🔴 4.74 | 856,493 | 🔴 14.24 | 10,833 | 🔴 14.35 |
| PostgreSQL | 17,183,148 | 🔴 4.16 | 621,228 | 🔴 10.33 | 7,034 | 🔴 9.32 |
| SQLite | 19,019,013 | 🔴 4.60 | 667,212 | 🔴 11.09 | 9,166 | 🔴 12.14 |

## Notes

- **API contract differences:** Legacy `NextAccount` derives and writes the
  sequential account entry without scanning existing XPub payloads for
  cross-scope key-identity collisions or enforcing SQL uniqueness/secret
  tables. KVDB lacks an account delete API, so each invocation creates 20
  sequential accounts while SQL rolls back added rows outside measurement.
- **Optimization focus:** All three maintained backends spend 14–40 ms and
  621–856 KB comparing candidate XPub identities across the 260 existing
  accounts inside the serialized write; indexing normalized account XPub
  digests in SQL would replace that O(accounts) decode scan.
