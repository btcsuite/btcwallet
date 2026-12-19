# NewAccount

Derive and persist one sequential BIP84 account with a unique pre-formatted
name (legacy: `NextAccount`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 4.01× slower, PostgreSQL is 3.13× slower,
  and SQLite is 3.24× slower.
- **medium-node:** maintained kvdb is 3.97× slower, PostgreSQL is 3.04× slower,
  and SQLite is 3.22× slower.
- **large-node:** maintained kvdb is 4.12× slower, PostgreSQL is 3.08× slower,
  and SQLite is 3.25× slower.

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
| Legacy kvdb | 4,489,596 | ⚪ 1.00 | 59,668 | ⚪ 1.00 | 685 | ⚪ 1.00 |
| Maintained kvdb | 17,988,287 | 🔴 4.01 | 935,842 | 🔴 15.68 | 11,516 | 🔴 16.81 |
| PostgreSQL | 14,057,068 | 🔴 3.13 | 983,017 | 🔴 16.47 | 9,920 | 🔴 14.48 |
| SQLite | 14,567,402 | 🔴 3.24 | 1,064,436 | 🔴 17.84 | 13,878 | 🔴 20.26 |

### medium-node (260 accounts, 1,010 UTXOs)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`); KVDB lacks an account delete API, so fixed 20-call runs keep
account counts near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,469,701 | ⚪ 1.00 | 60,126 | ⚪ 1.00 | 756 | ⚪ 1.00 |
| Maintained kvdb | 17,733,509 | 🔴 3.97 | 944,790 | 🔴 15.71 | 12,406 | 🔴 16.41 |
| PostgreSQL | 13,609,982 | 🔴 3.04 | 983,134 | 🔴 16.35 | 9,920 | 🔴 13.12 |
| SQLite | 14,400,544 | 🔴 3.22 | 1,064,184 | 🔴 17.70 | 13,895 | 🔴 18.38 |

### large-node (260 accounts, 10,100 UTXOs)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`);
KVDB lacks an account delete API, so fixed 20-call runs keep account counts
near baseline.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 4,387,921 | ⚪ 1.00 | 60,166 | ⚪ 1.00 | 757 | ⚪ 1.00 |
| Maintained kvdb | 18,063,082 | 🔴 4.12 | 944,826 | 🔴 15.70 | 12,409 | 🔴 16.40 |
| PostgreSQL | 13,532,705 | 🔴 3.08 | 983,019 | 🔴 16.34 | 9,920 | 🔴 13.11 |
| SQLite | 14,272,997 | 🔴 3.25 | 1,064,173 | 🔴 17.69 | 13,895 | 🔴 18.37 |

## Notes

- **API contract differences:** Legacy `NextAccount` derives and writes the
  sequential account entry without scanning existing XPub payloads for
  cross-scope key-identity collisions or enforcing SQL uniqueness/secret
  tables. KVDB lacks an account delete API, so each invocation creates 20
  sequential accounts while SQL rolls back added rows outside measurement.
- **Optimization focus:** All three maintained backends stay flat across node
  sizes (13.53–18.06 ms and 936 KB–1.06 MB), 3.04×–4.12× slower than legacy
  kvdb due to comparing candidate XPub identities across the 260 existing
  accounts inside the serialized write (and, on SQL, refreshing the in-memory
  account cache view on commit). Indexing normalized account XPub digests and
  updating the SQL account cache incrementally would remove the O(accounts)
  scan and reload.
