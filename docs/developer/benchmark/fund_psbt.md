# FundPsbt

Fund an unsigned PSBT and persist its change address and input leases for one
100,000-sat P2TR recipient output (`CoinSelectionLargest`, `MinConfs: 1`,
10 sat/vB, `NoLease: false`) on the default BIP86 account (legacy:
`FundPsbtDeprecated`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.57× slower, PostgreSQL is 1.31× faster,
  and SQLite is 1.69× faster.
- **medium-node:** maintained kvdb is 1.16× slower, PostgreSQL is 1.79× faster,
  and SQLite is 2.37× faster.
- **large-node:** maintained kvdb is 1.47× slower, PostgreSQL is 6.13× faster,
  and SQLite is 7.31× faster.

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
| Legacy kvdb | 7,161,475 | ⚪ 1.00 | 320,280 | ⚪ 1.00 | 4,784 | ⚪ 1.00 |
| Maintained kvdb | 11,221,916 | 🔴 1.57 | 556,352 | 🔴 1.74 | 9,732 | 🔴 2.03 |
| PostgreSQL | 5,479,297 | 🟢 1.31 | 100,236 | 🟢 3.20 | 802 | 🟢 5.97 |
| SQLite | 4,231,292 | 🟢 1.69 | 110,528 | 🟢 2.90 | 1,215 | 🟢 3.94 |

### medium-node (1,010 UTXOs, 2,040 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 11,354,411 | ⚪ 1.00 | 2,612,237 | ⚪ 1.00 | 56,781 | ⚪ 1.00 |
| Maintained kvdb | 13,137,018 | 🔴 1.16 | 4,796,412 | 🔴 1.84 | 133,423 | 🔴 2.35 |
| PostgreSQL | 6,358,834 | 🟢 1.79 | 617,726 | 🟢 4.23 | 2,642 | 🟢 21.49 |
| SQLite | 4,785,101 | 🟢 2.37 | 626,752 | 🟢 4.17 | 3,058 | 🟢 18.57 |

### large-node (10,100 UTXOs, 20,400 txns)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 63,381,112 | ⚪ 1.00 | 32,334,448 | ⚪ 1.00 | 791,594 | ⚪ 1.00 |
| Maintained kvdb | 93,177,587 | 🔴 1.47 | 54,996,334 | 🔴 1.70 | 1,680,401 | 🔴 2.12 |
| PostgreSQL | 10,338,710 | 🟢 6.13 | 5,743,124 | 🟢 5.63 | 20,930 | 🟢 37.82 |
| SQLite | 8,665,464 | 🟢 7.31 | 5,752,519 | 🟢 5.62 | 21,349 | 🟢 37.08 |

## Notes

- **API contract differences:** Legacy `FundPsbtDeprecated` selects inputs,
  derives a change address, and mutates the caller packet without acquiring
  UTXO leases. Modern `FundPsbt` clones the packet, selects eligible inputs,
  persists a change address, and writes UTXO lease rows inside the wallet
  before returning the lease ID.
- **Optimization focus:** At `large-node`, PostgreSQL (10.34 ms, 5.7 MB) and
  SQLite (8.67 ms, 5.8 MB) run 6.13× and 7.31× faster than legacy kvdb (63.38
  ms, 32.3 MB) and 9.0×–10.8× faster than maintained kvdb (93.18 ms, 55.0 MB),
  cutting memory allocations by 5.6× vs legacy kvdb and 9.6× vs maintained kvdb.
