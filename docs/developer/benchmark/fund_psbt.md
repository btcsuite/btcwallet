# FundPsbt

Fund an unsigned PSBT and persist its change address and input leases for one
100,000-sat P2TR recipient output (`CoinSelectionLargest`, `MinConfs: 1`,
10 sat/vB, `NoLease: false`) on the default BIP86 account (legacy:
`FundPsbtDeprecated`).
Measured source: `9a0d5fe025d0ffd55d9ee266c3a4c2e92c07317d`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Legacy kvdb** baseline:

- **small-node:** maintained kvdb is 1.53× slower, PostgreSQL is 1.63× slower,
  and SQLite is 1.32× faster.
- **medium-node:** maintained kvdb is 4.42× slower, PostgreSQL is 1.38× slower,
  and SQLite is 1.47× slower.
- **large-node:** maintained kvdb is 8.99× slower, PostgreSQL is 1.41× slower,
  and SQLite is 2.01× slower.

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
| Legacy kvdb | 6,905,028 | ⚪ 1.00 | 318,242 | ⚪ 1.00 | 4,534 | ⚪ 1.00 |
| Maintained kvdb | 10,569,794 | 🔴 1.53 | 2,123,117 | 🔴 6.67 | 39,220 | 🔴 8.65 |
| PostgreSQL | 11,239,927 | 🔴 1.63 | 106,551 | 🟢 2.99 | 878 | 🟢 5.16 |
| SQLite | 5,226,518 | 🟢 1.32 | 121,030 | 🟢 2.63 | 1,452 | 🟢 3.12 |

### medium-node (1,010 UTXOs, 2,040 txns)

Eight serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 12,210,564 | ⚪ 1.00 | 2,593,096 | ⚪ 1.00 | 54,287 | ⚪ 1.00 |
| Maintained kvdb | 54,029,492 | 🔴 4.42 | 24,742,396 | 🔴 9.54 | 588,143 | 🔴 10.83 |
| PostgreSQL | 16,859,412 | 🔴 1.38 | 624,312 | 🟢 4.15 | 2,720 | 🟢 19.96 |
| SQLite | 17,965,088 | 🔴 1.47 | 636,203 | 🟢 4.08 | 3,306 | 🟢 16.42 |

### large-node (10,100 UTXOs, 20,400 txns)

Four serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 60,344,880 | ⚪ 1.00 | 32,144,146 | ⚪ 1.00 | 767,613 | ⚪ 1.00 |
| Maintained kvdb | 542,565,136 | 🔴 8.99 | 258,861,365 | 🔴 8.05 | 7,471,768 | 🔴 9.73 |
| PostgreSQL | 84,831,930 | 🔴 1.41 | 5,749,390 | 🟢 5.59 | 21,007 | 🟢 36.54 |
| SQLite | 121,017,240 | 🔴 2.01 | 5,761,914 | 🟢 5.58 | 21,592 | 🟢 35.55 |

## Notes

- **API contract differences:** Legacy `FundPsbtDeprecated` selects inputs,
  derives a change address, and mutates the caller packet without acquiring
  UTXO leases. Modern `FundPsbt` clones the packet, selects eligible inputs,
  persists a change address, and writes UTXO lease rows inside the wallet
  before returning the lease ID.
- **Optimization focus:** At `large-node`, maintained kvdb reaches 542.57 ms
  and 258.9 MB (8.99× slower than legacy kvdb's 60.34 ms), while PostgreSQL
  (84.83 ms, 5.7 MB) and SQLite (121.02 ms, 5.8 MB) cut memory allocations by
  5.6× vs legacy and 45× vs maintained kvdb.
