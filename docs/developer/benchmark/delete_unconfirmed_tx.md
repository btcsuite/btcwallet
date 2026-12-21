# DeleteUnconfirmedTx

Remove a seeded unconfirmed spend tx and release its input claims (maintained
backends only; legacy kvdb has no counterpart, excluding `RemoveDescendants`).
Measured source: `54b2a026a2b095fdd3341e198422141b2949be29`.
[Methodology](methodology.md#write-benchmarks) and
[reproducibility](reproducibility.md#full-write-collection).

## Summary

Speed comparison against the **Maintained kvdb** baseline:

- **small-node:** PostgreSQL is 2.52× slower and SQLite is 1.74× slower.
- **medium-node:** PostgreSQL is 5.55× slower and SQLite is 7.36× slower.
- **large-node:** PostgreSQL is 28.70× slower and SQLite is 67.72× slower.

## Benchmark Results

- **Baseline:** Maintained kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (204 txns, 101 UTXOs)

Six serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 1,978,142 | ⚪ 1.00 | 12,464 | ⚪ 1.00 | 149 | ⚪ 1.00 |
| PostgreSQL | 4,988,333 | 🔴 2.52 | 212,196 | 🔴 17.02 | 1,787 | 🔴 11.99 |
| SQLite | 3,432,128 | 🔴 1.74 | 209,948 | 🔴 16.84 | 2,193 | 🔴 14.71 |

### medium-node (2,040 txns, 1,010 UTXOs)

Six serial samples per backend, 20 measured calls per sample (`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 1,589,823 | ⚪ 1.00 | 13,163 | ⚪ 1.00 | 208 | ⚪ 1.00 |
| PostgreSQL | 8,817,492 | 🔴 5.55 | 2,209,460 | 🔴 167.85 | 18,261 | 🔴 88.00 |
| SQLite | 11,703,677 | 🔴 7.36 | 2,175,656 | 🔴 165.29 | 20,485 | 🔴 98.72 |

### large-node (20,400 txns, 10,100 UTXOs)

Three serial samples per backend, 20 measured calls per sample
(`duration=20x`).

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 1,731,750 | ⚪ 1.00 | 13,968 | ⚪ 1.00 | 214 | ⚪ 1.00 |
| PostgreSQL | 49,693,875 | 🔴 28.70 | 26,107,377 | 🔴 1869.08 | 181,949 | 🔴 850.23 |
| SQLite | 117,274,063 | 🔴 67.72 | 26,133,813 | 🔴 1870.98 | 202,351 | 🔴 945.57 |

## Notes

- **API contract differences:** Legacy `RemoveDescendants` has distinct
  confirmation-rollback semantics and is excluded by scope, so `Maintained
  kvdb` serves as the baseline without inventing legacy metrics. On SQL
  backends, deleting an unconfirmed tx runs `settleTxGraph` and reloads the
  full wallet UTXO cache inside the same write tx. On post-anchor-pruning
  wallets, the untimed warmup pass removes unanchored unmined force-close rows
  before measured iterations begin.
- **Optimization focus:** Maintained kvdb stays constant near 1.59–1.98 ms and
  12–14 KB, whereas PostgreSQL climbs to 49.69 ms (28.70× slower) and SQLite
  climbs to 117.27 ms (67.72× slower) at `large-node`, allocating ~26.1 MB per
  call due to that full-wallet UTXO cache reload inside the write tx.
