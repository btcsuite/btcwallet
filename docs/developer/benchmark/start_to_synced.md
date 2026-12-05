# Startup to synced

Start a Wallet from saved metadata at height 104 and sync 1,000 blocks against
Bitcoin Core regtest. The hit rate is the share of those blocks that contain
wallet transactions. Each result is one unprofiled `1x` startup.

Measured source: `14f7e3a785d401966d180d8c99d83076118bd561`, collected on an
Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`) with the pinned
startup resources.
[Startup datasets and run instructions](https://github.com/btcsuite/btcwallet/pull/1573).

## Summary

Each comparison uses **legacy kvdb rescan** as the baseline.

- **Coinbase-only control.** Both sync modes on all three maintained backends
  are 6.69–40.29× faster. SQLite compact filters are fastest at 0.058 seconds.
- **Small wallet.** Compact filters are 34.56–86.16× faster from 0%-hit
  through 1%-hit and 6.58–9.25× faster at 10%-hit. Full-block sync is up to
  1.25× faster across the four rates; PostgreSQL at 0.1%-hit is level with
  legacy (0.2% slower).
- **Medium wallet, 10%-hit.** Compact filters are 5.22–8.32× faster.
  Full-block sync is 1.15–1.33× faster.
- **Large wallet, 10%-hit.** Legacy rescan is fastest at 65 seconds. With
  compact filters, maintained kvdb is 1.61× slower, PostgreSQL is 3.68× slower,
  and SQLite is 5.42× slower. Full-block sync is 2.18–5.95× slower.

## Contents

- [Small node results](#small-node-results)
  - [Full-block results](#small-node-full-block-results)
  - [CFilter results](#small-node-cfilter-results)
- [Medium node results](#medium-node-results)
  - [Full-block results](#medium-node-full-block-results)
  - [CFilter results](#medium-node-cfilter-results)
- [Large node results](#large-node-results)
  - [Full-block results](#large-node-full-block-results)
  - [CFilter results](#large-node-cfilter-results)

## Benchmark Results

- `s/op` is the time in seconds for one startup to reach sync readiness.
- Allocated `MB/op` reports cumulative Go heap allocations during that
  startup in decimal megabytes (1 MB = 1,000,000 bytes).
- Each mode table includes the same legacy kvdb rescan baseline for
  its dataset.
- 🟢 is faster or smaller, 🔴 is slower or larger, and ⚪ 1.00 is equal.

### Small node results

The small node covers the coinbase-only control and all four hit rates.

#### Small node full-block results

##### Coinbase-only control

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 2.351 | ⚪ 1.00 | 110.06 | ⚪ 1.00 | 754,100 | ⚪ 1.00 |
| Maintained kvdb | 0.176 | 🟢 13.35 | 25.94 | 🟢 4.24 | 257,357 | 🟢 2.93 |
| PostgreSQL | 0.351 | 🟢 6.69 | 41.44 | 🟢 2.66 | 332,692 | 🟢 2.27 |
| SQLite | 0.061 | 🟢 38.58 | 22.39 | 🟢 4.92 | 198,177 | 🟢 3.81 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 48.498 | ⚪ 1.00 | 26,521.79 | ⚪ 1.00 | 252,830,845 | ⚪ 1.00 |
| Maintained kvdb | 38.899 | 🟢 1.25 | 22,333.26 | 🟢 1.19 | 140,143,014 | 🟢 1.80 |
| PostgreSQL | 41.025 | 🟢 1.18 | 21,847.55 | 🟢 1.21 | 136,291,330 | 🟢 1.86 |
| SQLite | 41.413 | 🟢 1.17 | 22,188.43 | 🟢 1.20 | 140,475,563 | 🟢 1.80 |

##### 0.1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 50.242 | ⚪ 1.00 | 26,558.24 | ⚪ 1.00 | 253,415,868 | ⚪ 1.00 |
| Maintained kvdb | 44.681 | 🟢 1.12 | 22,446.44 | 🟢 1.18 | 141,236,133 | 🟢 1.79 |
| PostgreSQL | 50.353 | 🔴 1.00 | 22,040.41 | 🟢 1.20 | 137,804,415 | 🟢 1.84 |
| SQLite | 48.605 | 🟢 1.03 | 22,543.45 | 🟢 1.18 | 143,996,013 | 🟢 1.76 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 50.716 | ⚪ 1.00 | 26,534.92 | ⚪ 1.00 | 252,972,642 | ⚪ 1.00 |
| Maintained kvdb | 47.332 | 🟢 1.07 | 22,534.31 | 🟢 1.18 | 141,570,628 | 🟢 1.79 |
| PostgreSQL | 46.901 | 🟢 1.08 | 21,935.12 | 🟢 1.21 | 136,745,202 | 🟢 1.85 |
| SQLite | 40.886 | 🟢 1.24 | 22,314.84 | 🟢 1.19 | 141,475,958 | 🟢 1.79 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 52.422 | ⚪ 1.00 | 26,538.69 | ⚪ 1.00 | 252,938,996 | ⚪ 1.00 |
| Maintained kvdb | 43.593 | 🟢 1.20 | 22,289.63 | 🟢 1.19 | 139,708,145 | 🟢 1.81 |
| PostgreSQL | 45.618 | 🟢 1.15 | 22,064.04 | 🟢 1.20 | 138,035,918 | 🟢 1.83 |
| SQLite | 43.133 | 🟢 1.22 | 22,240.62 | 🟢 1.19 | 140,964,354 | 🟢 1.79 |

#### Small node CFilter results

##### Coinbase-only control

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 2.351 | ⚪ 1.00 | 110.06 | ⚪ 1.00 | 754,100 | ⚪ 1.00 |
| Maintained kvdb | 0.177 | 🟢 13.32 | 25.92 | 🟢 4.25 | 275,757 | 🟢 2.73 |
| PostgreSQL | 0.326 | 🟢 7.20 | 39.06 | 🟢 2.82 | 366,218 | 🟢 2.06 |
| SQLite | 0.058 | 🟢 40.29 | 17.63 | 🟢 6.24 | 213,757 | 🟢 3.53 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 48.498 | ⚪ 1.00 | 26,521.79 | ⚪ 1.00 | 252,830,845 | ⚪ 1.00 |
| Maintained kvdb | 0.985 | 🟢 49.22 | 339.40 | 🟢 78.14 | 680,608 | 🟢 371.48 |
| PostgreSQL | 0.805 | 🟢 60.22 | 324.96 | 🟢 81.62 | 511,150 | 🟢 494.63 |
| SQLite | 0.563 | 🟢 86.16 | 312.12 | 🟢 84.97 | 443,138 | 🟢 570.55 |

##### 0.1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 50.242 | ⚪ 1.00 | 26,558.24 | ⚪ 1.00 | 253,415,868 | ⚪ 1.00 |
| Maintained kvdb | 0.948 | 🟢 53.02 | 407.55 | 🟢 65.17 | 1,470,803 | 🟢 172.30 |
| PostgreSQL | 1.297 | 🟢 38.74 | 398.20 | 🟢 66.70 | 1,084,187 | 🟢 233.74 |
| SQLite | 0.680 | 🟢 73.91 | 358.04 | 🟢 74.18 | 818,033 | 🟢 309.79 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 50.716 | ⚪ 1.00 | 26,534.92 | ⚪ 1.00 | 252,972,642 | ⚪ 1.00 |
| Maintained kvdb | 1.217 | 🟢 41.67 | 540.57 | 🟢 49.09 | 2,000,949 | 🟢 126.43 |
| PostgreSQL | 1.467 | 🟢 34.56 | 563.24 | 🟢 47.11 | 2,119,962 | 🟢 119.33 |
| SQLite | 1.198 | 🟢 42.35 | 555.33 | 🟢 47.78 | 2,211,674 | 🟢 114.38 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 52.422 | ⚪ 1.00 | 26,538.69 | ⚪ 1.00 | 252,938,996 | ⚪ 1.00 |
| Maintained kvdb | 7.967 | 🟢 6.58 | 2,747.64 | 🟢 9.66 | 16,165,904 | 🟢 15.65 |
| PostgreSQL | 5.669 | 🟢 9.25 | 2,523.09 | 🟢 10.52 | 14,296,394 | 🟢 17.69 |
| SQLite | 6.754 | 🟢 7.76 | 2,617.61 | 🟢 10.14 | 15,516,641 | 🟢 16.30 |

### Medium node results

The 10%-hit fixture schedules 2,040 modeled transactions. The wallet ends
with 1,010 UTXOs.

#### Medium node full-block results

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 54.098 | ⚪ 1.00 | 26,705.84 | ⚪ 1.00 | 254,873,576 | ⚪ 1.00 |
| Maintained kvdb | 40.895 | 🟢 1.32 | 22,833.81 | 🟢 1.17 | 144,923,654 | 🟢 1.76 |
| PostgreSQL | 47.074 | 🟢 1.15 | 22,560.31 | 🟢 1.18 | 141,148,176 | 🟢 1.81 |
| SQLite | 40.773 | 🟢 1.33 | 22,513.90 | 🟢 1.19 | 142,652,747 | 🟢 1.79 |

#### Medium node CFilter results

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 54.098 | ⚪ 1.00 | 26,705.84 | ⚪ 1.00 | 254,873,576 | ⚪ 1.00 |
| Maintained kvdb | 6.502 | 🟢 8.32 | 2,827.73 | 🟢 9.44 | 18,165,196 | 🟢 14.03 |
| PostgreSQL | 10.365 | 🟢 5.22 | 3,072.70 | 🟢 8.69 | 18,800,778 | 🟢 13.56 |
| SQLite | 7.996 | 🟢 6.77 | 2,685.94 | 🟢 9.94 | 16,275,194 | 🟢 15.66 |

### Large node results

The 10%-hit fixture schedules 20,400 modeled transactions. The wallet ends
with 10,100 UTXOs.

#### Large node full-block results

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 65.004 | ⚪ 1.00 | 32,044.97 | ⚪ 1.00 | 334,107,515 | ⚪ 1.00 |
| Maintained kvdb | 141.416 | 🔴 2.18 | 35,468.95 | 🔴 1.11 | 340,526,089 | 🔴 1.02 |
| PostgreSQL | 300.271 | 🔴 4.62 | 35,256.51 | 🔴 1.10 | 241,605,648 | 🟢 1.38 |
| SQLite | 386.608 | 🔴 5.95 | 24,896.77 | 🟢 1.29 | 160,129,258 | 🟢 2.09 |

#### Large node CFilter results

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 65.004 | ⚪ 1.00 | 32,044.97 | ⚪ 1.00 | 334,107,515 | ⚪ 1.00 |
| Maintained kvdb | 104.615 | 🔴 1.61 | 15,415.67 | 🟢 2.08 | 219,143,357 | 🟢 1.52 |
| PostgreSQL | 239.347 | 🔴 3.68 | 14,460.11 | 🟢 2.22 | 114,014,781 | 🟢 2.93 |
| SQLite | 352.519 | 🔴 5.42 | 4,947.28 | 🟢 6.48 | 38,617,229 | 🟢 8.65 |

## Notes

- Every run matched the target hash and the complete final outpoint and
  value census for its case. Startup timing excludes fixture restore and
  cleanup. Saved chain and wallet baselines passed the inventory check.
