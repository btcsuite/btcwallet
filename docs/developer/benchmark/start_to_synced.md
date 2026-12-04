# Startup to synced

Start a Wallet from saved metadata at height 104 and sync 1,000 blocks against
Bitcoin Core regtest. The hit rate is the share of those blocks that contain
wallet transactions. Each result is one unprofiled `1x` startup.

Measured source: `f867af4334942c0e40c2ff37747e8bbec2caee9d`.
[Startup datasets and run instructions](https://github.com/btcsuite/btcwallet/pull/1573).

## Summary

Each comparison uses **legacy kvdb rescan** as the baseline.

- **Coinbase-only control.** Both sync modes on all three maintained backends
  are 2.19–16.44× faster. SQLite full blocks are fastest at 0.117 seconds.
- **Small wallet.** Compact filters are 15.69–67.65× faster from 0%-hit
  through 1%-hit and 6.61–7.73× faster at 10%-hit. Full-block sync is
  1.10–1.49× slower across the four rates.
- **Medium wallet, 10%-hit.** Compact filters are 4.87–6.83× faster. Full-block
  sync is 1.36–1.46× slower.
- **Large wallet, 10%-hit.** Legacy rescan is fastest at 119 seconds. With
  compact filters, maintained kvdb is 2.08× slower, PostgreSQL is 3.73× slower,
  and SQLite is 5.18× slower. Full-block sync is 2.91–6.15× slower.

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
| Legacy kvdb rescan | 1.920 | ⚪ 1.00 | 109.86 | ⚪ 1.00 | 753,069 | ⚪ 1.00 |
| Maintained kvdb | 0.402 | 🟢 4.78 | 27.25 | 🟢 4.03 | 267,948 | 🟢 2.81 |
| PostgreSQL | 0.875 | 🟢 2.19 | 37.76 | 🟢 2.91 | 300,902 | 🟢 2.50 |
| SQLite | 0.117 | 🟢 16.44 | 22.41 | 🟢 4.90 | 203,499 | 🟢 3.70 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 91.571 | ⚪ 1.00 | 26,520.34 | ⚪ 1.00 | 252,839,217 | ⚪ 1.00 |
| Maintained kvdb | 127.570 | 🔴 1.39 | 22,704.88 | 🟢 1.17 | 143,177,338 | 🟢 1.77 |
| PostgreSQL | 136.448 | 🔴 1.49 | 22,225.03 | 🟢 1.19 | 139,519,354 | 🟢 1.81 |
| SQLite | 122.865 | 🔴 1.34 | 22,380.45 | 🟢 1.18 | 142,433,654 | 🟢 1.78 |

##### 0.1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 87.144 | ⚪ 1.00 | 26,553.87 | ⚪ 1.00 | 253,418,149 | ⚪ 1.00 |
| Maintained kvdb | 112.298 | 🔴 1.29 | 22,809.03 | 🟢 1.16 | 144,197,023 | 🟢 1.76 |
| PostgreSQL | 102.961 | 🔴 1.18 | 22,238.47 | 🟢 1.19 | 139,538,459 | 🟢 1.82 |
| SQLite | 96.006 | 🔴 1.10 | 22,611.07 | 🟢 1.17 | 144,663,526 | 🟢 1.75 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 87.645 | ⚪ 1.00 | 26,526.82 | ⚪ 1.00 | 252,950,515 | ⚪ 1.00 |
| Maintained kvdb | 104.382 | 🔴 1.19 | 22,535.25 | 🟢 1.18 | 141,535,410 | 🟢 1.79 |
| PostgreSQL | 116.889 | 🔴 1.33 | 22,191.07 | 🟢 1.20 | 138,982,149 | 🟢 1.82 |
| SQLite | 110.265 | 🔴 1.26 | 22,495.86 | 🟢 1.18 | 143,323,421 | 🟢 1.76 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 83.931 | ⚪ 1.00 | 26,532.36 | ⚪ 1.00 | 252,924,386 | ⚪ 1.00 |
| Maintained kvdb | 108.116 | 🔴 1.29 | 22,966.83 | 🟢 1.16 | 145,249,807 | 🟢 1.74 |
| PostgreSQL | 111.857 | 🔴 1.33 | 22,218.14 | 🟢 1.19 | 139,391,614 | 🟢 1.81 |
| SQLite | 104.537 | 🔴 1.25 | 22,692.88 | 🟢 1.17 | 145,524,074 | 🟢 1.74 |

#### Small node CFilter results

##### Coinbase-only control

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 1.920 | ⚪ 1.00 | 109.86 | ⚪ 1.00 | 753,069 | ⚪ 1.00 |
| Maintained kvdb | 0.373 | 🟢 5.15 | 27.61 | 🟢 3.98 | 289,471 | 🟢 2.60 |
| PostgreSQL | 0.711 | 🟢 2.70 | 35.32 | 🟢 3.11 | 334,196 | 🟢 2.25 |
| SQLite | 0.127 | 🟢 15.10 | 19.04 | 🟢 5.77 | 229,033 | 🟢 3.29 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 91.571 | ⚪ 1.00 | 26,520.34 | ⚪ 1.00 | 252,839,217 | ⚪ 1.00 |
| Maintained kvdb | 1.581 | 🟢 57.92 | 327.32 | 🟢 81.02 | 581,585 | 🟢 434.74 |
| PostgreSQL | 2.007 | 🟢 45.63 | 324.78 | 🟢 81.66 | 509,749 | 🟢 496.01 |
| SQLite | 2.522 | 🟢 36.31 | 321.57 | 🟢 82.47 | 546,399 | 🟢 462.74 |

##### 0.1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 87.144 | ⚪ 1.00 | 26,553.87 | ⚪ 1.00 | 253,418,149 | ⚪ 1.00 |
| Maintained kvdb | 1.412 | 🟢 61.72 | 391.27 | 🟢 67.87 | 1,313,857 | 🟢 192.88 |
| PostgreSQL | 1.990 | 🟢 43.78 | 389.35 | 🟢 68.20 | 1,007,961 | 🟢 251.42 |
| SQLite | 1.288 | 🟢 67.65 | 355.09 | 🟢 74.78 | 830,063 | 🟢 305.30 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 87.645 | ⚪ 1.00 | 26,526.82 | ⚪ 1.00 | 252,950,515 | ⚪ 1.00 |
| Maintained kvdb | 2.630 | 🟢 33.33 | 558.56 | 🟢 47.49 | 2,029,455 | 🟢 124.64 |
| PostgreSQL | 5.586 | 🟢 15.69 | 563.83 | 🟢 47.05 | 2,000,096 | 🟢 126.47 |
| SQLite | 3.010 | 🟢 29.12 | 538.69 | 🟢 49.24 | 2,053,158 | 🟢 123.20 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 83.931 | ⚪ 1.00 | 26,532.36 | ⚪ 1.00 | 252,924,386 | ⚪ 1.00 |
| Maintained kvdb | 11.034 | 🟢 7.61 | 2,583.29 | 🟢 10.27 | 14,819,972 | 🟢 17.07 |
| PostgreSQL | 12.691 | 🟢 6.61 | 2,549.63 | 🟢 10.41 | 14,525,857 | 🟢 17.41 |
| SQLite | 10.859 | 🟢 7.73 | 2,544.28 | 🟢 10.43 | 14,743,094 | 🟢 17.16 |

### Medium node results

The 10%-hit fixture schedules 2,040 modeled transactions. The wallet ends
with 1,010 UTXOs.

#### Medium node full-block results

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 96.759 | ⚪ 1.00 | 26,685.31 | ⚪ 1.00 | 254,762,980 | ⚪ 1.00 |
| Maintained kvdb | 131.553 | 🔴 1.36 | 23,294.54 | 🟢 1.15 | 148,990,131 | 🟢 1.71 |
| PostgreSQL | 141.688 | 🔴 1.46 | 22,828.79 | 🟢 1.17 | 143,441,429 | 🟢 1.78 |
| SQLite | 131.598 | 🔴 1.36 | 22,877.68 | 🟢 1.17 | 146,385,233 | 🟢 1.74 |

#### Medium node CFilter results

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 96.759 | ⚪ 1.00 | 26,685.31 | ⚪ 1.00 | 254,762,980 | ⚪ 1.00 |
| Maintained kvdb | 14.168 | 🟢 6.83 | 2,862.07 | 🟢 9.32 | 18,393,891 | 🟢 13.85 |
| PostgreSQL | 19.844 | 🟢 4.88 | 2,989.60 | 🟢 8.93 | 18,120,422 | 🟢 14.06 |
| SQLite | 19.865 | 🟢 4.87 | 2,713.24 | 🟢 9.84 | 16,592,449 | 🟢 15.35 |

### Large node results

The 10%-hit fixture schedules 20,400 modeled transactions. The wallet ends
with 10,100 UTXOs.

#### Large node full-block results

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 118.969 | ⚪ 1.00 | 32,044.35 | ⚪ 1.00 | 334,165,384 | ⚪ 1.00 |
| Maintained kvdb | 345.840 | 🔴 2.91 | 35,772.27 | 🔴 1.12 | 343,225,413 | 🔴 1.03 |
| PostgreSQL | 578.127 | 🔴 4.86 | 40,911.68 | 🔴 1.28 | 290,527,827 | 🟢 1.15 |
| SQLite | 731.377 | 🔴 6.15 | 25,314.51 | 🟢 1.27 | 164,484,293 | 🟢 2.03 |

#### Large node CFilter results

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 118.969 | ⚪ 1.00 | 32,044.35 | ⚪ 1.00 | 334,165,384 | ⚪ 1.00 |
| Maintained kvdb | 247.868 | 🔴 2.08 | 15,477.10 | 🟢 2.07 | 219,692,136 | 🟢 1.52 |
| PostgreSQL | 443.488 | 🔴 3.73 | 19,451.22 | 🟢 1.65 | 157,086,285 | 🟢 2.13 |
| SQLite | 615.955 | 🔴 5.18 | 5,042.36 | 🟢 6.36 | 39,623,369 | 🟢 8.43 |

## Notes

- Every run matched the target hash and the complete final outpoint and
  value census for its case. Startup timing excludes fixture restore and
  cleanup. Saved chain and wallet baselines passed the inventory check.
