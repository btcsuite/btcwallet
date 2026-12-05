# Startup to synced

Start a Wallet from saved metadata at height 104 and sync 1,000 blocks against
Bitcoin Core regtest. The hit rate is the share of those blocks that contain
wallet transactions. Each result is one unprofiled `1x` startup.

Collected on an Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`)
with the pinned startup resources. Measured sources:

- `14f7e3a785d401966d180d8c99d83076118bd561`: the small node, and medium and
  large 10%-hit.
- `b73f6d2ef6420fec1fc73943204a478717d899c6`, which only adds case
  definitions: medium and large coinbase-only and 0%-hit, and medium 1%-hit.
- `2dfea5470419ce729ef9f2a1919b4002ce574e11`, which only adds trimmed
  background to fixture mining: large 1%-hit.
- `b13f6cd824d3870ec392bbe2baeddb8c64f5d1bd`, which only adds a
  case definition: medium 0.1%-hit.

[Startup datasets and run instructions](https://github.com/btcsuite/btcwallet/pull/1573).

## Summary

Each comparison uses **legacy kvdb rescan** as the baseline.

- **Coinbase-only control.** Every maintained backend is faster for the small
  and medium wallets (1.79–40.29×). For the large wallet, PostgreSQL and
  SQLite are 5.74–15.63× faster, and maintained kvdb is about 10.6× slower
  (87 seconds against 8.2).
- **Small wallet.** Compact filters are 34.56–86.16× faster from 0%-hit
  through 1%-hit and 6.58–9.25× faster at 10%-hit. Full-block sync is up to
  1.25× faster across the four rates; PostgreSQL at 0.1%-hit is level with
  legacy (0.2% slower).
- **Medium wallet.** Compact filters are 5.22–55.92× faster across the
  populated rates. Full-block sync ranges from 1.09× slower to 1.33× faster.
- **Large wallet.** At 0%-hit, PostgreSQL and SQLite compact filters are
  16.91–18.82× faster and full-block sync is 1.26–1.28× faster, while
  maintained kvdb is 1.64–2.36× slower. Legacy rescan is fastest once wallet
  history appears: at 1%-hit (trimmed background, 105 seconds) compact
  filters are 1.35–3.34× slower and full-block sync 1.74–3.72× slower, and at
  10%-hit (65 seconds) compact filters are 1.61–5.42× slower and full-block
  sync 2.18–5.95× slower.
- **Large-wallet cost.** The SQL backends are slower than legacy on the two
  large datasets with wallet history. SQL sync times are similar at 1%-hit
  and 10%-hit. Both schedule 20,400 modeled transactions, of which 20,200
  are relevant to the wallet. Maintained kvdb takes about 87 seconds on the
  large coinbase-only control.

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
- [Block-weight limits](#block-weight-limits)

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

The 0.1%-hit, 1%-hit and 10%-hit datasets schedule 2,040 modeled
transactions and end with 1,010 spendable UTXOs. The coinbase-only and 0%-hit
controls schedule zero wallet transactions and end with zero spendable UTXOs.
For the trimmed 0.1%-hit background, see
[Block-weight limits](#block-weight-limits).

#### Medium node full-block results

##### Coinbase-only control

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 2.542 | ⚪ 1.00 | 143.26 | ⚪ 1.00 | 1,204,176 | ⚪ 1.00 |
| Maintained kvdb | 1.387 | 🟢 1.83 | 129.79 | 🟢 1.10 | 2,208,418 | 🔴 1.83 |
| PostgreSQL | 0.334 | 🟢 7.60 | 55.10 | 🟢 2.60 | 444,197 | 🟢 2.71 |
| SQLite | 0.086 | 🟢 29.45 | 31.00 | 🟢 4.62 | 287,997 | 🟢 4.18 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 47.403 | ⚪ 1.00 | 26,553.00 | ⚪ 1.00 | 253,270,731 | ⚪ 1.00 |
| Maintained kvdb | 44.279 | 🟢 1.07 | 22,684.81 | 🟢 1.17 | 144,596,095 | 🟢 1.75 |
| PostgreSQL | 49.329 | 🔴 1.04 | 22,105.11 | 🟢 1.20 | 138,475,369 | 🟢 1.83 |
| SQLite | 41.582 | 🟢 1.14 | 22,588.44 | 🟢 1.18 | 144,522,809 | 🟢 1.75 |

##### 0.1%-hit (trimmed background)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 53.378 | ⚪ 1.00 | 29,827.31 | ⚪ 1.00 | 308,128,745 | ⚪ 1.00 |
| Maintained kvdb | 56.355 | 🔴 1.06 | 26,001.16 | 🟢 1.15 | 198,408,865 | 🟢 1.55 |
| PostgreSQL | 57.949 | 🔴 1.09 | 22,834.05 | 🟢 1.31 | 143,598,664 | 🟢 2.15 |
| SQLite | 52.360 | 🟢 1.02 | 23,228.30 | 🟢 1.28 | 150,045,503 | 🟢 2.05 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 48.694 | ⚪ 1.00 | 26,971.83 | ⚪ 1.00 | 260,186,085 | ⚪ 1.00 |
| Maintained kvdb | 43.528 | 🟢 1.12 | 23,088.76 | 🟢 1.17 | 149,674,331 | 🟢 1.74 |
| PostgreSQL | 52.250 | 🔴 1.07 | 22,547.76 | 🟢 1.20 | 141,228,636 | 🟢 1.84 |
| SQLite | 50.485 | 🔴 1.04 | 22,735.10 | 🟢 1.19 | 145,286,291 | 🟢 1.79 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 54.098 | ⚪ 1.00 | 26,705.84 | ⚪ 1.00 | 254,873,576 | ⚪ 1.00 |
| Maintained kvdb | 40.895 | 🟢 1.32 | 22,833.81 | 🟢 1.17 | 144,923,654 | 🟢 1.76 |
| PostgreSQL | 47.074 | 🟢 1.15 | 22,560.31 | 🟢 1.18 | 141,148,176 | 🟢 1.81 |
| SQLite | 40.773 | 🟢 1.33 | 22,513.90 | 🟢 1.19 | 142,652,747 | 🟢 1.79 |

#### Medium node CFilter results

##### Coinbase-only control

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 2.542 | ⚪ 1.00 | 143.26 | ⚪ 1.00 | 1,204,176 | ⚪ 1.00 |
| Maintained kvdb | 1.418 | 🟢 1.79 | 132.07 | 🟢 1.08 | 2,242,327 | 🔴 1.86 |
| PostgreSQL | 0.353 | 🟢 7.20 | 56.04 | 🟢 2.56 | 466,636 | 🟢 2.58 |
| SQLite | 0.122 | 🟢 20.83 | 33.63 | 🟢 4.26 | 328,150 | 🟢 3.67 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 47.403 | ⚪ 1.00 | 26,553.00 | ⚪ 1.00 | 253,270,731 | ⚪ 1.00 |
| Maintained kvdb | 2.332 | 🟢 20.33 | 571.76 | 🟢 46.44 | 3,290,250 | 🟢 76.98 |
| PostgreSQL | 1.122 | 🟢 42.24 | 465.47 | 🟢 57.05 | 1,336,510 | 🟢 189.50 |
| SQLite | 0.848 | 🟢 55.92 | 457.19 | 🟢 58.08 | 1,351,531 | 🟢 187.40 |

##### 0.1%-hit (trimmed background)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 53.378 | ⚪ 1.00 | 29,827.31 | ⚪ 1.00 | 308,128,745 | ⚪ 1.00 |
| Maintained kvdb | 6.092 | 🟢 8.76 | 3,933.49 | 🟢 7.58 | 58,735,770 | 🟢 5.25 |
| PostgreSQL | 6.473 | 🟢 8.25 | 939.43 | 🟢 31.75 | 5,445,502 | 🟢 56.58 |
| SQLite | 4.521 | 🟢 11.81 | 603.80 | 🟢 49.40 | 3,232,367 | 🟢 95.33 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 48.694 | ⚪ 1.00 | 26,971.83 | ⚪ 1.00 | 260,186,085 | ⚪ 1.00 |
| Maintained kvdb | 3.669 | 🟢 13.27 | 1,230.24 | 🟢 21.92 | 11,103,397 | 🟢 23.43 |
| PostgreSQL | 6.577 | 🟢 7.40 | 1,210.49 | 🟢 22.28 | 7,212,255 | 🟢 36.08 |
| SQLite | 4.836 | 🟢 10.07 | 829.12 | 🟢 32.53 | 4,578,093 | 🟢 56.83 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 54.098 | ⚪ 1.00 | 26,705.84 | ⚪ 1.00 | 254,873,576 | ⚪ 1.00 |
| Maintained kvdb | 6.502 | 🟢 8.32 | 2,827.73 | 🟢 9.44 | 18,165,196 | 🟢 14.03 |
| PostgreSQL | 10.365 | 🟢 5.22 | 3,072.70 | 🟢 8.69 | 18,800,778 | 🟢 13.56 |
| SQLite | 7.996 | 🟢 6.77 | 2,685.94 | 🟢 9.94 | 16,275,194 | 🟢 15.66 |

### Large node results

The 1%-hit and 10%-hit datasets schedule 20,400 modeled transactions and end
with 10,100 spendable UTXOs. The coinbase-only and 0%-hit controls schedule
zero wallet transactions and end with zero spendable UTXOs. For the
0.1%-hit exclusion and the trimmed 1%-hit background, see
[Block-weight limits](#block-weight-limits).

#### Large node full-block results

##### Coinbase-only control

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 8.195 | ⚪ 1.00 | 491.79 | ⚪ 1.00 | 5,384,215 | ⚪ 1.00 |
| Maintained kvdb | 86.697 | 🔴 10.58 | 7,666.55 | 🔴 15.59 | 135,995,708 | 🔴 25.26 |
| PostgreSQL | 0.524 | 🟢 15.63 | 150.14 | 🟢 3.28 | 1,196,036 | 🟢 4.50 |
| SQLite | 1.050 | 🟢 7.80 | 112.25 | 🟢 4.38 | 1,147,771 | 🟢 4.69 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 54.896 | ⚪ 1.00 | 26,875.90 | ⚪ 1.00 | 257,448,208 | ⚪ 1.00 |
| Maintained kvdb | 129.704 | 🔴 2.36 | 30,044.61 | 🔴 1.12 | 276,905,955 | 🔴 1.08 |
| PostgreSQL | 43.408 | 🟢 1.26 | 22,030.05 | 🟢 1.22 | 137,740,958 | 🟢 1.87 |
| SQLite | 42.776 | 🟢 1.28 | 22,545.43 | 🟢 1.19 | 144,128,660 | 🟢 1.79 |

##### 1%-hit (trimmed background)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 104.893 | ⚪ 1.00 | 68,341.31 | ⚪ 1.00 | 932,036,505 | ⚪ 1.00 |
| Maintained kvdb | 182.587 | 🔴 1.74 | 64,567.79 | 🟢 1.06 | 829,836,582 | 🟢 1.12 |
| PostgreSQL | 298.359 | 🔴 2.84 | 34,139.93 | 🟢 2.00 | 233,313,848 | 🟢 3.99 |
| SQLite | 390.516 | 🔴 3.72 | 25,023.29 | 🟢 2.73 | 162,999,534 | 🟢 5.72 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 65.004 | ⚪ 1.00 | 32,044.97 | ⚪ 1.00 | 334,107,515 | ⚪ 1.00 |
| Maintained kvdb | 141.416 | 🔴 2.18 | 35,468.95 | 🔴 1.11 | 340,526,089 | 🔴 1.02 |
| PostgreSQL | 300.271 | 🔴 4.62 | 35,256.51 | 🔴 1.10 | 241,605,648 | 🟢 1.38 |
| SQLite | 386.608 | 🔴 5.95 | 24,896.77 | 🟢 1.29 | 160,129,258 | 🟢 2.09 |

#### Large node CFilter results

##### Coinbase-only control

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 8.195 | ⚪ 1.00 | 491.79 | ⚪ 1.00 | 5,384,215 | ⚪ 1.00 |
| Maintained kvdb | 87.461 | 🔴 10.67 | 7,679.99 | 🔴 15.62 | 136,087,271 | 🔴 25.28 |
| PostgreSQL | 0.929 | 🟢 8.82 | 162.19 | 🟢 3.03 | 1,275,976 | 🟢 4.22 |
| SQLite | 1.429 | 🟢 5.74 | 125.99 | 🟢 3.90 | 1,240,386 | 🟢 4.34 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 54.896 | ⚪ 1.00 | 26,875.90 | ⚪ 1.00 | 257,448,208 | ⚪ 1.00 |
| Maintained kvdb | 90.013 | 🔴 1.64 | 8,805.44 | 🟢 3.05 | 141,322,285 | 🟢 1.82 |
| PostgreSQL | 2.917 | 🟢 18.82 | 1,210.64 | 🟢 22.20 | 5,825,261 | 🟢 44.20 |
| SQLite | 3.247 | 🟢 16.91 | 1,206.68 | 🟢 22.27 | 6,180,724 | 🟢 41.65 |

##### 1%-hit (trimmed background)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 104.893 | ⚪ 1.00 | 68,341.31 | ⚪ 1.00 | 932,036,505 | ⚪ 1.00 |
| Maintained kvdb | 141.134 | 🔴 1.35 | 42,399.40 | 🟢 1.61 | 695,242,953 | 🟢 1.34 |
| PostgreSQL | 224.280 | 🔴 2.14 | 11,826.18 | 🟢 5.78 | 97,530,141 | 🟢 9.56 |
| SQLite | 350.044 | 🔴 3.34 | 2,614.59 | 🟢 26.14 | 24,565,033 | 🟢 37.94 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 65.004 | ⚪ 1.00 | 32,044.97 | ⚪ 1.00 | 334,107,515 | ⚪ 1.00 |
| Maintained kvdb | 104.615 | 🔴 1.61 | 15,415.67 | 🟢 2.08 | 219,143,357 | 🟢 1.52 |
| PostgreSQL | 239.347 | 🔴 3.68 | 14,460.11 | 🟢 2.22 | 114,014,781 | 🟢 2.93 |
| SQLite | 352.519 | 🔴 5.42 | 4,947.28 | 🟢 6.48 | 38,617,229 | 🟢 8.65 |

## Block-weight limits

Each populated block carries 6,000 background payments, measured at
3,657,016 WU on the large-node chain. A block that also carries one
204-transaction lnd unit measures 3,794,755 WU, so each unit adds about
138,000 WU and a populated block has room for only about two units under the
4,000,000 WU consensus limit.

Large 0.1%-hit would place all 20,400 wallet transactions in one block,
about 17.4M WU with the background. The wallet transactions alone are about
13.8M WU, so it cannot be mined at any background load.

Medium 0.1%-hit and large 1%-hit place 2,040 wallet transactions, about
1.38M WU, in each hit block, about 5.0M WU with the full background. Their
hit blocks carry 4,000 background payments instead of 6,000. The 2,000 held
payments are mined in the next block in place of their lanes' next payments,
so every lane continues and every other block keeps its full load. Each hit
block holds 6,041 transactions and weighs at most 3,816,000 WU. Medium
0.1%-hit mines 5,998,000 and large 1%-hit 5,980,000 of 6,000,000 background
payments.

## Notes

- Every run matched the target hash and the complete final outpoint and
  value census for its case. Startup timing excludes fixture restore and
  cleanup. Saved chain and wallet baselines passed the inventory check.
- For each control (coinbase-only or populated 0%-hit), all three wallet
  sizes mine identical blocks and reach the same target hash. The runner
  prepares and restores each case's target in a separate directory keyed
  by case ID.
