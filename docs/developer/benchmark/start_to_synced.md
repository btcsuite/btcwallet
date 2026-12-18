# Startup to synced

Start a Wallet from saved metadata at height 104 and sync 1,000 blocks against
Bitcoin Core regtest. The hit rate is the share of those blocks that contain
wallet transactions. Each result is one unprofiled `1x` startup.

Collected on an Apple M4 Pro host (OrbStack, Docker 29.8.2, `linux/arm64`)
with the pinned startup resources. All 98 configurations measure source
`7f0bcd538958d84d1834aafd30d4bff022cb8f1a`.

[Startup datasets and run instructions](https://github.com/btcsuite/btcwallet/pull/1573).

## Summary

Each comparison uses **legacy kvdb rescan** as the baseline. Every maintained
configuration reaches sync readiness faster than legacy on all 14 datasets.

- **Empty blocks.** These 1,000 blocks hold only their coinbase, an
  extreme case that shows the per-block cost when there is nothing to
  scan; real chains rarely look like this. For the small and medium
  wallets, maintained kvdb is 3.63–12.06× faster and PostgreSQL and SQLite
  are 20.30–41.65× faster. For the large wallet, PostgreSQL and SQLite are
  12.93–40.11× faster and maintained kvdb is 1.63–1.76× faster (4.4–4.7
  seconds against 7.7), with about 1.5× more allocations than legacy.
- **Small wallet.** Cfilter mode sync is 45.74–114.35× faster from 0%-hit
  through 1%-hit and 15.12–18.36× faster at 10%-hit. Full-block mode sync
  is 2.52–3.25× faster across the four rates.
- **Medium wallet.** Cfilter mode sync is 11.06–68.89× faster across the
  populated rates. Full-block mode sync is 2.62–3.36× faster.
- **Large wallet.** At 0%-hit, cfilter mode sync is 8.82–28.30× faster and
  full-block mode sync 2.85–3.24× faster. At 1%-hit (trimmed background,
  103 seconds for legacy) cfilter mode sync is 2.11–21.35× faster and
  full-block mode sync 1.57–5.32× faster. At 10%-hit (62 seconds for
  legacy) cfilter mode sync is 3.93–9.09× faster and full-block mode sync
  2.15–3.37× faster.
- **Large-wallet cost.** Maintained kvdb is the slowest maintained backend
  at large 1%-hit: 65.5 seconds in full-block mode and 48.8 in cfilter
  mode, against 19.4–28.2 and 4.8–13.1 for the SQL backends. At large
  10%-hit it is within 10% of PostgreSQL in both modes, while SQLite is
  fastest. Both datasets schedule 20,400 modeled transactions, of which
  20,200 are relevant to the wallet.

## Contents

- [Small node results](#small-node-results)
  - [Full-block mode results](#small-node-full-block-mode-results)
  - [Cfilter mode results](#small-node-cfilter-mode-results)
- [Medium node results](#medium-node-results)
  - [Full-block mode results](#medium-node-full-block-mode-results)
  - [Cfilter mode results](#medium-node-cfilter-mode-results)
- [Large node results](#large-node-results)
  - [Full-block mode results](#large-node-full-block-mode-results)
  - [Cfilter mode results](#large-node-cfilter-mode-results)
- [Block-weight limits](#block-weight-limits)

## Benchmark Results

- Every configuration syncs all 1,000 blocks. Full-block mode
  (`SyncMethodFullBlocks`) fetches and scans every block. Cfilter mode
  (`SyncMethodCFilters`) checks each block's compact filter and fetches
  only the blocks that match. Legacy kvdb rescan scans every block.
- `s/op` is the time in seconds for one startup to reach sync readiness.
- Allocated `MB/op` reports cumulative Go heap allocations during that
  startup in decimal megabytes (1 MB = 1,000,000 bytes).
- Each mode table includes the same legacy kvdb rescan baseline for
  its dataset.
- 🟢 is faster or smaller, 🔴 is slower or larger, and ⚪ 1.00 is equal.

### Small node results

The small node covers empty blocks and all four hit rates.

#### Small node full-block mode results

##### Empty blocks

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 1.497 | ⚪ 1.00 | 71.19 | ⚪ 1.00 | 479,055 | ⚪ 1.00 |
| Maintained kvdb | 0.131 | 🟢 11.43 | 19.58 | 🟢 3.64 | 185,451 | 🟢 2.58 |
| PostgreSQL | 0.050 | 🟢 30.02 | 15.78 | 🟢 4.51 | 89,436 | 🟢 5.36 |
| SQLite | 0.036 | 🟢 41.65 | 16.70 | 🟢 4.26 | 110,826 | 🟢 4.32 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 47.032 | ⚪ 1.00 | 26,593.38 | ⚪ 1.00 | 253,756,231 | ⚪ 1.00 |
| Maintained kvdb | 18.686 | 🟢 2.52 | 18,637.08 | 🟢 1.43 | 48,401,561 | 🟢 5.24 |
| PostgreSQL | 17.820 | 🟢 2.64 | 18,349.08 | 🟢 1.45 | 48,305,570 | 🟢 5.25 |
| SQLite | 14.462 | 🟢 3.25 | 18,490.34 | 🟢 1.44 | 48,326,943 | 🟢 5.25 |

##### 0.1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 45.417 | ⚪ 1.00 | 26,626.61 | ⚪ 1.00 | 254,330,577 | ⚪ 1.00 |
| Maintained kvdb | 14.720 | 🟢 3.09 | 18,678.10 | 🟢 1.43 | 49,001,495 | 🟢 5.19 |
| PostgreSQL | 17.447 | 🟢 2.60 | 18,634.21 | 🟢 1.43 | 48,347,617 | 🟢 5.26 |
| SQLite | 15.016 | 🟢 3.02 | 18,576.45 | 🟢 1.43 | 48,398,790 | 🟢 5.25 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 44.929 | ⚪ 1.00 | 26,598.42 | ⚪ 1.00 | 253,861,486 | ⚪ 1.00 |
| Maintained kvdb | 15.718 | 🟢 2.86 | 18,649.14 | 🟢 1.43 | 48,520,245 | 🟢 5.23 |
| PostgreSQL | 16.962 | 🟢 2.65 | 18,644.56 | 🟢 1.43 | 48,347,636 | 🟢 5.25 |
| SQLite | 14.828 | 🟢 3.03 | 18,643.60 | 🟢 1.43 | 48,399,482 | 🟢 5.25 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 45.360 | ⚪ 1.00 | 26,605.47 | ⚪ 1.00 | 253,838,344 | ⚪ 1.00 |
| Maintained kvdb | 14.253 | 🟢 3.18 | 18,653.09 | 🟢 1.43 | 48,471,543 | 🟢 5.24 |
| PostgreSQL | 17.016 | 🟢 2.67 | 18,634.27 | 🟢 1.43 | 48,347,742 | 🟢 5.25 |
| SQLite | 15.548 | 🟢 2.92 | 18,647.18 | 🟢 1.43 | 48,400,205 | 🟢 5.24 |

#### Small node cfilter mode results

##### Empty blocks

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 1.497 | ⚪ 1.00 | 71.19 | ⚪ 1.00 | 479,055 | ⚪ 1.00 |
| Maintained kvdb | 0.124 | 🟢 12.06 | 20.77 | 🟢 3.43 | 216,108 | 🟢 2.22 |
| PostgreSQL | 0.049 | 🟢 30.35 | 12.79 | 🟢 5.57 | 120,097 | 🟢 3.99 |
| SQLite | 0.040 | 🟢 37.54 | 13.69 | 🟢 5.20 | 141,488 | 🟢 3.39 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 47.032 | ⚪ 1.00 | 26,593.38 | ⚪ 1.00 | 253,756,231 | ⚪ 1.00 |
| Maintained kvdb | 0.625 | 🟢 75.28 | 281.86 | 🟢 94.35 | 220,173 | 🟢 1152.53 |
| PostgreSQL | 0.524 | 🟢 89.77 | 273.78 | 🟢 97.14 | 123,885 | 🟢 2048.32 |
| SQLite | 0.411 | 🟢 114.35 | 274.52 | 🟢 96.87 | 145,043 | 🟢 1749.52 |

##### 0.1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 45.417 | ⚪ 1.00 | 26,626.61 | ⚪ 1.00 | 254,330,577 | ⚪ 1.00 |
| Maintained kvdb | 0.600 | 🟢 75.72 | 340.85 | 🟢 78.12 | 869,926 | 🟢 292.36 |
| PostgreSQL | 0.816 | 🟢 55.67 | 303.99 | 🟢 87.59 | 216,098 | 🟢 1176.92 |
| SQLite | 0.467 | 🟢 97.33 | 305.92 | 🟢 87.04 | 267,195 | 🟢 951.85 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 44.929 | ⚪ 1.00 | 26,598.42 | ⚪ 1.00 | 253,861,486 | ⚪ 1.00 |
| Maintained kvdb | 0.962 | 🟢 46.70 | 496.24 | 🟢 53.60 | 869,087 | 🟢 292.10 |
| PostgreSQL | 0.982 | 🟢 45.74 | 488.24 | 🟢 54.48 | 696,578 | 🟢 364.44 |
| SQLite | 0.679 | 🟢 66.16 | 490.13 | 🟢 54.27 | 747,521 | 🟢 339.60 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 45.360 | ⚪ 1.00 | 26,605.47 | ⚪ 1.00 | 253,838,344 | ⚪ 1.00 |
| Maintained kvdb | 2.470 | 🟢 18.36 | 2,054.48 | 🟢 12.95 | 5,144,452 | 🟢 49.34 |
| PostgreSQL | 2.553 | 🟢 17.77 | 2,049.38 | 🟢 12.98 | 5,020,456 | 🟢 50.56 |
| SQLite | 3.000 | 🟢 15.12 | 2,051.55 | 🟢 12.97 | 5,071,836 | 🟢 50.05 |

### Medium node results

For the trimmed 0.1%-hit background, see
[Block-weight limits](#block-weight-limits).

#### Medium node full-block mode results

##### Empty blocks

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 2.024 | ⚪ 1.00 | 104.25 | ⚪ 1.00 | 922,465 | ⚪ 1.00 |
| Maintained kvdb | 0.508 | 🟢 3.99 | 48.98 | 🟢 2.13 | 854,267 | 🟢 1.08 |
| PostgreSQL | 0.064 | 🟢 31.72 | 24.59 | 🟢 4.24 | 175,186 | 🟢 5.27 |
| SQLite | 0.051 | 🟢 40.04 | 25.04 | 🟢 4.16 | 191,101 | 🟢 4.83 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 45.249 | ⚪ 1.00 | 26,613.12 | ⚪ 1.00 | 254,195,329 | ⚪ 1.00 |
| Maintained kvdb | 14.743 | 🟢 3.07 | 18,382.28 | 🟢 1.45 | 49,069,956 | 🟢 5.18 |
| PostgreSQL | 16.286 | 🟢 2.78 | 18,649.00 | 🟢 1.43 | 48,391,312 | 🟢 5.25 |
| SQLite | 13.728 | 🟢 3.30 | 18,565.42 | 🟢 1.43 | 48,407,214 | 🟢 5.25 |

##### 0.1%-hit (trimmed background)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 48.891 | ⚪ 1.00 | 29,891.66 | ⚪ 1.00 | 309,032,452 | ⚪ 1.00 |
| Maintained kvdb | 18.663 | 🟢 2.62 | 21,834.79 | 🟢 1.37 | 104,101,244 | 🟢 2.97 |
| PostgreSQL | 18.205 | 🟢 2.69 | 18,617.20 | 🟢 1.61 | 48,818,807 | 🟢 6.33 |
| SQLite | 14.539 | 🟢 3.36 | 18,477.55 | 🟢 1.62 | 49,130,745 | 🟢 6.29 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 46.460 | ⚪ 1.00 | 27,029.81 | ⚪ 1.00 | 261,037,001 | ⚪ 1.00 |
| Maintained kvdb | 15.142 | 🟢 3.07 | 18,976.24 | 🟢 1.42 | 55,073,278 | 🟢 4.74 |
| PostgreSQL | 17.058 | 🟢 2.72 | 18,609.57 | 🟢 1.45 | 48,818,411 | 🟢 5.35 |
| SQLite | 14.447 | 🟢 3.22 | 18,701.02 | 🟢 1.45 | 49,130,178 | 🟢 5.31 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 48.409 | ⚪ 1.00 | 26,750.03 | ⚪ 1.00 | 255,594,299 | ⚪ 1.00 |
| Maintained kvdb | 15.250 | 🟢 3.17 | 18,530.56 | 🟢 1.44 | 50,269,529 | 🟢 5.08 |
| PostgreSQL | 17.732 | 🟢 2.73 | 18,690.19 | 🟢 1.43 | 48,818,872 | 🟢 5.24 |
| SQLite | 15.665 | 🟢 3.09 | 18,550.71 | 🟢 1.44 | 49,131,677 | 🟢 5.20 |

#### Medium node cfilter mode results

##### Empty blocks

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 2.024 | ⚪ 1.00 | 104.25 | ⚪ 1.00 | 922,465 | ⚪ 1.00 |
| Maintained kvdb | 0.558 | 🟢 3.63 | 51.30 | 🟢 2.03 | 890,774 | 🟢 1.04 |
| PostgreSQL | 0.100 | 🟢 20.30 | 26.92 | 🟢 3.87 | 211,693 | 🟢 4.36 |
| SQLite | 0.086 | 🟢 23.51 | 27.37 | 🟢 3.81 | 227,602 | 🟢 4.05 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 45.249 | ⚪ 1.00 | 26,613.12 | ⚪ 1.00 | 254,195,329 | ⚪ 1.00 |
| Maintained kvdb | 1.087 | 🟢 41.61 | 370.22 | 🟢 71.89 | 990,449 | 🟢 256.65 |
| PostgreSQL | 0.772 | 🟢 58.59 | 339.48 | 🟢 78.39 | 311,849 | 🟢 815.12 |
| SQLite | 0.657 | 🟢 68.89 | 339.71 | 🟢 78.34 | 327,360 | 🟢 776.50 |

##### 0.1%-hit (trimmed background)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 48.891 | ⚪ 1.00 | 29,891.66 | ⚪ 1.00 | 309,032,452 | ⚪ 1.00 |
| Maintained kvdb | 4.422 | 🟢 11.06 | 3,733.46 | 🟢 8.01 | 56,181,465 | 🟢 5.50 |
| PostgreSQL | 1.737 | 🟢 28.15 | 444.86 | 🟢 67.19 | 887,497 | 🟢 348.21 |
| SQLite | 0.992 | 🟢 49.29 | 454.81 | 🟢 65.72 | 1,197,176 | 🟢 258.13 |

##### 1%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 46.460 | ⚪ 1.00 | 27,029.81 | ⚪ 1.00 | 261,037,001 | ⚪ 1.00 |
| Maintained kvdb | 1.944 | 🟢 23.90 | 956.53 | 🟢 28.26 | 7,574,669 | 🟢 34.46 |
| PostgreSQL | 1.827 | 🟢 25.42 | 596.01 | 🟢 45.35 | 1,332,089 | 🟢 195.96 |
| SQLite | 1.458 | 🟢 31.86 | 605.96 | 🟢 44.61 | 1,642,299 | 🟢 158.95 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 48.409 | ⚪ 1.00 | 26,750.03 | ⚪ 1.00 | 255,594,299 | ⚪ 1.00 |
| Maintained kvdb | 3.608 | 🟢 13.42 | 2,187.21 | 🟢 12.23 | 6,941,972 | 🟢 36.82 |
| PostgreSQL | 3.579 | 🟢 13.52 | 2,118.75 | 🟢 12.63 | 5,513,865 | 🟢 46.35 |
| SQLite | 2.963 | 🟢 16.34 | 2,129.51 | 🟢 12.56 | 5,825,506 | 🟢 43.88 |

### Large node results

For the 0.1%-hit exclusion and the trimmed 1%-hit background, see
[Block-weight limits](#block-weight-limits).

#### Large node full-block mode results

##### Empty blocks

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 7.721 | ⚪ 1.00 | 451.89 | ⚪ 1.00 | 5,108,298 | ⚪ 1.00 |
| Maintained kvdb | 4.378 | 🟢 1.76 | 344.66 | 🟢 1.31 | 7,572,860 | 🔴 1.48 |
| PostgreSQL | 0.216 | 🟢 35.70 | 113.83 | 🟢 3.97 | 1,036,359 | 🟢 4.93 |
| SQLite | 0.192 | 🟢 40.11 | 109.46 | 🟢 4.13 | 997,485 | 🟢 5.12 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 54.951 | ⚪ 1.00 | 26,948.27 | ⚪ 1.00 | 258,349,635 | ⚪ 1.00 |
| Maintained kvdb | 19.289 | 🟢 2.85 | 18,953.29 | 🟢 1.42 | 55,546,777 | 🟢 4.65 |
| PostgreSQL | 17.489 | 🟢 3.14 | 18,661.13 | 🟢 1.44 | 49,252,432 | 🟢 5.25 |
| SQLite | 16.982 | 🟢 3.24 | 18,653.26 | 🟢 1.44 | 49,213,564 | 🟢 5.25 |

##### 1%-hit (trimmed background)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 103.018 | ⚪ 1.00 | 68,404.85 | ⚪ 1.00 | 933,020,436 | ⚪ 1.00 |
| Maintained kvdb | 65.504 | 🟢 1.57 | 52,012.58 | 🟢 1.32 | 606,228,640 | 🟢 1.54 |
| PostgreSQL | 28.219 | 🟢 3.65 | 18,963.62 | 🟢 3.61 | 53,527,837 | 🟢 17.43 |
| SQLite | 19.352 | 🟢 5.32 | 19,263.31 | 🟢 3.55 | 56,428,418 | 🟢 16.53 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 62.146 | ⚪ 1.00 | 32,035.27 | ⚪ 1.00 | 334,123,323 | ⚪ 1.00 |
| Maintained kvdb | 26.884 | 🟢 2.31 | 22,586.33 | 🟢 1.42 | 115,949,038 | 🟢 2.88 |
| PostgreSQL | 28.850 | 🟢 2.15 | 19,032.92 | 🟢 1.68 | 53,526,462 | 🟢 6.24 |
| SQLite | 18.455 | 🟢 3.37 | 19,262.98 | 🟢 1.66 | 56,428,538 | 🟢 5.92 |

#### Large node cfilter mode results

##### Empty blocks

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 7.721 | ⚪ 1.00 | 451.89 | ⚪ 1.00 | 5,108,298 | ⚪ 1.00 |
| Maintained kvdb | 4.749 | 🟢 1.63 | 357.94 | 🟢 1.26 | 7,665,005 | 🔴 1.50 |
| PostgreSQL | 0.597 | 🟢 12.93 | 127.10 | 🟢 3.56 | 1,128,489 | 🟢 4.53 |
| SQLite | 0.588 | 🟢 13.13 | 122.74 | 🟢 3.68 | 1,089,623 | 🟢 4.69 |

##### 0%-hit (populated blocks)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 54.951 | ⚪ 1.00 | 26,948.27 | ⚪ 1.00 | 258,349,635 | ⚪ 1.00 |
| Maintained kvdb | 6.228 | 🟢 8.82 | 1,328.97 | 🟢 20.28 | 9,322,622 | 🟢 27.71 |
| PostgreSQL | 1.942 | 🟢 28.30 | 1,098.23 | 🟢 24.54 | 2,787,310 | 🟢 92.69 |
| SQLite | 2.204 | 🟢 24.94 | 1,093.86 | 🟢 24.64 | 2,748,435 | 🟢 94.00 |

##### 1%-hit (trimmed background)

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 103.018 | ⚪ 1.00 | 68,404.85 | ⚪ 1.00 | 933,020,436 | ⚪ 1.00 |
| Maintained kvdb | 48.751 | 🟢 2.11 | 34,628.81 | 🟢 1.98 | 560,649,529 | 🟢 1.66 |
| PostgreSQL | 13.136 | 🟢 7.84 | 1,731.92 | 🟢 39.50 | 7,704,528 | 🟢 121.10 |
| SQLite | 4.825 | 🟢 21.35 | 1,814.35 | 🟢 37.70 | 10,605,081 | 🟢 87.98 |

##### 10%-hit

| Implementation | s/op | Ratio | Allocated MB/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb rescan | 62.146 | ⚪ 1.00 | 32,035.27 | ⚪ 1.00 | 334,123,323 | ⚪ 1.00 |
| Maintained kvdb | 15.794 | 🟢 3.93 | 6,888.87 | 🟢 4.65 | 74,751,962 | 🟢 4.47 |
| PostgreSQL | 14.702 | 🟢 4.23 | 3,333.05 | 🟢 9.61 | 12,026,107 | 🟢 27.78 |
| SQLite | 6.834 | 🟢 9.09 | 3,415.96 | 🟢 9.38 | 14,928,596 | 🟢 22.38 |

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
- Runs were serial, one dataset at a time. The order of the seven
  configurations rotates by one position for each dataset.
- For each control (empty blocks or populated 0%-hit), all three wallet
  sizes mine identical blocks and reach the same target hash. The runner
  prepares and restores each case's target in a separate directory keyed
  by case ID.
