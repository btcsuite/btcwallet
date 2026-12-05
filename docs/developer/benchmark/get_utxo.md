# GetUtxo

Look up a spendable UTXO by outpoint (choosing the lowest tx hash and output
index among 398,070-sat cooperative-close outputs).
Measured source: `506ab9a86980f3ebb6b50f351801a9cb4cf60ca9`.
[Methodology](methodology.md) and [reproducibility](reproducibility.md#full-read-collection).

## Summary

Large-node speed comparison against the **Legacy kvdb** baseline:

- **Repeated lookup (same outpoint):** maintained kvdb is 2,912× slower,
  PostgreSQL is 84.0× slower, and SQLite is 78.5× slower.
- **Distinct lookups (50 unique outpoints):** maintained kvdb is 263× slower,
  PostgreSQL is 11.3× slower, and SQLite is 7.79× slower.
- **Missing keys (50 not-found lookups):** maintained kvdb is 1.10× slower,
  SQLite is 186.6× slower, and PostgreSQL is 215.9× slower.

## Benchmark Results

- **Baseline:** Legacy kvdb (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### Repeated lookup (same outpoint)

Look up the same confirmed UTXO outpoint repeatedly.

#### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 10,723 | ⚪ 1.00 | 6,403 | ⚪ 1.00 | 155 | ⚪ 1.00 |
| Maintained kvdb | 207,137 | 🔴 19.32 | 213,313 | 🔴 33.31 | 3,191 | 🔴 20.59 |
| PostgreSQL | 1,210,960 | 🔴 112.93 | 6,084 | 🟢 1.05 | 80 | 🟢 1.94 |
| SQLite | 1,013,701 | 🔴 94.54 | 7,089 | 🔴 1.11 | 170 | 🔴 1.10 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 14,736 | ⚪ 1.00 | 8,827 | ⚪ 1.00 | 269 | ⚪ 1.00 |
| Maintained kvdb | 2,966,367 | 🔴 201.31 | 2,325,284 | 🔴 263.44 | 57,394 | 🔴 213.76 |
| PostgreSQL | 1,268,237 | 🔴 86.07 | 6,101 | 🟢 1.45 | 82 | 🟢 3.27 |
| SQLite | 1,157,203 | 🔴 78.53 | 7,096 | 🟢 1.24 | 172 | 🟢 1.56 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 18,559 | ⚪ 1.00 | 7,849 | ⚪ 1.00 | 303 | ⚪ 1.00 |
| Maintained kvdb | 54,049,679 | 🔴 2912.32 | 28,363,981 | 🔴 3613.71 | 728,469 | 🔴 2404.19 |
| PostgreSQL | 1,558,885 | 🔴 84.00 | 6,115 | 🟢 1.28 | 83 | 🟢 3.65 |
| SQLite | 1,457,530 | 🔴 78.53 | 7,121 | 🟢 1.10 | 173 | 🟢 1.75 |

### Distinct lookups (50 unique outpoints)

Look up 50 distinct confirmed UTXO outpoints (one call per outpoint).

#### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 17,267 | ⚪ 1.00 | 6,391 | ⚪ 1.00 | 155 | ⚪ 1.00 |
| Maintained kvdb | 269,667 | 🔴 15.62 | 213,274 | 🔴 33.37 | 3,190 | 🔴 20.65 |
| PostgreSQL | 2,521,069 | 🔴 146.01 | 6,077 | 🟢 1.05 | 80 | 🟢 1.93 |
| SQLite | 1,191,577 | 🔴 69.01 | 7,485 | 🔴 1.17 | 170 | 🔴 1.10 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 30,732 | ⚪ 1.00 | 8,843 | ⚪ 1.00 | 274 | ⚪ 1.00 |
| Maintained kvdb | 3,367,154 | 🔴 109.57 | 2,325,107 | 🔴 262.93 | 57,393 | 🔴 209.84 |
| PostgreSQL | 2,035,138 | 🔴 66.22 | 6,109 | 🟢 1.45 | 83 | 🟢 3.30 |
| SQLite | 1,272,632 | 🔴 41.41 | 7,251 | 🟢 1.22 | 173 | 🟢 1.58 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 222,151 | ⚪ 1.00 | 7,768 | ⚪ 1.00 | 301 | ⚪ 1.00 |
| Maintained kvdb | 58,488,813 | 🔴 263.28 | 28,363,904 | 🔴 3651.61 | 728,470 | 🔴 2424.19 |
| PostgreSQL | 2,510,241 | 🔴 11.30 | 6,100 | 🟢 1.27 | 83 | 🟢 3.62 |
| SQLite | 1,731,367 | 🔴 7.79 | 7,289 | 🟢 1.07 | 173 | 🟢 1.74 |

### Missing keys (50 not-found lookups)

Look up 50 distinct outpoints from txns absent from the wallet (one call per
outpoint).

#### small-node (101 UTXOs, 204 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,952 | ⚪ 1.00 | 840 | ⚪ 1.00 | 20 | ⚪ 1.00 |
| Maintained kvdb | 5,114 | 🔴 2.62 | 1,168 | 🔴 1.39 | 25 | 🔴 1.25 |
| PostgreSQL | 1,868,184 | 🔴 957.31 | 5,237 | 🔴 6.23 | 69 | 🔴 3.45 |
| SQLite | 1,123,209 | 🔴 575.56 | 7,063 | 🔴 8.41 | 165 | 🔴 8.25 |

#### medium-node (1,010 UTXOs, 2,040 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,213 | ⚪ 1.00 | 1,164 | ⚪ 1.00 | 44 | ⚪ 1.00 |
| Maintained kvdb | 6,148 | 🔴 1.91 | 1,286 | 🔴 1.10 | 39 | 🟢 1.13 |
| PostgreSQL | 1,628,296 | 🔴 506.86 | 5,247 | 🔴 4.51 | 70 | 🔴 1.59 |
| SQLite | 1,032,985 | 🔴 321.55 | 7,308 | 🔴 6.28 | 166 | 🔴 3.77 |

#### large-node (10,100 UTXOs, 20,400 txns)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 7,351 | ⚪ 1.00 | 1,201 | ⚪ 1.00 | 49 | ⚪ 1.00 |
| Maintained kvdb | 8,105 | 🔴 1.10 | 1,408 | 🔴 1.17 | 44 | 🟢 1.11 |
| PostgreSQL | 1,586,836 | 🔴 215.87 | 5,248 | 🔴 4.37 | 70 | 🔴 1.43 |
| SQLite | 1,371,627 | 🔴 186.59 | 7,192 | 🔴 5.99 | 166 | 🔴 3.39 |

## Notes

- **API contract differences:** The legacy path combines `FetchOutpointInfo`,
  ownership metadata, and lock lookup using a fixed local chain tip (excluding
  RPC transport), and its confirmation count omits the confirming block. Legacy
  ratios reflect these semantic differences.
- **Optimization focus:** Compare SQL against maintained kvdb under the modern
  contract; inspect point queries and repeated wallet metadata reads.
