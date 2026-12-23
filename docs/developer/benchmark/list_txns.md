# ListTxns

List the full confirmed and unmined wallet tx history (heights `0` to `-1`, no
account filter), or look one tx up by its exact label (`Label` set) over the
same range.
Measured sources: `6e5923b021471051f6ef957e3a590712d2da6a9e` for the full
listing and `56d423210f8ceea6aefa953bdd622fd93a403829` for the label lookup,
both collected on an Apple M4 Pro host (OrbStack, Docker 29.8.2,
`linux/arm64`).
[Methodology](methodology.md) and reproducibility for the
[full listing](reproducibility.md#full-read-collection) and the
[label lookup](reproducibility.md#listtxns-label-collection).

## Summary

For the full listing, speed ratios use **Legacy kvdb** as the baseline:

- **small-node:** maintained kvdb is 1.04× faster, PostgreSQL is 1.39× faster,
  and SQLite is 1.24× faster.
- **medium-node:** maintained kvdb is 1.18× slower, PostgreSQL is 2.28× faster,
  and SQLite is 1.85× faster.
- **large-node:** maintained kvdb is 1.27× slower, PostgreSQL is 3.32× faster,
  and SQLite is 2.16× faster.

For the label lookup, speed is compared with listing the full history on the
same backend, which is what a caller had to do before the filter existed:

- **small-node:** SQLite is 20.6× faster, PostgreSQL is 2.33× faster, and
  maintained kvdb is 1.89× faster.
- **medium-node:** SQLite is 203× faster, PostgreSQL is 12.2× faster, and
  maintained kvdb is 1.74× faster.
- **large-node:** SQLite is 2,171× faster, PostgreSQL is 113× faster, and
  maintained kvdb is 1.68× faster.

## Benchmark Results

- **Baseline (full listing):** Legacy kvdb (`⚪ 1.00`)
- **Baseline (label lookup):** Maintained kvdb (`⚪ 1.00`; legacy kvdb omitted)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

### small-node (204 txns)

#### Full listing (no label)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 1,206,958 | ⚪ 1.00 | 1,165,344 | ⚪ 1.00 | 27,354 | ⚪ 1.00 |
| Maintained kvdb | 1,159,083 | 🟢 1.04 | 1,567,330 | 🔴 1.34 | 35,851 | 🔴 1.31 |
| PostgreSQL | 871,136 | 🟢 1.39 | 718,423 | 🟢 1.62 | 6,942 | 🟢 3.94 |
| SQLite | 973,202 | 🟢 1.24 | 780,989 | 🟢 1.49 | 9,228 | 🟢 2.96 |

#### Label lookup (`Label` set)

Six serial samples per maintained backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 452,598 | ⚪ 1.00 | 457,384 | ⚪ 1.00 | 10,715 | ⚪ 1.00 |
| PostgreSQL | 427,001 | 🟢 1.06 | 9,245 | 🟢 49.47 | 141 | 🟢 75.99 |
| SQLite | 47,800 | 🟢 9.47 | 12,860 | 🟢 35.57 | 313 | 🟢 34.23 |

### medium-node (2,040 txns)

#### Full listing (no label)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 18,483,204 | ⚪ 1.00 | 16,334,368 | ⚪ 1.00 | 514,772 | ⚪ 1.00 |
| Maintained kvdb | 21,901,787 | 🔴 1.18 | 19,465,890 | 🔴 1.19 | 663,720 | 🔴 1.29 |
| PostgreSQL | 8,107,172 | 🟢 2.28 | 7,207,211 | 🟢 2.27 | 72,513 | 🟢 7.10 |
| SQLite | 9,996,879 | 🟢 1.85 | 8,270,838 | 🟢 1.97 | 94,908 | 🟢 5.42 |

#### Label lookup (`Label` set)

Six serial samples per maintained backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 6,524,867 | ⚪ 1.00 | 5,840,523 | ⚪ 1.00 | 228,586 | ⚪ 1.00 |
| PostgreSQL | 698,823 | 🟢 9.34 | 9,990 | 🟢 584.64 | 153 | 🟢 1,494.03 |
| SQLite | 49,471 | 🟢 131.89 | 13,619 | 🟢 428.85 | 326 | 🟢 701.19 |

### large-node (20,400 txns)

#### Full listing (no label)

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 233,804,092 | ⚪ 1.00 | 150,117,723 | ⚪ 1.00 | 5,524,154 | ⚪ 1.00 |
| Maintained kvdb | 296,762,216 | 🔴 1.27 | 212,652,500 | 🔴 1.42 | 7,250,224 | 🔴 1.31 |
| PostgreSQL | 70,341,994 | 🟢 3.32 | 76,975,298 | 🟢 1.95 | 728,942 | 🟢 7.58 |
| SQLite | 107,999,942 | 🟢 2.16 | 83,844,958 | 🟢 1.79 | 952,987 | 🟢 5.80 |

#### Label lookup (`Label` set)

Six serial samples per maintained backend with a three-second target.

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 107,904,718 | ⚪ 1.00 | 64,391,534 | ⚪ 1.00 | 2,540,126 | ⚪ 1.00 |
| PostgreSQL | 616,629 | 🟢 174.99 | 9,986 | 🟢 6,448.50 | 153 | 🟢 16,602.13 |
| SQLite | 49,848 | 🟢 2,164.67 | 13,609 | 🟢 4,731.54 | 326 | 🟢 7,791.80 |

### Label lookup against a full listing

Both requests measured at `56d423210` in the same six passes, in ms/op. Do not
compare these full-listing times with the tables above, which measure an older
source.

| Implementation | Dataset | Full listing | Label lookup | Speedup |
| --- | --- | ---: | ---: | ---: |
| Maintained kvdb | small-node | 0.854 | 0.453 | 1.89 |
| Maintained kvdb | medium-node | 11.343 | 6.525 | 1.74 |
| Maintained kvdb | large-node | 181.393 | 107.905 | 1.68 |
| PostgreSQL | small-node | 0.996 | 0.427 | 2.33 |
| PostgreSQL | medium-node | 8.532 | 0.699 | 12.21 |
| PostgreSQL | large-node | 69.720 | 0.617 | 113.07 |
| SQLite | small-node | 0.983 | 0.048 | 20.57 |
| SQLite | medium-node | 10.050 | 0.049 | 203.15 |
| SQLite | large-node | 108.232 | 0.050 | 2,171.25 |

## Notes

- **API contract differences:** Legacy returns tx summaries grouped by block
  plus a separate unmined list, with account numbers for owned inputs and
  outputs. The modern API returns a flat list of decoded `TxDetail` values
  without account numbers, so legacy ratios include these differences.
- **Store work:** Maintained kvdb resolves the owning account of each wallet
  credit and debit inside its store read to support the optional account
  filter, even when no filter is set and the payload omits account fields.
- **Optimization focus:** Compare maintained kvdb against legacy kvdb and the
  SQL backends under the modern payload; inspect owner resolution, row
  decoding, and result conversion.
- **Label lookup:** The request matches one tx, and every tx in the wallet has
  a different label. SQLite and PostgreSQL read it through a partial label
  index: SQLite stays at about 0.05 ms on every dataset and PostgreSQL stays
  below 1 ms. A label shared by many txns reads and returns more rows.
- **Label lookup on kvdb:** Maintained kvdb has no label index. It still
  decodes every record in the range and saves only the later work for txns
  that do not match. Legacy kvdb has no label filter, so it is omitted.
