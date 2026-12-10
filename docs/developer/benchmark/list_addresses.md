# ListAddresses

List addresses and balances for the default BIP86 account (`TaprootPubKey`).
Measured source: `612ddfe25e409a01311e6226e25b20ce14bc0de5` for
`IncludeDetails: true`, and `f2f392e76def77b4e2f9dbf14b3dd542cb793b5b` for
`IncludeDetails: false` (`list_addresses` benchmark expansion only).
[Methodology](methodology.md) and
[reproducibility](reproducibility.md#listaddresses-collection).

## Summary

For `IncludeDetails: true`, speed ratios use **Legacy kvdb** as the baseline.
For `IncludeDetails: false`, speed ratios use **Maintained kvdb** as the
baseline because legacy kvdb has no address-only mode.

- **IncludeDetails: true:** On **small-node**, maintained kvdb is within 1% of
  legacy kvdb, PostgreSQL is 99.9× faster, and SQLite is 178× faster. On
  **medium-node**, maintained kvdb is within 1% of legacy kvdb, PostgreSQL is
  137× faster, and SQLite is 185× faster. In the **large-node single-call
  diagnostic**, maintained kvdb is 1.01× slower, PostgreSQL is 175× faster, and
  SQLite is 169× faster.
- **IncludeDetails: false:** Across all three datasets, PostgreSQL is
  948×–1,139× faster than maintained kvdb and SQLite is 965×–1,305× faster,
  cutting small-node listing from 307 ms to 0.32 ms and medium-node listing
  from 3.04 s to 2.33–3.03 ms.

## Benchmark Results

- **Baseline (`IncludeDetails: true`):** Legacy kvdb (`⚪ 1.00`)
- **Baseline (`IncludeDetails: false`):** Maintained kvdb (`⚪ 1.00`; legacy
  kvdb omitted)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

Ratio directions use unrounded values.

### small-node (203 ordinary addresses, 204 txns)

#### Detailed listing (IncludeDetails: true)

Eight serial samples per backend with a three-second target (`612ddfe25`).

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 305.289 | ⚪ 1.00 | 3,506,674 | ⚪ 1.00 | 54,918 | ⚪ 1.00 |
| Maintained kvdb | 304.553 | 🟢 1.00 | 4,065,333 | 🔴 1.16 | 63,178 | 🔴 1.15 |
| PostgreSQL | 3.055 | 🟢 99.95 | 551,333 | 🟢 6.36 | 6,582 | 🟢 8.34 |
| SQLite | 1.719 | 🟢 177.61 | 509,334 | 🟢 6.88 | 6,013 | 🟢 9.13 |

#### Address-only listing (IncludeDetails: false)

Six serial samples per maintained backend with a three-second target
(`f2f392e76`).

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 306.683 | ⚪ 1.00 | 3,438,996 | ⚪ 1.00 | 51,288 | ⚪ 1.00 |
| PostgreSQL | 0.324 | 🟢 947.51 | 144,856 | 🟢 23.74 | 1,063 | 🟢 48.25 |
| SQLite | 0.318 | 🟢 965.07 | 155,228 | 🟢 22.15 | 1,293 | 🟢 39.67 |

### medium-node (2,030 ordinary addresses, 2,040 txns)

#### Detailed listing (IncludeDetails: true)

Four serial samples per backend, five measured calls per sample (`612ddfe25`).

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 3,047.855 | ⚪ 1.00 | 36,516,696 | ⚪ 1.00 | 638,932 | ⚪ 1.00 |
| Maintained kvdb | 3,048.072 | 🔴 1.00 | 43,164,768 | 🔴 1.18 | 775,139 | 🔴 1.21 |
| PostgreSQL | 22.321 | 🟢 136.55 | 6,059,226 | 🟢 6.03 | 69,935 | 🟢 9.14 |
| SQLite | 16.509 | 🟢 184.62 | 5,642,050 | 🟢 6.47 | 63,919 | 🟢 10.00 |

#### Address-only listing (IncludeDetails: false)

Three serial samples per maintained backend, five measured calls per sample
(`f2f392e76`).

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 3,038.454 | ⚪ 1.00 | 35,273,142 | ⚪ 1.00 | 582,536 | ⚪ 1.00 |
| PostgreSQL | 3.033 | 🟢 1001.93 | 1,399,113 | 🟢 25.21 | 10,195 | 🟢 57.14 |
| SQLite | 2.329 | 🟢 1304.68 | 1,505,886 | 🟢 23.42 | 14,048 | 🟢 41.47 |

### large-node (20,300 ordinary addresses, 20,400 txns)

#### Detailed listing (IncludeDetails: true)

Single-call diagnostic: one untimed warmup call and one measured call per
backend (`612ddfe25`).

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | 30,588.413 | ⚪ 1.00 | 367,911,824 | ⚪ 1.00 | 6,752,878 | ⚪ 1.00 |
| Maintained kvdb | 30,890.705 | 🔴 1.01 | 442,734,512 | 🔴 1.20 | 8,109,749 | 🔴 1.20 |
| PostgreSQL | 174.589 | 🟢 175.20 | 63,740,488 | 🟢 5.77 | 707,553 | 🟢 9.54 |
| SQLite | 181.207 | 🟢 168.80 | 59,571,200 | 🟢 6.18 | 646,977 | 🟢 10.44 |

#### Address-only listing (IncludeDetails: false)

Single-call diagnostic: one untimed warmup call and one measured call per
maintained backend (`f2f392e76`).

| Implementation | ms/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Maintained kvdb | 30,308.315 | ⚪ 1.00 | 362,694,032 | ⚪ 1.00 | 5,926,949 | ⚪ 1.00 |
| PostgreSQL | 26.609 | 🟢 1139.02 | 16,462,992 | 🟢 22.03 | 101,460 | 🟢 58.42 |
| SQLite | 24.721 | 🟢 1226.01 | 17,536,504 | 🟢 20.68 | 142,038 | 🟢 41.73 |

## Notes

- **API contract differences:** Legacy kvdb returns the managed addresses for
  the selected account paired with balances from a single wallet-wide unspent
  read (excluding locked outputs and immature coinbase credits). The maintained
  backends return `AddressInfo` values including usage status (`Used`) and
  balances excluding conflict-affected outputs when `IncludeDetails` is true,
  or address-only values (`Addr` only) when `IncludeDetails` is false; legacy
  kvdb has no address-only mode and is omitted from those tables. Each timed
  operation spans all internal address pages.
- **Query and balance implementation:** With `IncludeDetails: true`, maintained
  kvdb reads account addresses once per listing and serves pages from that
  snapshot while summing account-filtered unspent credits, whereas SQL backends
  use index-range cursor pagination with one per-account credit aggregate.
  With `IncludeDetails: false`, SQL backends query `ScriptsOnly` pages and skip
  balance aggregation, public-key decoding, and metadata hydration, whereas
  maintained kvdb still scans and clones managed address records.
- **Sampling caveat:** The large-node tables record one measured call per
  backend after warmup; their ratios describe those calls.
