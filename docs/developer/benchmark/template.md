# <Method>

<Describe the native API request and its filters in plain language.>
Measured source(s): `<full actual measured SHA(s)>`.
<Identify implementations when their measured source revisions differ.>
[Methodology](methodology.md),
[reproducibility](reproducibility.md#docker-environment) and
[commands](reproducibility.md#run-and-repeat).

## Summary

Speed comparison against the **Legacy kvdb** baseline (see tables below for
exact timings and memory allocations):

- **<Scenario or dataset>:** <State Maintained kvdb, SQLite, and PostgreSQL
  speed ratios against Legacy kvdb in one concise sentence.>

## Benchmark Results

- **Baseline:** <Name the baseline implementation> (`⚪ 1.00`)
- `🟢 N` — N× faster or smaller than baseline
- `🔴 N` — N× slower or larger than baseline
- `⚪ 1.00` — equal to baseline

<For point-read (`Get*`) APIs, group datasets under three scenario headings:
`### Repeated lookup (same <key>)`, `### Distinct lookups (<N> unique <keys>)`,
and `### Missing keys (<N> not-found lookups)`, with a self-contained one-line
description under each heading and `#### <Dataset name> (...)` tables below.
For `List*` APIs, place `### <Dataset name> (...)` directly under
`## Benchmark Results`.>

### <Dataset name> (<relevant dataset counts, e.g., txns, UTXOs, addresses>)

<When a dataset uses a non-default sampling count or single-call diagnostic,
state it in one line directly above its table.>

| Implementation | ns/op | Ratio | B/op | Ratio | allocs/op | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy kvdb | ... | ... | ... | ... | ... | ... |
| Maintained kvdb | ... | ... | ... | ... | ... | ... |
| PostgreSQL | ... | ... | ... | ... | ... | ... |
| SQLite | ... | ... | ... | ... | ... | ... |

<Use a separate table per dataset, with whole-number metrics and thousands
separators. For repeated-read groups, take the median of accepted unprofiled
samples separately for each metric, normally eight samples; keep separate
collections and single-call diagnostics identifiable. Compute ratios from
unrounded medians: baseline/value below baseline, value/baseline above it.
Each ratio cell has only a colored dot and two-decimal number; mark baseline
and equal cells ⚪ 1.00. Exclude smoke results. Keep measured source revisions
above the tables.>

## Notes

- **API contract differences:** <Summarize semantic or payload differences
  between legacy and modern APIs without naming internal test helpers.>
- **Caching behavior:** <Optional. Note warm-cache or sampling caveats that
  affect interpretation. Identify unavailable or unmatched implementations
  without inventing metrics.>
- **Optimization focus:** <State the target comparison baseline and key areas
  to inspect. Keep routine setup/timer policy, run labels/dates, serial orders,
  and profile paths in shared docs or evidence, not this report.>
