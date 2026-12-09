# btcwallet release checks and benchmark policy

## Current release checks

On `sql-wallet`, a push to a `v0.*-branch` release candidate branch
runs full CI and the release compatibility matrix. Check the run for
the exact candidate commit before signing its release tag. The
workflow also supports an explicit rerun on a selected ref where
workflow dispatch is enabled. [Release checks workflow][release-workflow]

Prepare the release notes using the repository template. The project
README documents how consumers verify signed release tags.
[Release notes template][release-notes] · [Tag verification][tag-verification]

## Performance checks

| Event | Workload | Estimated benchmark wall time |
| --- | --- | --- |
| PR labeled `run-benchmark` | `small-node` reads and startup sync | 8–15 min |
| Version-bump PR | `medium-node` reads and startup sync | 12–20 min |

Run SQLite and PostgreSQL in parallel. Compare the pinned PR test merge with its
first parent. Each backend runs `ListAccounts`, `ListAddresses`,
`ListTxns`, `ListUnspent`, `GetAddressInfoDifferent`, `GetTxDifferent`,
and `GetUtxoDifferent`. The three point-read cases use distinct existing
keys. Each read benchmark collects eight samples of ten calls per revision.
The runtime estimates use earlier six-sample runs and historical API
timings. [Benchmark guide][benchmark-guide]

Run one full-block and one compact-filter startup sync per revision and
backend, using `1x` for each. The small startup case hits 10 of the
1,000 catch-up blocks. The medium startup case hits 100. Both use the
same published populated chain. Download and verify the matching
prebuilt snapshots once per backend job, then restore private copies
for the runs. The restore command verifies the manifest, archive
checksums and required paths before collection.
[Fixture release][fixtures] · [Restore command][restore]

For a labeled PR, the result comment links to the Actions run. GitHub
dispatches the notifier once its workflow is on the default branch.
Keep the label applied until the comment posts. A statistically significant
read regression over the configured budget fails benchmark CI. Startup
timings are report-only because each mode runs once per revision.
Failed syncs and invalid or missing measurements fail CI. The estimates
include build and fixture restoration.

A PR that changes the application version in `build/version.go`
requests the medium-node comparison before tagging. For a version-only
bump, the current first-parent comparison is a readiness check. The
separate release candidate branch checks run the compatibility suite.

The first benchmark-compatible release establishes the release baseline.
Record its tag and published fixture version when it ships. A later
release-to-release check should run that tag and the new release candidate
fresh on the same runner per backend, using the matching fixtures.

[release-workflow]: ../../.github/workflows/release.yml
[release-notes]: ../releases/TEMPLATE.md
[tag-verification]: ../../README.md#gpg-verification-key
[benchmark-guide]: benchmark/README.md
[fixtures]: https://github.com/lightninglabs/btcwallet-bench-fixtures/releases/tag/v1
[restore]: ../../scripts/restore_benchmark_fixtures.sh
