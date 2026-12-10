# btcwallet release checks and benchmark policy

## Current release checks

On `master`, a push to a `v0.*-branch` release candidate branch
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

## Release workflow

1. **Agree cutoff and verify CI/toolchain parity on `master`:** Confirm that
   all cutoff PRs are merged and that the release workflow matches `go.mod` and
   main CI (Go toolchain version and release-branch trigger glob).
2. **Tag changed nested submodules in dependency order:** Per the
   [Contribution guidelines][contribution-guidelines], resolve SemVer
   compatibility for any breaking exported API or struct-field changes in
   `v1.x` submodules (`wallet/txsizes`, `wallet/txauthor`, `wallet/txrules`,
   `wtxmgr`, `walletdb`). Tag and push leaf submodules first (such as
   `wallet/txsizes` before `wallet/txauthor`), update dependent submodule
   `go.mod` files and tag remaining changed submodules, then update root
   `go.mod` on `master` to require those published tags, drop local-path
   `./...` `replace` directives, and remove or document in the release notes any
   external fork overrides or pseudo-version pins for downstream Go consumers.
3. **Open the version-bump PR and cut the release branch:** Open a pull
   request updating the version constants in [the version file][version-file]
   (either targeting `master` before cutting `vX.Y-branch`, or targeting
   `vX.Y-branch` directly). Verify that `build.Version()` matches the exact
   intended git tag minus the leading `v` (note `normalizeVerString` strips
   characters outside `semanticAlphabet`, so dotted prerelease labels require
   separator support or a matching dotless identifier in both files and tags).
   Opening that PR triggers [Release benchmarks][benchmark-release] for the
   medium-node SQLite and PostgreSQL comparison; pushing or merging the
   candidate commit to `vX.Y-branch` triggers
   [Release checks workflow][release-workflow].
4. **Verify candidate CI and downstream consumers on the exact commit:** Wait for
   green [Release benchmarks][benchmark-release] on the version-bump PR and
   green [Release checks workflow][release-workflow] on the exact candidate SHA,
   and verify both a clean external Go consumer build (zero local-path `./...`
   `replace` overrides, allowing only external fork replacements documented in
   the release notes) and a compatible downstream `lnd` revision compile check
   against that exact candidate SHA.
5. **Reconcile release notes and contributors:** Reconcile release notes against
   every commit since the prior tag using [Release notes template][release-notes]
   (or milestone format where appropriate), run an automated per-module
   exported-API diff (removed/changed APIs, expanded interfaces, and exported
   struct-field changes), update benchmark summaries if re-measured, and finalize
   the contributor list.
6. **Sign the root tag and publish the GitHub Release manually:** Create and
   push the maintainer-signed root tag at the exact tested commit SHA, then
   create and publish the GitHub Release (or Pre-release) manually from the
   finalized notes (recording the exact rolling Bitcoin Core versions verified
   by the candidate release-checks run); CI does not create tags, build release
   binaries, or publish releases automatically.

## Pre-tag verification checklist

- [ ] Confirm `master` cutoff PRs landed and release CI toolchain/trigger config
      matches `go.mod` and main CI.
- [ ] Publish changed nested submodule tags in dependency order (`wallet/txsizes`
      first), remove local-path `./...` `replace` directives from root
      `go.mod`, and remove or document in the release notes any external fork
      overrides or pseudo-version pins.
- [ ] Verify `build.Version()` output matches the intended git tag minus the
      leading `v` before signing and pushing the tag.
- [ ] Confirm green [Release benchmarks][benchmark-release] medium-node SQLite
      and PostgreSQL comparison on the version-bump PR (and record the shipped
      tag plus published fixture version on the first benchmark-compatible
      release).
- [ ] Confirm green [Release checks workflow][release-workflow] run on the exact
      candidate commit SHA.
- [ ] Verify SQLite and PostgreSQL fresh creation/migrations and legacy KVDB /
      standalone daemon continuity (per the [itest README][itest-readme]).
- [ ] Verify a clean external Go consumer module build (zero local-path `./...`
      `replace` overrides, allowing only external fork replacements documented
      in the release notes) and a compatible `lnd` compile check on the exact
      candidate SHA.
- [ ] Reconcile the per-module exported-API diff, release notes, benchmark
      caveats, and final contributor list against the exact tested commit, and
      record the verified rolling Bitcoin Core SQLite versions from the green
      release-checks run in the published GitHub Release notes.

[benchmark-release]: ../../.github/workflows/benchmark-release.yml
[release-workflow]: ../../.github/workflows/release.yml
[release-notes]: ../releases/TEMPLATE.md
[tag-verification]: ../../README.md#gpg-verification-key
[benchmark-guide]: benchmark/README.md
[contribution-guidelines]: ./contribution_guidelines.md
[fixtures]: https://github.com/lightninglabs/btcwallet-bench-fixtures/releases/tag/v1
[itest-readme]: ../../itest/README.md
[restore]: ../../scripts/restore_benchmark_fixtures.sh
[version-file]: ../../build/version.go
