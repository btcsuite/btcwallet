# Benchmark datasets

This guide describes the shared benchmark datasets, storage compatibility
paths, isolated local preparation and verification commands, and prebuilt
`v1` release distribution for local and CI runs. See the
[execution guide][reproducibility] for runner limits, timing schedules, and
profile capture.

## Dataset families and reuse policy

Benchmarks consume two dataset families stored under the mounted Docker volume
(default `btcwallet-bench-fixtures`, overridable via `BENCH_FIXTURE_VOLUME`):

- **Read snapshots**: Pre-populated wallet databases for `smoke`, `small-node`,
  `medium-node`, and `large-node`, constructed by [SQL setup][sql-setup] and
  [kvdb setup][kvdb-setup].
- **Startup fixtures (`v1`)**: Shared Bitcoin Core 30.2 regtest chain targets
  and per-case height-104 metadata-only wallet baselines used by
  [startup sync benchmarks][start-to-synced].

Once generated and saved, artifacts are reused across benchmark runs without
rebuilding unless their inputs change:

- **Regtest block data (`chain/<target>/target`)**: Keyed by startup fixture
  revision and Bitcoin Core version (`start-to-synced/v1/bitcoin-30.2`). Built
  once and reused across wallet code, query, sync-engine, and SQL schema
  changes; rebuild when the Bitcoin Core version, startup fixture revision,
  case schedules or seeds, or modeled tx history change.
- **SQLite and PostgreSQL snapshots and baselines**: Keyed by fixture
  revision (plus Bitcoin Core version for startup) and a SHA-256 hash of SQL
  bootstrap and migration files. Reused across wallet code, query, and sync
  changes; rebuild when fixture inputs, seed behavior, fixture revision, or SQL
  bootstrap and migration schemas change (SQL-only schema changes do not
  require rebuilding regtest block data).
- **Key-value snapshots and baselines**: Keyed by fixture revision (plus
  Bitcoin Core version for startup) and shared between legacy and maintained
  kvdb suites. Reused across wallet code, query, and sync changes; rebuild when
  fixture inputs, seed behavior, fixture revision, or kvdb storage format
  change.

## Startup v1 shared targets and baselines

Startup catch-up fixtures in [sync history][sync-history] and
[sync fixture][sync-fixture] use revision `v1` under Bitcoin Core 30.2 regtest.
Instead of mining a separate 1,000-block chain per case, `v1` shares three
closed chain targets while keeping all 15 height-104 wallet baselines isolated:

- `chain/smoke/target`: `10` catch-up blocks (`6,000` background lanes and
  `204` seed-signed txns in catch-up block `5`).
- `chain/empty/target`: `1,000` coinbase-only blocks shared by `empty`,
  `medium-empty`, and `large-empty`.
- `chain/populated/target`: `1,000` catch-up blocks (heights `105`–`1104`)
  shared by all `11` populated 1,000-block startup cases.

Each startup case derives its own 32-byte HD seed from
`sha256("btcwallet/bench/start-to-synced/" + id)`, leaving
`NodeBenchmarkCases()` unchanged so read fixtures keep `lnd-wallet/v1` seeds
and wallets on the shared regtest chain derive pairwise-disjoint ordinary
payment scripts. Nonzero populated cases occupy disjoint mod-10 hit-block
schedules strictly after block `4` (`hits-1` at `501`; `medium-hits-1` at `502`
with `4,000` background lanes; `small-node` at `95..995`; `medium-hits-10` at
`96..996`; `large-hits-10` at `97..997` with `4,000` background lanes;
`hits-100` at `8..998`; `medium-node` at `9..999`; and `large-node` at
`10..1000`). A single `5`-input miner fan-out tx in catch-up block `4` (height
`108`, spending mature base coinbases at heights `1`, `5`, `6`, `7`, and `8`)
funds all `233` modeled deposits without starting a Wallet during target
generation.

Post-sync verification outside timing and profiling asserts expected spendable
UTXO counts and ordered confirmed hit-block heights across SQLite, PostgreSQL,
maintained kvdb, and legacy kvdb.

## Compatibility paths and volume isolation

| Artifact | Volume Path |
| --- | --- |
| KVDB read snapshot | `lnd-wallet/v2/kvdb/<case>.db` |
| SQL read snapshot | `lnd-wallet/v1/<schema-hash>/<backend>/<case>.db` |
| Startup shared target | `start-to-synced/v1/bitcoin-30.2/chain/<target>/target` |
| Startup base chain (build-only) | `start-to-synced/v1/bitcoin-30.2/chain/base` |
| SQL startup baseline | `start-to-synced/v1/bitcoin-30.2/<schema-hash>/<backend>/<case>.db` |
| KVDB startup baseline | `start-to-synced/v1/bitcoin-30.2/kvdb/<case>.db` |

In [the benchmark runner][bench-runner], set `BENCH_FIXTURE_VOLUME` to isolate
preparation and verification from `btcwallet-bench-fixtures`. Target and wallet
preparation check both the cached `target` and `<case>.db` baseline before
consulting `PrepareSyncBenchmarkBase`, so clean runners with a complete restored
target-and-baseline pair never create or require `chain/base`, while
regenerating either a missing target or a missing wallet baseline prepares
`chain/base` as needed.

## Restore and verification commands

Prepare and verify `smoke` fixtures in an isolated volume before regenerating
larger datasets:

```sh
(
  set -eu
  SOURCE_VOL="${BENCH_FIXTURE_VOLUME:-btcwallet-task-bench-fixtures}"

  # Prepare isolated v1 smoke target and baselines without touching defaults.
  for backend in sqlite postgres kvdb; do
    BENCH_PREPARE_ONLY=1 BENCH_FIXTURE_VOLUME="$SOURCE_VOL" \
      make bench method=start-to-synced db="$backend" case=smoke
  done

  # Verify full-block and compact-filter restore/sync on SQL and maintained kvdb.
  BENCH_FIXTURE_VOLUME="$SOURCE_VOL" \
    BENCH_PACKAGE=./wallet/bench BENCH_CASE='^BenchmarkStartToSynced$/^smoke$' \
    make bench method=start-to-synced db=sqlite case=smoke duration=1x
  BENCH_FIXTURE_VOLUME="$SOURCE_VOL" \
    BENCH_PACKAGE=./wallet \
    BENCH_CASE='^BenchmarkStartToSyncedCFilters$/^smoke$/^KVDB$' \
    make bench method=start-to-synced db=kvdb case=smoke duration=1x
)
```

To verify base-free clean-runner restore, copy only `chain/smoke/target`,
`<sqlite-schema-hash>/sqlite/smoke.db`, and `kvdb/smoke.db` into a disposable
volume without `chain/base`, run both SQLite and maintained `kvdb` restores, and
confirm `chain/base` remains absent after each run:

```sh
(
  set -eu
  SOURCE_VOL="${BENCH_FIXTURE_VOLUME:-btcwallet-task-bench-fixtures}"
  BASE_KEY="start-to-synced/v1/bitcoin-30.2"
  RUNNER_IMG="golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0"

  CLEAN_VOL=$(docker volume create)
  trap 'docker volume rm -f "$CLEAN_VOL" >/dev/null 2>&1 || true' EXIT

  docker run --rm \
    -v "$(pwd):/repo:ro" \
    -v "$SOURCE_VOL:/src:ro" \
    -v "$CLEAN_VOL:/dst" \
    -e BASE_KEY="$BASE_KEY" \
    "$RUNNER_IMG" sh -ec '
      sqlite_hash=$(cat /repo/wallet/internal/sql/sqlite/bootstrap/*.sql \
        /repo/wallet/internal/sql/sqlite/migrations/*.sql | sha256sum)
      sqlite_hash=${sqlite_hash%% *}
      for rel in \
        "$BASE_KEY/chain/smoke/target" \
        "$BASE_KEY/$sqlite_hash/sqlite/smoke.db" \
        "$BASE_KEY/kvdb/smoke.db"; do
        mkdir -p "/dst/$(dirname "$rel")"
        cp -a "/src/$rel" "/dst/$rel"
      done
      test ! -e "/dst/$BASE_KEY/chain/base"
    '

  BENCH_FIXTURE_VOLUME="$CLEAN_VOL" \
    BENCH_PACKAGE=./wallet/bench BENCH_CASE='^BenchmarkStartToSynced$/^smoke$' \
    make bench method=start-to-synced db=sqlite case=smoke duration=1x
  docker run --rm -v "$CLEAN_VOL:/dst:ro" -e BASE_KEY="$BASE_KEY" \
    "$RUNNER_IMG" sh -ec 'test ! -e "/dst/$BASE_KEY/chain/base"'

  BENCH_FIXTURE_VOLUME="$CLEAN_VOL" \
    BENCH_PACKAGE=./wallet BENCH_CASE='^BenchmarkStartToSynced$/^smoke$/^KVDB$' \
    make bench method=start-to-synced db=kvdb case=smoke duration=1x
  docker run --rm -v "$CLEAN_VOL:/dst:ro" -e BASE_KEY="$BASE_KEY" \
    "$RUNNER_IMG" sh -ec 'test ! -e "/dst/$BASE_KEY/chain/base"'
)
```

## Prebuilt distribution

Prebuilt read snapshots (`lnd-wallet`) and startup `v1` shared targets and
height-104 wallet baselines (`start-to-synced/v1/bitcoin-30.2`) are published
on [`lightninglabs/btcwallet-bench-fixtures`][fixtures-repo] under GitHub
Release [`v1`][fixtures-release-v1], alongside Git-tracked manifests and
pinned `SHA256SUMS`:

- `lnd-wallet-v1-sqlite-3a8d0188.tar.gz`: SQLite schema-v10 read snapshots
  (`smoke`, `small-node`, `medium-node`, `large-node`)
- `lnd-wallet-v1-postgres-882c8bcb.tar.gz`: PostgreSQL schema-v10 read
  snapshots (`smoke`, `small-node`, `medium-node`, `large-node`)
- `lnd-wallet-v1-sqlite-5d5c4bf1.tar.gz`: preserved schema-v9 SQLite read
  snapshots (for mixed-schema `v0.19.0` comparisons)
- `lnd-wallet-v1-postgres-9b0b7924.tar.gz`: preserved schema-v9 PostgreSQL
  read snapshots (for mixed-schema `v0.19.0` comparisons)
- `lnd-wallet-v2-kvdb.tar.gz`: kvdb read snapshots (`smoke`, `small-node`,
  `medium-node`, `large-node`) shared by maintained and legacy kvdb
- `start-to-synced-v1-chain-smoke.tar.gz`: closed 10-block `smoke` target chain
- `start-to-synced-v1-chain-empty.tar.gz`: closed 1,000-block coinbase-only
  `empty` target chain
- `start-to-synced-v1-chain-populated.tar.gz`: closed 1,000-block shared
  `populated` target chain
- `start-to-synced-v1-sqlite-3a8d0188.tar.gz`: SQLite schema-v10 height-104
  wallet baselines (all 15 startup cases)
- `start-to-synced-v1-postgres-882c8bcb.tar.gz`: PostgreSQL schema-v10
  height-104 wallet baselines (all 15 startup cases)
- `start-to-synced-v1-sqlite-5d5c4bf1.tar.gz`: preserved schema-v9 SQLite
  height-104 wallet baselines (all 15 startup cases)
- `start-to-synced-v1-postgres-9b0b7924.tar.gz`: preserved schema-v9 PostgreSQL
  height-104 wallet baselines (all 15 startup cases)
- `start-to-synced-v1-kvdb.tar.gz`: kvdb height-104 wallet baselines (all 15
  startup cases)

Download `SHA256SUMS` and the needed `.tar.gz` archives to a temporary host
directory, verify every downloaded archive against `SHA256SUMS`, and unpack
into a fresh empty volume (default `btcwallet-bench-fixtures-v1`, leaving
existing `btcwallet-bench-fixtures` caches untouched; omit any archives you do
not need, or add the preserved schema-v9 archives above for mixed-schema
comparisons):

```sh
(
  set -eu
  VOL="${BENCH_FIXTURE_VOLUME:-btcwallet-bench-fixtures-v1}"
  RELEASE_URL="https://github.com/lightninglabs/btcwallet-bench-fixtures/releases/download/v1"
  RUNNER_IMG="golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0"

  DL_DIR=$(mktemp -d)
  trap 'rm -rf "$DL_DIR" >/dev/null 2>&1 || true' EXIT

  (
    cd "$DL_DIR"
    curl -fsSLO --retry 5 "$RELEASE_URL/SHA256SUMS"
    for asset in \
      lnd-wallet-v1-sqlite-3a8d0188.tar.gz \
      lnd-wallet-v1-postgres-882c8bcb.tar.gz \
      lnd-wallet-v2-kvdb.tar.gz \
      start-to-synced-v1-chain-smoke.tar.gz \
      start-to-synced-v1-chain-empty.tar.gz \
      start-to-synced-v1-chain-populated.tar.gz \
      start-to-synced-v1-sqlite-3a8d0188.tar.gz \
      start-to-synced-v1-postgres-882c8bcb.tar.gz \
      start-to-synced-v1-kvdb.tar.gz; do
      curl -fsSLO --retry 5 "$RELEASE_URL/$asset"
    done
  )

  docker volume create "$VOL" >/dev/null
  docker run --rm -v "$DL_DIR:/downloads:ro" -v "$VOL:/fixtures" \
    "$RUNNER_IMG" sh -ec '
    set -eu
    cd /downloads
    # Require an empty destination volume so existing cached fixtures are not
    # overwritten.
    if [ -n "$(ls -A /fixtures)" ]; then
      echo "destination volume is not empty" >&2
      exit 1
    fi
    # Verify every downloaded archive against a matching SHA256SUMS entry
    # before any extraction so an unlisted or corrupt file cannot leave a
    # partial restore.
    for archive in *.tar.gz; do
      [ -f "$archive" ]
      matched=0
      while read -r sum name; do
        if [ "$name" = "$archive" ]; then
          printf "%s  %s\n" "$sum" "$name" | sha256sum -c -
          matched=1
        fi
      done < SHA256SUMS
      [ "$matched" -eq 1 ]
    done
    # Extract only after every downloaded archive has passed verification.
    for archive in *.tar.gz; do
      tar -C /fixtures -xzf "$archive"
    done
  '
)
```

Run benchmarks against the restored volume by passing `BENCH_FIXTURE_VOLUME`
and the required startup selectors:

```sh
BENCH_FIXTURE_VOLUME=btcwallet-bench-fixtures-v1 \
  BENCH_PACKAGE=./wallet/bench \
  BENCH_CASE='^BenchmarkStartToSynced$/^smoke$' \
  make bench method=start-to-synced db=sqlite case=smoke duration=1x
```

For SQL schema changes that alter the `<schema-hash>` directory under
`lnd-wallet/v1/` or `start-to-synced/v1/bitcoin-30.2/`, regenerate only the
affected SQL snapshots and baselines in an isolated volume while continuing to
reuse the closed `v1` regtest `chain/<target>/target` chains (regenerating
missing SQL startup baselines prepares `chain/base` locally if absent).

[fixtures-repo]: https://github.com/lightninglabs/btcwallet-bench-fixtures
[fixtures-release-v1]: https://github.com/lightninglabs/btcwallet-bench-fixtures/releases/tag/v1

[reproducibility]: ./reproducibility.md
[start-to-synced]: ./start_to_synced.md
[sql-setup]: ../../../wallet/bench/setup_test.go
[kvdb-setup]: ../../../wallet/benchmark_helpers_test.go
[sync-history]: ../../../wallet/internal/bwtest/sync_history.go
[sync-fixture]: ../../../wallet/internal/bwtest/sync_fixture.go
[bench-runner]: ../../../scripts/benchmark.sh
