#!/usr/bin/env bash
# Verify the published SQL inputs before the native runner can prepare on a miss.
set -euo pipefail

if [[ $# -ne 6 ]]; then
    echo 'usage: restore_benchmark_fixtures.sh DIR MANIFEST_SHA BACKEND CASE BASE HEAD' >&2
    exit 2
fi
download_dir=$(cd "$1" && pwd)
manifest_sha=$2
if [[ ! "$manifest_sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo 'expected a SHA-256 manifest digest' >&2
    exit 2
fi
backend=$3
workload=$4
volume=${BENCH_FIXTURE_VOLUME:?set BENCH_FIXTURE_VOLUME to an empty volume}
case "$backend" in
    sqlite) schema=sqlite ;;
    postgres) schema=pg ;;
    *) echo "unsupported fixture backend: $backend" >&2; exit 2 ;;
esac
case "$workload" in
    small-node|medium-node) ;;
    *) echo "unsupported fixture case: $workload" >&2; exit 2 ;;
esac

# Match the native runner's SQL storage key for both checked-out revisions.
schema_keys=()
for source in "$5" "$6"; do
    schema_dir="$source/wallet/internal/sql/$schema"
    checksum=$(cat "$schema_dir"/bootstrap/*.sql "$schema_dir"/migrations/*.sql | sha256sum)
    schema_keys+=("${checksum%% *}")
done
prefix="${schema_keys[1]:0:8}"
archives=("lnd-wallet-v1-$backend-$prefix.tar.gz"
          "start-to-synced-v1-$backend-$prefix.tar.gz"
          "start-to-synced-v1-chain-populated.tar.gz")

# Authenticate the manifest and every required archive before touching storage.
(
    cd "$download_dir"
    printf '%s  SHA256SUMS\n' "$manifest_sha" | sha256sum -c -
    for archive in "${archives[@]}"; do
        # Some checksum tools accept empty input. Require a manifest match.
        awk -v archive="$archive" -v base="${schema_keys[0]}" \
            -v candidate="${schema_keys[1]}" '
            $2 == archive { print; found = 1 }
            END {
                if (!found) {
                    printf "Missing manifest entry for %s (base schema %s, candidate schema %s)\n", \
                        archive, base, candidate > "/dev/stderr"
                    exit 1
                }
            }
        ' SHA256SUMS | sha256sum -c -
    done
)

docker volume create "$volume" >/dev/null
docker run --rm -v "$download_dir:/downloads:ro" -v "$volume:/fixtures" \
    golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0 \
    sh -ec '
    # Never overlay a stale snapshot or allow a partial bundle into collection.
    cd /fixtures
    if [ -n "$(ls -A .)" ]; then
        echo "benchmark fixture volume is not empty" >&2
        exit 1
    fi
    backend=$1 workload=$2 base_key=$3 head_key=$4
    shift 4
    for archive do
        tar -xzf "/downloads/$archive"
    done
    startup=start-to-synced/v1/bitcoin-30.2
    for key in "$base_key" "$head_key"; do
        # Name the missing schema when the verified bundle lacks a snapshot.
        if [ ! -f "lnd-wallet/v1/$key/$backend/$workload.db" ] ||
           [ ! -f "$startup/$key/$backend/$workload.db" ]; then
            printf "Missing %s %s wallet fixture for schema %s (base schema %s, candidate schema %s)\n" \
                "$backend" "$workload" "$key" "$base_key" "$head_key" >&2
            exit 1
        fi
    done
    test -d "$startup/chain/populated/target"
    ' restore "$backend" "$workload" "${schema_keys[@]}" "${archives[@]}"
