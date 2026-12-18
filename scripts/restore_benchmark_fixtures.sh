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
release_url=${BENCH_FIXTURE_RELEASE_URL:-}
schema_keys=()
unique_keys=()
for source in "$5" "$6"; do
    schema_dir="$source/wallet/internal/sql/$schema"
    checksum=$(cat "$schema_dir"/bootstrap/*.sql "$schema_dir"/migrations/*.sql | sha256sum)
    key="${checksum%% *}"
    schema_keys+=("$key")
    # Avoid listing the same archive twice when base and head share a schema.
    seen=0
    for existing in "${unique_keys[@]+"${unique_keys[@]}"}"; do
        if [[ "$existing" == "$key" ]]; then
            seen=1
            break
        fi
    done
    if [[ "$seen" -eq 0 ]]; then
        unique_keys+=("$key")
    fi
done

archives=()
for key in "${unique_keys[@]}"; do
    prefix="${key:0:8}"
    archives+=(
        "lnd-wallet-v1-$backend-$prefix.tar.gz"
        "start-to-synced-v1-$backend-$prefix.tar.gz"
    )
done
archives+=("start-to-synced-v1-chain-populated.tar.gz")

download_asset() {
    # Fetch an asset into the working archive directory when a release URL is
    # configured; offline callers verify pre-populated files in place.
    if [[ -n "$release_url" ]]; then
        curl -fsSLO --retry 5 "$release_url/$1"
    fi
}

manifest_entry() {
    # Extract the exact checksum line so absent entries fail fast instead of
    # piping empty stdin into sha256sum.
    awk -v archive="$1" '
        $2 == archive {
            print
            found = 1
        }
        END {
            if (!found) {
                exit 1
            }
        }
    ' SHA256SUMS
}

# Authenticate SHA256SUMS and confirm every required archive is published
# before downloading archives or provisioning storage.
(
    cd "$download_dir"
    download_asset SHA256SUMS
    printf '%s  SHA256SUMS\n' "$manifest_sha" | sha256sum -c -
    entries=()
    for archive in "${archives[@]}"; do
        if ! entry=$(manifest_entry "$archive"); then
            printf 'Missing manifest entry for %s (base schema %s, candidate schema %s)\n' \
                "$archive" "${schema_keys[0]}" "${schema_keys[1]}" >&2
            exit 1
        fi
        entries+=("$entry")
    done
    for i in "${!archives[@]}"; do
        download_asset "${archives[$i]}"
        printf '%s\n' "${entries[$i]}" | sha256sum -c -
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
