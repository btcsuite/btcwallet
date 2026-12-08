#!/usr/bin/env bash

# Run selected benchmarks in the pinned client environment. Setup remains
# inside its benchmark fixture, outside timing; profiles use separate runs.
set -euo pipefail
bench_method=${1:-}
bench_db=${2:-}
bench_workload=${3:-smoke}
bench_profile=${4:-}
bench_duration=${5:-}
bench_out=${6:-/tmp/btcwallet-bench}
bench_prepare_only=${BENCH_PREPARE_ONLY:-0}

# Explicit package and pattern selection makes the command usable before a
# method installs its selectors. The method label groups its artifacts.
bench_pkg=${BENCH_PACKAGE:-}
bench_case=${BENCH_CASE:-}
if [[ -z "$bench_method" ]]; then
    echo 'Select a method label' >&2
    exit 1
fi

# Preparation is an explicit mode. Reject invalid settings here so a
# preparation command cannot fall through to timed runs.
if [[ "$bench_prepare_only" != 0 ]] &&
    [[ "$bench_prepare_only" != 1 || "$bench_method" != start-to-synced ||
        -n "$bench_profile" ]]; then
    echo 'Set BENCH_PREPARE_ONLY=1 only for start-to-synced without profiling' >&2
    exit 1
fi

# Method selectors exist for installed read and write consumers. Explicit
# package and pattern inputs bypass automatic mapping and collection expansion.
bench_api=
bench_has_legacy=1
bench_supports_profile=1
case "$bench_method" in
    list-unspent) bench_api=ListUnspent ;;
    get-utxo) bench_api=GetUtxo ;;
    list-addresses) bench_api=ListAddresses ;;
    get-address-info) bench_api=GetAddressInfo ;;
    get-tx) bench_api=GetTx ;;
    list-txns) bench_api=ListTxns ;;
    get-account) bench_api=GetAccount ;;
    list-accounts) bench_api=ListAccounts ;;
    broadcast) bench_api=Broadcast; bench_supports_profile=0 ;;
    new-address) bench_api=NewAddress; bench_supports_profile=0 ;;
    allocate-next-key)
        bench_api=AllocateNextKey
        bench_has_legacy=0
        bench_supports_profile=0
        ;;
    lease-output) bench_api=LeaseOutput; bench_supports_profile=0 ;;
    release-output) bench_api=ReleaseOutput; bench_supports_profile=0 ;;
    create-transaction)
        bench_api=CreateTransaction
        bench_supports_profile=0
        ;;
    fund-psbt) bench_api=FundPsbt; bench_supports_profile=0 ;;
    label-tx) bench_api=LabelTx ;;
    delete-unconfirmed-tx)
        bench_api=DeleteUnconfirmedTx
        bench_has_legacy=0
        bench_supports_profile=0
        ;;
    new-account) bench_api=NewAccount; bench_supports_profile=0 ;;
    import-account) bench_api=ImportAccount; bench_supports_profile=0 ;;
esac

# Named collections select a fresh native leaf only without an explicit pair.
if [[ -n "$bench_api" &&
    -z "$bench_pkg" && -z "$bench_case" ]]; then
    if [[ -n "$bench_profile" && "$bench_supports_profile" == 0 ]]; then
        echo "Method $bench_method does not support profiling" >&2
        exit 1
    fi

    if [[ "$bench_db" == legacy && "$bench_has_legacy" == 0 ]]; then
        echo "Method $bench_method has no legacy counterpart" >&2
        exit 1
    fi

    # Expand explicit collections into the same single-case command. Scalar child
    # calls bypass this block, keeping each benchmark in a fresh process and leaving
    # fixture, image and timer policy in one place. Omitted cases stay tiny.
    read -r -a bench_workloads <<< "$bench_workload"
    if (( ${#bench_workloads[@]} > 1 )) ||
        [[ "$bench_db" == all || "$bench_profile" == all ]]; then
        bench_orders=("$bench_db")
        if [[ "$bench_db" == all ]]; then
            if [[ "$bench_has_legacy" == 1 ]]; then
                bench_orders=('legacy kvdb postgres sqlite')
                if [[ -z "$bench_profile" ]]; then

                    # Spread possible early/late host-load and cache effects
                    # across backends by putting each in every position twice.
                    # b.Loop only controls one invocation; rotation reduces
                    # possible order bias.
                    bench_orders+=(
                        'kvdb postgres sqlite legacy'
                        'postgres sqlite legacy kvdb'
                        'sqlite legacy kvdb postgres'
                        'postgres kvdb legacy sqlite'
                        'kvdb legacy sqlite postgres'
                        'legacy sqlite postgres kvdb'
                        'sqlite postgres kvdb legacy'
                    )
                fi
            else
                bench_orders=('kvdb postgres sqlite')
                if [[ -z "$bench_profile" ]]; then
                    bench_orders+=(
                        'postgres sqlite kvdb' 'sqlite kvdb postgres'
                        'kvdb sqlite postgres' 'sqlite postgres kvdb'
                        'postgres kvdb sqlite'
                    )
                fi
            fi
        fi
        bench_profiles=("$bench_profile")
        if [[ "$bench_profile" == all ]]; then bench_profiles=(cpu mem); fi
        for bench_order in "${bench_orders[@]}"; do
            for bench_selected_case in "${bench_workloads[@]}"; do
                for bench_selected_db in $bench_order; do
                    for bench_selected_profile in "${bench_profiles[@]}"; do
                        "$0" "$bench_method" "$bench_selected_db" \
                            "$bench_selected_case" "$bench_selected_profile" \
                            "$bench_duration" "$bench_out"
                    done
                done
            done
        done
        exit 0
    fi
fi

# Startup IDs describe block placement independently of the shared read sizes.
# Keep read selection and duration unchanged while each startup is one lifecycle.
if [[ "$bench_method" == start-to-synced ]]; then
    case "$bench_workload" in
        smoke|empty|hits-0|hits-1|small-node|hits-100|medium-node|large-node|\
            medium-empty|large-empty|medium-hits-0|medium-hits-10|\
            large-hits-0|large-hits-10|medium-hits-1)
            bench_duration=${bench_duration:-1x} ;;
        *) echo 'Select case=smoke|empty|hits-0|hits-1|small-node|hits-100|medium-node|large-node|medium-empty|large-empty|medium-hits-0|medium-hits-10|large-hits-0|large-hits-10|medium-hits-1' >&2; exit 1 ;;
    esac
else
    case "$bench_workload" in
        smoke) bench_duration=${bench_duration:-1x} ;;
        small-node|medium-node|large-node) bench_duration=${bench_duration:-3s} ;;
        *) echo 'Select case=smoke|small-node|medium-node|large-node' >&2; exit 1 ;;
    esac
fi
case "$bench_profile" in
    ''|cpu|mem) ;;
    *) echo 'Select profile=cpu|mem|all, or omit it for timing' >&2; exit 1 ;;
esac


# Each invocation owns one backend's fixture and one complete benchmark leaf.
# Reject empty selection before Docker can run unrelated benchmark methods.
case "$bench_db" in
    legacy|kvdb|sqlite|postgres) ;;
    *) echo 'Select db=legacy|kvdb|sqlite|postgres' >&2; exit 1 ;;
esac
# Select the native preparation entrypoint independently of its timing pattern.
if [[ "$bench_prepare_only" == 1 ]]; then
    case "$bench_db" in
        legacy|kvdb) bench_pkg=./wallet ;;
        sqlite|postgres) bench_pkg=./wallet/bench ;;
    esac
    bench_case='^TestPrepareStartToSyncedFixture$'
fi
# Selectors fill omitted inputs; explicit calls retain their exact selection.
if [[ -n "$bench_api" &&
    -z "$bench_pkg" && -z "$bench_case" ]]; then
    # Both suites consume the same cases, but keep their native API entrypoints.
    # Anchors select exactly one leaf, avoiding the original kvdb growth matrix.
    case "$bench_db" in
        legacy|kvdb)
            bench_pkg=./wallet
            bench_variant=0-Before
            if [[ "$bench_db" == kvdb ]]; then bench_variant=1-After; fi
            bench_case='^Benchmark'"$bench_api"'API$/^matched$/^'"$bench_workload"'$/^'"$bench_variant"'$'
            ;;
        sqlite|postgres)
            bench_pkg=./wallet/bench
            # Both SQL builds share the entrypoint; the fixture is build-selected.
            bench_case='^Benchmark'"$bench_api"'$/^'"$bench_workload"'$'
            ;;
    esac
fi
if [[ -z "$bench_pkg" || -z "$bench_case" ]]; then
    echo 'Set BENCH_PACKAGE and BENCH_CASE for the selected entrypoint' >&2
    exit 1
fi

# Keep smoke artifacts separate from full measurements. Build caching avoids
# recompiling unchanged packages; database fixtures use their own Docker volume.
bench_out="$bench_out/$bench_method/$bench_workload/$bench_db/${bench_profile:-timing}"
mkdir -p "$bench_out" /tmp/go-build-cache/benchmark
bench_out=$(cd "$bench_out" && pwd)
# The shared lnd base is prepared once per backend/size, independently of the
# method consuming it. Bump its revision for fixture inputs or storage changes;
# query/runtime changes must keep reusing the saved dataset.
bench_fixture_revision=v1
# One runner-owned mount identity is shared by the client and real chain node.
# Consumers require these exported values instead of inventing another volume.
bench_fixture_volume=${BENCH_FIXTURE_VOLUME:-btcwallet-bench-fixtures}
bench_fixture_root=/fixtures
bench_schema=
case "$bench_db" in

    # The corrected numbered key-family allocation needs a new kvdb snapshot.
    legacy|kvdb) bench_fixture_revision=v2 ;;
    sqlite) bench_schema=sqlite ;;
    postgres) bench_schema=pg ;;
esac
# Startup keeps its own fixture namespace and memory budget.
bench_memory=4g
if [[ "$bench_method" == start-to-synced ]]; then
    bench_fixture_revision=v1
    bench_memory=16g
fi
bench_gateway=$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')
bench_image=golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0

# Mount source read-only and give every client the same build/resource limits.
# The Docker socket lets the SQL fixture provision PostgreSQL independently.
git rev-parse HEAD
docker run --rm --cpus=1 --memory="$bench_memory" --memory-swap="$bench_memory" \
    -v "$(pwd):/build:ro" -w /build \
    -v /tmp/go-build-cache/benchmark:/cache \
    -v "$bench_fixture_volume:$bench_fixture_root" \
    -v "$bench_out:/artifacts" \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -e GOMAXPROCS=1 -e CGO_ENABLED=0 \
    -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
    -e GOFLAGS='-buildvcs=false -trimpath -p=1' \
    -e TESTCONTAINERS_HOST_OVERRIDE="$bench_gateway" \
    -e BENCH_PACKAGE="$bench_pkg" -e BENCH_CASE="$bench_case" \
    -e BENCH_DURATION="$bench_duration" \
    -e BENCH_METHOD="$bench_method" \
    -e BENCH_PREPARE_ONLY="$bench_prepare_only" -e BENCH_WORKLOAD="$bench_workload" \
    -e BENCH_FIXTURE_REVISION="$bench_fixture_revision" \
    -e BENCH_SCHEMA="$bench_schema" \
    -e BTCWALLET_BENCH_FIXTURE_VOLUME="$bench_fixture_volume" \
    -e BTCWALLET_BENCH_FIXTURE_ROOT="$bench_fixture_root" \
    -e BTCWALLET_BENCH_PROFILE="$bench_profile" \
    -e BTCWALLET_BENCH_PROFILE_DIR=/artifacts \
    "$bench_image" sh -ec '
        go version
        # Match the fixture build to the selected SQL storage; SQLite is default.
        bench_tags=
        if [ "$BENCH_SCHEMA" = pg ]; then bench_tags=test_db_postgres; fi
        go test -tags="$bench_tags" -c -o /artifacts/benchmark.test "$BENCH_PACKAGE"
        # SQL storage compatibility follows bootstrap/migration contents, not
        # queries or executable identity. Legacy and maintained share kvdb.
        fixture_key="lnd-wallet/$BENCH_FIXTURE_REVISION"
        bench_timeout=20m
        # Startup uses closed daemon directories and metadata-only baselines,
        # independently of the read snapshots. Schema hashes remain SQL-only.
        if [ "$BENCH_METHOD" = start-to-synced ]; then
            fixture_key="start-to-synced/$BENCH_FIXTURE_REVISION/bitcoin-30.2"
            export BTCWALLET_BENCH_SYNC_FIXTURE_DIR="$BTCWALLET_BENCH_FIXTURE_ROOT/$fixture_key"
            # Full startup needs its bounded sample plus setup and cleanup.
            bench_timeout=1h
        fi
        if [ -n "$BENCH_SCHEMA" ]; then
            schema_key=$(cat wallet/internal/sql/"$BENCH_SCHEMA"/bootstrap/*.sql \
                wallet/internal/sql/"$BENCH_SCHEMA"/migrations/*.sql | sha256sum)
            fixture_key="$fixture_key/${schema_key%% *}"
        fi
        export BTCWALLET_BENCH_FIXTURE_DIR="$BTCWALLET_BENCH_FIXTURE_ROOT/$fixture_key"
        # Run only fixture preparation and exit before the timing path.
        if [ "$BENCH_PREPARE_ONLY" = 1 ]; then
            BTCWALLET_BENCH_PREPARE_CASE="$BENCH_WORKLOAD" \
                /artifacts/benchmark.test -test.run="$BENCH_CASE" \
                -test.count=1 -test.v -test.timeout="$bench_timeout"
            exit
        fi
        /artifacts/benchmark.test -test.run="^$" \
            -test.bench="$BENCH_CASE" -test.benchtime="$BENCH_DURATION" \
            -test.count=1 -test.cpu=1 -test.benchmem -test.timeout="$bench_timeout"
        # Analyze only completed diagnostic captures, after benchmark cleanup.
        # Heap subtraction separates allocation traffic from retained Go heap.
        case "$BTCWALLET_BENCH_PROFILE" in
            cpu)
                go tool pprof -top /artifacts/benchmark.test /artifacts/cpu.pprof
                ;;
            mem)
                for sample in alloc_space inuse_space; do
                    go tool pprof -top -sample_index="$sample" \
                        -base /artifacts/heap-before.pprof \
                        /artifacts/benchmark.test /artifacts/heap-after.pprof
                done
                ;;
        esac'
