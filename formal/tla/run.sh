#!/usr/bin/env bash
# Run TLC over the given configs.  Each invariant listed in a cfg gets its own
# run (so a violation gets its own shortest trace), except the invariants named
# in TOGETHER, which share one run (use it for the ones expected to hold, so a
# full state-space walk happens once).  Usage:
#   TOGETHER="A B C" ./run.sh <out-dir> <cfg> [<cfg> ...]
# Environment: JAVA (default openjdk@17), TLA_JAR (default ~/tools/tla2tools.jar),
# WORKERS (default 4).
set -euo pipefail

JAVA=${JAVA:-/opt/homebrew/opt/openjdk@17/bin/java}
TLA_JAR=${TLA_JAR:-$HOME/tools/tla2tools.jar}
WORKERS=${WORKERS:-4}
TOGETHER=${TOGETHER:-}
HERE=$(cd "$(dirname "$0")" && pwd)

out=$1
shift
mkdir -p "$out"
cp "$HERE/TxStoreLifecycle.tla" "$out/"

# runtlc <run-name> <cfg-head> <invariant>...
runtlc() {
	local run=$1 head=$2
	shift 2
	{
		printf '%s\nINVARIANTS\n    TypeOK\n' "$head"
		printf '    %s\n' "$@"
	} >"$out/$run.cfg"
	(
		cd "$out"
		"$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC \
			-workers "$WORKERS" -metadir "$out/meta-$run" \
			-config "$run.cfg" TxStoreLifecycle.tla \
			>"$out/$run.log" 2>&1 || true
	)
	local verdict states
	verdict=$(grep -m1 -E 'is violated|No error has been found|^Error' \
		"$out/$run.log" || echo "see log")
	states=$(grep 'distinct states found, ' "$out/$run.log" | tail -1 || true)
	printf '%-40s %s | %s\n' "$run" "$verdict" "$states"
}

for cfg in "$@"; do
	base=$(basename "$cfg" .cfg)
	head=$(sed '/^INVARIANTS/,$d' "$cfg")
	invs=$(sed -n '/^INVARIANTS/,$p' "$cfg" | tail -n +2 |
		awk '{print $1}' | grep -v '^TypeOK$' | grep -v '^$')
	group=()
	for inv in $invs; do
		if [[ " $TOGETHER " == *" $inv "* ]]; then
			group+=("$inv")
		else
			runtlc "$base-$inv" "$head" "$inv"
		fi
	done
	if [ ${#group[@]} -gt 0 ]; then
		runtlc "$base-together" "$head" "${group[@]}"
	fi
done
