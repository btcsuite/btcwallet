#!/usr/bin/env bash
# Run TLC over SyncerLifecycle configs.  Every invariant and temporal property
# listed in a cfg gets its own TLC run, so each violation comes with its own
# shortest trace.  Usage:
#   ./run.sh <out-dir> <cfg> [<cfg> ...]
# Environment: JAVA (default openjdk@17), TLA_JAR (default ~/tools/tla2tools.jar),
# WORKERS (default 4), ONLY (space-separated names to restrict the runs to).
set -euo pipefail

JAVA=${JAVA:-/opt/homebrew/opt/openjdk@17/bin/java}
TLA_JAR=${TLA_JAR:-$HOME/tools/tla2tools.jar}
WORKERS=${WORKERS:-4}
ONLY=${ONLY:-}
HERE=$(cd "$(dirname "$0")" && pwd)

out=$1
shift
mkdir -p "$out"
cp "$HERE/SyncerLifecycle.tla" "$out/"

# runtlc <run-name> <cfg-head> <kind> <name>
runtlc() {
	local run=$1 head=$2 kind=$3 name=$4
	{
		printf '%s\nINVARIANTS\n    TypeOK\n' "$head"
		if [ "$kind" = inv ]; then
			printf '    %s\n' "$name"
		else
			printf 'PROPERTIES\n    %s\n' "$name"
		fi
	} >"$out/$run.cfg"
	local t0=$SECONDS
	(
		cd "$out"
		"$JAVA" -XX:+UseParallelGC -Xmx"${XMX:-4g}" -cp "$TLA_JAR" tlc2.TLC \
			-workers "$WORKERS" -metadir "$out/meta-$run" \
			-config "$run.cfg" SyncerLifecycle.tla \
			>"$out/$run.log" 2>&1 || true
	)
	rm -rf "$out/meta-$run"
	local verdict states depth
	if grep -q 'No error has been found' "$out/$run.log"; then
		verdict=holds
	elif grep -qE 'is violated|Temporal properties were violated' "$out/$run.log"; then
		depth=$(grep -cE '^State [0-9]+:' "$out/$run.log" || true)
		verdict="VIOLATED ($depth states)"
	else
		verdict="ERROR (see log)"
	fi
	states=$(grep -oE '[0-9,]+ distinct states found' "$out/$run.log" | tail -1 || true)
	printf '%-48s %-22s %s %ss\n' "$run" "$verdict" "$states" "$((SECONDS - t0))"
}

for cfg in "$@"; do
	base=$(basename "$cfg" .cfg)
	head=$(sed '/^INVARIANTS/,$d' "$cfg")
	invs=$(sed -n '/^INVARIANTS/,/^PROPERTIES/p' "$cfg" | sed '1d;/^PROPERTIES/d' |
		awk '{print $1}' | grep -v '^TypeOK$' | grep -v '^$' || true)
	props=$(sed -n '/^PROPERTIES/,$p' "$cfg" | tail -n +2 | awk '{print $1}' |
		grep -v '^$' || true)
	for inv in $invs; do
		if [ -n "$ONLY" ] && [[ " $ONLY " != *" $inv "* ]]; then continue; fi
		runtlc "$base-$inv" "$head" inv "$inv"
	done
	for prop in $props; do
		if [ -n "$ONLY" ] && [[ " $ONLY " != *" $prop "* ]]; then continue; fi
		runtlc "$base-$prop" "$head" prop "$prop"
	done
done
