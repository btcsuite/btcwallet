#!/bin/sh
# Runs every test case with N schedules (default 10000) under the random
# strategy and under PCT with 3 priority switch points, J cases in parallel.
# Usage: ./run_all.sh [schedules] [jobs]
N=${1:-10000}; J=${2:-6}; P=${P:-$HOME/.dotnet/tools/p}
cd "$(dirname "$0")"
tests=$("$P" check --list-tests 2>/dev/null | grep '^tc_')
echo "$tests" | xargs -P "$J" -I{} ./run_one.sh {} "$N" random
echo "$tests" | xargs -P "$J" -I{} ./run_one.sh {} "$N" pct3 --sch-pct 3
cat results/random/*.result results/pct3/*.result
