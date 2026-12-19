#!/bin/sh
# Runs one test case with --explore so the buggy-schedule count is reported.
# On a bug, reruns without --explore (stops at the first bug) to write a trace
# under <dir>/trace/BugFinding.
# Usage: ./run_one.sh <testcase> <schedules> <label> [p check strategy flags]
tc=$1; N=$2; label=$3; shift 3
P=${P:-$HOME/.dotnet/tools/p}; OUT=results/$label
mkdir -p "$OUT"; dir="$OUT/$tc"; rm -rf "$dir"
"$P" check -tc "$tc" -s "$N" --explore "$@" -o "$dir" > "$dir.log" 2>&1
sched=$(grep -o 'Explored [0-9]* schedules' "$dir.log" | grep -o '[0-9]*')
bugs=$(grep -o 'Found [0-9]* bugs*\.' "$dir.log" | grep -o '[0-9]*')
pct=$(grep -o 'Found [0-9.]*% buggy' "$dir.log" | grep -o '[0-9.]*%')
if [ "${bugs:-0}" -gt 0 ]; then
  "$P" check -tc "$tc" -s "$N" "$@" -o "$dir/trace" > "$dir.trace.log" 2>&1
  err=$(grep -h '<ErrorLog>' "$dir"/trace/BugFinding/*.txt 2>/dev/null | head -1 | sed 's/<ErrorLog> //')
  echo "$label $tc BUG $bugs/$sched buggy ($pct): $err" > "$dir.result"
elif grep -q 'Explored' "$dir.log"; then
  echo "$label $tc PASS 0/$sched" > "$dir.result"
else
  echo "$label $tc ERROR (see $dir.log)" > "$dir.result"
fi
