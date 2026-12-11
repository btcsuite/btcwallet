#!/usr/bin/env bash
#
# Translate wallet/internal/txgraph with Goose, the Go-to-Lean translator in
# Perennial, to check the package stays inside the Goose subset (ADR 0023).
#
# Usage: scripts/txgraph-goose.sh <perennial checkout> [out dir]
#
# The Perennial checkout must be at the commit btclean pins,
# 4b18a8f4bb14e57a2eec31007f881afa45711f2e, whose go.mod builds Goose with
# Go 1.26.11 (GOTOOLCHAIN downloads it when it is missing). The package's
# non-test files are copied into a scratch module, because Goose loads with
# Go 1.26 and the btcwallet module needs Go 1.27; txgraph imports nothing, so
# the copy is the same package. The script prints the translated functions
# and fails if Goose reports an error.
set -euo pipefail

PERENNIAL_REV=4b18a8f4bb14e57a2eec31007f881afa45711f2e
GO_VERSION=go1.26.11
PKG=github.com/btcsuite/btcwallet/wallet/internal/txgraph

if [[ $# -lt 1 ]]; then
	echo "usage: $0 <perennial checkout> [out dir]" >&2
	exit 2
fi

perennial=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
out=${2:-$work/out}
trap 'rm -rf "$work"' EXIT

rev=$(git -C "$perennial" rev-parse HEAD)
if [[ "$rev" != "$PERENNIAL_REV" ]]; then
	echo "perennial is at $rev, want $PERENNIAL_REV" >&2
	exit 1
fi

export GOTOOLCHAIN=$GO_VERSION CGO_ENABLED=0 GOFLAGS= GOEXPERIMENT=

(cd "$perennial" && GOWORK="$perennial/go.work" \
	go build -o "$work/goose" ./goose/cmd/goose)

mkdir -p "$work/mod/txgraph" "$work/config" "$out"
for f in "$root"/wallet/internal/txgraph/*.go; do
	case "$f" in
	*_test.go) ;;
	*) cp "$f" "$work/mod/txgraph/" ;;
	esac
done
printf 'module github.com/btcsuite/btcwallet/wallet/internal\n\ngo 1.26\n' \
	>"$work/mod/go.mod"

(cd "$work/mod" && GOWORK=off "$work/goose" -configdir "$work/config" \
	-out "$out" -dir "$work/mod" "$PKG")

lean="$out/github_com/btcsuite/btcwallet/wallet/internal/txgraph.lean"
count=$(grep -c '\.impl ' "$lean" || true)
echo "Goose translated $count function bodies into $lean"
