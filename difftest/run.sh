#!/bin/sh
# run.sh builds the old and new drivers inside the two lnd trees and runs the
# differential scenarios. LND_OLD and LND_NEW name lnd checkouts from before
# and after the btcwallet adoption; OUT keeps wallets, logs and reports.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
: "${LND_OLD:?set LND_OLD to an lnd tree before btcwallet adoption}"
: "${LND_NEW:?set LND_NEW to an lnd tree after btcwallet adoption}"
: "${OUT:=$(mktemp -d)}"
mkdir -p "$OUT/bin"
for v in old new; do
	eval tree=\$LND_$(echo $v | tr a-z A-Z)
	rm -rf "$tree/cmd/walletdiffdriver"
	mkdir -p "$tree/cmd/walletdiffdriver"
	cp "$here"/driver/*.go "$tree/cmd/walletdiffdriver/"
	(cd "$tree" && go build -tags "walletdiff_$v" \
		-o "$OUT/bin/driver-$v" ./cmd/walletdiffdriver)
done
cd "$here"
WALLETDIFF_OLD="$OUT/bin/driver-old" WALLETDIFF_NEW="$OUT/bin/driver-new" \
	WALLETDIFF_OUT="$OUT" go test -tags walletdiff . -count=1 -v \
	-timeout "${TIMEOUT:-30m}" "$@"
