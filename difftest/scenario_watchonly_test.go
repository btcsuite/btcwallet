//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffWatchOnlyUpgrade covers a remote-signer node upgrading: a
// watch-only wallet.db created by old lnd's createwatchonly (account xpubs
// imported with a zero master key fingerprint) is opened by new lnd. In
// remote-signer mode lnd signs every wallet input through
// FetchDerivationInfo, so new lnd must still produce derivation info for the
// coins old lnd received.
func TestWalletDiffWatchOnlyUpgrade(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)
	p.waivers["last_unused"] = basicWaivers["last_unused"]
	p.waivers["fetch_tx"] = basicWaivers["fetch_tx"]

	seed := bytes.Repeat([]byte{0x29}, 32)
	birthday := time.Now().Add(-2 * time.Hour)
	dirA := filepath.Join(dir, "w-a")

	watchArgs := func(d string) map[string]any {
		a := chain.openArgs(d, seed, birthday)
		a["watch_only"] = true

		return a
	}

	old := p.old
	call := func(op string, args any) json.RawMessage {
		t.Helper()

		r, err := old.call(op, args)
		require.NoError(t, err)
		require.True(t, r.OK, "old %s: %s", op, r.Err)

		return r.Result
	}

	// Phase 1: old lnd creates the watch-only wallet and receives coins on
	// each address type lnd uses.
	call("open", watchArgs(dirA))
	height, hash := chain.tip()
	call("wait_block", map[string]any{
		"height": height, "hash": hash.String(), "seconds": 120,
	})

	for i, typ := range []string{"p2wkh", "np2wkh", "p2tr"} {
		var addr string
		require.NoError(t, json.Unmarshal(call("new_address",
			map[string]any{"type": typ, "account": "default"}), &addr))
		chain.pay(addr, btcutil.Amount(20_000_000*(i+1)))
	}
	chain.mine(1)
	height, hash = chain.tip()
	call("wait_block", map[string]any{
		"height": height, "hash": hash.String(), "seconds": 120,
	})

	var utxos []struct {
		PkScript string `json:"pk_script"`
	}
	require.NoError(t, json.Unmarshal(call("unspent", map[string]any{
		"min_confs": 1, "max_confs": 9999,
	}), &utxos))
	require.Len(t, utxos, 3)

	// Old lnd hands out derivation info for every coin.
	for _, u := range utxos {
		call("derivation", map[string]any{"pk_script": u.PkScript})
	}

	// Phase 2: old lnd keeps the original, new lnd opens a copy.
	p.restart()
	dirB := filepath.Join(dir, "w-b")
	copyDir(t, dirA, dirB)

	r1, err := p.old.call("open", watchArgs(dirA))
	require.NoError(t, err)
	require.True(t, r1.OK, "old open: %s", r1.Err)
	r2, err := p.new.call("open", watchArgs(dirB))
	require.NoError(t, err)
	require.True(t, r2.OK, "new open: %s", r2.Err)
	p.waitSynced(chain)

	p.same("watchonly/unspent", "unspent", map[string]any{
		"min_confs": 1, "max_confs": 9999,
	})
	for _, u := range utxos {
		p.same("watchonly/derivation/"+u.PkScript, "derivation",
			map[string]any{"pk_script": u.PkScript})
	}
}
