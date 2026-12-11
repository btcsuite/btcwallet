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

// TestWalletDiffSeedRestore covers lnd's seed restore: a node recreates its
// wallet from the aezeed with a recovery window and must find every coin the
// original wallet received. Old lnd builds history on one wallet, then old
// and new lnd each restore the same seed into an empty directory, and both
// restored wallets must agree with each other and hold every coin the
// original held.
func TestWalletDiffSeedRestore(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)
	p.waivers["last_unused"] = basicWaivers["last_unused"]
	p.waivers["fetch_tx"] = basicWaivers["fetch_tx"]

	seed := bytes.Repeat([]byte{0x3b}, 32)
	birthday := time.Now().Add(-2 * time.Hour)
	dirA := filepath.Join(dir, "w-orig")

	old := p.old
	call := func(op string, args any) json.RawMessage {
		t.Helper()

		r, err := old.call(op, args)
		require.NoError(t, err)
		require.True(t, r.OK, "old %s: %s", op, r.Err)

		return r.Result
	}
	str := func(raw json.RawMessage) string {
		var s string
		require.NoError(t, json.Unmarshal(raw, &s))

		return s
	}
	waitTip := func() {
		height, hash := chain.tip()
		call("wait_block", map[string]any{
			"height": height, "hash": hash.String(), "seconds": 120,
		})
	}

	// Phase 1: the original wallet receives on every address type, with
	// a gap of unused addresses inside the recovery window, on change
	// addresses, and spends once so a restored wallet must also learn
	// about a spent output.
	call("open", chain.openArgs(dirA, seed, birthday))
	waitTip()

	var funded []string
	for _, typ := range []string{"p2wkh", "np2wkh", "p2tr"} {
		var addrs []string
		for i := 0; i < 16; i++ {
			addrs = append(addrs, str(call("new_address",
				map[string]any{"type": typ, "account": "default"})))
		}
		funded = append(funded, addrs[0], addrs[1], addrs[15])
		change := str(call("new_address", map[string]any{
			"type": typ, "change": true, "account": "default",
		}))
		funded = append(funded, change)
	}
	for i, a := range funded {
		chain.pay(a, btcutil.Amount(3_000_000*(i+1)))
	}
	chain.mine(2)
	waitTip()

	call("send_outputs", map[string]any{
		"outputs": []map[string]any{{
			"value": 4_000_000, "pk_script": chain.foreignScript(),
		}},
		"fee_rate_kw": 2500, "min_confs": 1, "label": "pre-restore",
	})
	chain.mine(1)
	waitTip()

	var orig []json.RawMessage
	require.NoError(t, json.Unmarshal(call("unspent", map[string]any{
		"min_confs": 1, "max_confs": 9999,
	}), &orig))
	require.NotEmpty(t, orig)

	// Phase 2: both versions restore the seed into empty directories.
	p.restart()
	for _, c := range []struct {
		n   *node
		dir string
	}{
		{p.old, filepath.Join(dir, "w-restore-old")},
		{p.new, filepath.Join(dir, "w-restore-new")},
	} {
		r, err := c.n.call("open", chain.openArgs(c.dir, seed, birthday))
		require.NoError(t, err)
		require.True(t, r.OK, "%s open: %s", c.n.name, r.Err)
	}
	p.waitSynced(chain)

	unspent := p.same("restored/unspent-confirmed", "unspent",
		map[string]any{"min_confs": 1, "max_confs": 9999})

	var restored []json.RawMessage
	require.NoError(t, json.Unmarshal(unspent, &restored))
	require.Len(t, restored, len(orig),
		"restore lost coins the original wallet holds")

	p.compareState("restored", funded)
}
