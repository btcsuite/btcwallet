//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffReorgBackoff runs a series of small reorgs a few seconds
// apart, the pattern the fuzzer found (seed 11025972744488442149, 191
// steps), and measures how long each wallet takes to reach the new tip.
//
// In the new wallet a block disconnect that arrives while a catch-up batch
// is being scanned aborts the batch with ErrStateChanged
// (wallet/wallet_syncer.go checkForRollbackBeforeCommit). The sync loop
// treats that as a failure and waits out an exponential backoff
// (wallet/controller.go waitForBackoff) that only resets after ten minutes
// of stable running, so each further reorg doubles the delay before the
// wallet follows the chain again.
func TestWalletDiffReorgBackoff(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)

	p.waivers["caughtup"] = "KNOWN BUG (ledger A12): new's sync loop " +
		"backs off exponentially after each reorg seen mid-batch"

	seed := bytes.Repeat([]byte{0x7f}, 32)
	birthday := time.Now().Add(-2 * time.Hour)
	for _, c := range []struct {
		n   *node
		dir string
	}{{p.old, "w-old"}, {p.new, "w-new"}} {
		r, err := c.n.call("open", chain.openArgs(
			filepath.Join(dir, c.dir), seed, birthday,
		))
		require.NoError(t, err)
		require.True(t, r.OK, "%s open: %s", c.n.name, r.Err)
	}
	p.waitSynced(chain)

	raw := p.same("new_address", "new_address", map[string]any{
		"type": "p2wkh", "account": "default",
	})
	var addr string
	require.NoError(t, json.Unmarshal(raw, &addr))
	chain.pay(addr, btcutil.SatoshiPerBitcoin)
	chain.mine(1)
	p.waitSynced(chain)

	fork := chain.newForkMiner(dir)
	const rounds = 7
	for round := range rounds {
		if round > 0 {
			fork.connect()
			height, hash := chain.tip()
			fork.waitTip(fork.miner, height, hash)
			dropPeers(t, chain, fork)
		}

		// Both branches grow from the same block, and the fork wins by
		// one, so the main node disconnects two blocks.
		chain.mine(2)
		_, err := fork.miner.Client.Generate(3)
		require.NoError(t, err)
		fork.reorg()

		height, hash := chain.tip()
		args := map[string]any{
			"height": height, "hash": hash.String(), "seconds": 15,
		}
		res := map[string]bool{}
		times := map[string]time.Duration{}
		for _, n := range []*node{p.old, p.new} {
			start := time.Now()
			r, err := n.call("wait_block", args)
			require.NoError(t, err)
			res[n.name] = r.OK
			times[n.name] = time.Since(start).Round(time.Millisecond)
		}
		t.Logf("round %d: tip %d, old %v ok=%v, new %v ok=%v", round,
			height, times[p.old.name], res[p.old.name],
			times[p.new.name], res[p.new.name])
		require.True(t, res[p.old.name], "old did not follow the reorg")

		step := fmt.Sprintf("caughtup/%d", round)
		if !res[p.new.name] {
			p.recordCaughtUp(step, args)
		}

		// Let the new wallet finish before the next round so every
		// round starts from a synced wallet.
		p.must("wait_block", map[string]any{
			"height": height, "hash": hash.String(), "seconds": 300,
		})
	}

	p.same("balance", "balance", map[string]any{"min_confs": 1})
}

// recordCaughtUp records that new missed the 15 second catch-up window
// old met, as a divergence under step.
func (p *pair) recordCaughtUp(step string, args map[string]any) {
	p.t.Helper()

	ok := json.RawMessage(`true`)
	missed := json.RawMessage(`false`)
	d := divergence{
		Step: step, Op: "wait_block", Args: args,
		Old: &reply{OK: true, Result: ok},
		New: &reply{OK: true, Result: missed},
	}
	if w, found := p.waivers[waiverKey(step)]; found {
		d.Waiver = w
	}
	p.mu.Lock()
	p.divergences = append(p.divergences, d)
	p.mu.Unlock()
	if d.Waiver == "" {
		p.t.Errorf("DIVERGENCE %s: new did not reach the tip in time",
			step)
	}
}

// dropPeers disconnects the main and fork nodes by peer ID until neither
// lists a peer, which also removes duplicate connections.
func dropPeers(t *testing.T, chain *chainEnv, fork *forkMiner) {
	t.Helper()

	deadline := time.Now().Add(30 * time.Second)
	for {
		var n int
		for _, c := range []*rpcclient.Client{
			chain.miner.Client, fork.miner.Client,
		} {
			peers, err := c.GetPeerInfo()
			require.NoError(t, err)
			for _, peer := range peers {
				n++
				_ = c.Node(btcjson.NDisconnect,
					strconv.FormatInt(int64(peer.ID), 10), nil)
			}
		}
		if n == 0 {
			return
		}
		require.True(t, time.Now().Before(deadline), "nodes still peered")
		time.Sleep(100 * time.Millisecond)
	}
}
