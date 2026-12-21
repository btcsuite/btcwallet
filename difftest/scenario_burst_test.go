//go:build walletdiff

package difftest

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestWalletDiffBlockBurst checks that a wallet survives a burst of blocks
// larger than the chain event buffer. The new syncer drops a subscription
// whose 100-event block buffer overflows and then stops the wallet for good
// (wallet/wallet_syncer.go handleSubClosed, wallet/manager.go mainLoop), so
// a burst that outruns the syncer would leave lnd with a stopped wallet.
// Bursts are mined both while the wallets are idle at the tip and while they
// are still catching up from an old birthday.
func TestWalletDiffBlockBurst(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)

	seed := bytes.Repeat([]byte{0x33}, 32)

	// A birthday at the start of the chain makes both wallets scan every
	// block on open.
	birthday := time.Unix(1296688602, 0)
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

	// Burst while catching up.
	chain.mine(400)
	p.waitSynced(chain)
	p.same("burst/catchup/new_address", "new_address",
		map[string]any{"type": "p2wkh", "account": "default"})

	// Bursts at the tip, each well past the buffer.
	for i, n := range []uint32{150, 300} {
		chain.mine(n)
		p.waitSynced(chain)

		// New commits the tip a moment before it marks itself synced,
		// and with the overflow fix it gets there through a sync loop
		// restart, so give the flag the ten seconds the fuzzer's state
		// checks allow. A stopped wallet never reports synced.
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			oldR, newR := p.both("is_synced", nil)
			if equivalent(oldR, newR) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		p.same(fmt.Sprintf("burst/tip-%d/is_synced", i), "is_synced",
			nil)
		p.same(fmt.Sprintf("burst/tip-%d/balance", i), "balance",
			map[string]any{"confs": 1})
	}
}
