//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffReconnect checks that both versions keep seeing wallet
// payments after the websocket to btcd drops and reconnects. btcd keeps the
// transaction filter loaded with loadtxfilter per connection, and rpcclient
// replays only the legacy notify* registrations on reconnect, so a wallet
// that relies on loadtxfilter for block-connected transactions would commit
// later blocks without its deposits (audit 09 F1, btcwallet#1539).
func TestWalletDiffReconnect(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)

	// Both drivers reach btcd through a proxy the test can sever.
	proxy := newTCPProxy(t, chain.miner.RPCConfig().Host)

	seed := bytes.Repeat([]byte{0x7e}, 32)
	birthday := time.Now().Add(-2 * time.Hour)
	open := func() {
		for _, c := range []struct {
			n   *node
			dir string
		}{{p.old, "w-old"}, {p.new, "w-new"}} {
			args := chain.openArgs(
				filepath.Join(dir, c.dir), seed, birthday,
			)
			args["rpc_host"] = proxy.addr()

			r, err := c.n.call("open", args)
			require.NoError(t, err)
			require.True(t, r.OK, "%s open: %s", c.n.name, r.Err)
		}
		p.waitSynced(chain)
	}
	open()

	newAddr := func(step string) string {
		raw := p.same(step, "new_address", map[string]any{
			"type": "p2wkh", "account": "default",
		})
		var a string
		require.NoError(t, json.Unmarshal(raw, &a))

		return a
	}

	// Control: a payment before any reconnect.
	addr := newAddr("before/new_address")
	chain.pay(addr, btcutil.SatoshiPerBitcoin)
	chain.mine(1)
	p.waitSynced(chain)
	p.same("before/balance", "balance", map[string]any{"confs": 1})

	for round := 0; round < 2; round++ {
		prefix := fmt.Sprintf("reconnect-%d", round)
		p.waiveUnfixed(prefix, reconnectWaiver)

		// Watch an address and a coin from before the drop, then sever
		// every connection and let rpcclient reconnect.
		addr := newAddr(prefix + "/new_address")
		utxos := p.utxos()
		require.NotEmpty(t, utxos)

		proxy.sever()
		time.Sleep(3 * time.Second)

		// A deposit to the pre-drop address, confirmed.
		chain.pay(addr, btcutil.SatoshiPerBitcoin)
		chain.mine(1)
		p.waitSynced(chain)
		p.same(prefix+"/unspent", "unspent", map[string]any{
			"min_confs": 0, "max_confs": 9999,
		})
		p.same(prefix+"/balance", "balance", map[string]any{
			"confs": 1,
		})
		p.sameNorm(prefix+"/list_txs", "list_txs", map[string]any{
			"start_height": 0, "end_height": -1, "max": 1000,
		}, timestampReason, normListTimestamps)
	}

	// A restart is the only recovery lnd has. It shows whether the
	// deposits missed while the filter was gone come back, or whether the
	// blocks that carried them were committed as scanned for good.
	p.waiveUnfixed("restarted", reconnectWaiver)
	p.restart()
	open()
	chain.mine(1)
	p.waitSynced(chain)
	p.same("restarted/unspent", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	p.same("restarted/balance", "balance", map[string]any{"confs": 1})
}

// reconnectWaiver records the reconnect divergences under the open fix, so the
// scenario tracks the bug until btcwallet#1539 and btcd#2697 land.
const reconnectWaiver = "KNOWN BUG btcwallet#1539: v0.19.0 does not reload " +
	"the btcd tx filter after a websocket reconnect"

// tcpProxy forwards connections to a target and can drop them all at once.
type tcpProxy struct {
	t      *testing.T
	ln     net.Listener
	target string

	mu    sync.Mutex
	conns []net.Conn
}

// newTCPProxy starts a proxy to target on a free local port.
func newTCPProxy(t *testing.T, target string) *tcpProxy {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	p := &tcpProxy{t: t, ln: ln, target: target}
	go p.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		p.sever()
	})

	return p
}

// addr returns the proxy's listening address.
func (p *tcpProxy) addr() string {
	return p.ln.Addr().String()
}

// serve accepts connections until the listener closes.
func (p *tcpProxy) serve() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}

		server, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = client.Close()
			continue
		}

		p.mu.Lock()
		p.conns = append(p.conns, client, server)
		p.mu.Unlock()

		go func() {
			_, _ = io.Copy(server, client)
			_ = server.Close()
		}()
		go func() {
			_, _ = io.Copy(client, server)
			_ = client.Close()
		}()
	}
}

// sever closes every proxied connection, as a network drop would.
func (p *tcpProxy) sever() {
	p.mu.Lock()
	defer p.mu.Unlock()

	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}
