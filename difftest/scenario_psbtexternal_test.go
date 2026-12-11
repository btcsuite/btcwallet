//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffPsbtExternal covers a PSBT the wallet funds and signs but
// does not broadcast first, the sequence the fuzzer found (seed
// 3985739718289108018, steps 95, 98, 99, 103). Both wallets fund the same
// two chained PSBTs; the first pays one output to a wallet address and the
// second spends the first's change. Each is broadcast by the old wallet
// only and then published by both, as lnd does when a caller hands it a
// transaction another party already broadcast.
//
// The new kvdb wallet does not deliver FundPsbt change to the chain filter
// (wallet/tx_creator.go watchAuthoredChange skips kvdb), and its publish of
// a transaction the mempool already has records it without registering its
// outputs (wallet/tx_publisher.go broadcastTx returns on ErrTxAlreadyKnown).
// Nothing then ties the second transaction to the wallet's watch set, so
// new keeps it unconfirmed after it confirms.
func TestWalletDiffPsbtExternal(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)

	const bug = "KNOWN BUG (ledger A4, fuzz F7): new kvdb keeps a " +
		"confirmed PSBT spend unconfirmed when the PSBT change was " +
		"never watched and the tx was first broadcast elsewhere"
	for _, prefix := range []string{
		"mined", "restarted", "mined2", "third",
	} {
		p.waiveUnfixed(prefix, bug)
	}

	seed := bytes.Repeat([]byte{0x7e}, 32)
	birthday := time.Now().Add(-2 * time.Hour)
	open := func() {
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
	}
	open()

	addr := func(typ string) string {
		raw := p.same("new_address", "new_address", map[string]any{
			"type": typ, "account": "default",
		})
		var a string
		require.NoError(t, json.Unmarshal(raw, &a))

		return a
	}
	chain.pay(addr("p2wkh"), 2*btcutil.SatoshiPerBitcoin)
	chain.mine(1)
	p.waitSynced(chain)

	foreign := chain.foreignScript()
	own := fmt.Sprintf("%x", addrScript(t, addr("np2wkh")))

	// fundAndBroadcast funds a template on both wallets, signs and
	// finalizes it on the old wallet, broadcasts it through old, waits
	// for both to see it, and then has both publish it.
	fundAndBroadcast := func(step string, publishBoth bool,
		outs ...*wire.TxOut) string {

		tx := wire.NewMsgTx(2)
		for _, o := range outs {
			tx.AddTxOut(o)
		}
		raw := p.sameNorm(step+"/fund", "fund_psbt", map[string]any{
			"psbt": psbtB64(t, tx), "min_confs": 1,
			"fee_rate_kw": 2500, "account": "default",
		}, psbtTaprootReason, normTaprootInputs)
		var funded struct {
			B64 string `json:"b64"`
		}
		require.NoError(t, json.Unmarshal(raw, &funded))

		r, err := p.old.call("finalize_psbt", map[string]any{
			"psbt": funded.B64, "account": "default",
		})
		require.NoError(t, err)
		require.True(t, r.OK, r.Err)
		var final struct {
			Hex string `json:"hex"`
		}
		require.NoError(t, json.Unmarshal(r.Result, &final))

		r, err = p.old.call("publish", map[string]any{"tx": final.Hex})
		require.NoError(t, err)
		require.True(t, r.OK, r.Err)
		txid := decodeTx(t, final.Hex).TxHash().String()

		// New may never see it on its own; give it time, then let
		// both publish it the way lnd would when publishBoth is set.
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			r, err := p.new.call("tx_details", map[string]any{
				"txid": txid,
			})
			require.NoError(t, err)
			if r.OK {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if publishBoth {
			p.same(step+"/publish", "publish", map[string]any{
				"tx": final.Hex,
			})
		}

		return txid
	}

	state := func(prefix string, txids ...string) {
		p.same(prefix+"/unspent", "unspent", map[string]any{
			"min_confs": 0, "max_confs": 9999,
		})
		for _, confs := range []int32{0, 1} {
			p.same(fmt.Sprintf("%s/balance/%d", prefix, confs),
				"balance", map[string]any{"confs": confs})
		}
		for i, txid := range txids {
			p.sameNorm(fmt.Sprintf("%s/tx_details/%d", prefix, i),
				"tx_details", map[string]any{"txid": txid},
				timestampReason, dropKey("timestamp"))
		}
	}

	// The first PSBT pays one output back to the wallet, so both
	// wallets learn it from the block; its change is never watched by
	// new.
	scriptOwn := addrScriptHex(t, own)
	first := fundAndBroadcast("first", true,
		wire.NewTxOut(1643, scriptOwn),
		wire.NewTxOut(3697, addrScriptHex(t, foreign)),
	)
	chain.mine(1)
	p.waitSynced(chain)
	state("first-mined", first)

	// The second spends the first's change and pays only foreign
	// scripts plus its own new change.
	second := fundAndBroadcast("second", true,
		wire.NewTxOut(20_000_000, addrScriptHex(t, foreign)),
	)
	state("second-unmined", first, second)

	chain.mine(1)
	p.waitSynced(chain)
	time.Sleep(2 * time.Second)
	state("mined", first, second)

	chain.mine(1)
	p.waitSynced(chain)
	state("mined2", first, second)

	// The third spends the second's change and is never handed to new
	// at all, as when another party broadcasts a PSBT lnd only signed.
	third := fundAndBroadcast("third", false,
		wire.NewTxOut(30_000_000, addrScriptHex(t, foreign)),
	)
	chain.mine(1)
	p.waitSynced(chain)
	time.Sleep(2 * time.Second)
	state("third", first, second, third)

	p.restart()
	open()
	state("restarted", first, second, third)
}

// addrScriptHex decodes a hex output script.
func addrScriptHex(t *testing.T, s string) []byte {
	t.Helper()

	var b []byte
	_, err := fmt.Sscanf(s, "%x", &b)
	require.NoError(t, err)

	return b
}
