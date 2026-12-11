//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffReorg checks that both versions apply chain reorganizations
// to the wallet the same way. lnd relies on the wallet dropping outputs
// whose creating transaction was reorged out or double spent, and on it
// reporting re-confirmed transactions at their new heights; a wallet that
// keeps a conflicted output would offer it to coin selection, and lnd would
// then build a channel funding or sweep transaction that can never confirm.
//
// The wallets follow the main miner. A second node shares the chain up to a
// split point, mines a longer branch on its own, and is then reconnected so
// the main miner reorganizes to it. Three cases run:
//
//   - R1: a confirmed deposit is reorged out, falls back to unconfirmed,
//     and re-confirms at a new height.
//   - R2: a wallet spend and a child spending its change are confirmed on
//     the main branch, while the fork confirms a different, signed spend of
//     the same coin. Both versions must drop the spend and its child and
//     credit the conflicting spend's change.
//   - R3: a six block reorg of a spend and a deposit, which return to the
//     mempool and re-confirm.
func TestWalletDiffReorg(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)

	for k, v := range basicWaivers {
		p.waivers[k] = v
	}

	seed := bytes.Repeat([]byte{0x5a}, 32)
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

	foreign := chain.foreignScript()
	newAddr := func(step string) string {
		raw := p.same(step, "new_address", map[string]any{
			"type": "p2wkh", "account": "default",
		})
		var a string
		require.NoError(t, json.Unmarshal(raw, &a))

		return a
	}

	fork := chain.newForkMiner(dir)

	// R1: a deposit reorged out and re-confirmed.
	addr1 := newAddr("r1/new_address")
	dep1 := chain.pay(addr1, 3*btcutil.SatoshiPerBitcoin).String()
	chain.mine(1)
	p.waitSynced(chain)
	p.reorgState("r1/before", dep1)

	fork.mine(3)
	fork.reorg()
	p.waitSynced(chain)
	p.reorgState("r1/reorged", dep1)

	chain.mine(1)
	p.waitSynced(chain)
	p.reorgState("r1/reconfirmed", dep1)

	// R2: a confirmed spend and its child lose to a conflicting spend.
	addr2 := newAddr("r2/new_address")
	dep2 := chain.pay(addr2, 5*btcutil.SatoshiPerBitcoin).String()
	chain.mine(1)
	p.waitSynced(chain)
	coin := p.outpointOf(dep2, addr2)
	fork.split()

	// The conflicting spend is built and signed by the new wallet but not
	// published. The old wallet derives the change address first so both
	// watch it.
	conflict := p.lockstepCreate(p.new, map[string]any{
		"outpoints": []string{coin},
		"outputs": []map[string]any{{
			"value": 150_000_000, "pk_script": foreign,
		}},
		"fee_rate_kw": 2500, "min_confs": 1,
	})

	// The spend that the main branch confirms, from the old wallet.
	spend := p.lockstepSend(p.old, map[string]any{
		"outpoints": []string{coin},
		"outputs": []map[string]any{{
			"value": 100_000_000, "pk_script": foreign,
		}},
		"fee_rate_kw": 2500, "min_confs": 1,
	})
	chain.mine(1)
	p.waitSynced(chain)

	// A child spending the spend's change, from the new wallet.
	child := p.lockstepSend(p.new, map[string]any{
		"outpoints": []string{p.changeOutpoint(spend.Txid)},
		"outputs": []map[string]any{{
			"value": 50_000_000, "pk_script": foreign,
		}},
		"fee_rate_kw": 2500, "min_confs": 1,
	})
	chain.mine(1)
	p.waitSynced(chain)
	p.reorgState("r2/before", dep2, spend.Txid, child.Txid,
		conflict.Txid)

	fork.mine(1, conflict.Hex)
	fork.mine(3)
	fork.reorg()
	p.waitSynced(chain)
	p.reorgState("r2/conflicted", dep2, spend.Txid, child.Txid,
		conflict.Txid)
	p.requireConflictResolved(spend.Txid, child.Txid, conflict.Txid)

	// Spending the conflicted change must fail the same way, and the coin
	// is no longer offered to coin selection.
	p.same("r2/spend-conflicted-change", "create_tx", map[string]any{
		"outpoints": []string{p.changeOutpointFrom(child.Hex)},
		"outputs": []map[string]any{{
			"value": 10_000_000, "pk_script": foreign,
		}},
		"fee_rate_kw": 2500, "min_confs": 0, "dry_run": true,
	})
	p.same("r2/create-after", "create_tx", map[string]any{
		"outputs": []map[string]any{{
			"value": 10_000_000, "pk_script": foreign,
		}},
		"fee_rate_kw": 2500, "min_confs": 0, "dry_run": true,
	})

	chain.mine(1)
	p.waitSynced(chain)
	p.reorgState("r2/settled", dep2, spend.Txid, child.Txid,
		conflict.Txid)

	// R3: a deeper reorg returns a spend and a deposit to the mempool.
	fork.split()
	addr3 := newAddr("r3/new_address")
	dep3 := chain.pay(addr3, 2*btcutil.SatoshiPerBitcoin).String()
	spend3 := p.lockstepSend(p.old, map[string]any{
		"outputs": []map[string]any{{
			"value": 40_000_000, "pk_script": foreign,
		}},
		"fee_rate_kw": 2500, "min_confs": 1,
	})
	chain.mine(1)
	chain.mine(2)
	p.waitSynced(chain)
	p.reorgState("r3/before", dep3, spend3.Txid)

	fork.mine(6)
	fork.reorg()
	p.waitSynced(chain)
	p.reorgState("r3/reorged", dep3, spend3.Txid)

	chain.mine(1)
	p.waitSynced(chain)
	p.reorgState("r3/reconfirmed", dep3, spend3.Txid)

	// The reorged state must survive a restart.
	p.restart()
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
	p.reorgState("restart", dep1, dep2, spend.Txid, child.Txid,
		conflict.Txid, dep3, spend3.Txid)
}

// split waits for the fork node to reach the main miner's tip and then
// disconnects it, so the two can build competing branches from there.
func (f *forkMiner) split() {
	f.c.t.Helper()

	height, hash := f.c.tip()
	f.waitTip(f.miner, height, hash)
	f.disconnect()
}

// reorgState compares everything a reorg can change: the UTXO set, balances
// at each depth, history, and each named transaction's details.
func (p *pair) reorgState(prefix string, txids ...string) {
	p.t.Helper()

	p.same(prefix+"/unspent", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	for _, confs := range []int32{0, 1, 3} {
		p.same(fmt.Sprintf("%s/balance/%d", prefix, confs), "balance",
			map[string]any{"confs": confs})
	}
	p.sameNorm(prefix+"/list_txs", "list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "max": 1000,
	}, timestampReason, normListTimestamps)
	for i, txid := range txids {
		p.sameNorm(fmt.Sprintf("%s/tx_details/%d", prefix, i),
			"tx_details", map[string]any{"txid": txid},
			timestampReason, dropKey("timestamp"))
	}
}

// sentTx is a transaction one wallet built.
type sentTx struct {
	Txid string `json:"txid"`
	Hex  string `json:"hex"`
}

// lockstepSend has actor send the outputs while the other wallet derives the
// change address the actor will use, so both keep the same derivation state
// and both watch the change. Labels are not used. It waits until both
// wallets see the transaction.
func (p *pair) lockstepSend(actor *node, args map[string]any) sentTx {
	p.t.Helper()

	derived := p.observerChange(actor)

	r, err := actor.call("send_outputs", args)
	require.NoError(p.t, err)
	require.True(p.t, r.OK, "%s send_outputs: %s", actor.name, r.Err)

	var sent sentTx
	require.NoError(p.t, json.Unmarshal(r.Result, &sent))
	p.requireChangeTo(sent.Hex, derived)
	p.waitMempool(sent.Txid)

	return sent
}

// lockstepCreate is lockstepSend for a signed transaction that is not
// published.
func (p *pair) lockstepCreate(actor *node, args map[string]any) sentTx {
	p.t.Helper()

	derived := p.observerChange(actor)

	r, err := actor.call("create_tx", args)
	require.NoError(p.t, err)
	require.True(p.t, r.OK, "%s create_tx: %s", actor.name, r.Err)

	var sent sentTx
	require.NoError(p.t, json.Unmarshal(r.Result, &sent))
	require.NotEmpty(p.t, sent.Hex, "create_tx returned no signed tx")
	p.requireChangeTo(sent.Hex, derived)

	return sent
}

// observerChange derives the next P2TR change address on the wallet that is
// not actor and returns it.
func (p *pair) observerChange(actor *node) string {
	p.t.Helper()

	observer := p.new
	if actor == p.new {
		observer = p.old
	}
	r, err := observer.call("new_address", map[string]any{
		"type": "p2tr", "change": true, "account": "default",
	})
	require.NoError(p.t, err)
	require.True(p.t, r.OK, r.Err)

	var a string
	require.NoError(p.t, json.Unmarshal(r.Result, &a))

	return a
}

// requireChangeTo checks that the transaction pays the address the observer
// derived, which proves the two wallets are still in lockstep.
func (p *pair) requireChangeTo(txHexStr, addr string) {
	p.t.Helper()

	tx := decodeTx(p.t, txHexStr)
	for _, out := range tx.TxOut {
		_, addrs, _, err := txscript.ExtractPkScriptAddrs(
			out.PkScript, regtest,
		)
		if err == nil && len(addrs) == 1 &&
			addrs[0].String() == addr {

			return
		}
	}
	p.t.Fatalf("tx pays no output to observer change %s; wallets are "+
		"out of lockstep", addr)
}

// outpointOf returns the outpoint of txid that pays addr, from the old
// wallet's UTXO list.
func (p *pair) outpointOf(txid, addr string) string {
	p.t.Helper()

	r, err := p.old.call("unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	require.NoError(p.t, err)
	require.True(p.t, r.OK, r.Err)

	var want string
	if addr != "" {
		a, err := address.DecodeAddress(addr, regtest)
		require.NoError(p.t, err)
		script, err := txscript.PayToAddrScript(a)
		require.NoError(p.t, err)
		want = hex.EncodeToString(script)
	}

	var list []struct {
		Outpoint string `json:"outpoint"`
		PkScript string `json:"pk_script"`
	}
	require.NoError(p.t, json.Unmarshal(r.Result, &list))
	for _, u := range list {
		if len(u.Outpoint) > 64 && u.Outpoint[:64] == txid &&
			(want == "" || u.PkScript == want) {

			return u.Outpoint
		}
	}
	p.t.Fatalf("no unspent output of %s to %q in %s", txid, addr,
		r.Result)

	return ""
}

// changeOutpoint returns the wallet-owned output of txid.
func (p *pair) changeOutpoint(txid string) string {
	p.t.Helper()

	return p.outpointOf(txid, "")
}

// changeOutpointFrom returns the outpoint of the first P2TR output of a
// transaction, which is the wallet's change in this scenario since every
// payment goes to a P2WKH or P2PKH script.
func (p *pair) changeOutpointFrom(txHexStr string) string {
	p.t.Helper()

	tx := decodeTx(p.t, txHexStr)
	for i, out := range tx.TxOut {
		if txscript.IsPayToTaproot(out.PkScript) {
			return fmt.Sprintf("%s:%d", tx.TxHash(), i)
		}
	}
	p.t.Fatalf("tx %s has no P2TR output", tx.TxHash())

	return ""
}

// decodeTx parses a hex transaction.
func decodeTx(t *testing.T, s string) *wire.MsgTx {
	t.Helper()

	raw, err := hex.DecodeString(s)
	require.NoError(t, err)
	tx := wire.NewMsgTx(2)
	require.NoError(t, tx.Deserialize(bytes.NewReader(raw)))

	return tx
}

// requireConflictResolved checks the result both versions agreed on rather
// than only that they agreed: the losing spend and its child no longer fund
// any unspent output or appear as unconfirmed history, and the winning spend
// is confirmed with its change unspent.
func (p *pair) requireConflictResolved(loser, child, winner string) {
	p.t.Helper()

	r, err := p.old.call("unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	require.NoError(p.t, err)
	require.True(p.t, r.OK, r.Err)
	var list []struct {
		Outpoint string `json:"outpoint"`
		Confs    int64  `json:"confs"`
	}
	require.NoError(p.t, json.Unmarshal(r.Result, &list))

	var winnerChange bool
	for _, u := range list {
		txid := u.Outpoint[:64]
		require.NotEqual(p.t, loser, txid, "conflicted spend output "+
			"still unspent")
		require.NotEqual(p.t, child, txid, "child of conflicted "+
			"spend still unspent")
		if txid == winner {
			require.Positive(p.t, u.Confs)
			winnerChange = true
		}
	}
	require.True(p.t, winnerChange, "winning spend's change missing")

	for _, txid := range []string{loser, child} {
		r, err := p.old.call("tx_details", map[string]any{"txid": txid})
		require.NoError(p.t, err)
		p.t.Logf("conflicted %s details: %s", txid[:8], summarize(r))
	}
}
