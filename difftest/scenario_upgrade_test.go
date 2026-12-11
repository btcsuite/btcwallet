//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffUpgrade exercises the path every existing lnd node takes: a
// wallet.db written by old lnd is opened by new lnd. Old lnd builds history,
// the database is copied, and old (on the original) and new (on the copy)
// must then agree on every read and on what they do next. Finally the copy
// new lnd has written to is opened by old lnd again, to check a downgrade.
func TestWalletDiffUpgrade(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)
	p.waivers["last_unused"] = basicWaivers["last_unused"]
	p.waivers["fetch_tx"] = basicWaivers["fetch_tx"]

	seed := bytes.Repeat([]byte{0x17}, 32)
	birthday := time.Now().Add(-2 * time.Hour)
	dirA := filepath.Join(dir, "w-a")

	// Phase 1: old lnd alone builds a wallet with every kind of record lnd
	// keeps.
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

	call("open", chain.openArgs(dirA, seed, birthday))
	height, hash := chain.tip()
	call("wait_block", map[string]any{
		"height": height, "hash": hash.String(), "seconds": 120,
	})

	for fam := uint32(0); fam < 8; fam++ {
		for i := 0; i < 3; i++ {
			call("derive_next_key", map[string]any{"family": fam})
		}
	}

	var addrs []string
	for _, typ := range []string{"p2wkh", "np2wkh", "p2tr"} {
		for i := 0; i < 3; i++ {
			addrs = append(addrs, str(call("new_address",
				map[string]any{"type": typ, "account": "default"})))
		}
		call("new_address", map[string]any{
			"type": typ, "change": true, "account": "default",
		})
	}
	for i, a := range addrs {
		chain.pay(a, btcutil.Amount(10_000_000*(i+1)))
	}
	chain.mine(3)
	height, hash = chain.tip()
	call("wait_block", map[string]any{
		"height": height, "hash": hash.String(), "seconds": 120,
	})

	foreign := chain.foreignScript()
	sent := call("send_outputs", map[string]any{
		"outputs": []map[string]any{{
			"value": 15_000_000, "pk_script": foreign,
		}},
		"fee_rate_kw": 2500, "min_confs": 1, "label": "pre-upgrade",
	})
	var spend struct {
		Txid string `json:"txid"`
	}
	require.NoError(t, json.Unmarshal(sent, &spend))
	chain.mine(1)

	// An unconfirmed spend and an unconfirmed deposit stay in the
	// mempool across the upgrade.
	sent = call("send_outputs", map[string]any{
		"outputs": []map[string]any{{
			"value": 5_000_000, "pk_script": foreign,
		}},
		"fee_rate_kw": 2500, "min_confs": 1, "label": "unconfirmed-out",
	})
	var unconfOut struct {
		Txid string `json:"txid"`
	}
	require.NoError(t, json.Unmarshal(sent, &unconfOut))
	unconfIn := chain.pay(addrs[0], 7_000_000)

	importKey, _ := btcec.NewPrivateKey()
	importHex := hex.EncodeToString(importKey.PubKey().SerializeCompressed())
	call("import_pubkey", map[string]any{
		"pubkey": importHex, "addr_type": "p2wkh",
	})
	call("import_tapscript", map[string]any{
		"pubkey": importHex, "pk_script": "51",
	})

	// An active lease that must survive the upgrade.
	var utxos []struct {
		Outpoint string `json:"outpoint"`
	}
	require.NoError(t, json.Unmarshal(call("unspent", map[string]any{
		"min_confs": 1, "max_confs": 9999,
	}), &utxos))
	require.NotEmpty(t, utxos)
	leaseID := hex.EncodeToString(bytes.Repeat([]byte{0xcc}, 32))
	call("lease", map[string]any{
		"lock_id": leaseID, "outpoint": utxos[0].Outpoint,
		"seconds": 3600,
	})

	// Wait for both mempool transactions before closing.
	for _, txid := range []string{unconfOut.Txid, unconfIn.String()} {
		deadline := time.Now().Add(30 * time.Second)
		for {
			r, err := old.call("tx_details", map[string]any{"txid": txid})
			require.NoError(t, err)
			if r.OK && string(r.Result) != "null" {
				break
			}
			require.True(t, time.Now().Before(deadline),
				"old wallet never saw %s", txid)
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Phase 2: copy the old wallet and open the original with old lnd
	// and the copy with new lnd.
	p.restart()
	dirB := filepath.Join(dir, "w-b")
	copyDir(t, dirA, dirB)

	openBoth := func(oldDir, newDir string) {
		r1, err := p.old.call("open", chain.openArgs(
			oldDir, seed, birthday,
		))
		require.NoError(t, err)
		require.True(t, r1.OK, "old open: %s", r1.Err)
		r2, err := p.new.call("open", chain.openArgs(
			newDir, seed, birthday,
		))
		require.NoError(t, err)
		require.True(t, r2.OK, "new open: %s", r2.Err)
		p.waitSynced(chain)
	}
	openBoth(dirA, dirB)

	p.compareState("upgraded", spend.Txid, unconfOut.Txid,
		unconfIn.String(), addrs)

	// Index continuation: the next keys and addresses after the upgrade
	// must be the ones old lnd would have handed out.
	for fam := uint32(0); fam < 10; fam++ {
		p.same(fmt.Sprintf("upgraded/derive_next_key/%d", fam),
			"derive_next_key", map[string]any{"family": fam})
	}
	for _, typ := range []string{"p2wkh", "np2wkh", "p2tr"} {
		p.same("upgraded/new_address/"+typ, "new_address",
			map[string]any{"type": typ, "account": "default"})
		p.same("upgraded/new_change/"+typ, "new_address",
			map[string]any{
				"type": typ, "change": true, "account": "default",
			})
	}

	// The lease written by old lnd must still bind on new lnd.
	otherID := hex.EncodeToString(bytes.Repeat([]byte{0xdd}, 32))
	p.same("upgraded/lease-conflict", "lease", map[string]any{
		"lock_id": otherID, "outpoint": utxos[0].Outpoint,
		"seconds": 600,
	})
	p.same("upgraded/lease-renew", "lease", map[string]any{
		"lock_id": leaseID, "outpoint": utxos[0].Outpoint,
		"seconds": 600,
	})

	// Confirm the mempool transactions and compare again.
	chain.mine(1)
	p.waitSynced(chain)
	p.compareState("upgraded-mined", spend.Txid, unconfOut.Txid,
		unconfIn.String(), addrs)

	// Phase 3: downgrade. Open the copy new lnd wrote with old lnd and
	// compare it with old lnd on the original.
	p.restart()
	dirC := filepath.Join(dir, "w-c")
	copyDir(t, dirB, dirC)
	r, err := p.new.call("version", nil)
	require.NoError(t, err)
	require.True(t, r.OK)

	// The "new" process is idle in this phase; the comparison is old
	// lnd on dirA against old lnd on dirC, run through a second old
	// process.
	p.downgrade(t, chain, dirA, dirC, seed, birthday, spend.Txid,
		unconfOut.Txid, unconfIn.String(), addrs)
}

// compareState compares every read lnd makes of wallet state.
func (p *pair) compareState(prefix string, txids ...any) {
	p.t.Helper()

	var addrs []string
	var ids []string
	for _, v := range txids {
		switch x := v.(type) {
		case string:
			ids = append(ids, x)
		case []string:
			addrs = x
		}
	}

	p.sameNorm(prefix+"/accounts", "accounts", map[string]any{},
		accountsReason, normAccounts)
	leased := p.leasedAddrs()
	p.sameNorm(prefix+"/addresses", "addresses", map[string]any{},
		accountsReason+"; "+leasedBalanceReason, func(v any) any {
			return normAddrBalances(normAccounts(v), leased)
		})
	p.same(prefix+"/unspent", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	for _, confs := range []int32{0, 1, 3} {
		p.same(fmt.Sprintf("%s/balance/%d", prefix, confs), "balance",
			map[string]any{"confs": confs})
	}
	p.same(prefix+"/leases", "leases", nil)
	p.sameNorm(prefix+"/list_txs", "list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "max": 1000,
	}, timestampReason, normListTimestamps)
	for i, id := range ids {
		p.sameNorm(fmt.Sprintf("%s/tx_details/%d", prefix, i),
			"tx_details", map[string]any{"txid": id},
			timestampReason, dropKey("timestamp"))
	}
	for i, a := range addrs {
		p.sameNorm(fmt.Sprintf("%s/addr_info/%d", prefix, i),
			"addr_info", map[string]any{"addr": a},
			derivationReason, normDerivation)
	}
	for _, fam := range []uint32{0, 1, 6} {
		p.same(fmt.Sprintf("%s/derive_priv/%d", prefix, fam),
			"derive_priv", map[string]any{"family": fam, "index": 1})
	}
}

// downgrade opens two old-version wallets, one on the database only old lnd
// has written and one on the database new lnd has written, and requires
// them to agree.
func (p *pair) downgrade(t *testing.T, chain *chainEnv, dirA, dirC string,
	seed []byte, birthday time.Time, txids ...any) {

	t.Helper()

	down := &pair{
		t: t, dir: p.dir, oldBin: p.oldBin, newBin: p.oldBin,
		waivers: p.waivers, gen: 100,
	}
	down.old = startNode(t, "old", p.oldBin,
		filepath.Join(p.dir, "down-a.log"))
	down.new = startNode(t, "old", p.oldBin,
		filepath.Join(p.dir, "down-c.log"))
	down.new.name = "old-on-new-db"

	for _, c := range []struct {
		n   *node
		dir string
	}{{down.old, dirA}, {down.new, dirC}} {
		r, err := c.n.call("open", chain.openArgs(c.dir, seed, birthday))
		require.NoError(t, err)
		require.True(t, r.OK, "%s open: %s", c.n.name, r.Err)
	}
	down.waitSynced(chain)
	down.compareState("downgrade", txids...)

	p.mu.Lock()
	p.divergences = append(p.divergences, down.divergences...)
	p.mu.Unlock()
}

// normListTimestamps drops per-transaction timestamps from a list_txs
// result.
func normListTimestamps(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	txs, _ := m["txs"].([]any)

	c := map[string]any{}
	for k, val := range m {
		c[k] = val
	}
	normTxs := make([]any, 0, len(txs))
	for _, tx := range txs {
		normTxs = append(normTxs, dropKey("timestamp")(tx))
	}
	c["txs"] = normTxs

	return c
}

// copyDir copies a wallet directory's regular files.
func copyDir(t *testing.T, src, dst string) {
	t.Helper()

	require.NoError(t, os.MkdirAll(dst, 0o700))
	entries, err := os.ReadDir(src)
	require.NoError(t, err)
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		in, err := os.Open(filepath.Join(src, e.Name()))
		require.NoError(t, err)
		out, err := os.Create(filepath.Join(dst, e.Name()))
		require.NoError(t, err)
		_, err = io.Copy(out, in)
		require.NoError(t, err)
		require.NoError(t, in.Close())
		require.NoError(t, out.Close())
	}
}

const leasedBalanceReason = "fix: ListAddresses counts leased outputs in " +
	"per-address balances (old: wtxmgr.UnspentOutputs dropped them, " +
	"wtxmgr/tx.go:1118, while WalletBalance counted them)"

// leasedAddrs returns the addresses that hold an output the old wallet
// reports as leased.
func (p *pair) leasedAddrs() map[string]bool {
	p.t.Helper()

	r, err := p.old.call("leases", nil)
	require.NoError(p.t, err)
	require.True(p.t, r.OK, r.Err)

	var leases []struct {
		PkScript string `json:"pk_script"`
	}
	require.NoError(p.t, json.Unmarshal(r.Result, &leases))

	addrs := map[string]bool{}
	for _, l := range leases {
		script, err := hex.DecodeString(l.PkScript)
		require.NoError(p.t, err)
		_, list, _, err := txscript.ExtractPkScriptAddrs(script, regtest)
		require.NoError(p.t, err)
		for _, a := range list {
			addrs[a.String()] = true
		}
	}

	return addrs
}

// normAddrBalances drops the balance of every address in leased from a
// ListAddresses result.
func normAddrBalances(v any, leased map[string]bool) any {
	list, ok := v.([]any)
	if !ok {
		return v
	}

	out := make([]any, 0, len(list))
	for _, item := range list {
		acct, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		c := map[string]any{}
		for k, val := range acct {
			c[k] = val
		}
		addrs, _ := acct["addresses"].([]any)
		normAddrs := make([]any, 0, len(addrs))
		for _, a := range addrs {
			entry, ok := a.(map[string]any)
			if ok && leased[fmt.Sprint(entry["addr"])] {
				a = dropKey("balance")(entry)
			}
			normAddrs = append(normAddrs, a)
		}
		c["addresses"] = normAddrs
		out = append(out, c)
	}

	return out
}
