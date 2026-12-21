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

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffBasic runs lnd's wallet surface over a fresh kvdb wallet on
// both versions from the same seed and requires the same observable results:
// key derivation, signing, address allocation, deposits, balances, coin
// selection, leases, publishing, history, labels, PSBT funding and signing,
// imports, and all of it again after a restart.
func TestWalletDiffBasic(t *testing.T) {
	dir := workDir(t)

	chain := newChain(t, dir)
	p := newPair(t, dir)

	for k, v := range basicWaivers {
		p.waivers[k] = v
	}

	seed := bytes.Repeat([]byte{0x42}, 32)
	birthday := time.Now().Add(-2 * time.Hour)
	open := func() {
		r1, err := p.old.call("open", chain.openArgs(
			filepath.Join(dir, "w-old"), seed, birthday,
		))
		require.NoError(t, err)
		require.True(t, r1.OK, "old open: %s", r1.Err)

		r2, err := p.new.call("open", chain.openArgs(
			filepath.Join(dir, "w-new"), seed, birthday,
		))
		require.NoError(t, err)
		require.True(t, r2.OK, "new open: %s", r2.Err)

		p.waitSynced(chain)
	}

	open()

	// Fresh wallet state.
	p.sameNorm("accounts/fresh", "accounts", map[string]any{}, accountsReason, normAccounts)
	p.same("balance/fresh", "balance", map[string]any{"confs": 1})
	p.same("is_synced/fresh", "is_synced", nil)

	// Lightning key families: allocation order, specific derivation,
	// private key agreement, signing and ECDH.
	for fam := uint32(0); fam < 10; fam++ {
		for i := 0; i < 2; i++ {
			p.same(fmt.Sprintf("derive_next_key/%d/%d", fam, i),
				"derive_next_key", map[string]any{"family": fam})
		}
	}
	remote, _ := btcec.NewPrivateKey()
	remotePub := hex.EncodeToString(remote.PubKey().SerializeCompressed())
	for _, fam := range []uint32{0, 1, 3, 6, 7, 9, 255, 256} {
		loc := map[string]any{"family": fam, "index": 3}
		p.same(fmt.Sprintf("derive_key/%d", fam), "derive_key", loc)
		p.same(fmt.Sprintf("derive_priv/%d", fam), "derive_priv", loc)
		p.same(fmt.Sprintf("ecdh/%d", fam), "ecdh", map[string]any{
			"family": fam, "index": 3, "pubkey": remotePub,
		})
		for _, double := range []bool{false, true} {
			args := map[string]any{
				"family": fam, "index": 3, "msg": "differential",
				"double": double,
			}
			p.same(fmt.Sprintf("sign_msg/%d/%v", fam, double),
				"sign_msg", args)
			p.same(fmt.Sprintf("sign_compact/%d/%v", fam, double),
				"sign_compact", args)
			p.same(fmt.Sprintf("sign_schnorr/%d/%v", fam, double),
				"sign_schnorr", args)
		}
	}

	// Address allocation per type, external and change.
	addrs := map[string][]string{}
	for _, typ := range []string{"p2wkh", "np2wkh", "p2tr"} {
		for i := 0; i < 3; i++ {
			raw := p.same(fmt.Sprintf("new_address/%s/%d", typ, i),
				"new_address", map[string]any{
					"type": typ, "account": "default",
				})
			var a string
			require.NoError(t, json.Unmarshal(raw, &a))
			addrs[typ] = append(addrs[typ], a)
		}
		p.same("new_address/change/"+typ, "new_address", map[string]any{
			"type": typ, "change": true, "account": "default",
		})
		p.same("last_unused/"+typ, "last_unused", map[string]any{
			"type": typ, "account": "default",
		})
	}
	for typ, list := range addrs {
		for i, a := range list {
			p.sameNorm(fmt.Sprintf("addr_info/%s/%d", typ, i),
				"addr_info", map[string]any{"addr": a},
				derivationReason, normDerivation)
			p.same(fmt.Sprintf("is_ours/%s/%d", typ, i), "is_ours",
				map[string]any{"addr": a})
		}
	}
	foreign := chain.foreignScript()

	// Deposits: confirmed and unconfirmed, each type. The largest coin is
	// P2WKH so ECDSA-only, deterministic spends are selected later.
	chain.pay(addrs["p2wkh"][0], 5*btcutil.SatoshiPerBitcoin)
	chain.pay(addrs["np2wkh"][0], 2*btcutil.SatoshiPerBitcoin)
	chain.pay(addrs["p2tr"][0], btcutil.SatoshiPerBitcoin/2)
	chain.mine(1)
	p.waitSynced(chain)

	unconfTxid := chain.pay(addrs["p2wkh"][1], btcutil.SatoshiPerBitcoin)
	p.waitMempool(unconfTxid.String())

	p.same("unspent/all", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	p.same("unspent/confirmed", "unspent", map[string]any{
		"min_confs": 1, "max_confs": 9999,
	})
	p.same("unspent/unconfirmed", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 0,
	})
	for _, confs := range []int32{0, 1, 2} {
		p.same(fmt.Sprintf("balance/%d", confs), "balance",
			map[string]any{"confs": confs})
	}
	p.same("tx_details/unconfirmed", "tx_details",
		map[string]any{"txid": unconfTxid.String()})
	p.sameNorm("addresses/default", "addresses", map[string]any{},
		accountsReason, normAccounts)
	p.sameNorm("accounts/funded", "accounts", map[string]any{}, accountsReason, normAccounts)
	p.same("reserve/1", "reserve", map[string]any{"num_reserve": 1})

	// Coin selection without publishing.
	out := []map[string]any{{"value": 100_000_000, "pk_script": foreign}}
	for _, feeRate := range []int64{253, 2500, 50_000} {
		p.same(fmt.Sprintf("create_tx/dry/%d", feeRate), "create_tx",
			map[string]any{
				"outputs": out, "fee_rate_kw": feeRate,
				"min_confs": 1, "dry_run": true,
			})
	}
	p.same("create_tx/insufficient", "create_tx", map[string]any{
		"outputs": []map[string]any{{
			"value": 100 * btcutil.SatoshiPerBitcoin, "pk_script": foreign,
		}},
		"fee_rate_kw": 253, "min_confs": 1, "dry_run": true,
	})
	p.same("create_tx/dust", "create_tx", map[string]any{
		"outputs":     []map[string]any{{"value": 1, "pk_script": foreign}},
		"fee_rate_kw": 253, "min_confs": 1, "dry_run": true,
	})

	// Leases.
	utxos := p.utxos()
	require.NotEmpty(t, utxos)
	op := utxos[0]
	idA := hex.EncodeToString(bytes.Repeat([]byte{0xaa}, 32))
	idB := hex.EncodeToString(bytes.Repeat([]byte{0xbb}, 32))
	p.same("lease/a", "lease", map[string]any{
		"lock_id": idA, "outpoint": op, "seconds": 600,
	})
	p.same("lease/a-renew", "lease", map[string]any{
		"lock_id": idA, "outpoint": op, "seconds": 1200,
	})
	p.same("lease/b-conflict", "lease", map[string]any{
		"lock_id": idB, "outpoint": op, "seconds": 600,
	})
	p.same("release/b-wrong-id", "release", map[string]any{
		"lock_id": idB, "outpoint": op,
	})
	p.same("leases/one", "leases", nil)
	p.same("unspent/with-lease", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	p.same("lease/unknown", "lease", map[string]any{
		"lock_id": idA, "seconds": 600,
		"outpoint": "0000000000000000000000000000000000000000000000000000000000000001:0",
	})
	p.same("release/a", "release", map[string]any{
		"lock_id": idA, "outpoint": op,
	})
	p.same("release/a-again", "release", map[string]any{
		"lock_id": idA, "outpoint": op,
	})
	p.same("leases/none", "leases", nil)

	// Spends. Both versions randomize the change position, so the same
	// spend built twice yields two transactions that conflict. Instead
	// one version acts and both observe; the versions alternate so both
	// SendOutputs paths run. Same seed means both wallets own every
	// input and output either one creates.
	for i, actor := range []*node{p.old, p.new} {
		step := fmt.Sprintf("spend/%s", actor.name)
		observer := p.new
		if actor == p.new {
			observer = p.old
		}

		// The actor derives a fresh P2TR change address inside
		// SendOutputs. The observer derives the same index now so it
		// watches that address before the change output appears.
		r, err := observer.call("new_address", map[string]any{
			"type": "p2tr", "change": true, "account": "default",
		})
		require.NoError(t, err)
		require.True(t, r.OK, r.Err)

		label := fmt.Sprintf("diff-send-%d", i)
		r, err = actor.call("send_outputs", map[string]any{
			"outputs": out, "fee_rate_kw": 2500, "min_confs": 1,
			"label": label,
		})
		require.NoError(t, err)
		require.True(t, r.OK, "%s send_outputs: %s", actor.name, r.Err)

		var sent struct {
			Txid string `json:"txid"`
			Hex  string `json:"hex"`
		}
		require.NoError(t, json.Unmarshal(r.Result, &sent))

		p.waitMempool(sent.Txid)

		// Labels are local to the wallet that wrote them.
		r, err = observer.call("label_tx", map[string]any{
			"txid": sent.Txid, "label": label, "overwrite": true,
		})
		require.NoError(t, err)
		require.True(t, r.OK, r.Err)

		p.same(step+"/details-unconfirmed", "tx_details",
			map[string]any{"txid": sent.Txid})
		p.same(step+"/unspent-unconfirmed", "unspent", map[string]any{
			"min_confs": 0, "max_confs": 9999,
		})
		p.same(step+"/publish-again", "publish",
			map[string]any{"tx": sent.Hex})

		chain.mine(1)
		p.waitSynced(chain)

		p.sameNorm(step+"/details-confirmed", "tx_details",
			map[string]any{"txid": sent.Txid}, timestampReason,
			dropKey("timestamp"))
		p.same(step+"/fetch", "fetch_tx",
			map[string]any{"txid": sent.Txid})
		p.same(step+"/label-no-overwrite", "label_tx", map[string]any{
			"txid": sent.Txid, "label": "relabel",
		})
		p.same(step+"/label-overwrite", "label_tx", map[string]any{
			"txid": sent.Txid, "label": "relabel", "overwrite": true,
		})
		p.same(step+"/publish-confirmed", "publish",
			map[string]any{"tx": sent.Hex})
	}
	p.same("fetch_tx/unknown", "fetch_tx", map[string]any{
		"txid": "00000000000000000000000000000000000000000000000000000000000000ff",
	})
	p.same("tx_details/unknown", "tx_details", map[string]any{
		"txid": "00000000000000000000000000000000000000000000000000000000000000ff",
	})
	p.same("list_txs/all", "list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "max": 1000,
	})
	p.same("list_txs/page", "list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "offset": 1, "max": 2,
	})
	p.same("unspent/after-spend", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})

	// PSBT funding, signing and finalizing.
	template := p.psbtTemplate(foreign, 30_000_000)
	raw := p.sameNorm("fund_psbt", "fund_psbt", map[string]any{
		"psbt": template, "min_confs": 1, "fee_rate_kw": 2500,
		"account": "default",
	}, psbtTaprootReason, normTaprootInputs)
	var funded struct {
		B64 string `json:"b64"`
	}
	require.NoError(t, json.Unmarshal(raw, &funded))
	if funded.B64 != "" {
		p.same("sign_psbt", "sign_psbt", map[string]any{
			"psbt": funded.B64,
		})
		p.same("finalize_psbt", "finalize_psbt", map[string]any{
			"psbt": funded.B64, "account": "default",
		})
		p.same("leases/after-fund", "leases", nil)
	}

	// Imports.
	importKey, _ := btcec.NewPrivateKey()
	p.same("import_pubkey", "import_pubkey", map[string]any{
		"pubkey":    hex.EncodeToString(importKey.PubKey().SerializeCompressed()),
		"addr_type": "p2wkh",
	})
	p.sameNorm("import_tapscript", "import_tapscript", map[string]any{
		"pubkey":    hex.EncodeToString(importKey.PubKey().SerializeCompressed()),
		"pk_script": "51",
	}, "nit: imported tapscript reports Compressed=false on new, true on "+
		"old; lnd reads no Compressed for tapscripts",
		dropKey("compressed"))
	p.sameNorm("accounts/after-import", "accounts", map[string]any{}, accountsReason, normAccounts)

	// Restart both in new processes and compare persisted state.
	p.restart()
	open()
	p.sameNorm("restart/accounts", "accounts", map[string]any{}, accountsReason, normAccounts)
	p.same("restart/unspent", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	p.same("restart/list_txs", "list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "max": 1000,
	})
	p.same("restart/leases", "leases", nil)
	for _, typ := range []string{"p2wkh", "np2wkh", "p2tr"} {
		p.same("restart/new_address/"+typ, "new_address",
			map[string]any{"type": typ, "account": "default"})
	}
	p.same("restart/derive_next_key", "derive_next_key",
		map[string]any{"family": 0})
}

// waitMempool waits until both wallets report txid as a known transaction.
func (p *pair) waitMempool(txid string) {
	p.t.Helper()

	deadline := time.Now().Add(60 * time.Second)
	for {
		oldR, newR := p.both("tx_details", map[string]any{"txid": txid})
		if oldR.OK && newR.OK && string(oldR.Result) != "null" &&
			string(newR.Result) != "null" {

			return
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("tx %s not seen by both wallets: old %s new %s",
				txid, summarize(oldR), summarize(newR))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// utxos returns the old wallet's spendable outpoints.
func (p *pair) utxos() []string {
	p.t.Helper()

	r, err := p.old.call("unspent", map[string]any{
		"min_confs": 1, "max_confs": 9999,
	})
	require.NoError(p.t, err)
	require.True(p.t, r.OK, r.Err)

	var list []struct {
		Outpoint string `json:"outpoint"`
	}
	require.NoError(p.t, json.Unmarshal(r.Result, &list))

	ops := make([]string, 0, len(list))
	for _, u := range list {
		ops = append(ops, u.Outpoint)
	}

	return ops
}

// psbtTemplate returns a base64 PSBT with one output and no inputs.
func (p *pair) psbtTemplate(scriptHex string, value int64) string {
	p.t.Helper()

	script, err := hex.DecodeString(scriptHex)
	require.NoError(p.t, err)

	tx := wire.NewMsgTx(2)
	tx.AddTxOut(wire.NewTxOut(value, script))
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(p.t, err)

	b64, err := packet.B64Encode()
	require.NoError(p.t, err)

	return b64
}

const accountsReason = "behavior change: ListAccounts reports the real " +
	"master key fingerprint for derived accounts (old: 0), omits the " +
	"purpose-1017 'imported' pseudo-account, and marks 'imported' " +
	"pseudo-accounts watch-only"

const derivationReason = "behavior change: AddressInfo derivation Account " +
	"is the unhardened BIP44 account (old: hardened index); lnd's " +
	"InternalKeyForAddr turns it into a KeyFamily"

// normAccounts removes the account differences named by accountsReason from
// a ListAccounts or ListAddresses result.
func normAccounts(v any) any {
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
		if acct["name"] == "imported" &&
			acct["scope"] == "m/1017'/1'" {

			continue
		}

		c := map[string]any{}
		for k, val := range acct {
			c[k] = val
		}
		delete(c, "fingerprint")
		if c["name"] == "imported" {
			delete(c, "watch_only")
		}
		out = append(out, c)
	}

	return out
}

// normDerivation clears the hardened bit of the reported derivation account.
func normDerivation(v any) any {
	info, ok := v.(map[string]any)
	if !ok {
		return v
	}
	der, ok := info["derivation"].(map[string]any)
	if !ok {
		return v
	}

	c := map[string]any{}
	for k, val := range der {
		c[k] = val
	}
	if acct, ok := c["account"].(float64); ok {
		c["account"] = float64(uint32(acct) &^ 0x80000000)
	}

	out := map[string]any{}
	for k, val := range info {
		out[k] = val
	}
	out["derivation"] = c

	return out
}

// dropKey returns a normalizer that removes one top-level key.
func dropKey(key string) func(any) any {
	return func(v any) any {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}

		c := map[string]any{}
		for k, val := range m {
			if k != key {
				c[k] = val
			}
		}

		return c
	}
}

const timestampReason = "fix: GetTransactionDetails reports the block time " +
	"for a mined tx (old: receive time), matching ListTransactionDetails"

const psbtTaprootReason = "behavior change: FundPsbt P2TR inputs carry " +
	"TaprootBip32Derivation and TaprootInternalKey but no legacy " +
	"Bip32Derivation (BIP-371); old lnd's SignPsbt reads only " +
	"TaprootBip32Derivation for taproot inputs, so mixed remote-signer " +
	"versions still sign"

// normTaprootInputs drops the PSBT input fields psbtTaprootReason names, and
// the base64 packet that encodes them.
func normTaprootInputs(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}

	c := map[string]any{}
	for k, val := range m {
		c[k] = val
	}
	delete(c, "b64")

	ins, _ := m["inputs"].([]any)
	normIns := make([]any, 0, len(ins))
	for _, in := range ins {
		entry, ok := in.(map[string]any)
		if !ok {
			normIns = append(normIns, in)
			continue
		}
		e := map[string]any{}
		for k, val := range entry {
			e[k] = val
		}
		if entry["tap_bip32"] != float64(0) {
			for _, k := range []string{"bip32", "bip32_fp",
				"bip32_path", "bip32_pubkey", "tap_internal"} {

				delete(e, k)
			}
		}
		normIns = append(normIns, e)
	}
	c["inputs"] = normIns

	return c
}

// basicWaivers are the step families whose differences are intended, with
// where each change is documented or why it is safe.
var basicWaivers = map[string]string{
	"last_unused": "intended: LastUnusedAddress returns the oldest " +
		"unused external address (lnd release note 11719, Breaking " +
		"Changes: newaddress --unused ordering)",
	"fetch_tx": "intended: an unknown txid returns (nil, nil) per the " +
		"WalletController.FetchTx contract; the only caller, " +
		"sweep/sweeper.go:639, handles nil, and old lnd's error " +
		"aborted conflict cleanup for every later sweep",
}
