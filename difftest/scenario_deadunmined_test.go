//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffDeadUnmined checks what each version does with an unmined
// transaction that can no longer confirm because a transaction the wallet
// cannot see spent one of its inputs. An outside payer pays the wallet in
// tx1, which stays in the mempool, then replaces it with tx2, which spends
// the same coin, pays nothing to the wallet, and confirms. Neither wallet can
// learn of tx2. v0.18.1 removed such a
// transaction when its startup rebroadcast was rejected (old wallet.go
// resendUnminedTxs); the audit says v0.19.0 only logs the rejection, which
// would leave a phantom unconfirmed coin in the wallet for good.
func TestWalletDiffDeadUnmined(t *testing.T) {
	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)

	seed := bytes.Repeat([]byte{0x6d}, 32)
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

	raw := p.same("new_address", "new_address", map[string]any{
		"type": "p2wkh", "account": "default",
	})
	var walletAddr string
	require.NoError(t, json.Unmarshal(raw, &walletAddr))

	// An outside payer with a key the test holds funds one coin.
	payer := newOutsideKey(t)
	coin := chain.payOutside(payer, 3*btcutil.SatoshiPerBitcoin)
	chain.mine(1)
	p.waitSynced(chain)

	// tx1 pays the wallet and signals replaceability. It stays unconfirmed.
	walletScript := addrScript(t, walletAddr)
	tx1 := payer.spend(t, coin, []*wire.TxOut{
		wire.NewTxOut(btcutil.SatoshiPerBitcoin, walletScript),
		wire.NewTxOut(
			2*btcutil.SatoshiPerBitcoin-100_000, payer.script,
		),
	}, true)
	_, err := chain.miner.Client.SendRawTransaction(tx1, true)
	require.NoError(t, err)
	p.waitMempool(tx1.TxHash().String())
	p.deadState("pending", tx1.TxHash().String())

	// The payer replaces tx1 with tx2, which spends the same coin at a
	// higher fee and pays nothing to the wallet, then tx2 confirms. Neither
	// wallet watches anything tx2 touches.
	tx2 := payer.spend(t, coin, []*wire.TxOut{
		wire.NewTxOut(3*btcutil.SatoshiPerBitcoin-500_000, payer.script),
	}, true)
	_, err = chain.miner.Client.SendRawTransaction(tx2, true)
	require.NoError(t, err, "replacement rejected")
	p.requireEvicted(chain, tx1.TxHash())
	chain.mine(1)
	p.waitSynced(chain)
	tx2Hash := tx2.TxHash()
	v, err := chain.miner.Client.GetRawTransactionVerbose(&tx2Hash)
	require.NoError(t, err)
	require.Positive(t, v.Confirmations, "replacement not mined")

	// The fix for #1620 watches the foreign inputs of unmined wallet
	// transactions (ADR 0022), so new drops tx1 as soon as tx2 spends its
	// input, while old keeps it until the restart below. New is right
	// here; the two must agree again after the restart.
	if fixedBugs() {
		p.waivers["replaced"] = "fix stack (U1, ADR 0022): new drops " +
			"a payment replaced away at once, old keeps it as " +
			"unconfirmed until its startup rebroadcast"
	}
	p.deadState("replaced", tx1.TxHash().String())

	// A restart runs each version's startup rebroadcast of unmined
	// transactions; v0.18.1 removed one the backend rejected, v0.19.0 keeps
	// it. The divergence is recorded under the issue rather than failing,
	// so this scenario tracks the bug until it is fixed.
	p.waiveUnfixed("restarted", "KNOWN BUG btcwallet#1620: v0.19.0 never "+
		"prunes an unmined tx whose competitor is not wallet-relevant")
	p.restart()
	open()
	chain.mine(1)
	p.waitSynced(chain)
	p.deadState("restarted", tx1.TxHash().String())
}

// deadState compares the wallet's view of a payment that may be dead.
func (p *pair) deadState(prefix, txid string) {
	p.t.Helper()

	p.same(prefix+"/unspent", "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	p.same(prefix+"/balance/0", "balance", map[string]any{"confs": 0})
	p.same(prefix+"/balance/1", "balance", map[string]any{"confs": 1})
	p.same(prefix+"/tx_details", "tx_details", map[string]any{"txid": txid})
	p.same(prefix+"/create_tx", "create_tx", map[string]any{
		"outputs": []map[string]any{{
			"value":     50_000_000,
			"pk_script": hex.EncodeToString(bytes.Repeat([]byte{0}, 22)),
		}},
		"fee_rate_kw": 2500, "min_confs": 0, "dry_run": true,
	})
}

// requireEvicted checks that the main node no longer holds txid in its
// mempool, so any wallet that still reports it is reporting a dead payment.
func (p *pair) requireEvicted(c *chainEnv, txid chainhash.Hash) {
	p.t.Helper()

	deadline := time.Now().Add(30 * time.Second)
	for {
		pool, err := c.miner.Client.GetRawMempool()
		require.NoError(p.t, err)

		found := false
		for _, h := range pool {
			if *h == txid {
				found = true
			}
		}
		if !found {
			return
		}
		require.True(p.t, time.Now().Before(deadline),
			"tx %v still in the mempool after the reorg", txid)
		time.Sleep(100 * time.Millisecond)
	}
}

// outsideKey is a P2WKH key the test holds outside both wallets.
type outsideKey struct {
	priv   *btcec.PrivateKey
	script []byte
}

// newOutsideKey returns a fresh outside key.
func newOutsideKey(t *testing.T) *outsideKey {
	t.Helper()

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(priv.PubKey().SerializeCompressed()), regtest,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return &outsideKey{priv: priv, script: script}
}

// outsideCoin is an output the outside key can spend.
type outsideCoin struct {
	op    wire.OutPoint
	value int64
}

// payOutside pays value to k from the miner wallet and returns the coin.
func (c *chainEnv) payOutside(k *outsideKey,
	value btcutil.Amount) outsideCoin {

	c.t.Helper()

	txid, err := c.miner.SendOutputs(
		[]*wire.TxOut{wire.NewTxOut(int64(value), k.script)}, 10,
	)
	require.NoError(c.t, err)

	tx, err := c.miner.Client.GetRawTransaction(txid)
	require.NoError(c.t, err)
	for i, out := range tx.MsgTx().TxOut {
		if bytes.Equal(out.PkScript, k.script) {
			return outsideCoin{
				op:    wire.OutPoint{Hash: *txid, Index: uint32(i)},
				value: out.Value,
			}
		}
	}
	c.t.Fatalf("payment %v has no output to the outside key", txid)

	return outsideCoin{}
}

// spend signs a transaction spending coin to outs.
func (k *outsideKey) spend(t *testing.T, coin outsideCoin,
	outs []*wire.TxOut, replaceable bool) *wire.MsgTx {

	t.Helper()

	tx := wire.NewMsgTx(2)
	in := wire.NewTxIn(&coin.op, nil, nil)
	if replaceable {
		// BIP 125 signaling.
		in.Sequence = wire.MaxTxInSequenceNum - 2
	}
	tx.AddTxIn(in)
	for _, out := range outs {
		tx.AddTxOut(out)
	}

	fetcher := txscript.NewCannedPrevOutputFetcher(k.script, coin.value)
	hashes := txscript.NewTxSigHashes(tx, fetcher)
	witness, err := txscript.WitnessSignature(
		tx, hashes, 0, coin.value, k.script, txscript.SigHashAll,
		k.priv, true,
	)
	require.NoError(t, err)
	tx.TxIn[0].Witness = witness

	return tx
}

// addrScript returns the output script for an address string.
func addrScript(t *testing.T, addr string) []byte {
	t.Helper()

	a, err := address.DecodeAddress(addr, regtest)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(a)
	require.NoError(t, err)

	return script
}

// txHex serializes a transaction to hex.
func txHex(t *testing.T, tx *wire.MsgTx) string {
	t.Helper()

	var buf bytes.Buffer
	require.NoError(t, tx.Serialize(&buf))

	return hex.EncodeToString(buf.Bytes())
}
