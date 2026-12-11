//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/integration/rpctest"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// regtest is the network every scenario runs on.
var regtest = &chaincfg.RegressionNetParams

// chainEnv is one btcd node that both wallets follow and that mines and
// pays for the scenario.
type chainEnv struct {
	t     *testing.T
	miner *rpctest.Harness
	cert  string
}

// newChain starts a btcd miner with mature coinbase outputs.
func newChain(t *testing.T, dir string) *chainEnv {
	t.Helper()

	btcd, err := exec.LookPath("btcd")
	require.NoError(t, err, "btcd must be on PATH")

	args := []string{
		"--rejectnonstd", "--txindex", "--nobanning",
		"--debuglevel=debug", "--logdir=" + filepath.Join(dir, "btcd"),
		"--trickleinterval=100ms", "--nostalldetect",
	}
	miner, err := rpctest.New(
		regtest, &rpcclient.NotificationHandlers{}, args, btcd,
	)
	require.NoError(t, err)
	require.NoError(t, miner.SetUp(true, 50))
	t.Cleanup(func() { _ = miner.TearDown() })

	// Activate segwit and mature the setup coinbases.
	_, err = miner.Client.Generate(432)
	require.NoError(t, err)

	rpcCfg := miner.RPCConfig()
	cert := filepath.Join(dir, "rpc.cert")
	require.NoError(t, os.WriteFile(cert, rpcCfg.Certificates, 0o600))

	return &chainEnv{t: t, miner: miner, cert: cert}
}

// openArgs returns the driver open arguments for a wallet in dir.
func (c *chainEnv) openArgs(dir string, seed []byte,
	birthday time.Time) map[string]any {

	rpcCfg := c.miner.RPCConfig()

	return map[string]any{
		"dir":             dir,
		"seed":            hex.EncodeToString(seed),
		"priv_pass":       "diff-pass",
		"recovery_window": 20,
		"birthday":        birthday.Unix(),
		"rpc_host":        rpcCfg.Host,
		"rpc_user":        rpcCfg.User,
		"rpc_pass":        rpcCfg.Pass,
		"rpc_cert":        c.cert,
	}
}

// mine mines n blocks and returns the tip.
func (c *chainEnv) mine(n uint32) (int32, chainhash.Hash) {
	c.t.Helper()

	_, err := c.miner.Client.Generate(n)
	require.NoError(c.t, err)

	return c.tip()
}

// tip returns the miner's best block.
func (c *chainEnv) tip() (int32, chainhash.Hash) {
	c.t.Helper()

	hash, height, err := c.miner.Client.GetBestBlock()
	require.NoError(c.t, err)

	return height, *hash
}

// pay sends value to addr from the miner wallet and returns the txid.
func (c *chainEnv) pay(addr string, value btcutil.Amount) chainhash.Hash {
	c.t.Helper()

	a, err := address.DecodeAddress(addr, regtest)
	require.NoError(c.t, err)
	script, err := txscript.PayToAddrScript(a)
	require.NoError(c.t, err)

	txid, err := c.miner.SendOutputs(
		[]*wire.TxOut{wire.NewTxOut(int64(value), script)}, 10,
	)
	require.NoError(c.t, err)

	return *txid
}

// foreignScript returns an output script the wallets do not own.
func (c *chainEnv) foreignScript() string {
	c.t.Helper()

	addr, err := c.miner.NewAddress()
	require.NoError(c.t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(c.t, err)

	return hex.EncodeToString(script)
}

// waitSynced waits until both wallets report the miner's tip as their
// committed sync tip.
func (p *pair) waitSynced(c *chainEnv) {
	p.t.Helper()

	height, hash := c.tip()
	p.must("wait_block", map[string]any{
		"height": height, "hash": hash.String(), "seconds": 120,
	})
}

// forkMiner is a second btcd node used to build a competing chain.
type forkMiner struct {
	c     *chainEnv
	miner *rpctest.Harness
}

// newForkMiner starts a second node, syncs it to the main miner's chain and
// leaves it disconnected so each node can extend its own branch.
func (c *chainEnv) newForkMiner(dir string) *forkMiner {
	c.t.Helper()

	btcd, err := exec.LookPath("btcd")
	require.NoError(c.t, err)

	args := []string{
		"--rejectnonstd", "--txindex", "--nobanning",
		"--debuglevel=debug", "--logdir=" + filepath.Join(dir, "btcd-fork"),
		"--trickleinterval=100ms", "--nostalldetect",
	}
	miner, err := rpctest.New(
		regtest, &rpcclient.NotificationHandlers{}, args, btcd,
	)
	require.NoError(c.t, err)
	require.NoError(c.t, miner.SetUp(false, 0))
	c.t.Cleanup(func() { _ = miner.TearDown() })

	f := &forkMiner{c: c, miner: miner}
	f.connect()
	height, hash := c.tip()
	f.waitTip(miner, height, hash)
	f.disconnect()

	return f
}

// connect peers the two nodes in both directions.
func (f *forkMiner) connect() {
	f.c.t.Helper()

	require.NoError(f.c.t, f.c.miner.Client.Node(
		btcjson.NConnect, f.miner.P2PAddress(), nil,
	))
	require.NoError(f.c.t, f.miner.Client.Node(
		btcjson.NConnect, f.c.miner.P2PAddress(), nil,
	))
}

// disconnect separates the two nodes.
func (f *forkMiner) disconnect() {
	f.c.t.Helper()

	_ = f.c.miner.Client.Node(btcjson.NDisconnect, f.miner.P2PAddress(), nil)
	_ = f.miner.Client.Node(btcjson.NDisconnect, f.c.miner.P2PAddress(), nil)

	// Wait until neither side lists the other as a peer.
	deadline := time.Now().Add(30 * time.Second)
	for {
		peersA, errA := f.c.miner.Client.GetPeerInfo()
		peersB, errB := f.miner.Client.GetPeerInfo()
		if errA == nil && errB == nil && len(peersA) == 0 &&
			len(peersB) == 0 {

			return
		}
		require.True(f.c.t, time.Now().Before(deadline),
			"nodes still peered")
		time.Sleep(50 * time.Millisecond)
	}
}

// mine extends the fork branch by n blocks, first adding txs to its
// mempool.
func (f *forkMiner) mine(n uint32, txHexes ...string) {
	f.c.t.Helper()

	for _, h := range txHexes {
		raw, err := hex.DecodeString(h)
		require.NoError(f.c.t, err)
		tx := wire.NewMsgTx(2)
		require.NoError(f.c.t, tx.Deserialize(bytes.NewReader(raw)))
		_, err = f.miner.Client.SendRawTransaction(tx, true)
		require.NoError(f.c.t, err)
	}

	_, err := f.miner.Client.Generate(n)
	require.NoError(f.c.t, err)
}

// reorg reconnects the nodes and waits until the main miner has adopted
// the fork's tip, which must be the longer chain.
func (f *forkMiner) reorg() {
	f.c.t.Helper()

	hash, height, err := f.miner.Client.GetBestBlock()
	require.NoError(f.c.t, err)

	f.connect()
	f.waitTip(f.c.miner, height, *hash)
}

// waitTip waits until node's best block is (height, hash).
func (f *forkMiner) waitTip(node *rpctest.Harness, height int32,
	hash chainhash.Hash) {

	f.c.t.Helper()

	deadline := time.Now().Add(60 * time.Second)
	for {
		h, ht, err := node.Client.GetBestBlock()
		if err == nil && ht == height && *h == hash {
			return
		}
		require.True(f.c.t, time.Now().Before(deadline),
			"node did not reach %d %v", height, hash)
		time.Sleep(50 * time.Millisecond)
	}
}
