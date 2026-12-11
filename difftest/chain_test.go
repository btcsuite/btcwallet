//go:build walletdiff

package difftest

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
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
