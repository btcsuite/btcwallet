//go:build walletdiff

package difftest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/integration/rpctest"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestWalletDiffFuzz runs a seeded random sequence of lnd-level wallet
// operations against the old and new wallets in lockstep and compares the
// observable wallet state after every step.
//
// WALLETDIFF_SEED selects the sequence (random and logged when unset) and
// WALLETDIFF_STEPS its length (default 100). Every step draws from its own
// generator seeded by (seed, step), so WALLETDIFF_ONLY=3,7,12 replays just
// those steps with the same choices, which is how a failing sequence is
// minimized. The run stops at the first divergence no waiver or normalizer
// explains unless WALLETDIFF_CONTINUE is set.
//
// Operations that create a transaction run on one wallet, the actor, while
// the other wallet derives the change address the actor will use, as the
// basic and reorg scenarios do: both versions randomize the change position,
// so the same spend built twice would conflict. Everything else runs on both
// wallets with identical arguments derived from the old wallet's results.
func TestWalletDiffFuzz(t *testing.T) {
	seed, steps, only := fuzzParams(t)
	t.Logf("fuzz seed %d steps %d (reproduce with WALLETDIFF_SEED=%d "+
		"WALLETDIFF_STEPS=%d)", seed, steps, seed, steps)

	dir := workDir(t)
	chain := newChain(t, dir)
	p := newPair(t, dir)
	for k, v := range basicWaivers {
		p.waivers[k] = v
	}

	f := newFuzzer(t, p, chain, dir, seed, steps)
	t.Cleanup(f.writeReport)

	f.open()
	f.setup()

	// WALLETDIFF_DUMP writes the state dump at the end of a run that
	// passed, which helps when minimizing a sequence.
	if os.Getenv("WALLETDIFF_DUMP") != "" {
		defer f.dumpState()
	}

	for i := 1; i <= steps; i++ {
		if only != nil && !only[i] {
			continue
		}
		f.runStep(i)
		if f.stopReason != "" {
			t.Logf("ending the run at step %d without failure: %s",
				i, f.stopReason)
			return
		}
		if t.Failed() && os.Getenv("WALLETDIFF_CONTINUE") == "" {
			f.dumpState()
			t.Logf("stopping at step %d; reproduce with "+
				"WALLETDIFF_SEED=%d WALLETDIFF_STEPS=%d", i, seed,
				i)
			return
		}
	}
}

// dumpState writes both wallets' coins and leases to the action log, so a
// divergence can be read without rerunning the seed.
func (f *fuzzer) dumpState() {
	for _, n := range []*node{f.p.old, f.p.new} {
		for _, op := range []string{"unspent", "leases"} {
			r, err := n.call(op, map[string]any{
				"min_confs": 0, "max_confs": 9999,
			})
			if err != nil {
				continue
			}
			f.logf("state %s %s: %s", n.name, op, summarizeFull(r))
		}
	}

	// Each known transaction as the chain and each wallet see it.
	txids := slices.Clone(f.txids)
	for _, s := range f.stash {
		txids = append(txids, s.Txid)
	}
	for _, txid := range txids {
		hash, err := chainhash.NewHashFromStr(txid)
		if err != nil {
			continue
		}
		chainState := "unknown to the miner"
		if v, err := f.chain.miner.Client.GetRawTransactionVerbose(
			hash,
		); err == nil {
			ins := make([]string, 0, len(v.Vin))
			for _, in := range v.Vin {
				ins = append(ins, fmt.Sprintf("%s:%d", in.Txid,
					in.Vout))
			}
			chainState = fmt.Sprintf("confs=%d ins=%v",
				v.Confirmations, ins)
		}
		wallets := ""
		for _, n := range []*node{f.p.old, f.p.new} {
			r, err := n.call("tx_details", map[string]any{
				"txid": txid,
			})
			if err != nil || !r.OK {
				wallets += fmt.Sprintf(" %s=absent", n.name)
				continue
			}
			var det struct {
				Confs   int64 `json:"confs"`
				Outputs []struct {
					Value int64 `json:"value"`
					Ours  bool  `json:"is_ours"`
				} `json:"outputs"`
			}
			_ = json.Unmarshal(r.Result, &det)
			wallets += fmt.Sprintf(" %s=confs:%d,outs:%v", n.name,
				det.Confs, det.Outputs)
		}
		f.logf("state tx %s chain[%s]%s", txid, chainState, wallets)
	}
}

// summarizeFull renders a reply without truncation.
func summarizeFull(r *reply) string {
	if r.OK {
		return string(r.Result)
	}

	return summarize(r)
}

// fuzzParams reads the seed, the step count and the optional step filter
// from the environment.
func fuzzParams(t *testing.T) (uint64, int, map[int]bool) {
	t.Helper()

	seed := rand.Uint64()
	if s := os.Getenv("WALLETDIFF_SEED"); s != "" {
		v, err := strconv.ParseUint(s, 10, 64)
		require.NoError(t, err, "WALLETDIFF_SEED")
		seed = v
	}

	steps := 100
	if s := os.Getenv("WALLETDIFF_STEPS"); s != "" {
		v, err := strconv.Atoi(s)
		require.NoError(t, err, "WALLETDIFF_STEPS")
		steps = v
	}

	var only map[int]bool
	if s := os.Getenv("WALLETDIFF_ONLY"); s != "" {
		only = map[int]bool{}
		for _, part := range strings.Split(s, ",") {
			v, err := strconv.Atoi(strings.TrimSpace(part))
			require.NoError(t, err, "WALLETDIFF_ONLY")
			only[v] = true
		}
	}

	return seed, steps, only
}

// importedAccount is an xpub account imported into both wallets.
type importedAccount struct {
	name string
	typ  string
}

// poolAddr is an address the wallets own or watch, and so a deposit target.
type poolAddr struct {
	addr string
	kind string
}

// fuzzer holds the state the generator draws from. Everything it records
// comes from the old wallet's results or from its own random choices, so the
// arguments sent to both wallets are identical.
type fuzzer struct {
	t     *testing.T
	p     *pair
	chain *chainEnv
	dir   string
	seed  uint64
	steps int

	walletSeed []byte
	birthday   time.Time

	// rng is the generator of the current step.
	rng *rand.Rand

	// step names the current step in comparisons.
	step int

	addrs    []poolAddr
	txids    []string
	stash    []sentTx
	accounts []importedAccount
	foreign  []string
	fork     *forkMiner

	actions []string
	logFile *os.File

	// stopReason ends the run early without failing it, once the wallets
	// share a state a known bug produced and every later step would only
	// rediscover it.
	stopReason string

	// leaseEnds holds when each lease the generator took expires, so
	// steps can stay clear of the instant old and new disagree on.
	leaseEnds []time.Time
}

// fuzzLockIDs are the lease IDs the generator uses. A small set makes
// renewals, conflicts and wrong-ID releases likely.
var fuzzLockIDs = []string{
	strings.Repeat("a1", 32), strings.Repeat("b2", 32),
	strings.Repeat("c3", 32),
}

// newFuzzer prepares a fuzzer whose wallet seed is derived from seed.
func newFuzzer(t *testing.T, p *pair, chain *chainEnv, dir string,
	seed uint64, steps int) *fuzzer {

	setupRng := rand.New(rand.NewPCG(seed, ^uint64(0)))
	walletSeed := make([]byte, 32)
	for i := range walletSeed {
		walletSeed[i] = byte(setupRng.Uint32())
	}

	logFile, err := os.Create(filepath.Join(dir, "actions.log"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = logFile.Close() })

	return &fuzzer{
		t:          t,
		p:          p,
		chain:      chain,
		dir:        dir,
		seed:       seed,
		steps:      steps,
		walletSeed: walletSeed,
		birthday:   time.Now().Add(-2 * time.Hour),
		rng:        setupRng,
		logFile:    logFile,
	}
}

// logf records one action in the action log, both in memory for the report
// and on disk so a run that dies still leaves its log.
func (f *fuzzer) logf(format string, args ...any) {
	line := fmt.Sprintf("step %d: ", f.step) + fmt.Sprintf(format, args...)
	f.actions = append(f.actions, line)
	_, _ = f.logFile.WriteString(line + "\n")
	f.t.Log(line)
}

// writeReport saves the seed, the action log and every divergence.
func (f *fuzzer) writeReport() {
	f.p.mu.Lock()
	divs := slices.Clone(f.p.divergences)
	f.p.mu.Unlock()

	var unwaived int
	for _, d := range divs {
		if d.Waiver == "" {
			unwaived++
		}
	}

	report := map[string]any{
		"seed":        f.seed,
		"steps":       f.steps,
		"failed":      f.t.Failed(),
		"unwaived":    unwaived,
		"actions":     f.actions,
		"divergences": divs,
		"reproduce": fmt.Sprintf("WALLETDIFF_SEED=%d WALLETDIFF_STEPS=%d",
			f.seed, f.steps),
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		f.t.Logf("marshal fuzz report: %v", err)
		return
	}
	path := filepath.Join(f.dir, "fuzz-report.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		f.t.Logf("write fuzz report: %v", err)
		return
	}
	f.t.Logf("fuzz report: %s (seed %d, %d unwaived)", path, f.seed,
		unwaived)
}

// open opens both wallets on the fuzzer's seed and waits for sync.
func (f *fuzzer) open() {
	f.t.Helper()

	for _, c := range []struct {
		n   *node
		dir string
	}{{f.p.old, "w-old"}, {f.p.new, "w-new"}} {
		r, err := c.n.call("open", f.chain.openArgs(
			filepath.Join(f.dir, c.dir), f.walletSeed, f.birthday,
		))
		require.NoError(f.t, err)
		require.True(f.t, r.OK, "%s open: %s", c.n.name, r.Err)
	}
	f.p.waitSynced(f.chain)
}

// setup derives a few addresses of each type and funds the wallets so the
// random steps have coins to work with.
func (f *fuzzer) setup() {
	f.t.Helper()

	for i := 0; i < 2; i++ {
		f.foreign = append(f.foreign, f.chain.foreignScript())
	}

	// A foreign taproot script from a key the test holds.
	key, _ := btcec.NewPrivateKey()
	tr, err := address.NewAddressTaproot(schnorr.SerializePubKey(
		txscript.ComputeTaprootKeyNoScript(key.PubKey()),
	), regtest)
	require.NoError(f.t, err)
	f.foreign = append(f.foreign, hex.EncodeToString(addrScript(
		f.t, tr.String(),
	)))

	for _, typ := range []string{"p2wkh", "np2wkh", "p2tr"} {
		f.newAddress(typ, false, "default")
	}
	for i, value := range []btcutil.Amount{
		4 * btcutil.SatoshiPerBitcoin, 2 * btcutil.SatoshiPerBitcoin,
		btcutil.SatoshiPerBitcoin,
	} {
		f.deposit(f.addrs[i], value)
	}
	f.chain.mine(1)
	f.p.waitSynced(f.chain)
	f.check()
}

// fuzzOp is one weighted action of the generator.
type fuzzOp struct {
	name   string
	weight int
	run    func(f *fuzzer)
}

// fuzzOps is the action table. LastUnusedAddress is left out: old derives a
// fresh address when the newest one is used, while new returns the oldest
// unused one (lnd release note 11719), so after one call the wallets'
// external counts differ and every later new_address of that type diverges
// by design.
var fuzzOps = []fuzzOp{
	{"new_address", 10, (*fuzzer).actNewAddress},
	{"addr_info", 3, (*fuzzer).actAddrInfo},
	{"deposit", 12, (*fuzzer).actDeposit},
	{"mine", 10, (*fuzzer).actMine},
	{"send", 12, (*fuzzer).actSend},
	{"create_dry", 5, (*fuzzer).actCreateDry},
	{"create_signed", 4, (*fuzzer).actCreateSigned},
	{"publish_stash", 4, (*fuzzer).actPublishStash},
	{"lease", 5, (*fuzzer).actLease},
	{"release", 4, (*fuzzer).actRelease},
	{"label", 4, (*fuzzer).actLabel},
	{"psbt", 6, (*fuzzer).actPsbt},
	{"derive_next_key", 4, (*fuzzer).actDeriveNextKey},
	{"derive_key", 2, (*fuzzer).actDeriveKey},
	{"import_pubkey", 2, (*fuzzer).actImportPubKey},
	{"import_tapscript", 1, (*fuzzer).actImportTapscript},
	{"import_account", 1, (*fuzzer).actImportAccount},
	{"restart", 2, (*fuzzer).actRestart},
	{"reorg", 2, (*fuzzer).actReorg},
}

// runStep draws and runs one action with the step's own generator, then
// compares the wallets' state.
func (f *fuzzer) runStep(i int) {
	f.t.Helper()

	f.step = i
	f.rng = rand.New(rand.NewPCG(f.seed, uint64(i)))
	f.avoidLeaseBoundary()

	var total int
	for _, op := range fuzzOps {
		total += op.weight
	}
	pick := f.rng.IntN(total)
	for _, op := range fuzzOps {
		if pick < op.weight {
			op.run(f)
			break
		}
		pick -= op.weight
	}

	f.check()
}

// name returns a step name whose waiver key is op, so the basic waivers
// apply by operation.
func (f *fuzzer) name(op string, detail ...any) string {
	s := fmt.Sprintf("%s/s%d", op, f.step)
	for _, d := range detail {
		s += fmt.Sprintf("/%v", d)
	}

	return s
}

// check compares everything a step can change: the UTXO set, balances at
// several depths, history, leases and a few transactions' details.
func (f *fuzzer) check() {
	f.t.Helper()

	f.avoidLeaseBoundary()

	// Wait out notifications in flight before looking for a known dead
	// transaction, so it is caught before the comparisons report it.
	f.settle("unspent", map[string]any{"min_confs": 0, "max_confs": 9999})
	if f.checkDeadUnmined(); f.stopReason != "" {
		return
	}

	f.cmp(f.name("unspent"), "unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	}, "", nil)
	for _, confs := range []int32{0, 1, 3} {
		f.cmp(f.name("balance", confs), "balance",
			map[string]any{"confs": confs}, "", nil)
	}
	f.cmp(f.name("list_txs"), "list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "max": 1000,
	}, timestampReason+"; "+lowFeeSendReason, func(v any) any {
		return normStripWitness(normListTimestamps(v))
	})
	spent := f.spentByWallet()
	f.cmp(f.name("leases"), "leases", nil, spentLeaseReason,
		func(v any) any { return dropSpentLeases(v, spent) })
	f.cmp(f.name("accounts"), "accounts", map[string]any{},
		accountsReason+"; "+importedNumberReason, func(v any) any {
			return normImportedNumbers(normAccounts(v))
		})

	// The details of the newest transaction and of one older one.
	if n := len(f.txids); n > 0 {
		picks := []string{f.txids[n-1]}
		if n > 1 {
			picks = append(picks, f.txids[(f.step*7919)%(n-1)])
		}
		for i, txid := range picks {
			f.cmp(f.name("tx_details", i), "tx_details",
				map[string]any{"txid": txid},
				timestampReason+"; "+lowFeeSendReason,
				func(v any) any {
					return normStripWitness(dropKey("timestamp")(v))
				})
		}
	}
}

// spentLeaseReason explains dropSpentLeases.
const spentLeaseReason = "behavior change (fuzz F6): new's kvdb " +
	"ListLeasedOutputs omits leases on outputs a wallet transaction " +
	"already spends (kvdb/utxostore.go ListLeasedOutputs, tested by " +
	"TestListLeasedOutputsDropsSpentLeases), old lists them until expiry"

// spentByWallet returns every outpoint a transaction in the old wallet's
// history spends.
func (f *fuzzer) spentByWallet() map[string]bool {
	f.t.Helper()

	r, err := f.p.old.call("list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "max": 1000,
	})
	require.NoError(f.t, err)
	spent := map[string]bool{}
	if !r.OK {
		return spent
	}
	var list struct {
		Txs []struct {
			Raw string `json:"raw"`
		} `json:"txs"`
	}
	require.NoError(f.t, json.Unmarshal(r.Result, &list))
	for _, tx := range list.Txs {
		if tx.Raw == "" {
			continue
		}
		for _, in := range decodeTx(f.t, tx.Raw).TxIn {
			spent[in.PreviousOutPoint.String()] = true
		}
	}

	return spent
}

// dropSpentLeases removes the leases on spent outpoints from a leases
// result, the difference spentLeaseReason describes.
func dropSpentLeases(v any, spent map[string]bool) any {
	list, ok := v.([]any)
	if !ok {
		return v
	}

	out := make([]any, 0, len(list))
	for _, item := range list {
		l, _ := item.(map[string]any)
		if op, _ := l["outpoint"].(string); spent[op] {
			continue
		}
		out = append(out, item)
	}

	return out
}

// settle waits up to ten seconds for both wallets to agree on op without
// recording anything.
func (f *fuzzer) settle(op string, args any) {
	f.t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		oldR, newR := f.p.both(op, args)
		if equivalent(oldR, newR) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// cmp waits up to ten seconds for both wallets to agree on op, so a
// notification still in flight is not reported, and then records the
// comparison through same or sameNorm.
func (f *fuzzer) cmp(step, op string, args any, reason string,
	norm func(any) any) json.RawMessage {

	f.t.Helper()

	if f.stopReason != "" {
		return nil
	}

	// Judge the last pair the poll read rather than a fresh one, so a
	// state that changes after the poll agreed is not compared alone.
	var oldR, newR *reply
	deadline := time.Now().Add(10 * time.Second)
	for {
		oldR, newR = f.p.both(op, args)
		if normEquivalent(oldR, newR, norm) ||
			!time.Now().Before(deadline) {

			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	// A wallet can re-learn a dead transaction from a stale mempool
	// notification after the check at the start of this state check
	// passed, so look again before reporting a difference.
	if !normEquivalent(oldR, newR, norm) {
		if f.checkDeadUnmined(); f.stopReason != "" {
			return nil
		}
	}

	if norm == nil {
		norm = func(v any) any { return v }
	}

	return f.p.compareNorm(step, op, args, oldR, newR, reason, norm)
}

// normEquivalent reports whether two replies agree, or agree once norm is
// applied to two successful results.
func normEquivalent(a, b *reply, norm func(any) any) bool {
	if equivalent(a, b) {
		return true
	}
	if norm == nil || !a.OK || !b.OK {
		return false
	}

	var av, bv any
	_ = json.Unmarshal(orNull(a.Result), &av)
	_ = json.Unmarshal(orNull(b.Result), &bv)

	return reflect.DeepEqual(norm(av), norm(bv))
}

// pickAddr returns a random deposit target.
func (f *fuzzer) pickAddr() poolAddr {
	return f.addrs[f.rng.IntN(len(f.addrs))]
}

// newAddress derives an address on both wallets and adds it to the pool.
func (f *fuzzer) newAddress(typ string, change bool, account string) {
	f.t.Helper()

	f.logf("new_address type=%s change=%v account=%s", typ, change,
		account)
	raw := f.p.same(f.name("new_address", typ), "new_address",
		map[string]any{
			"type": typ, "change": change, "account": account,
		})
	if raw == nil {
		return
	}

	var a string
	require.NoError(f.t, json.Unmarshal(raw, &a))
	kind := typ
	if change {
		kind += "-change"
	}
	if account != "default" {
		kind += "-" + account
	}
	f.addrs = append(f.addrs, poolAddr{addr: a, kind: kind})
}

// actNewAddress derives a random address type, sometimes change, sometimes
// from an imported account.
func (f *fuzzer) actNewAddress() {
	typ := []string{"p2wkh", "np2wkh", "p2tr"}[f.rng.IntN(3)]
	account := "default"
	if len(f.accounts) > 0 && f.rng.IntN(4) == 0 {
		acct := f.accounts[f.rng.IntN(len(f.accounts))]
		account = acct.name

		// An imported account lives in the scope of its address type;
		// rarely ask for another type to compare the error.
		if f.rng.IntN(8) != 0 {
			typ = acct.typ
		}
	}
	f.newAddress(typ, f.rng.IntN(5) == 0, account)
}

// actAddrInfo compares AddressInfo and IsOurAddress for a pool address.
func (f *fuzzer) actAddrInfo() {
	a := f.pickAddr()
	f.logf("addr_info addr=%s (%s)", a.addr, a.kind)
	f.p.sameNorm(f.name("addr_info"), "addr_info",
		map[string]any{"addr": a.addr}, derivationReason, normDerivation)
	f.p.same(f.name("is_ours"), "is_ours", map[string]any{"addr": a.addr})
}

// deposit pays value to a pool address from the miner and waits until both
// wallets have seen it, or until it is clear one of them will not.
func (f *fuzzer) deposit(a poolAddr, value btcutil.Amount) {
	f.t.Helper()

	txid := f.chain.pay(a.addr, value).String()
	f.logf("deposit %d sat to %s (%s) txid=%s", value, a.addr, a.kind,
		txid)
	f.txids = append(f.txids, txid)
	f.waitSeen(txid)
}

// waitSeen waits up to 20 seconds for both wallets to know txid. It does not
// fail: the comparison after the step reports a wallet that never does.
func (f *fuzzer) waitSeen(txid string) {
	f.t.Helper()

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		oldR, newR := f.p.both("tx_details", map[string]any{
			"txid": txid,
		})
		if oldR.OK && newR.OK && string(oldR.Result) != "null" &&
			string(newR.Result) != "null" {

			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	f.logf("note: tx %s not seen by both wallets within 20s", txid)
}

// actDeposit pays a random amount to a random pool address.
func (f *fuzzer) actDeposit() {
	var value btcutil.Amount
	switch r := f.rng.IntN(10); {
	case r < 2:
		value = btcutil.Amount(1_000 + f.rng.IntN(20_000))
	case r < 8:
		value = btcutil.Amount(100_000 + f.rng.IntN(50_000_000))
	default:
		value = btcutil.Amount(50_000_000 + f.rng.IntN(300_000_000))
	}
	f.deposit(f.pickAddr(), value)
}

// actMine mines zero to three blocks.
func (f *fuzzer) actMine() {
	n := uint32(f.rng.IntN(4))
	f.logf("mine %d", n)
	if n > 0 {
		f.chain.mine(n)
	}
	if !f.waitSynced() {
		return
	}
	f.waitReady()
}

// randOutputs draws one to three outputs paying foreign or wallet scripts.
func (f *fuzzer) randOutputs() []map[string]any {
	n := 1 + f.rng.IntN(3)
	outs := make([]map[string]any, 0, n)
	for i := 0; i < n; i++ {
		var script string
		if f.rng.IntN(10) < 7 {
			script = f.foreign[f.rng.IntN(len(f.foreign))]
		} else {
			script = hex.EncodeToString(addrScript(
				f.t, f.pickAddr().addr,
			))
		}

		var value int64
		switch r := f.rng.IntN(20); {
		case r == 0:
			value = int64(1 + f.rng.IntN(600))
		case r < 3:
			value = int64(600 + f.rng.IntN(5_000))
		case r < 15:
			value = int64(10_000 + f.rng.IntN(50_000_000))
		case r < 19:
			value = int64(50_000_000 + f.rng.IntN(300_000_000))
		default:
			value = 100 * btcutil.SatoshiPerBitcoin
		}
		outs = append(outs, map[string]any{
			"value": value, "pk_script": script,
		})
	}

	return outs
}

// randFeeRate draws a fee rate in sat/kw, mostly valid.
func (f *fuzzer) randFeeRate() int64 {
	rates := []int64{253, 253, 1000, 2500, 2500, 10_000, 50_000}
	switch r := f.rng.IntN(20); {
	case r == 0:
		// Zero is left out: old builds a zero-fee transaction and
		// fails at broadcast, new rejects it up front (fuzz F5).
		return int64(1 + f.rng.IntN(252))
	case r == 1:
		// The new wallet's cap, 1000 sat/vB (ledger A5); rates above it
		// fail on new only and are a known difference.
		return 250_000
	case r < 8:
		return int64(253 + f.rng.IntN(25_000))
	default:
		return rates[f.rng.IntN(len(rates))]
	}
}

// randMinConfs draws a min_confs value, rarely invalid.
func (f *fuzzer) randMinConfs() int32 {
	switch r := f.rng.IntN(20); {
	case r == 0:
		return -1
	case r < 7:
		return 0
	case r < 18:
		return 1
	default:
		return int32(2 + f.rng.IntN(5))
	}
}

// randLabel draws a transaction label, rarely too long for lnd.
func (f *fuzzer) randLabel() string {
	switch r := f.rng.IntN(10); {
	case r < 4:
		return ""
	case r == 9:
		return strings.Repeat("x", 501)
	default:
		return fmt.Sprintf("lbl-%d", f.rng.IntN(1000))
	}
}

// utxo is one entry of the old wallet's unspent list.
type utxo struct {
	Outpoint string `json:"outpoint"`
	Value    int64  `json:"value"`
	Confs    int64  `json:"confs"`
	PkScript string `json:"pk_script"`
}

// oldUtxos returns the old wallet's unspent outputs ordered by value and
// then outpoint, so a random index picks the same coin across runs of a seed
// as long as values agree.
func (f *fuzzer) oldUtxos() []utxo {
	f.t.Helper()

	r, err := f.p.old.call("unspent", map[string]any{
		"min_confs": 0, "max_confs": 9999,
	})
	require.NoError(f.t, err)
	require.True(f.t, r.OK, r.Err)

	var list []utxo
	require.NoError(f.t, json.Unmarshal(r.Result, &list))
	sort.Slice(list, func(i, j int) bool {
		if list[i].Value != list[j].Value {
			return list[i].Value < list[j].Value
		}

		return list[i].Outpoint < list[j].Outpoint
	})

	return list
}

// randInputs sometimes names explicit inputs from the old wallet's coins.
func (f *fuzzer) randInputs() []string {
	if f.rng.IntN(5) != 0 {
		return nil
	}

	list := f.oldUtxos()
	if len(list) == 0 {
		return nil
	}
	n := 1 + f.rng.IntN(2)
	var ins []string
	for i := 0; i < n; i++ {
		op := list[f.rng.IntN(len(list))].Outpoint
		if !slices.Contains(ins, op) {
			ins = append(ins, op)
		}
	}

	return ins
}

// txArgs draws the arguments of a transaction-building operation.
func (f *fuzzer) txArgs() map[string]any {
	args := map[string]any{
		"outputs":     f.randOutputs(),
		"fee_rate_kw": f.randFeeRate(),
		"min_confs":   f.randMinConfs(),
	}
	if ins := f.randInputs(); ins != nil {
		args["outpoints"] = ins
	}

	return args
}

// dryRun compares a dry-run CreateSimpleTx on both wallets and reports
// whether it succeeded and whether it has a change output.
func (f *fuzzer) dryRun(args map[string]any) (bool, bool) {
	f.t.Helper()

	dry := map[string]any{"dry_run": true}
	for k, v := range args {
		dry[k] = v
	}
	rate, _ := args["fee_rate_kw"].(int64)
	reason := feeEstimateReason
	var norm func(any) any
	if _, ok := args["outpoints"]; ok {
		reason = inputOrderReason + "; " + reason
		norm = normSortInputs
	}
	raw, newOK := f.sameWith(f.name("create_tx", "dry"), "create_tx", dry,
		reason, func(ov, nv any) bool {
			return feeFixEquivalent(ov, nv, rate, norm)
		})

	// A spend only one wallet would build cannot be run in lockstep; the
	// divergence is already recorded.
	if raw == nil || !newOK {
		return false, false
	}

	var res map[string]any
	require.NoError(f.t, json.Unmarshal(raw, &res))
	_, hasChange := res["change"]

	return true, hasChange
}

// actor returns a random wallet to act and the other to observe.
func (f *fuzzer) actor() (*node, *node) {
	if f.rng.IntN(2) == 0 {
		return f.p.old, f.p.new
	}

	return f.p.new, f.p.old
}

// deriveChange derives the next P2TR change address on n.
func (f *fuzzer) deriveChange(n *node) string {
	f.t.Helper()

	r, err := n.call("new_address", map[string]any{
		"type": "p2tr", "change": true, "account": "default",
	})
	require.NoError(f.t, err)
	require.True(f.t, r.OK, "%s derive change: %s", n.name, r.Err)

	var a string
	require.NoError(f.t, json.Unmarshal(r.Result, &a))

	return a
}

// actorCall runs a transaction-creating op on the actor after the observer
// derives the change address the dry run says the actor will need. If the
// actor fails anyway, the observer runs the same op so the failures are
// compared, and the actor derives a change address to stay in step.
func (f *fuzzer) actorCall(op string, args map[string]any,
	hasChange bool) (*sentTx, *node, *node) {

	f.t.Helper()

	actor, observer := f.actor()
	var derived string
	if hasChange {
		derived = f.deriveChange(observer)
	}

	r, err := actor.call(op, args)
	require.NoError(f.t, err)
	if !r.OK {
		f.logf("note: %s %s failed after a passing dry run: %s",
			actor.name, op, summarize(r))
		r2, err := observer.call(op, args)
		require.NoError(f.t, err)
		oldR, newR := r, r2
		if actor == f.p.new {
			oldR, newR = r2, r
		}
		if !equivalent(oldR, newR) {
			d := divergence{
				Step: f.name(op, "actor"), Op: op, Args: args,
				Old: oldR, New: newR,
			}
			switch {
			case oldR.OK || newR.OK:

			case strings.Contains(oldR.Err+newR.Err,
				"label exceeds limit"):

				d.Waiver = labelOrderReason

			case slices.Contains(oldR.Classes,
				"chain.ErrMempoolConflict") &&
				slices.Contains(newR.Classes,
					"lnwallet.ErrDoubleSpend"):

				d.Waiver = conflictMappingReason
			}
			f.p.mu.Lock()
			f.p.divergences = append(f.p.divergences, d)
			f.p.mu.Unlock()
			if d.Waiver == "" {
				f.t.Errorf("DIVERGENCE %s (%s)\n  old: %s\n  "+
					"new: %s", f.name(op, "actor"), op,
					summarize(oldR), summarize(newR))
			}
		}
		if hasChange {
			f.deriveChange(actor)
		}

		return nil, actor, observer
	}

	var sent sentTx
	require.NoError(f.t, json.Unmarshal(r.Result, &sent))
	if hasChange {
		f.requireChange(sent.Hex, derived)
	}

	return &sent, actor, observer
}

// labelOrderReason explains why a long label may fail differently.
const labelOrderReason = "behavior change (fuzz F4): new checks mempool " +
	"policy before it records the label (tx_publisher.go broadcastTx), old " +
	"checks the label length first; both fail and nothing is broadcast"

// sendBoth runs send_outputs on both wallets and compares the results
// without witnesses, waiving the known mapping of a mempool conflict.
func (f *fuzzer) sendBoth(args map[string]any) {
	f.t.Helper()

	step := f.name("send_outputs", "fail")
	oldR, newR := f.p.both("send_outputs", args)
	if !oldR.OK && !newR.OK && slices.Contains(oldR.Classes,
		"chain.ErrMempoolConflict") && slices.Contains(newR.Classes,
		"lnwallet.ErrDoubleSpend") {

		f.p.mu.Lock()
		f.p.divergences = append(f.p.divergences, divergence{
			Step: step, Op: "send_outputs", Args: args,
			Old: oldR, New: newR, Waiver: conflictMappingReason,
		})
		f.p.mu.Unlock()

		return
	}

	// Both wallets sign the same transaction, and with new's 65-byte
	// signatures the two copies differ in witness, so whichever reaches
	// btcd second is turned away as a double spend.
	doubleSpent := func(r *reply) bool {
		return slices.Contains(r.Classes, "lnwallet.ErrDoubleSpend") ||
			slices.Contains(r.Classes, "chain.ErrMempoolConflict")
	}
	if (oldR.OK && !newR.OK && doubleSpent(newR)) ||
		(newR.OK && !oldR.OK && doubleSpent(oldR)) {

		f.p.mu.Lock()
		f.p.divergences = append(f.p.divergences, divergence{
			Step: step, Op: "send_outputs", Args: args,
			Old: oldR, New: newR, Waiver: secondCopyReason,
		})
		f.p.mu.Unlock()

		// Labels are local to the wallet that wrote them, so the
		// wallet whose copy was turned away labels the relayed one,
		// as the observer does after an actor's send.
		sent, failed := oldR, f.p.new
		if newR.OK {
			sent, failed = newR, f.p.old
		}
		if label, _ := args["label"].(string); label != "" {
			var tx sentTx
			require.NoError(f.t, json.Unmarshal(sent.Result, &tx))
			f.waitSeen(tx.Txid)
			r, err := failed.call("label_tx", map[string]any{
				"txid": tx.Txid, "label": label,
				"overwrite": true,
			})
			require.NoError(f.t, err)
			if !r.OK {
				f.logf("note: %s label failed: %s", failed.name,
					summarize(r))
			}
		}

		return
	}

	// Just under the relay floor the absolute fee covers old's 64-byte
	// taproot signature but not new's 65-byte one (F14): old's copy is
	// relayed and new's is turned away for its fee.
	if oldR.OK && !newR.OK &&
		slices.Contains(newR.Classes, "chain.ErrInsufficientFee") {

		f.p.mu.Lock()
		f.p.divergences = append(f.p.divergences, divergence{
			Step: step, Op: "send_outputs", Args: args,
			Old: oldR, New: newR, Waiver: floorSigReason,
		})
		f.p.mu.Unlock()

		return
	}

	f.p.compareNorm(step, "send_outputs", args, oldR, newR,
		lowFeeSendReason+"; "+sigHashAllReason, normSentTx)
}

// floorSigReason explains a sub-floor send only old gets relayed.
const floorSigReason = "behavior change (fuzz F14) at the relay floor: " +
	"new's SIGHASH_ALL taproot signature adds one weight unit, which can " +
	"round the vsize up by one vbyte and leave a send below 250 sat/kw " +
	"short of btcd's minimum relay fee where old's 64-byte copy passes"

// secondCopyReason explains a low fee send that succeeds on one wallet.
const secondCopyReason = "harness: both wallets publish their own " +
	"signature of the same transaction, and btcd rejects the second " +
	"copy as a double spend"

// sigHashAllReason explains why the signed transactions of the two
// wallets differ in size.
const sigHashAllReason = "behavior change (fuzz F14): new lnd signs " +
	"wallet P2TR key-spend inputs with an explicit SIGHASH_ALL " +
	"(lnwallet/btcwallet/btcwallet.go signAuthoredTx), a 65-byte " +
	"signature, where old used SIGHASH_DEFAULT and 64 bytes"

// normSentTx compares a sent transaction without its witness data,
// signature sizes or weight, the differences lowFeeSendReason and
// sigHashAllReason describe.
func normSentTx(v any) any {
	m, ok := normStripWitness(v).(map[string]any)
	if !ok {
		return v
	}
	delete(m, "vsize_x4")
	ins, _ := m["inputs"].([]any)
	for _, in := range ins {
		im, ok := in.(map[string]any)
		if !ok {
			continue
		}
		wit, _ := im["witness"].([]any)
		for i, w := range wit {
			if w == "schnorr[65]" {
				wit[i] = "schnorr[64]"
			}
		}
	}

	return m
}

// lowFeeSendReason explains normStripWitness.
const lowFeeSendReason = "harness: a send below the relay floor runs on " +
	"both wallets, and when btcd still accepts it both publish the same " +
	"transaction with different taproot signatures, so each wallet keeps " +
	"its own witness; the transactions are compared without witnesses"

// normStripWitness replaces every raw transaction encoding under the raw
// and hex keys with its serialization without witness data.
func normStripWitness(v any) any {
	switch t := v.(type) {
	case map[string]any:
		c := make(map[string]any, len(t))
		for k, val := range t {
			str, ok := val.(string)
			if (k == "raw" || k == "hex") && ok {
				c[k] = stripWitnessHex(str)
				continue
			}
			c[k] = normStripWitness(val)
		}

		return c

	case []any:
		c := make([]any, len(t))
		for i, val := range t {
			c[i] = normStripWitness(val)
		}

		return c
	}

	return v
}

// stripWitnessHex returns a hex transaction without its witness data, or
// the input unchanged when it does not decode as a transaction.
func stripWitnessHex(s string) string {
	raw, err := hex.DecodeString(s)
	if err != nil {
		return s
	}
	tx := wire.NewMsgTx(2)
	if tx.Deserialize(bytes.NewReader(raw)) != nil {
		return s
	}
	var buf bytes.Buffer
	if tx.SerializeNoWitness(&buf) != nil {
		return s
	}

	return hex.EncodeToString(buf.Bytes())
}

// conflictMappingReason explains a mempool conflict reported under
// different errors.
const conflictMappingReason = "behavior change (fuzz F8): a send whose " +
	"input a mempool transaction already spends fails on both; old " +
	"returns chain.ErrMempoolConflict, new maps it to " +
	"lnwallet.ErrDoubleSpend (lnwallet/btcwallet mapRpcclientError)"

// requireChange fails the run if tx pays nothing to addr, which means the
// wallets left lockstep and every later comparison would be noise.
func (f *fuzzer) requireChange(txHexStr, addr string) {
	f.t.Helper()

	tx := decodeTx(f.t, txHexStr)
	for _, out := range tx.TxOut {
		_, addrs, _, err := txscript.ExtractPkScriptAddrs(
			out.PkScript, regtest,
		)
		if err == nil && len(addrs) == 1 && addrs[0].String() == addr {
			return
		}
	}
	f.t.Fatalf("step %d: tx pays no output to observer change %s; "+
		"wallets are out of lockstep", f.step, addr)
}

// actSend runs SendOutputs on one wallet after a dry run on both. When the
// dry run fails on both, both run the real call and their errors are
// compared.
func (f *fuzzer) actSend() {
	f.waitReady()

	args := f.txArgs()
	label := f.randLabel()
	args["label"] = label
	f.logf("send %s", jsonString(args))

	// Below btcd's relay floor of 250 sat/kw the broadcast fails on
	// both, so both wallets run the real call and the failures, and what
	// each leaves behind, are compared directly.
	ok, hasChange := f.dryRun(args)
	if !ok || args["fee_rate_kw"].(int64) < 250 {
		// Which of a long label and a low fee is reported first is a
		// known difference (labelOrderReason).
		if len(label) > 500 && args["fee_rate_kw"].(int64) < 250 {
			args["label"] = ""
		}
		f.sendBoth(args)
		return
	}

	sent, actor, observer := f.actorCall("send_outputs", args, hasChange)
	if sent == nil {
		return
	}
	f.logf("sent by %s txid=%s", actor.name, sent.Txid)
	f.txids = append(f.txids, sent.Txid)
	f.waitSeen(sent.Txid)

	// Labels are local to the wallet that wrote them.
	if label != "" {
		r, err := observer.call("label_tx", map[string]any{
			"txid": sent.Txid, "label": label, "overwrite": true,
		})
		require.NoError(f.t, err)
		if !r.OK {
			f.logf("note: observer label failed: %s", summarize(r))
		}
	}

	if f.rng.IntN(3) == 0 {
		f.p.same(f.name("publish", "again"), "publish",
			map[string]any{"tx": sent.Hex})
	}
}

// actCreateDry compares a dry-run CreateSimpleTx, which changes nothing.
func (f *fuzzer) actCreateDry() {
	f.waitReady()

	args := f.txArgs()
	if f.rng.IntN(4) == 0 {
		args["strategy"] = "largest"
	}
	f.logf("create_dry %s", jsonString(args))
	f.dryRun(args)
}

// actCreateSigned builds and signs a transaction on one wallet without
// publishing it, and keeps it for a later publish or reorg conflict.
func (f *fuzzer) actCreateSigned() {
	f.waitReady()

	args := f.txArgs()
	f.logf("create_signed %s", jsonString(args))

	ok, hasChange := f.dryRun(args)
	if !ok {
		return
	}

	sent, actor, _ := f.actorCall("create_tx", args, hasChange)
	if sent == nil {
		return
	}
	f.logf("stashed tx by %s txid=%s", actor.name, sent.Txid)
	f.stash = append(f.stash, *sent)
}

// actPublishStash publishes a stashed transaction, which may since have
// been made invalid by a spend of the same coins.
func (f *fuzzer) actPublishStash() {
	if len(f.stash) == 0 {
		f.logf("publish_stash: none")
		return
	}
	i := f.rng.IntN(len(f.stash))
	tx := f.stash[i]
	f.stash = slices.Delete(f.stash, i, i+1)
	label := f.randLabel()
	f.logf("publish_stash txid=%s label=%q", tx.Txid, label)
	f.publish(tx, label)
}

// publish has one wallet publish tx. If it is accepted both wallets then
// publish it again and must agree; if it is rejected both publish it and
// their errors must agree.
func (f *fuzzer) publish(tx sentTx, label string) {
	f.t.Helper()

	// New publishes. When old publishes first, new records the tx from
	// the mempool without watching its FundPsbt or CreateSimpleTx change
	// and misses later spends of it; TestWalletDiffPsbtExternal covers
	// that known bug (fuzz F7), which would otherwise end most runs.
	// With WALLETDIFF_FIXED either wallet publishes first. The coin is
	// drawn from its own generator so the step's choices, and so the
	// replay of a seed, stay the same as without it.
	args := map[string]any{"tx": tx.Hex, "label": label}
	actor, observer := f.p.new, f.p.old
	flip := rand.New(rand.NewPCG(f.seed^0xf7f7f7f7, uint64(f.step)))
	if fixedBugs() && flip.IntN(2) == 0 {
		actor, observer = f.p.old, f.p.new
	}
	if f.staleMempoolSpend(tx) {
		return
	}
	r, err := actor.call("publish", args)
	require.NoError(f.t, err)
	if !r.OK {
		f.logf("publish by %s rejected: %s", actor.name, summarize(r))
		f.p.same(f.name("publish", "rejected"), "publish", args)
		return
	}

	f.logf("published by %s", actor.name)
	f.txids = append(f.txids, tx.Txid)
	f.waitSeen(tx.Txid)
	if label != "" {
		r, err := observer.call("label_tx", map[string]any{
			"txid": tx.Txid, "label": label, "overwrite": true,
		})
		require.NoError(f.t, err)
		if !r.OK {
			f.logf("note: observer label failed: %s", summarize(r))
		}
	}
	f.p.same(f.name("publish", "again"), "publish",
		map[string]any{"tx": tx.Hex})
}

// staleMempoolSpend reports, under WALLETDIFF_FIXED, that tx must not be
// published because it spends a wallet output that a confirmed transaction
// in old's history already spent, and btcd still holds that output's
// confirmed parent in its mempool.
// Such a tx reaches btcd's mempool only through B1: btcd keeps a mined
// parent in its mempool after a reorg and then fills the confirmed-spent
// input from that stale copy (mempool.go fetchInputUtxos), so it accepts a
// tx that can never confirm. Old records it as unmined, a phantom spend;
// the T1 fix makes new's store refuse it with ErrTxInputConflict, which is
// right. Publishing it would only end the run on that known difference, so
// the generator drops the tx instead and the run goes on.
func (f *fuzzer) staleMempoolSpend(tx sentTx) bool {
	f.t.Helper()

	if !fixedBugs() {
		return false
	}

	r, err := f.p.old.call("list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "max": 1000,
	})
	require.NoError(f.t, err)
	if !r.OK {
		return false
	}
	var list struct {
		Txs []struct {
			Hash  string `json:"hash"`
			Confs int64  `json:"confs"`
			Raw   string `json:"raw"`
		} `json:"txs"`
	}
	require.NoError(f.t, json.Unmarshal(r.Result, &list))

	spentBy := map[wire.OutPoint]string{}
	for _, c := range list.Txs {
		if c.Confs <= 0 || c.Raw == "" || c.Hash == tx.Txid {
			continue
		}
		for _, in := range decodeTx(f.t, c.Raw).TxIn {
			spentBy[in.PreviousOutPoint] = c.Hash
		}
	}

	// A stash tx that lost its coin to a later confirmed spend is an
	// ordinary double spend btcd rejects. Only a parent btcd still holds
	// in its mempool after it confirmed marks the B1 case.
	pool, err := f.chain.miner.Client.GetRawMempool()
	require.NoError(f.t, err)
	inPool := make(map[chainhash.Hash]bool, len(pool))
	for _, h := range pool {
		inPool[*h] = true
	}

	for _, in := range decodeTx(f.t, tx.Hex).TxIn {
		spender, ok := spentBy[in.PreviousOutPoint]
		if !ok || !inPool[in.PreviousOutPoint.Hash] {
			continue
		}
		f.logf("known B1: not publishing %s: it spends %v, which "+
			"confirmed tx %s already spent, through a stale btcd "+
			"mempool parent", tx.Txid, in.PreviousOutPoint, spender)

		return true
	}

	return false
}

// randOutpoint returns one of the old wallet's coins, or rarely an unknown
// outpoint.
func (f *fuzzer) randOutpoint() string {
	list := f.oldUtxos()
	if len(list) == 0 || f.rng.IntN(10) == 0 {
		return fmt.Sprintf("%064x:%d", f.rng.Uint64(), f.rng.IntN(3))
	}

	return list[f.rng.IntN(len(list))].Outpoint
}

// actLease leases a coin with one of a few IDs.
func (f *fuzzer) actLease() {
	args := map[string]any{
		"lock_id":  fuzzLockIDs[f.rng.IntN(len(fuzzLockIDs))],
		"outpoint": f.randOutpoint(),
		"seconds":  []int64{60, 600, 3600}[f.rng.IntN(3)],
	}
	f.logf("lease %s", jsonString(args))
	f.p.same(f.name("lease"), "lease", args)
	f.leaseEnds = append(f.leaseEnds, time.Now().Add(
		time.Duration(args["seconds"].(int64))*time.Second,
	))
}

// avoidLeaseBoundary waits until no lease the generator took is within a
// second of its expiry. Old stores a lease expiry in whole seconds and so
// releases it up to a second before new, which keeps the sub-second part
// (wtxmgr serializeLockedOutput), and a comparison inside that window
// would report the precision difference (fuzz F9 to F13).
func (f *fuzzer) avoidLeaseBoundary() {
	for {
		now := time.Now()
		wait := time.Duration(0)
		for _, end := range f.leaseEnds {
			if now.After(end.Add(-1500*time.Millisecond)) &&
				now.Before(end.Add(time.Second)) {

				wait = max(wait, end.Add(time.Second).Sub(now))
			}
		}
		if wait == 0 {
			return
		}
		time.Sleep(wait)
	}
}

// actRelease releases a leased coin, sometimes with the wrong ID.
func (f *fuzzer) actRelease() {
	r, err := f.p.old.call("leases", nil)
	require.NoError(f.t, err)
	var leases []struct {
		Outpoint string `json:"outpoint"`
		LockID   string `json:"lock_id"`
	}
	if r.OK {
		_ = json.Unmarshal(r.Result, &leases)
	}

	args := map[string]any{
		"lock_id": fuzzLockIDs[f.rng.IntN(len(fuzzLockIDs))],
	}
	if len(leases) > 0 && f.rng.IntN(4) != 0 {
		l := leases[f.rng.IntN(len(leases))]
		args["outpoint"] = l.Outpoint
		if f.rng.IntN(3) != 0 {
			args["lock_id"] = l.LockID
		}
	} else {
		args["outpoint"] = f.randOutpoint()
	}
	f.logf("release %s", jsonString(args))

	// New treats a lease on an output a wallet transaction spends as
	// gone (spentLeaseReason), so releasing it reports an unknown output
	// where old succeeds, or where old rejects a release under the wrong
	// lock ID.
	op, _ := args["outpoint"].(string)
	if f.spentByWallet()[op] {
		oldR, newR := f.p.both("release", args)
		if equivalent(oldR, newR) {
			return
		}
		d := divergence{
			Step: f.name("release"), Op: "release", Args: args,
			Old: oldR, New: newR,
		}
		oldAllowed := oldR.OK || slices.Contains(oldR.Classes,
			"wtxmgr.ErrOutputUnlockNotAllowed")
		if oldAllowed && !newR.OK && slices.Contains(newR.Classes,
			"wtxmgr.ErrUnknownOutput") {

			d.Waiver = spentLeaseReason
		}
		f.p.mu.Lock()
		f.p.divergences = append(f.p.divergences, d)
		f.p.mu.Unlock()
		if d.Waiver == "" {
			f.t.Errorf("DIVERGENCE %s (release)\n  old: %s\n  "+
				"new: %s", d.Step, summarize(oldR), summarize(newR))
		}

		return
	}
	f.p.same(f.name("release"), "release", args)
}

// actLabel labels a known or unknown transaction.
func (f *fuzzer) actLabel() {
	txid := fmt.Sprintf("%064x", f.rng.Uint64())
	if len(f.txids) > 0 && f.rng.IntN(8) != 0 {
		txid = f.txids[f.rng.IntN(len(f.txids))]
	}
	args := map[string]any{
		"txid": txid, "label": f.randLabel(),
		"overwrite": f.rng.IntN(2) == 0,
	}
	f.logf("label %s", jsonString(args))
	f.p.same(f.name("label_tx"), "label_tx", args)
}

// actPsbt funds a PSBT on both wallets, which leases the same coins and
// derives the same change on each, then signs and finalizes it on both and
// publishes it, releases its coins, or leaves them leased.
func (f *fuzzer) actPsbt() {
	f.waitReady()

	outs := f.randOutputs()
	if len(outs) > 2 {
		outs = outs[:2]
	}
	tx := wire.NewMsgTx(2)
	for _, o := range outs {
		script, err := hex.DecodeString(o["pk_script"].(string))
		require.NoError(f.t, err)
		tx.AddTxOut(wire.NewTxOut(o["value"].(int64), script))
	}
	template := psbtB64(f.t, tx)

	minConfs := int32(f.rng.IntN(2))
	feeRate := f.randFeeRate()
	f.logf("fund_psbt outputs=%s min_confs=%d fee_rate_kw=%d",
		jsonString(outs), minConfs, feeRate)
	raw, _ := f.sameWith(f.name("fund_psbt"), "fund_psbt", map[string]any{
		"psbt": template, "min_confs": minConfs,
		"fee_rate_kw": feeRate, "account": "default",
	}, psbtTaprootReason+"; "+feeEstimateReason, func(ov, nv any) bool {
		return feeFixEquivalent(ov, nv, feeRate, normTaprootInputs)
	})
	if raw == nil {
		return
	}

	var funded struct {
		B64 string `json:"b64"`
	}
	require.NoError(f.t, json.Unmarshal(raw, &funded))

	switch r := f.rng.IntN(4); {
	case r < 2:
		f.logf("psbt: sign, finalize, publish")
		f.p.sameNorm(f.name("sign_psbt"), "sign_psbt", map[string]any{
			"psbt": funded.B64,
		}, schnorrReason, dropKey("b64"))
		raw := f.p.sameNorm(f.name("finalize_psbt"), "finalize_psbt",
			map[string]any{"psbt": funded.B64, "account": "default"},
			finalizedUtxoReason, normFinalizedUtxo)
		if raw == nil {
			return
		}
		var final struct {
			Hex string `json:"hex"`
		}
		require.NoError(f.t, json.Unmarshal(raw, &final))
		f.publish(sentTx{
			Txid: decodeTx(f.t, final.Hex).TxHash().String(),
			Hex:  final.Hex,
		}, "")

	case r == 2:
		f.logf("psbt: release inputs")
		f.releaseInputs(funded.B64)

	default:
		f.logf("psbt: leave leased")
	}
}

// releaseInputs releases the leases on a funded PSBT's inputs under
// whatever ID the old wallet reports for them.
func (f *fuzzer) releaseInputs(b64 string) {
	f.t.Helper()

	r, err := f.p.old.call("leases", nil)
	require.NoError(f.t, err)
	require.True(f.t, r.OK, r.Err)
	var leases []struct {
		Outpoint string `json:"outpoint"`
		LockID   string `json:"lock_id"`
	}
	require.NoError(f.t, json.Unmarshal(r.Result, &leases))

	packet := decodePsbt(f.t, b64)
	for i, in := range packet.UnsignedTx.TxIn {
		op := in.PreviousOutPoint.String()
		for _, l := range leases {
			if l.Outpoint != op {
				continue
			}
			f.p.same(f.name("release", "psbt", i), "release",
				map[string]any{
					"lock_id": l.LockID, "outpoint": op,
				})
		}
	}
}

// actDeriveNextKey allocates the next key of a random family.
func (f *fuzzer) actDeriveNextKey() {
	fam := f.rng.IntN(10)
	f.logf("derive_next_key family=%d", fam)
	f.p.same(f.name("derive_next_key", fam), "derive_next_key",
		map[string]any{"family": fam})
}

// actDeriveKey derives a specific key and signs with it.
func (f *fuzzer) actDeriveKey() {
	loc := map[string]any{
		"family": f.rng.IntN(12), "index": f.rng.IntN(8),
	}
	f.logf("derive_key %s", jsonString(loc))
	f.p.same(f.name("derive_key"), "derive_key", loc)
	f.p.same(f.name("sign_msg"), "sign_msg", map[string]any{
		"family": loc["family"], "index": loc["index"],
		"msg": fmt.Sprintf("m%d", f.step), "double": f.rng.IntN(2) == 0,
	})
}

// randKey returns a key drawn from the step generator.
func (f *fuzzer) randKey() *btcec.PrivateKey {
	var b [32]byte
	for i := range b {
		b[i] = byte(f.rng.Uint32())
	}
	b[0] |= 1
	key, _ := btcec.PrivKeyFromBytes(b[:])

	return key
}

// actImportPubKey imports a public key and adds its address to the deposit
// pool.
func (f *fuzzer) actImportPubKey() {
	pub := f.randKey().PubKey()
	typ := []string{"p2wkh", "np2wkh", "p2tr"}[f.rng.IntN(3)]
	f.logf("import_pubkey type=%s pubkey=%x", typ,
		pub.SerializeCompressed())

	raw := f.p.same(f.name("import_pubkey", typ), "import_pubkey",
		map[string]any{
			"pubkey":    hex.EncodeToString(pub.SerializeCompressed()),
			"addr_type": typ,
		})
	_ = raw

	// The import returns nothing, so learn whether it took from whether
	// the address is now ours.
	addr := pubKeyAddr(f.t, pub, typ)
	r, err := f.p.old.call("is_ours", map[string]any{"addr": addr})
	require.NoError(f.t, err)
	if r.OK && string(r.Result) == "true" {
		f.addrs = append(f.addrs, poolAddr{
			addr: addr, kind: "imported-" + typ,
		})
	}
}

// pubKeyAddr returns the address a single-key import of typ watches.
func pubKeyAddr(t *testing.T, pub *btcec.PublicKey, typ string) string {
	t.Helper()

	hash := address.Hash160(pub.SerializeCompressed())
	switch typ {
	case "p2wkh":
		a, err := address.NewAddressWitnessPubKeyHash(hash, regtest)
		require.NoError(t, err)

		return a.String()

	case "np2wkh":
		a, err := address.NewAddressWitnessPubKeyHash(hash, regtest)
		require.NoError(t, err)
		script, err := txscript.PayToAddrScript(a)
		require.NoError(t, err)
		sh, err := address.NewAddressScriptHash(script, regtest)
		require.NoError(t, err)

		return sh.String()

	default:
		a, err := address.NewAddressTaproot(schnorr.SerializePubKey(
			txscript.ComputeTaprootKeyNoScript(pub),
		), regtest)
		require.NoError(t, err)

		return a.String()
	}
}

// actImportTapscript imports a one-leaf tapscript.
func (f *fuzzer) actImportTapscript() {
	pub := f.randKey().PubKey()
	leaf := []string{"51", "52", "0101"}[f.rng.IntN(3)]
	f.logf("import_tapscript pubkey=%x leaf=%s",
		pub.SerializeCompressed(), leaf)
	f.p.sameNorm(f.name("import_tapscript"), "import_tapscript",
		map[string]any{
			"pubkey":    hex.EncodeToString(pub.SerializeCompressed()),
			"pk_script": leaf,
		}, "nit: imported tapscript reports Compressed=false on new, "+
			"true on old; lnd reads no Compressed for tapscripts",
		dropKey("compressed"))
}

// actImportAccount imports an account xpub from a random master key, and
// lets later steps derive addresses from it.
func (f *fuzzer) actImportAccount() {
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(f.rng.Uint32())
	}
	master, err := hdkeychain.NewMaster(seed[:], regtest)
	require.NoError(f.t, err)

	typ := []string{"p2wkh", "np2wkh", "p2tr"}[f.rng.IntN(3)]
	purpose := map[string]uint32{"p2wkh": 84, "np2wkh": 49, "p2tr": 86}
	key := master
	for _, idx := range []uint32{
		purpose[typ], 1, uint32(f.rng.IntN(3)),
	} {
		key, err = key.Derive(hdkeychain.HardenedKeyStart + idx)
		require.NoError(f.t, err)
	}
	xpub, err := key.Neuter()
	require.NoError(f.t, err)

	name := fmt.Sprintf("imp%d", f.step)
	dry := f.rng.IntN(4) == 0
	var fp uint32
	if f.rng.IntN(2) == 0 {
		fp = f.rng.Uint32()
	}
	f.logf("import_account name=%s type=%s dry=%v fp=%d", name, typ, dry,
		fp)
	raw := f.p.sameNorm(f.name("import_account"), "import_account",
		map[string]any{
			"name": name, "xpub": xpub.String(), "master_fp": fp,
			"addr_type": typ, "dry_run": dry,
		}, accountsReason+"; "+importedNumberReason, normImportAccount)
	if raw != nil && !dry {
		f.accounts = append(f.accounts, importedAccount{
			name: name, typ: typ,
		})
	}
}

// normImportAccount applies normAccounts to the account an import reports.
func normImportAccount(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}

	c := map[string]any{}
	for k, val := range m {
		c[k] = val
	}
	if acct, ok := m["account"]; ok {
		list, _ := normImportedNumbers(normAccounts([]any{acct})).([]any)
		if len(list) == 1 {
			c["account"] = list[0]
		}
	}

	return c
}

// importedNumberReason explains normImportedNumbers.
const importedNumberReason = "behavior change (fuzz F3): an imported xpub " +
	"account reports the xpub's own account index as its number " +
	"(wallet/account_manager.go importAccountParams), old reported the " +
	"next free account number in the scope"

// normImportedNumbers drops the number of every imported xpub account,
// the difference importedNumberReason describes.
func normImportedNumbers(v any) any {
	list, ok := v.([]any)
	if !ok {
		return v
	}

	out := make([]any, 0, len(list))
	for _, item := range list {
		acct, ok := item.(map[string]any)
		if !ok || acct["xpub"] == nil || acct["name"] == "default" ||
			acct["name"] == "imported" {

			out = append(out, item)
			continue
		}
		watchOnly, _ := acct["watch_only"].(bool)
		if !watchOnly {
			out = append(out, item)
			continue
		}

		c := map[string]any{}
		for k, val := range acct {
			c[k] = val
		}
		delete(c, "number")
		out = append(out, c)
	}

	// The lists are sorted by number, so restore an order that does not
	// depend on it.
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := out[i].(map[string]any)
		b, _ := out[j].(map[string]any)

		return fmt.Sprint(a["scope"], a["name"]) <
			fmt.Sprint(b["scope"], b["name"])
	})

	return out
}

// waitReady waits up to a minute for both wallets to report themselves
// synced, the state lnd's transaction building requires, and logs how long
// each took. The new wallet leaves the synced state while it processes a
// reorg (ledger A2), so a spend right after one fails there; this keeps the
// fuzzer from rediscovering that on every reorg while still failing a wallet
// that never returns.
func (f *fuzzer) waitReady() {
	f.t.Helper()

	start := time.Now()
	ready := map[string]time.Duration{}
	for time.Since(start) < time.Minute {
		for _, n := range []*node{f.p.old, f.p.new} {
			if _, ok := ready[n.name]; ok {
				continue
			}
			r, err := n.call("is_synced", nil)
			require.NoError(f.t, err)
			var res struct {
				Synced bool `json:"synced"`
			}
			if r.OK {
				_ = json.Unmarshal(r.Result, &res)
			}
			if res.Synced {
				ready[n.name] = time.Since(start)
			}
		}
		if len(ready) == 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	for _, name := range []string{"old", "new"} {
		d, ok := ready[name]
		switch {
		case !ok:
			f.t.Errorf("step %d: %s wallet not synced a minute "+
				"after the chain settled", f.step, name)
		case d > 100*time.Millisecond:
			f.logf("note: %s wallet synced %v after the chain "+
				"settled", name, d.Round(time.Millisecond))
		}
	}
}

// actRestart restarts both wallets in new processes.
func (f *fuzzer) actRestart() {
	f.logf("restart")
	f.p.restart()
	f.open()
	f.waitReady()
}

// actReorg reorganizes one to three blocks away. The main miner mines the
// blocks with whatever is in its mempool, while the fork mines one more
// block on the old tip, sometimes confirming a stashed transaction that may
// conflict with what the main branch confirmed.
func (f *fuzzer) actReorg() {
	depth := uint32(1 + f.rng.IntN(3))
	var conflict []string
	if len(f.stash) > 0 && f.rng.IntN(2) == 0 {
		i := f.rng.IntN(len(f.stash))
		conflict = append(conflict, f.stash[i].Hex)
		f.logf("reorg depth=%d with stashed tx %s", depth,
			f.stash[i].Txid)
		f.stash = slices.Delete(f.stash, i, i+1)
	} else {
		f.logf("reorg depth=%d", depth)
	}

	if f.fork == nil {
		f.fork = f.chain.newForkMiner(f.dir)
	} else {
		f.resyncFork()
	}

	f.chain.mine(depth)
	if !f.waitSynced() {
		return
	}
	f.check()

	for _, h := range conflict {
		tx := decodeTx(f.t, h)
		_, err := f.fork.miner.Client.SendRawTransaction(tx, true)
		if err != nil {
			f.logf("note: fork rejected stashed tx: %v", err)
		} else {
			f.txids = append(f.txids, tx.TxHash().String())
		}
	}
	_, err := f.fork.miner.Client.Generate(depth + 1)
	require.NoError(f.t, err)
	f.fork.reorg()
	if !f.waitSynced() {
		return
	}
	f.waitReady()
}

// waitSynced waits for both wallets to reach the miner's tip. Old must get
// there. When new does not within two minutes, its sync loop is waiting
// out the escalating retry backoff (ledger A12), so the run ends as that
// known bug and waitSynced returns false.
func (f *fuzzer) waitSynced() bool {
	f.t.Helper()

	height, hash := f.chain.tip()
	args := map[string]any{
		"height": height, "hash": hash.String(), "seconds": 120,
	}
	r, err := f.p.old.call("wait_block", args)
	require.NoError(f.t, err)
	require.True(f.t, r.OK, "old wait_block: %s", r.Err)

	r, err = f.p.new.call("wait_block", args)
	require.NoError(f.t, err)
	if r.OK {
		return true
	}

	// A12's backoff is capped at five minutes, so a wallet still behind
	// after six more has stopped rather than backed off: the overflow
	// shutdown (ledger A1) or a new bug. Without WALLETDIFF_FIXED both
	// end the run as A12, as before.
	if fixedBugs() {
		args["seconds"] = 360
		r, err = f.p.new.call("wait_block", args)
		require.NoError(f.t, err)
		if !r.OK {
			f.t.Errorf("step %d: new never reached %d, past A12's "+
				"maximum backoff (A1 regression or new bug): %s",
				f.step, height, r.Err)

			return false
		}
		f.logf("note: new reached %d only after A12's backoff",
			height)
	}
	f.logf("known A12: new did not reach %d: %s", height, r.Err)
	f.stopReason = "new sync loop in retry backoff (A12): " + r.Err

	return false
}

// checkDeadUnmined looks for an unconfirmed transaction in either wallet
// that spends an output a confirmed transaction already spent, and ends the
// run when it finds one. Two known bugs produce it. btcd keeps the loser of
// a conflicting reorg in its mempool (ledger B1); at the next start old
// registers spend notifications for its outpoints, btcd reports the stale
// mempool spend at once (rpcwebsocket.go RegisterSpentRequests), and old
// inserts it as unmined without checking for the confirmed conflict. New
// can re-insert a loser the same way from a late mempool event (ledger
// T1). Every later step would only rediscover the dead transaction.
func (f *fuzzer) checkDeadUnmined() {
	f.t.Helper()

	for _, n := range []*node{f.p.old, f.p.new} {
		if txid, prev := f.deadUnmined(n); txid != "" {
			bug := "B1 stale btcd mempool re-learned by old at start"
			if n == f.p.new {
				bug = "T1 loser re-inserted by new"
			}

			// The fix stack prunes a dead unmined tx in new (U1)
			// and refuses to re-insert one (T1), so one that
			// outlives the time the prune takes is a failure.
			if n == f.p.new && fixedBugs() {
				f.requireDeadPruned(txid, prev)
				return
			}
			f.logf("known %s: unmined %s in %s spends %s, which a "+
				"confirmed tx spent", bug, txid, n.name, prev)
			f.stopReason = fmt.Sprintf("%s keeps dead unmined tx %s "+
				"(%s)", n.name, txid, bug)

			return
		}
	}
}

// requireDeadPruned waits up to thirty seconds for new to drop the dead
// unmined transaction txid, and fails the run as a U1 or T1 regression if it
// keeps one.
func (f *fuzzer) requireDeadPruned(txid, prev string) {
	f.t.Helper()

	cur, curPrev := txid, prev
	deadline := time.Now().Add(30 * time.Second)
	for cur != "" && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		cur, curPrev = f.deadUnmined(f.p.new)
	}
	if cur == "" {
		f.logf("note: new pruned dead unmined %s", txid)
		return
	}
	f.t.Errorf("step %d: new keeps dead unmined tx %s spending %s "+
		"(first seen %s spending %s): U1/T1 regression", f.step, cur,
		curPrev, txid, prev)
}

// deadUnmined returns the first unconfirmed transaction n holds that spends
// an output already spent on chain, or a wallet output whose unconfirmed
// parent n no longer holds, with that outpoint.
func (f *fuzzer) deadUnmined(n *node) (string, string) {
	f.t.Helper()

	r, err := n.call("list_txs", map[string]any{
		"start_height": 0, "end_height": -1, "max": 1000,
	})
	require.NoError(f.t, err)
	if !r.OK {
		return "", ""
	}
	var list struct {
		Txs []struct {
			Hash  string `json:"hash"`
			Confs int64  `json:"confs"`
			Raw   string `json:"raw"`
			Prev  []struct {
				IsOurs   bool   `json:"is_ours"`
				Outpoint string `json:"outpoint"`
			} `json:"prev"`
		} `json:"txs"`
	}
	require.NoError(f.t, json.Unmarshal(r.Result, &list))

	held := make(map[string]bool, len(list.Txs))
	for _, tx := range list.Txs {
		held[tx.Hash] = true
	}

	for _, tx := range list.Txs {
		if tx.Confs != 0 || tx.Raw == "" {
			continue
		}

		// A transaction the chain confirmed is not dead; a wallet that
		// still calls it unmined missed the block, which the state
		// comparison reports.
		hash, err := chainhash.NewHashFromStr(tx.Hash)
		require.NoError(f.t, err)
		self, err := f.chain.miner.Client.GetRawTransactionVerbose(hash)
		if err == nil && self.Confirmations > 0 {
			continue
		}

		// An unconfirmed transaction that spends a wallet output whose
		// unconfirmed parent the wallet no longer holds descends from a
		// dropped, double-spent transaction.
		for _, p := range tx.Prev {
			op, err := wire.NewOutPointFromString(p.Outpoint)
			if !p.IsOurs || err != nil || held[op.Hash.String()] {
				continue
			}
			v, err := f.chain.miner.Client.GetRawTransactionVerbose(
				&op.Hash,
			)
			if err != nil || v.Confirmations == 0 {
				return tx.Hash, p.Outpoint
			}
		}

		msgTx := decodeTx(f.t, tx.Raw)
		if prev := f.confirmedSpentInput(msgTx); prev != "" {
			return tx.Hash, prev
		}

		// A child of a dropped loser: the parent the wallet no
		// longer holds is not on chain and itself spends an output
		// a confirmed tx spent (ledger B1, descendant variant).
		for _, in := range msgTx.TxIn {
			prev := in.PreviousOutPoint
			if held[prev.Hash.String()] {
				continue
			}
			out, err := f.chain.miner.Client.GetTxOut(
				&prev.Hash, prev.Index, false,
			)
			if err != nil || out != nil {
				continue
			}
			parent, err := f.chain.miner.Client.GetRawTransaction(
				&prev.Hash,
			)
			if err != nil {
				continue
			}
			if f.confirmedSpentInput(parent.MsgTx()) != "" {
				return tx.Hash, prev.String()
			}
		}
	}

	return "", ""
}

// confirmedSpentInput returns the first input of tx that spends an output of
// a confirmed transaction which the chain no longer holds unspent.
func (f *fuzzer) confirmedSpentInput(tx *wire.MsgTx) string {
	f.t.Helper()

	for _, in := range tx.TxIn {
		prev := in.PreviousOutPoint
		v, err := f.chain.miner.Client.GetRawTransactionVerbose(
			&prev.Hash,
		)
		if err != nil || v.Confirmations == 0 {
			continue
		}
		out, err := f.chain.miner.Client.GetTxOut(
			&prev.Hash, prev.Index, false,
		)
		if err == nil && out == nil {
			return prev.String()
		}
	}

	return ""
}

// resyncFork brings the fork node to the main miner's tip and separates it
// again. After a reorg the two are peered and the fork follows the main
// chain; otherwise it is reconnected first.
func (f *fuzzer) resyncFork() {
	f.t.Helper()

	peers, err := f.fork.miner.Client.GetPeerInfo()
	require.NoError(f.t, err)
	if len(peers) == 0 {
		f.fork.connect()
	}
	height, hash := f.chain.tip()
	f.fork.waitTip(f.fork.miner, height, hash)
	f.disconnectFork()
}

// disconnectFork drops every peer of both nodes by ID, which also removes
// duplicate connections that a disconnect by address leaves behind.
func (f *fuzzer) disconnectFork() {
	f.t.Helper()

	deadline := time.Now().Add(30 * time.Second)
	for {
		var n int
		for _, h := range []*rpctest.Harness{
			f.chain.miner, f.fork.miner,
		} {
			peers, err := h.Client.GetPeerInfo()
			require.NoError(f.t, err)
			for _, peer := range peers {
				n++
				_ = h.Client.Node(btcjson.NDisconnect,
					strconv.FormatInt(int64(peer.ID), 10), nil)
			}
		}
		if n == 0 {
			return
		}
		require.True(f.t, time.Now().Before(deadline),
			"nodes still peered")
		time.Sleep(100 * time.Millisecond)
	}
}

// sameWith is sameNorm with a predicate over both successful results in
// place of a normalizer, for differences that are accepted only within a
// bound that depends on both sides.
func (f *fuzzer) sameWith(step, op string, args any, reason string,
	accept func(ov, nv any) bool) (json.RawMessage, bool) {

	f.t.Helper()

	p := f.p
	oldR, newR := p.both(op, args)
	if equivalent(oldR, newR) {
		if !oldR.OK {
			p.t.Logf("agree-err %s: %s", step, summarize(oldR))
			return nil, false
		}

		return oldR.Result, true
	}

	d := divergence{Step: step, Op: op, Args: args, Old: oldR, New: newR}
	if oldR.OK && newR.OK {
		var ov, nv any
		_ = json.Unmarshal(orNull(oldR.Result), &ov)
		_ = json.Unmarshal(orNull(newR.Result), &nv)
		fpReason, zero := fixedNorm(reason, nil)
		switch {
		case accept(ov, nv):
			d.Waiver = reason
		case fixedBugs() && accept(zero(ov), zero(nv)):
			d.Waiver = fpReason
		}
	}
	if d.Waiver == "" {
		d.Waiver = p.waivers[waiverKey(step)]
	}

	p.mu.Lock()
	p.divergences = append(p.divergences, d)
	p.mu.Unlock()

	if d.Waiver == "" {
		p.t.Errorf("DIVERGENCE %s (%s) beyond normalization\n  "+
			"old: %s\n  new: %s", step, op, summarize(oldR),
			summarize(newR))
	}

	return oldR.Result, newR.OK
}

// inputOrderReason explains normSortInputs.
const inputOrderReason = "harness: explicit inputs reach lnd as an " +
	"fn.Set, so their order in the transaction is map iteration order"

// normSortInputs orders a transaction result's inputs by outpoint.
func normSortInputs(v any) any {
	raw, _ := json.Marshal(v)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return v
	}
	ins, _ := m["inputs"].([]any)
	sort.Slice(ins, func(i, j int) bool {
		a, _ := ins[i].(map[string]any)
		b, _ := ins[j].(map[string]any)

		return fmt.Sprint(a["outpoint"]) < fmt.Sprint(b["outpoint"])
	})

	return m
}

// feeEstimateReason explains feeFixEquivalent.
const feeEstimateReason = "fix: txsizes v1.4.0 EstimateVirtualSize no " +
	"longer counts a global witness item count (old size.go:235), so " +
	"new's estimate can be one vbyte smaller and its fee up to one vbyte " +
	"of fee lower, with the difference in change"

// feeFixEquivalent reports whether a create_tx or fund_psbt result from new
// differs from old only by a fee at most one vbyte lower, paid back into the
// change output. norm, if set, is applied first.
func feeFixEquivalent(ov, nv any, rateKW int64, norm func(any) any) bool {
	if norm != nil {
		ov, nv = norm(ov), norm(nv)
	}
	if reflect.DeepEqual(ov, nv) {
		return true
	}

	oldChange, okA := changeValue(ov)
	newChange, okB := changeValue(nv)
	if !okA || !okB {
		return false
	}

	// One vbyte at the rate, rounded up, plus a satoshi of truncation.
	delta := newChange - oldChange
	bound := (rateKW*4+999)/1000 + 1
	if delta <= 0 || delta > bound {
		return false
	}

	return reflect.DeepEqual(clearChange(ov), clearChange(nv))
}

// changeValue returns the change output's value from a create_tx result
// (its change entry) or a fund_psbt result (change_index into the unsigned
// outputs).
func changeValue(v any) (int64, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return 0, false
	}
	if c, ok := m["change"].(map[string]any); ok {
		val, ok := c["value"].(float64)
		return int64(val), ok
	}
	idx, ok := m["change_index"].(float64)
	if !ok || idx < 0 {
		return 0, false
	}
	unsigned, _ := m["unsigned"].(map[string]any)
	outs, _ := unsigned["outputs"].([]any)
	if int(idx) >= len(outs) {
		return 0, false
	}
	out, _ := outs[int(idx)].(map[string]any)
	val, ok := out["value"].(float64)

	return int64(val), ok
}

// clearChange returns a copy of a result with the fee, the encodings and
// every change output value zeroed, which is what remains to compare once
// feeFixEquivalent has bounded the difference.
func clearChange(v any) any {
	raw, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)

	delete(m, "fee")
	delete(m, "b64")
	delete(m, "hex")
	var script string
	if c, ok := m["change"].(map[string]any); ok {
		script, _ = c["pk_script"].(string)
		c["value"] = 0
	}
	if outs, ok := m["outputs"].([]any); ok && script != "" {
		for _, o := range outs {
			out, _ := o.(map[string]any)
			if out["pk_script"] == script {
				out["value"] = 0
			}
		}
	}
	if idx, ok := m["change_index"].(float64); ok && idx >= 0 {
		unsigned, _ := m["unsigned"].(map[string]any)
		outs, _ := unsigned["outputs"].([]any)
		if int(idx) < len(outs) {
			out, _ := outs[int(idx)].(map[string]any)
			out["value"] = 0
		}
	}

	return m
}

// schnorrReason explains why a packet's base64 encoding is not compared.
const schnorrReason = "harness: taproot signatures use fresh auxiliary " +
	"randomness, so the encoded packet differs; every field is still " +
	"compared"

// finalizedUtxoReason explains normFinalizedUtxo.
const finalizedUtxoReason = "observed (fuzz F1): FinalizePsbt drops " +
	"NonWitnessUtxo from finalized segwit inputs; new finalizes through " +
	"the btcd psbt finalizer (psbt/v2 finalizer.go:489), old wrote " +
	"FinalScriptWitness itself and kept it; the extracted tx is identical"

// normFinalizedUtxo drops the non-witness UTXO flag of finalized witness
// inputs, the difference finalizedUtxoReason describes.
func normFinalizedUtxo(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}

	c := map[string]any{}
	for k, val := range m {
		c[k] = val
	}
	delete(c, "b64")
	delete(c, "hex")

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
		if final, _ := entry["final_witness"].(string); len(final) ==
			134 || len(final) == 132 {

			// A taproot key spend witness carries a randomized
			// Schnorr signature.
			delete(e, "final_witness")
		}
		if entry["final_witness"] != "" {
			delete(e, "has_non_witness_utxo")
		}
		normIns = append(normIns, e)
	}
	c["inputs"] = normIns

	return c
}

// psbtB64 encodes a template transaction as a base64 PSBT.
func psbtB64(t *testing.T, tx *wire.MsgTx) string {
	t.Helper()

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)
	b64, err := packet.B64Encode()
	require.NoError(t, err)

	return b64
}

// decodePsbt parses a base64 PSBT.
func decodePsbt(t *testing.T, b64 string) *psbt.Packet {
	t.Helper()

	packet, err := psbt.NewFromRawBytes(strings.NewReader(b64), true)
	require.NoError(t, err)

	return packet
}

// jsonString renders v compactly for the action log.
func jsonString(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}

	return string(raw)
}
