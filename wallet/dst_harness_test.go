package wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/txauthor"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

// The DST drives the production Manager, Wallet, controller and syncer over
// the real kvdb and SQLite stores. Only the chain backend is simulated
// (dst_chain_test.go). Every fault enters through chain.Interface or
// chain.EventSubscription, or through the Manager lifecycle.

const (
	// dstMaxSteps bounds the scripted ops decoded from one seed.
	dstMaxSteps = 40

	// dstHealLimit bounds the virtual time the heal phase waits for the
	// wallet to converge. It is several times the controller's maximum
	// retry backoff.
	dstHealLimit = 30 * time.Minute

	// dstHealQuiet is how long heal waits for convergence before it mines
	// a block, so a wallet that only notices a reorg when the next block
	// arrives is reported rather than rescued.
	dstHealQuiet = 10 * time.Minute

	// dstStepDelay is the virtual time that passes after each op.
	dstStepDelay = 200 * time.Millisecond

	// dstWalletName names the single wallet each run drives.
	dstWalletName = "dst"

	// simFaucetTag marks faucet outpoints, which have no parent tx.
	simFaucetTag = 0xfa
)

// Fault classes, one bit each in the seed's fault mask. An op whose class is
// masked off performs an honest action instead.
const (
	faultSend uint16 = 1 << iota
	faultReorg
	faultConflict
	faultBurst
	faultReorder
	faultRPC
	faultLag
	faultRestart
	faultSourceClose
	faultRescan
	faultRawTx
	faultQuietReorg
	faultDupConnect

	// faultReplace replaces incoming payments in the mempool, relays
	// txns a block or replacement evicted, and delays mempool acceptance
	// verdicts until the chain may have moved.
	faultReplace

	// faultExternal publishes wallet-authored txns, funded by
	// CreateTransaction or FundPsbt, through the backend instead of
	// Broadcast.
	faultExternal

	// faultPruned turns the backend into a pruned node whose block
	// fetches fall back to peers that can fail.
	faultPruned

	faultAll uint16 = 1<<16 - 1
)

// dstMode is a production configuration: store backend and scan method.
type dstMode struct {
	backend DBBackend
	method  SyncMethod
}

// String returns a short mode name.
func (m dstMode) String() string {
	method := map[SyncMethod]string{
		SyncMethodFullBlocks: "full",
		SyncMethodCFilters:   "cfilter",
	}[m.method]

	return string(m.backend) + "/" + method
}

// dstModes lists the configurations selected by the seed's mode byte.
var dstModes = []dstMode{
	{DBBackendKVDB, SyncMethodFullBlocks},
	{DBBackendKVDB, SyncMethodCFilters},
	{DBBackendSQLite, SyncMethodFullBlocks},
	{DBBackendSQLite, SyncMethodCFilters},
}

// dstSeed is a decoded seed.
type dstSeed struct {
	mode dstMode
	mask uint16
	ops  []byte
	raw  []byte
}

// decodeDSTSeed decodes byte 0 as the mode, bytes 1..2 as the fault mask and
// the rest as ops. A seed shorter than the header runs with every fault on.
func decodeDSTSeed(raw []byte) dstSeed {
	s := dstSeed{mode: dstModes[0], mask: faultAll, raw: raw}
	if len(raw) > 0 {
		s.mode = dstModes[int(raw[0])%len(dstModes)]
	}

	if len(raw) >= 3 {
		s.mask = binary.LittleEndian.Uint16(raw[1:3]) & faultAll
		s.ops = raw[3:]
	}

	if len(s.ops) > dstMaxSteps {
		s.ops = s.ops[:dstMaxSteps]
	}

	return s
}

// dstFailureError is a failed check with the step it was observed at.
type dstFailureError struct {
	step int
	msg  string
}

// Error implements error.
func (f *dstFailureError) Error() string {
	return fmt.Sprintf("step %d: %s", f.step, f.msg)
}

// dstTemplates holds per-backend database images of a wallet created at
// genesis, built once per process.
var (
	dstTemplateMu sync.Mutex
	dstTemplates  = make(map[DBBackend]map[string][]byte)
)

// dstRun is one execution of a seed.
type dstRun struct {
	seed dstSeed
	rng  *rand.Rand

	dir   string
	chain *simChain
	mgr   *Manager
	w     *Wallet

	// issued holds the external addresses NewAddress returned, in order.
	issued []address.Address

	// owned holds every pkScript the wallet owns: issued addresses and the
	// change outputs of wallet-authored txns.
	owned map[string]struct{}

	// excused holds the known-gap excuses this run used.
	excused map[string]struct{}

	// leases holds outpoints the harness leased.
	leases []wire.OutPoint

	// faucetCount numbers faucet outpoints.
	faucetCount uint32

	// coinbaseScript, when set, pays the next coinbase to a wallet
	// script.
	coinbaseScript []byte

	// nonce numbers coinbases so every block hash is unique.
	nonce uint32

	// sourceClosed is set when the harness shut the chain source's
	// subscriptions down; the next wallet stop is then expected.
	sourceClosed bool

	// stoppedAt is the first step at which the wallet was seen stopped
	// without an expected cause, or -1.
	stoppedAt int

	step  int
	trace []string
	logf  func(string, ...any)
}

// dstExternalScript is a P2WPKH script outside the wallet.
var dstExternalScript = func() []byte {
	addr, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	if err != nil {
		panic(err)
	}

	script, err := txscript.PayToAddrScript(addr)
	if err != nil {
		panic(err)
	}

	return script
}()

// dstAccount selects the default BIP84 account.
func dstAccount() AccountSelector {
	return NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, 0)
}

// dstScopedAccount is the coin source and change account of wallet sends.
var dstScopedAccount = &ScopedAccount{
	AccountName: waddrmgr.DefaultAccountName,
	KeyScope:    waddrmgr.KeyScopeBIP0084,
}

// dstManagerConfig returns the Manager configuration for the run's mode.
func dstManagerConfig(mode dstMode, path string,
	source *simChain) ManagerConfig {

	cfg := ManagerConfig{
		Backend:                 mode.backend,
		DataSource:              path,
		ChainParams:             chainParams,
		ChainSource:             source,
		SyncMethod:              mode.method,
		WalletSyncRetryInterval: time.Second,
		RecoveryWindow:          10,
	}
	if mode.backend == DBBackendKVDB {
		cfg.KVDBPubPassphrase = []byte(InsecurePubPassphrase)
	}

	return cfg
}

// dstDBFile names the database file for a backend.
func dstDBFile(backend DBBackend) string {
	if backend == DBBackendKVDB {
		return "wallet.db"
	}

	return "wallet.sqlite"
}

// dstTemplate returns the database image for backend, building it inside the
// caller's bubble on first use.
func dstTemplate(backend DBBackend) (map[string][]byte, error) {
	dstTemplateMu.Lock()
	defer dstTemplateMu.Unlock()

	if files, ok := dstTemplates[backend]; ok {
		return files, nil
	}

	dir, err := os.MkdirTemp("", "dst-template-")
	if err != nil {
		return nil, err
	}

	defer func() { _ = os.RemoveAll(dir) }()

	ctx := context.Background()
	source := newSimChain(&chainParams)
	mode := dstMode{backend: backend, method: SyncMethodFullBlocks}
	path := filepath.Join(dir, dstDBFile(backend))

	mgr, err := NewManager(ctx, dstManagerConfig(mode, path, source))
	if err != nil {
		return nil, err
	}

	_, err = mgr.Start(ctx)
	if err != nil {
		return nil, err
	}

	_, err = mgr.Create(CreateWalletParams{
		Name:              dstWalletName,
		Mode:              ModeImportSeed,
		Seed:              fixedTestSeed(),
		PubPassphrase:     []byte(InsecurePubPassphrase),
		PrivatePassphrase: []byte("private"),
		Birthday:          chainParams.GenesisBlock.Header.Timestamp,
	})
	if err != nil {
		_ = mgr.Stop()

		return nil, fmt.Errorf("create template wallet: %w", err)
	}

	time.Sleep(time.Second)
	synctest.Wait()

	err = mgr.Stop()
	if err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	files := make(map[string][]byte)
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}

		files[e.Name()] = data
	}

	dstTemplates[backend] = files

	return files, nil
}

// runDSTSeed executes one seed inside a synctest bubble and returns its trace
// and the first failure. It calls t only through synctest.Test.
func runDSTSeed(t *testing.T, raw []byte,
	logf func(string, ...any)) ([]string, error) {

	t.Helper()

	var (
		trace []string
		fail  error
	)

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		r := &dstRun{
			seed:      decodeDSTSeed(raw),
			owned:     make(map[string]struct{}),
			excused:   make(map[string]struct{}),
			stoppedAt: -1,
			logf:      logf,
		}

		sum := sha256.Sum256(raw)
		r.rng = rand.New(rand.NewPCG(
			binary.LittleEndian.Uint64(sum[:8]),
			binary.LittleEndian.Uint64(sum[8:16]),
		))

		fail = r.execute()
		trace = r.trace
	})

	return trace, fail
}

// execute runs the setup, scripted, heal and final check phases.
//
//nolint:cyclop // Setup, op loop, heal and final record read best in one place.
func (r *dstRun) execute() (err error) {
	defer func() {
		if r.chain != nil {
			r.chain.releaseStall()
		}

		if r.mgr != nil {
			stopErr := r.mgr.Stop()
			if err == nil && stopErr != nil &&
				!errors.Is(stopErr, ErrManagerStopped) {

				err = r.fail("manager stop: %v", stopErr)
			}
		}

		if r.dir != "" {
			_ = os.RemoveAll(r.dir)
		}
	}()

	err = r.setup()
	if err != nil {
		return err
	}

	r.record("setup mode=%v mask=%#x ops=%d", r.seed.mode, r.seed.mask,
		len(r.seed.ops))

	for i, b := range r.seed.ops {
		r.step = i + 1

		err = r.applyOp(b)
		if err != nil {
			return err
		}

		err = r.settle()
		if err != nil {
			return err
		}
	}

	r.step = len(r.seed.ops) + 1

	err = r.heal()
	if err != nil {
		return err
	}

	r.chain.mu.Lock()
	peerFetches := r.chain.peerFetches
	r.chain.mu.Unlock()

	// The number of peer fetches depends on how the wallet batches its
	// block reads, which scheduling can change, so only whether any
	// happened is traced.
	r.record("final %s peer-fetched=%v", r.observe(), peerFetches > 0)
	r.record("sends:\n%s", r.chain.summarizeSends())

	return nil
}

// fail builds a failure at the current step.
func (r *dstRun) fail(format string, args ...any) error {
	return &dstFailureError{step: r.step, msg: fmt.Sprintf(format, args...)}
}

// record appends a trace line.
func (r *dstRun) record(format string, args ...any) {
	line := fmt.Sprintf("%02d ", r.step) + fmt.Sprintf(format, args...)
	r.trace = append(r.trace, line)

	if r.logf != nil {
		r.logf("%s", line)
	}
}

// setup copies the template database and starts a Manager over it.
func (r *dstRun) setup() error {
	files, err := dstTemplate(r.seed.mode.backend)
	if err != nil {
		return fmt.Errorf("template: %w", err)
	}

	r.dir, err = os.MkdirTemp("", "dst-run-")
	if err != nil {
		return err
	}

	for name, data := range files {
		err = os.WriteFile(filepath.Join(r.dir, name), data, 0o600)
		if err != nil {
			return err
		}
	}

	r.chain = newSimChain(&chainParams)

	err = r.startManager()
	if err != nil {
		return err
	}

	return r.settle()
}

// dbPath returns the run's database path.
func (r *dstRun) dbPath() string {
	return filepath.Join(r.dir, dstDBFile(r.seed.mode.backend))
}

// startManager opens a Manager over the run's database and starts it.
func (r *dstRun) startManager() error {
	ctx := context.Background()
	cfg := dstManagerConfig(r.seed.mode, r.dbPath(), r.chain)

	mgr, err := NewManager(ctx, cfg)
	if err != nil {
		return r.fail("new manager: %v", err)
	}

	wallets, err := mgr.Start(ctx)
	if err != nil {
		return r.fail("start manager: %v", err)
	}

	if len(wallets) != 1 {
		_ = mgr.Stop()

		return r.fail("started %d wallets", len(wallets))
	}

	r.mgr = mgr
	r.w = wallets[0]
	r.sourceClosed = false

	return nil
}

// restart stops the Manager and opens a new one over the same database, as a
// process restart does.
func (r *dstRun) restart(offline func()) error {
	// A stalled RPC models a slow reply; real RPCs time out, so release
	// it rather than hang shutdown. An armed verdict gate nothing has hit
	// yet is set aside for shutdown and armed again for the new process,
	// since the startup rebroadcast is where a doomed tx gets its verdict.
	r.chain.mu.Lock()

	verdictGate := r.chain.stall
	if verdictGate != nil && (!verdictGate.refusals || verdictGate.hit) {
		verdictGate = nil
	}

	if verdictGate != nil {
		r.chain.stall = nil
	}

	r.chain.mu.Unlock()

	r.chain.releaseStall()

	err := r.mgr.Stop()
	if err != nil && !errors.Is(err, ErrManagerStopped) {
		return r.fail("stop manager for restart: %v", err)
	}

	r.mgr = nil
	r.w = nil

	synctest.Wait()

	// The chain may move while the process is down.
	if offline != nil {
		offline()
	}

	if verdictGate != nil {
		r.chain.mu.Lock()
		r.chain.stall = verdictGate
		r.chain.mu.Unlock()
	}

	return r.startManager()
}

// restartWithOfflineChange restarts the process, mining blocks or reorging
// the chain while it is down when arg selects it.
func (r *dstRun) restartWithOfflineChange(arg int) error {
	switch arg % 3 {
	case 1:
		n := 1 + arg/3%4
		r.record("restart, %d blocks mined while down", n)

		return r.restart(func() { r.mine(n, nil) })

	case 2:
		if r.enabled(faultReorg) {
			depth := 1 + arg/3%3
			r.record("restart, reorg depth %d while down", depth)

			return r.restart(func() { r.opReorg(depth, arg/9) })
		}
	}

	r.record("restart")

	return r.restart(nil)
}

// settle lets the bubble run to quiescence, advances virtual time by one step
// delay, and runs the safety checks.
func (r *dstRun) settle() error {
	synctest.Wait()

	r.chain.mu.Lock()
	flushed := r.chain.flushRaw()
	r.chain.mu.Unlock()

	if flushed {
		synctest.Wait()
	}

	time.Sleep(dstStepDelay)
	synctest.Wait()

	return r.checkSafety(false)
}

// syncer returns the wallet's production syncer.
//
//nolint:forcetypeassert // The DST always runs the production syncer.
func (r *dstRun) syncer() *syncer {
	return r.w.sync.(*syncer)
}

// walletStopped reports whether the wallet's lifecycle has ended.
func (r *dstRun) walletStopped() bool {
	return !r.w.state.isStarted()
}

// converged reports whether the wallet is running, Synced with a drained live
// subscription, and at the canonical tip.
func (r *dstRun) converged() (bool, string) {
	if r.walletStopped() {
		return false, "wallet stopped"
	}

	s := r.syncer()
	if s.syncState() != syncStateSynced {
		return false, "state " + s.syncState().String()
	}

	sub := s.sub.Load()
	if sub == nil {
		return false, "no subscription"
	}

	if sim, ok := (*sub).(*simSub); ok {
		if len(sim.blocks) > 0 || len(sim.mempool) > 0 {
			return false, "undelivered events"
		}
	}

	syncedTo, err := s.syncedTo(context.Background())
	if err != nil {
		return false, "syncedTo: " + err.Error()
	}

	r.chain.mu.Lock()
	tip := r.chain.tip()
	r.chain.mu.Unlock()

	if syncedTo.Hash != tip.hash {
		return false, fmt.Sprintf("syncedTo %d != tip %d",
			syncedTo.Height, tip.height)
	}

	return true, ""
}

// observe summarizes the wallet state for the trace.
func (r *dstRun) observe() string {
	if r.w == nil {
		return "no wallet"
	}

	if r.walletStopped() {
		return "stopped"
	}

	s := r.syncer()
	ctx := context.Background()

	syncedTo, err := s.syncedTo(ctx)
	if err != nil {
		return "syncedTo err"
	}

	utxos, err := r.walletUTXOs(ctx)
	if err != nil {
		return "utxo err"
	}

	return fmt.Sprintf("state=%v synced=%d/%s utxos=%d", s.syncState(),
		syncedTo.Height, syncedTo.Hash.String()[:8], len(utxos))
}

// checkSafety runs the invariant checker. Checks that need the wallet to have
// consumed every event run only once it has converged.
func (r *dstRun) checkSafety(final bool) error {
	if r.w == nil {
		return nil
	}

	if r.walletStopped() {
		if r.sourceClosed {
			return nil
		}

		if r.stoppedAt < 0 {
			r.stoppedAt = r.step
			r.record("wallet stopped")
		}

		return nil
	}

	ctx := context.Background()

	syncedTo, err := r.syncer().syncedTo(ctx)
	if err != nil {
		return r.fail("read synced tip: %v", err)
	}

	r.chain.mu.Lock()
	_, known := r.chain.blocks[syncedTo.Hash]
	r.chain.mu.Unlock()

	if !known {
		return r.fail("syncedTo %d %v is not a block of the scripted "+
			"tree", syncedTo.Height, syncedTo.Hash)
	}

	ok, _ := r.converged()
	if !ok && !final {
		return nil
	}

	return r.checkModel(ctx)
}

// dstModel is the reference state derived from the canonical chain.
type dstModel struct {
	// utxos maps each wallet-owned output of a canonical tx that is not
	// spent on the canonical chain to its value.
	utxos map[wire.OutPoint]int64

	// spends maps each outpoint spent on the canonical chain to the
	// spending txid.
	spends map[wire.OutPoint]chainhash.Hash

	// confirmed maps canonical txids to their block hash.
	confirmed map[chainhash.Hash]chainhash.Hash

	// relevant holds canonical txids the wallet must know about: they
	// pay an owned script or spend an owned output.
	relevant map[chainhash.Hash]struct{}
}

// buildModel derives the reference state from the canonical chain.
func (r *dstRun) buildModel() *dstModel {
	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	m := &dstModel{
		utxos:     make(map[wire.OutPoint]int64),
		spends:    make(map[wire.OutPoint]chainhash.Hash),
		confirmed: make(map[chainhash.Hash]chainhash.Hash),
		relevant:  make(map[chainhash.Hash]struct{}),
	}

	ownedOut := make(map[wire.OutPoint]struct{})
	for _, b := range r.chain.canon[1:] {
		for i, tx := range b.msg.Transactions {
			txid := tx.TxHash()
			m.confirmed[txid] = b.hash

			// A coinbase can pay the wallet but spends nothing.
			ins := tx.TxIn
			if i == 0 {
				ins = nil
			}

			for _, in := range ins {
				m.spends[in.PreviousOutPoint] = txid
				delete(m.utxos, in.PreviousOutPoint)

				if _, ok := ownedOut[in.PreviousOutPoint]; ok {
					m.relevant[txid] = struct{}{}
				}
			}

			for i, out := range tx.TxOut {
				if _, ok := r.owned[string(out.PkScript)]; !ok {
					continue
				}

				op := wire.OutPoint{Hash: txid, Index: uint32(i)}
				ownedOut[op] = struct{}{}
				m.utxos[op] = out.Value
				m.relevant[txid] = struct{}{}
			}
		}
	}

	return m
}

// visible reports whether the wallet can know about canonical tx txid: it
// pays an owned script or spends an owned output, or the wallet recorded it as
// mined anyway, as it does for a confirmed spend of a watched foreign input.
func (m *dstModel) visible(txid chainhash.Hash,
	mined map[chainhash.Hash]*db.Block) bool {

	if _, ok := m.relevant[txid]; ok {
		return true
	}

	_, ok := mined[txid]

	return ok
}

// walletUTXOs returns the wallet's confirmed unspent outputs.
func (r *dstRun) walletUTXOs(ctx context.Context) (map[wire.OutPoint]int64,
	error) {

	one := int32(1)

	infos, err := r.w.store.ListUTXOs(ctx, db.ListUtxosQuery{
		WalletID: r.w.id,
		MinConfs: &one,
	})
	if err != nil {
		return nil, err
	}

	out := make(map[wire.OutPoint]int64, len(infos))
	for _, info := range infos {
		out[info.OutPoint] = int64(info.Amount)
	}

	return out, nil
}

// walletTxns returns the wallet's active unmined txns and its mined txns
// keyed by txid.
func (r *dstRun) walletTxns(ctx context.Context) ([]*wire.MsgTx,
	map[chainhash.Hash]*db.Block, error) {

	infos, err := r.w.store.ListTxns(ctx, db.ListTxnsQuery{
		WalletID:  r.w.id,
		EndHeight: math32Max,
	})
	if err != nil {
		return nil, nil, err
	}

	mined := make(map[chainhash.Hash]*db.Block)
	for _, info := range infos {
		if info.Block != nil {
			mined[info.Hash] = info.Block
		}
	}

	unminedInfos, err := r.w.store.ListTxns(ctx, db.ListTxnsQuery{
		WalletID:    r.w.id,
		UnminedOnly: true,
	})
	if err != nil {
		return nil, nil, err
	}

	unmined := make([]*wire.MsgTx, 0, len(unminedInfos))
	for _, info := range unminedInfos {
		if info.Block != nil || !db.IsUnminedStatus(info.Status) {
			continue
		}

		tx := &wire.MsgTx{}

		err := tx.Deserialize(bytes.NewReader(info.SerializedTx))
		if err != nil {
			return nil, nil, err
		}

		unmined = append(unmined, tx)
	}

	return unmined, mined, nil
}

// math32Max is the largest height a ListTxns range can name.
const math32Max = 1<<31 - 1

// checkModel compares the converged wallet against the reference model.
//
//nolint:cyclop,gocognit // Each branch is one invariant against the model.
func (r *dstRun) checkModel(ctx context.Context) error {
	m := r.buildModel()

	unmined, mined, err := r.walletTxns(ctx)
	if err != nil {
		return r.fail("list txns: %v", err)
	}

	// Every mined wallet tx must be confirmed in the same block on the
	// canonical chain.
	for txid, block := range mined {
		hash, ok := m.confirmed[txid]
		if !ok {
			return r.fail("wallet tx %v mined at %d is not on the "+
				"canonical chain", txid, block.Height)
		}

		if hash != block.Hash {
			return r.fail("wallet tx %v mined in %v, canonical "+
				"block %v", txid, block.Hash, hash)
		}
	}

	// Every canonical tx relevant to the wallet must be known as mined.
	for txid := range m.relevant {
		if _, ok := mined[txid]; !ok {
			return r.fail("canonical wallet tx %v (block %v) not "+
				"recorded as mined", txid, m.confirmed[txid])
		}
	}

	// No active unmined tx may be confirmed or conflict with a canonical
	// spend the wallet can see. A spend is visible when it is relevant to
	// the model or when the wallet recorded it as mined, as it does for a
	// confirmed spend of a watched foreign input. Two unmined txns may
	// share an input: ADR 0018 keeps every unconfirmed claimant until a
	// competitor confirms.
	unminedSpends := make(map[wire.OutPoint]struct{})
	for _, tx := range unmined {
		txid := tx.TxHash()
		if _, ok := m.confirmed[txid]; ok {
			return r.fail("unmined wallet tx %v is confirmed "+
				"(touches wallet coins: %v)", txid,
				r.touchesWallet(tx))
		}

		for _, in := range tx.TxIn {
			unminedSpends[in.PreviousOutPoint] = struct{}{}

			spender, ok := m.spends[in.PreviousOutPoint]
			if !ok || spender == txid {
				continue
			}

			// The backend told the wallet this tx's inputs are gone
			// after the conflicting spend confirmed, so its
			// rebroadcast cleanup (btcwallet#1631) must have failed
			// it, whether or not the wallet saw the spend.
			if r.refusedAfter(txid, spender, m) &&
				r.parentsSettled(ctx, tx) {

				return r.fail("unmined wallet tx %v survived a "+
					"missing-inputs verdict after canonical tx "+
					"%v spent %v", txid, spender,
					in.PreviousOutPoint)
			}

			if !m.visible(spender, mined) {
				continue
			}

			// Known gap (btcwallet#1625): wtxmgr indexes only spends
			// of wallet outputs, so kvdb cannot reject a mempool
			// loser whose contested input belongs to the sender,
			// such as a fee-bumped incoming payment, when its
			// notification arrives after the winner's block. Neither
			// fix in the stack covers it: btcwallet#1626 checks only
			// wallet credits, and btcwallet#1632 watches the input
			// only once the loser is recorded, after the winner
			// confirmed. The loser stays until the next entry into
			// live mode, when btcwallet#1631 fails it on the
			// backend's missing-inputs verdict.
			if r.seed.mode.backend == DBBackendKVDB &&
				!r.ownedOutput(in.PreviousOutPoint) &&
				r.late(txid, spender, m) {

				r.excuse("kvdb-external-input-loser")

				continue
			}

			return r.fail("unmined wallet tx %v spends %v, "+
				"already spent by canonical tx %v", txid,
				in.PreviousOutPoint, spender)
		}
	}

	err = r.checkDeadDescendants(m, unmined, mined)
	if err != nil {
		return err
	}

	utxos, err := r.walletUTXOs(ctx)
	if err != nil {
		return r.fail("list utxos: %v", err)
	}

	want := make(map[wire.OutPoint]int64)
	for op, v := range m.utxos {
		if _, ok := unminedSpends[op]; ok {
			continue
		}

		want[op] = v
	}

	for op, v := range want {
		got, ok := utxos[op]
		if !ok {
			return r.fail("canonical wallet utxo %v (%d) missing",
				op, v)
		}

		if got != v {
			return r.fail("utxo %v value %d, want %d", op, got, v)
		}
	}

	for op := range utxos {
		if _, ok := want[op]; !ok {
			return r.fail("wallet utxo %v is not a canonical "+
				"unspent wallet output", op)
		}
	}

	return nil
}

// checkDeadDescendants fails if an active unmined wallet tx descends from a
// tx that a visible canonical spend conflicts with: such a tx can never
// confirm, so the wallet must drop it with its ancestor.
//
//nolint:cyclop // Each branch is one invariant against the model.
func (r *dstRun) checkDeadDescendants(m *dstModel, unmined []*wire.MsgTx,
	mined map[chainhash.Hash]*db.Block) error {

	r.chain.mu.Lock()
	known := maps.Clone(r.chain.txns)
	r.chain.mu.Unlock()

	for _, tx := range unmined {
		known[tx.TxHash()] = tx
	}

	dead := make(map[chainhash.Hash]bool)

	// killer maps each dead tx to the canonical spend that conflicts with
	// it or with one of its ancestors.
	killer := make(map[chainhash.Hash]chainhash.Hash)

	var isDead func(chainhash.Hash) bool

	isDead = func(txid chainhash.Hash) bool {
		if v, ok := dead[txid]; ok {
			return v
		}

		dead[txid] = false

		tx, ok := known[txid]
		if _, confirmed := m.confirmed[txid]; !ok || confirmed {
			return false
		}

		for _, in := range tx.TxIn {
			spender, spent := m.spends[in.PreviousOutPoint]

			visible := m.visible(spender, mined)
			if spent && spender != txid && visible {
				dead[txid] = true
				killer[txid] = spender

				return true
			}

			if isDead(in.PreviousOutPoint.Hash) {
				dead[txid] = true
				killer[txid] = killer[in.PreviousOutPoint.Hash]

				return true
			}
		}

		return false
	}

	for _, tx := range unmined {
		for _, in := range tx.TxIn {
			parent := in.PreviousOutPoint.Hash
			if !isDead(parent) {
				continue
			}

			// Known gap (btcwallet#1625): kvdb cannot tell that a
			// child's parent lost to a confirmed spend once the
			// block removed the parent, so a child whose
			// notification arrives after that block is recorded
			// again. wtxmgr keeps no record of the removed parent
			// to check against, and none of the stack's fixes adds
			// one; the SQL stores reject the write with
			// ErrTxInputInvalidParent.
			if r.seed.mode.backend == DBBackendKVDB &&
				r.late(tx.TxHash(), killer[parent], m) {

				r.excuse("kvdb-dead-descendant")

				continue
			}

			return r.fail("unmined wallet tx %v spends %v of tx %v, "+
				"which conflicts with the canonical chain",
				tx.TxHash(), in.PreviousOutPoint, parent)
		}
	}

	return nil
}

// touchesWallet reports whether tx pays an owned script or spends an owned
// output. A tx that does neither is one the wallet recorded only because it
// spent a watched foreign input.
func (r *dstRun) touchesWallet(tx *wire.MsgTx) bool {
	for _, out := range tx.TxOut {
		if _, ok := r.owned[string(out.PkScript)]; ok {
			return true
		}
	}

	for _, in := range tx.TxIn {
		if r.ownedOutput(in.PreviousOutPoint) {
			return true
		}
	}

	return false
}

// refusedAfter reports whether the backend delivered a missing-inputs verdict
// on tx that it computed after the block confirming spender joined the
// canonical chain. On kvdb, a mempool record delivered after the verdict
// re-records a tx the cleanup removed, as invalidateDeadUnminedTx documents,
// so only a verdict newer than the last delivery counts there; the late
// excuse below then judges the re-recorded tx.
func (r *dstRun) refusedAfter(tx, spender chainhash.Hash, m *dstModel) bool {
	block, ok := m.confirmed[spender]
	if !ok {
		return false
	}

	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	if r.seed.mode.backend == DBBackendKVDB &&
		r.chain.deliveredAt[tx] > r.chain.refusedAt[tx] {

		return false
	}

	return r.chain.refusedAfter(tx, block)
}

// parentsSettled reports whether every parent of tx the wallet has recorded
// is confirmed. The rebroadcast cleanup leaves a tx with an unconfirmed
// recorded parent, whatever that parent's status, to the parent's fate rather
// than judging it by the verdict.
func (r *dstRun) parentsSettled(ctx context.Context, tx *wire.MsgTx) bool {
	for _, in := range tx.TxIn {
		parent, err := r.w.store.GetTx(ctx, db.GetTxQuery{
			WalletID: r.w.id,
			Txid:     in.PreviousOutPoint.Hash,
		})

		switch {
		case errors.Is(err, db.ErrTxNotFound):
			continue

		case err != nil, parent.Block == nil:
			return false
		}
	}

	return true
}

// late reports whether the wallet last received tx from the mempool stream
// after the block that confirmed spender joined the canonical chain, which is
// the only order the kvdb excuses cover.
func (r *dstRun) late(tx, spender chainhash.Hash, m *dstModel) bool {
	block, ok := m.confirmed[spender]
	if !ok {
		return false
	}

	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	return r.chain.lateDelivery(tx, block)
}

// ownedOutput reports whether op is an output paying a wallet script.
func (r *dstRun) ownedOutput(op wire.OutPoint) bool {
	r.chain.mu.Lock()
	script, ok := r.chain.prevScripts[op]
	r.chain.mu.Unlock()

	if !ok {
		return false
	}

	_, owned := r.owned[string(script)]

	return owned
}

// excuse records one use of a named, narrow excuse for a known gap. Each
// kind is traced once per run so campaigns can count them.
func (r *dstRun) excuse(kind string) {
	if _, seen := r.excused[kind]; seen {
		return
	}

	r.excused[kind] = struct{}{}
	r.record("excuse %s", kind)
}

// heal turns every fault off and waits, with bounded virtual time, for the
// wallet to converge. It never restarts the wallet: a wallet that stopped
// while the chain source was alive stays stopped and fails the run.
func (r *dstRun) heal() error {
	r.chain.mu.Lock()
	r.chain.epoch++
	r.chain.mu.Unlock()

	if r.chain.releaseStall() {
		r.record("heal: stall released")
	}

	r.chain.mu.Lock()
	r.chain.bestLag = 0
	r.chain.rpcFailures = 0
	r.chain.nextSend = sendHonest
	r.chain.rawTxForBlocks = false
	r.chain.peerFailures = 0
	r.chain.flushRaw()

	for _, s := range r.chain.subs {
		s.holdMempool = false
		for s.releaseHeld() {
		}
	}

	r.chain.mu.Unlock()

	// A source shutdown in the last step is followed by the process
	// restart the op performs, so a stop here is never expected.
	if r.walletStopped() {
		return r.fail("wallet permanently stopped (first seen at "+
			"step %d) while the chain source is alive", r.stoppedAt)
	}

	err := r.healWithoutBlock()
	if err != nil {
		return err
	}

	// Mine one honest block so a wallet that lost its live stream has
	// something to observe.
	r.mine(1, nil)

	deadline := time.Now().Add(dstHealLimit)
	for time.Now().Before(deadline) {
		synctest.Wait()

		if r.walletStopped() {
			return r.fail("wallet stopped during heal")
		}

		ok, why := r.converged()
		if ok {
			return r.checkSafety(true)
		}

		_ = why

		time.Sleep(time.Second)
	}

	_, why := r.converged()

	return r.fail("wallet did not converge within %v: %s", dstHealLimit,
		why)
}

// healWithoutBlock waits for convergence before heal mines a block. Every
// fault is cleared, so a wallet that needs a new block to notice the canonical
// tip has a liveness gap that mining would hide.
func (r *dstRun) healWithoutBlock() error {
	quiet := time.Now().Add(dstHealQuiet)
	for time.Now().Before(quiet) {
		synctest.Wait()

		ok, _ := r.converged()
		if ok {
			return nil
		}

		time.Sleep(time.Second)
	}

	ok, why := r.converged()
	if ok {
		return nil
	}

	r.chain.mu.Lock()
	lagged := r.chain.laggedSincePublish
	r.chain.mu.Unlock()

	// A wallet that got a stale best-block answer after the last block
	// was published has no event left that would reveal the real tip;
	// the next block does. Any other wallet should already be at the
	// tip.
	if !lagged {
		return r.fail("wallet needs a new block to reach the canonical "+
			"tip: %s", why)
	}

	r.excuse("lagged-best-block")

	return nil
}

// enabled reports whether fault class f is on for this seed.
func (r *dstRun) enabled(f uint16) bool {
	return r.seed.mask&f != 0
}

// applyOp decodes and performs one op.
//
//nolint:cyclop,gocognit,gocyclo // One case per op in the seed alphabet.
func (r *dstRun) applyOp(b byte) error {
	op, arg := b%16, int(b/16)

	r.chain.mu.Lock()
	r.chain.epoch++
	r.chain.mu.Unlock()

	switch op {
	case 0:
		return r.opNewAddress()

	case 1:
		return r.opDeposit(arg, false)

	case 2:
		r.mine(1+arg%3, nil)
		r.record("mine %d", 1+arg%3)

	case 3:
		return r.opDeposit(arg, true)

	case 4:
		return r.opSend(arg)

	case 5:
		if !r.enabled(faultReorg) {
			r.mine(1, nil)
			r.record("mine 1 (reorg off)")

			return nil
		}

		r.opReorg(1+arg%4, arg/4)

	case 6:
		if r.enabled(faultReplace) && r.rng.IntN(2) == 0 {
			r.opReplace(arg)

			return nil
		}

		if !r.enabled(faultConflict) {
			r.mine(1, nil)
			r.record("mine 1 (conflict off)")

			return nil
		}

		r.opDoubleSpend(arg)

	case 7:
		n := 2 + arg%6
		if r.enabled(faultBurst) {
			n = simBlockBufferSize + 1 + arg*3
		}

		r.mine(n, nil)
		r.record("burst %d", n)

	case 8:
		r.opReorder(arg)

	case 9:
		if !r.enabled(faultRPC) {
			return nil
		}

		if arg%2 == 1 {
			r.opStall(dstStallMethods[arg/2%len(dstStallMethods)])

			return nil
		}

		// A late acceptance verdict can make the wallet act on a
		// rebroadcast refusal after the block behind it is gone.
		if arg >= 8 && r.enabled(faultReplace) {
			r.opStallVerdict()

			return nil
		}

		r.chain.mu.Lock()
		r.chain.rpcFailures = 1 + arg/2%4
		r.chain.mu.Unlock()
		r.record("rpc failures %d", 1+arg/2%4)

	case 10:
		if arg >= 8 && r.enabled(faultPruned) {
			r.opPrune(arg)

			return nil
		}

		if !r.enabled(faultLag) {
			return nil
		}

		r.chain.mu.Lock()
		r.chain.bestLag = int32(arg % 3)
		r.chain.mu.Unlock()
		r.record("best lag %d", arg%3)

	case 11:
		if !r.enabled(faultRestart) {
			return nil
		}

		return r.restartWithOfflineChange(arg)

	case 12:
		if !r.enabled(faultSourceClose) {
			return nil
		}

		r.record("source shutdown and restart")
		r.chain.closeAllSubs()
		r.sourceClosed = true

		synctest.Wait()

		return r.restart(nil)

	case 13:
		return r.opLease(arg)

	case 14:
		if !r.enabled(faultRescan) {
			r.mine(1, nil)
			r.record("mine 1 (rescan off)")

			return nil
		}

		return r.opRescan(arg)

	case 15:
		if r.enabled(faultRawTx) && arg%2 == 1 {
			r.chain.mu.Lock()
			r.chain.rawTxForBlocks = !r.chain.rawTxForBlocks
			on := r.chain.rawTxForBlocks
			r.chain.mu.Unlock()
			r.record("rawtx for blocks %v", on)

			return nil
		}

		if r.enabled(faultReplace) && arg%4 == 2 {
			r.opRelay(arg / 4)

			return nil
		}

		if r.enabled(faultReplace) && arg%4 == 0 && arg >= 8 {
			r.opExpire(arg / 4)

			return nil
		}

		d := time.Duration(1+arg) * time.Second
		time.Sleep(d)
		r.record("sleep %v", d)
	}

	return nil
}

// dstCallLimit bounds the virtual time a wallet API call may take once any
// stalled RPC has been released.
const dstCallLimit = 10 * time.Minute

// call runs a wallet API call on its own goroutine. If the call is still
// blocked once the bubble is idle, a stalled RPC is released, since a real
// RPC would time out. A call that still does not return fails the run.
func (r *dstRun) call(name string, f func()) error {
	done := make(chan struct{})
	go func() {
		defer close(done)

		f()
	}()

	synctest.Wait()

	select {
	case <-done:
		return nil
	default:
	}

	if r.chain.releaseStall() {
		r.record("%s blocked on a stalled rpc, released", name)
	}

	select {
	case <-done:
		return nil

	case <-time.After(dstCallLimit):
		return r.fail("%s did not return within %v", name,
			dstCallLimit)
	}
}

// opNewAddress issues a new external address.
func (r *dstRun) opNewAddress() error {
	if r.walletStopped() {
		r.record("new address skipped: wallet stopped")

		return nil
	}

	var (
		info AddressInfo
		err  error
	)

	callErr := r.call("new address", func() {
		info, err = r.w.NewAddress(
			context.Background(), dstAccount(), false,
		)
	})
	if callErr != nil {
		return callErr
	}

	if err != nil {
		r.record("new address err: %v", err)

		return nil //nolint:nilerr // API errors are trace, not failures.
	}

	script, err := txscript.PayToAddrScript(info.Addr)
	if err != nil {
		return r.fail("address script: %v", err)
	}

	r.issued = append(r.issued, info.Addr)
	r.owned[string(script)] = struct{}{}
	r.record("new address %d", len(r.issued)-1)

	return nil
}

// faucetOutpoint returns a fresh outpoint with no parent tx.
func (r *dstRun) faucetOutpoint() wire.OutPoint {
	r.faucetCount++

	var hash chainhash.Hash

	hash[0], hash[1] = simFaucetTag, simFaucetTag
	binary.LittleEndian.PutUint32(hash[2:], r.faucetCount)

	op := wire.OutPoint{Hash: hash, Index: 0}

	r.chain.mu.Lock()
	r.chain.prevScripts[op] = dstExternalScript
	r.chain.mu.Unlock()

	return op
}

// depositTx builds a tx spending in and paying value to script, plus an
// external output.
func depositTx(in wire.OutPoint, script []byte, value int64) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: in,
		Witness:          wire.TxWitness{{0x01}},
		Sequence:         wire.MaxTxInSequenceNum - 2,
	})
	tx.AddTxOut(wire.NewTxOut(value, script))
	tx.AddTxOut(wire.NewTxOut(1000, dstExternalScript))

	return tx
}

// opDeposit pays an issued address from the faucet, either through the
// mempool or directly in a new block.
func (r *dstRun) opDeposit(arg int, direct bool) error {
	if len(r.issued) == 0 {
		return r.opNewAddress()
	}

	addr := r.issued[arg%len(r.issued)]

	script, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return r.fail("deposit script: %v", err)
	}

	// Some direct deposits are coinbase payouts, which can never return to
	// the mempool after a reorg.
	if direct && arg%4 == 3 {
		r.coinbaseScript = script
		r.mine(1, nil)
		r.record("deposit %d coinbase", arg%len(r.issued))

		return nil
	}

	value := int64(100_000 * (1 + r.rng.IntN(50)))
	tx := depositTx(r.faucetOutpoint(), script, value)

	if direct {
		r.mine(1, []*wire.MsgTx{tx})
		r.record("deposit %d direct %v", arg%len(r.issued),
			tx.TxHash().String()[:8])

		return nil
	}

	r.chain.mu.Lock()
	r.chain.addMempool(tx)
	r.chain.mu.Unlock()
	r.record("deposit %d mempool %v", arg%len(r.issued),
		tx.TxHash().String()[:8])

	return nil
}

// sendPath selects who publishes a wallet-authored tx.
type sendPath int

const (
	// sendViaWallet publishes through Wallet.Broadcast.
	sendViaWallet sendPath = iota

	// sendExternalMempool hands the tx to the backend directly, as a
	// caller that broadcasts a funded PSBT through another node does.
	sendExternalMempool

	// sendExternalBlock gets the tx mined without a mempool notification,
	// as a direct submission to a miner does.
	sendExternalBlock
)

// publishExternal publishes a wallet-authored tx through the backend instead
// of the wallet, as another device holding the same keys or a PSBT signer
// that broadcasts on its own would: into the mempool or straight into a block.
func (r *dstRun) publishExternal(tx *wire.MsgTx, path sendPath, usePsbt bool) {
	switch path {
	case sendExternalMempool:
		r.chain.mu.Lock()

		reason := r.chain.acceptReason(tx)
		if reason == "" {
			r.chain.addMempool(tx)
		}

		r.chain.mu.Unlock()

		r.record("send %v external mempool psbt=%v reason=%q",
			tx.TxHash().String()[:8], usePsbt, reason)

	case sendExternalBlock:
		r.mine(1, []*wire.MsgTx{tx})

		r.chain.mu.Lock()
		_, mined := r.chain.canonicalTxns()[tx.TxHash()]
		r.chain.mu.Unlock()

		r.record("send %v external block psbt=%v mined=%v",
			tx.TxHash().String()[:8], usePsbt, mined)

	case sendViaWallet:
	}
}

// opSend authors a wallet spend and publishes it, through the wallet with the
// seed's publish fault or, with faultExternal, through the backend directly.
func (r *dstRun) opSend(arg int) error {
	if r.walletStopped() {
		r.record("send skipped: wallet stopped")

		return nil
	}

	// Draw from the generator only when the class is on, so seeds without
	// it decode as before.
	usePsbt, path := false, sendViaWallet
	if r.enabled(faultExternal) {
		usePsbt = r.rng.IntN(2) == 0
		path = sendPath(r.rng.IntN(3))
	}

	tx, err := r.authorSend(arg, usePsbt)
	if err != nil || tx == nil {
		return err
	}

	if path != sendViaWallet {
		r.publishExternal(tx, path, usePsbt)

		return nil
	}

	fault := sendHonest
	if r.enabled(faultSend) {
		fault = sendFault(r.rng.IntN(3))
	}

	r.chain.mu.Lock()
	r.chain.nextSend = fault
	r.chain.mu.Unlock()

	ctx := context.Background()

	callErr := r.call("broadcast", func() {
		err = r.w.Broadcast(ctx, tx, "")
	})
	if callErr != nil {
		return callErr
	}

	r.record("send %v fault=%d psbt=%v err=%v", tx.TxHash().String()[:8],
		fault, usePsbt, dstErrClass(err))

	return nil
}

// authorSend funds a payment to an outside script with CreateTransaction or,
// with usePsbt, FundPsbt, and records its change script as owned. It returns a
// nil tx when the wallet refuses, which is trace, not a failure. A FundPsbt
// result is used unsigned: the simulated backend checks no scripts and the
// txid does not cover the witness.
func (r *dstRun) authorSend(arg int, usePsbt bool) (*wire.MsgTx, error) {
	ctx := context.Background()
	payment := wire.TxOut{
		Value:    int64(20_000 * (1 + arg)),
		PkScript: dstExternalScript,
	}
	policy := &InputsPolicy{
		Strategy: CoinSelectionLargest,
		MinConfs: uint32(arg % 2),
		Source:   dstScopedAccount,
	}
	feeRate := btcunit.NewSatPerKVByte(2000)

	var (
		tx          *wire.MsgTx
		changeIndex int
		err         error
	)

	callErr := r.call("create tx", func() {
		if !usePsbt {
			var authored *txauthor.AuthoredTx

			authored, err = r.w.CreateTransaction(ctx, &TxIntent{
				Outputs:      []wire.TxOut{payment},
				Inputs:       policy,
				ChangeSource: dstScopedAccount,
				FeeRate:      feeRate,
			})
			if err == nil {
				tx, changeIndex = authored.Tx, authored.ChangeIndex
			}

			return
		}

		unsigned := wire.NewMsgTx(wire.TxVersion)
		unsigned.AddTxOut(&payment)

		var packet *psbt.Packet

		packet, err = psbt.NewFromUnsignedTx(unsigned)
		if err != nil {
			return
		}

		var funded *FundResult

		funded, err = r.w.FundPsbt(ctx, &FundIntent{
			Packet:       packet,
			Policy:       policy,
			FeeRate:      feeRate,
			ChangeSource: dstScopedAccount,
		})
		if err == nil {
			tx = funded.Packet.UnsignedTx
			changeIndex = int(funded.ChangeIndex)
		}
	})
	if callErr != nil {
		return nil, callErr
	}

	if err != nil {
		r.record("send author err: %v", dstErrClass(err))

		// An authoring error is an outcome the trace records, not a
		// harness failure, so the op ends without a tx.
		return nil, nil //nolint:nilnil,nilerr
	}

	if changeIndex < 0 {
		return tx, nil
	}

	r.owned[string(tx.TxOut[changeIndex].PkScript)] = struct{}{}

	// FundPsbt sorts outputs by BIP 69. CreateTransaction shuffles the
	// change position with the process-global math/rand, so move its
	// change last to keep the txid a function of the seed.
	if !usePsbt {
		change := tx.TxOut[changeIndex]
		tx.TxOut = slices.Delete(tx.TxOut, changeIndex, changeIndex+1)
		tx.TxOut = append(tx.TxOut, change)
	}

	return tx, nil
}

// dstErrClass reduces an error to a stable class for the trace.
func dstErrClass(err error) string {
	if err == nil {
		return "nil"
	}

	msg := err.Error()
	if len(msg) > 60 {
		msg = msg[:60]
	}

	return msg
}

// opReorg replaces the top depth blocks with a branch of depth+extra blocks
// that confirms the mempool.
func (r *dstRun) opReorg(depth, extra int) {
	r.chain.mu.Lock()
	tipHeight := r.chain.tip().height
	r.chain.mu.Unlock()

	if int(tipHeight) < depth {
		r.mine(1, nil)
		r.record("mine 1 (reorg too deep)")

		return
	}

	// A quiet reorg reports the new branch without disconnecting the
	// old one, as a subscription created mid-reorg does. A skipping
	// reorg also drops the new branch's events at or below the old tip,
	// as a source that loses notifications under load does. The syncer
	// handles both by leaving live mode.
	mode := reorgLoud
	if r.enabled(faultQuietReorg) {
		mode = reorgMode(r.rng.IntN(3))
	}

	// A skipping reorg must still publish one block above the old tip,
	// or the source has lost every event and only the next block can
	// reveal the reorg.
	if mode == reorgSkip && extra%3 == 0 {
		mode = reorgQuiet
	}

	r.chain.reorg(depth, depth+extra%3, mode, r)
	r.record("reorg depth=%d new=%d mode=%v", depth, depth+extra%3, mode)
}

// opDoubleSpend confirms a tx that spends the first input of a mempool tx,
// paying another issued address when arg is odd. Any mempool tx whose first
// input is confirmed or a faucet outpoint can be the victim, including a
// wallet send, whose contested input is then a wallet output.
func (r *dstRun) opDoubleSpend(arg int) {
	r.chain.mu.Lock()
	confirmed := r.chain.canonicalTxns()

	var victims []*wire.MsgTx
	for _, tx := range r.chain.mempool {
		in := tx.TxIn[0].PreviousOutPoint
		_, onChain := confirmed[in.Hash]
		isFaucet := in.Hash[0] == simFaucetTag &&
			in.Hash[1] == simFaucetTag

		if onChain || isFaucet {
			victims = append(victims, tx)
		}
	}

	r.chain.mu.Unlock()

	if len(victims) == 0 {
		r.mine(1, nil)
		r.record("mine 1 (no double-spend victim)")

		return
	}

	victim := victims[arg%len(victims)]

	script := dstExternalScript
	if arg%2 == 1 && len(r.issued) > 0 {
		addr := r.issued[(arg/2)%len(r.issued)]
		script, _ = txscript.PayToAddrScript(addr)
	}

	winner := depositTx(victim.TxIn[0].PreviousOutPoint, script,
		int64(50_000*(1+arg)))
	winner.TxIn[0].Sequence--

	r.mine(1, []*wire.MsgTx{winner})
	r.record("double-spend %v by %v", victim.TxHash().String()[:8],
		winner.TxHash().String()[:8])
}

// opReplace replaces an incoming payment in the mempool, as its sender does
// with an RBF fee bump that pays the same script a little less, or with a
// cancel that pays an outside script. The victim and its descendants leave
// the mempool, and the replacement reaches the wallet only if it pays a
// watched script or spends a watched outpoint, such as the foreign input of a
// recorded payment (btcwallet#1632).
func (r *dstRun) opReplace(arg int) {
	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	var victims []*wire.MsgTx
	for _, tx := range r.chain.mempool {
		in := tx.TxIn[0].PreviousOutPoint
		if in.Hash[0] == simFaucetTag && in.Hash[1] == simFaucetTag {
			victims = append(victims, tx)
		}
	}

	if len(victims) == 0 {
		r.recordLocked("replace: no incoming payment in the mempool")

		return
	}

	victim := victims[arg%len(victims)]

	script, value := dstExternalScript, int64(30_000*(1+arg))
	if arg%2 == 1 {
		script = victim.TxOut[0].PkScript
		value = max(victim.TxOut[0].Value-5_000, 10_000)
	}

	replacement := depositTx(victim.TxIn[0].PreviousOutPoint, script, value)
	replacement.TxIn[0].Sequence = victim.TxIn[0].Sequence - 3

	if r.chain.mempoolIndex(replacement.TxHash()) >= 0 {
		r.recordLocked("replace: replacement already in the mempool")

		return
	}

	r.chain.addMempool(replacement)
	r.recordLocked("replace %v by %v bump=%v",
		victim.TxHash().String()[:8],
		replacement.TxHash().String()[:8], arg%2 == 1)
}

// opRelay returns a tx the backend once knew, which a block or a replacement
// evicted, to the mempool if it is valid again, as a peer that still holds it
// does after a reorg. Wallet-authored txns that the wallet invalidated are
// among the candidates.
func (r *dstRun) opRelay(arg int) {
	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	var candidates []*wire.MsgTx
	for _, tx := range r.chain.txns {
		if blockchain.IsCoinBaseTx(tx) {
			continue
		}

		if r.chain.acceptReason(tx) == "" {
			candidates = append(candidates, tx)
		}
	}

	if len(candidates) == 0 {
		r.recordLocked("relay: nothing to relay")

		return
	}

	// Map order is random, so pick from a sorted list.
	slices.SortFunc(candidates, func(a, b *wire.MsgTx) int {
		ah, bh := a.TxHash(), b.TxHash()
		return bytes.Compare(ah[:], bh[:])
	})

	tx := candidates[arg%len(candidates)]
	r.chain.addMempool(tx)
	r.recordLocked("relay %v", tx.TxHash().String()[:8])
}

// opExpire drops a mempool tx and its descendants without a notification, as
// a backend does when a tx expires or falls below its mempool size limit. A
// replaced tx that was refused while this one held its inputs can then be
// relayed again.
func (r *dstRun) opExpire(arg int) {
	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	if len(r.chain.mempool) == 0 {
		r.recordLocked("expire: mempool empty")

		return
	}

	// Arrival order depends on rebroadcast map order, so pick by txid.
	pool := slices.Clone(r.chain.mempool)
	slices.SortFunc(pool, func(a, b *wire.MsgTx) int {
		ah, bh := a.TxHash(), b.TxHash()
		return bytes.Compare(ah[:], bh[:])
	})

	victim := pool[arg%len(pool)]
	txid := victim.TxHash()

	removed := map[chainhash.Hash]struct{}{txid: {}}
	for changed := true; changed; {
		changed = false

		kept := r.chain.mempool[:0]
		for _, tx := range r.chain.mempool {
			drop := false
			if _, ok := removed[tx.TxHash()]; ok {
				drop = true
			}

			for _, in := range tx.TxIn {
				if _, ok := removed[in.PreviousOutPoint.Hash]; ok {
					drop = true
				}
			}

			if drop {
				removed[tx.TxHash()] = struct{}{}
				changed = changed || tx.TxHash() != txid

				continue
			}

			kept = append(kept, tx)
		}

		r.chain.mempool = kept
	}

	r.recordLocked("expire %v and %d descendants", txid.String()[:8],
		len(removed)-1)
}

// opPrune makes the backend a pruned node, or changes how deep it prunes, and
// sets how many of the next per-block peer fetches fail.
func (r *dstRun) opPrune(arg int) {
	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	r.chain.pruneDepth = int32(2 + arg%4)
	r.chain.peerFailures = arg / 4 % 3
	r.recordLocked("prune depth=%d peer failures=%d", r.chain.pruneDepth,
		r.chain.peerFailures)
}

// dstStallMethods are the RPCs a stall op can gate.
var dstStallMethods = []string{
	"*", "GetBestBlock", "GetBlockHashes", "GetBlocks", "GetCFilters",
	"GetBlockHeaders", "GetBlockHeader", "GetBlockHash",
}

// opStallVerdict arms a TestMempoolAccept stall that holds the first reply
// refusing a tx for missing inputs, so the wallet acts on a rebroadcast
// verdict that a reorg in the meantime can make stale. A fresh Broadcast,
// which the backend accepts, leaves the gate armed. An armed gate is released
// instead.
func (r *dstRun) opStallVerdict() {
	r.chain.mu.Lock()
	armed := r.chain.stall != nil
	r.chain.mu.Unlock()

	if armed {
		r.opStall("TestMempoolAccept")

		return
	}

	r.chain.mu.Lock()
	r.chain.stall = &simStall{
		method:   "TestMempoolAccept",
		refusals: true,
		release:  make(chan struct{}),
	}
	r.chain.mu.Unlock()

	r.record("stall arm TestMempoolAccept refusal")
}

// opStall releases an armed gate, or arms one on the next matching RPC.
func (r *dstRun) opStall(method string) {
	r.chain.mu.Lock()
	armed := r.chain.stall != nil
	r.chain.mu.Unlock()

	if armed {
		r.chain.mu.Lock()
		gated := r.chain.stall.method
		r.chain.mu.Unlock()

		r.record("stall release %s hit=%v", gated,
			r.chain.releaseStall())

		return
	}

	r.chain.mu.Lock()
	r.chain.stall = &simStall{method: method, release: make(chan struct{})}
	r.chain.mu.Unlock()
	r.record("stall arm %s", method)
}

// opReorder toggles mempool holding or releases one held notification.
func (r *dstRun) opReorder(arg int) {
	if !r.enabled(faultReorder) {
		return
	}

	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	for _, s := range r.chain.subs {
		if arg%2 == 0 {
			s.holdMempool = !s.holdMempool
			r.recordLocked("mempool hold %v", s.holdMempool)

			continue
		}

		r.recordLocked("mempool release %v", s.releaseHeld())
	}
}

// recordLocked records while the chain lock is held.
func (r *dstRun) recordLocked(format string, args ...any) {
	r.record(format, args...)
}

// opLease leases or releases a wallet output.
func (r *dstRun) opLease(arg int) error {
	if r.walletStopped() {
		return nil
	}

	ctx := context.Background()
	id := wtxmgr.LockID{1}

	if arg%2 == 1 && len(r.leases) > 0 {
		op := r.leases[0]
		r.leases = r.leases[1:]

		var err error

		callErr := r.call("release", func() {
			err = r.w.ReleaseOutput(ctx, id, op)
		})
		if callErr != nil {
			return callErr
		}

		r.record("release %v err=%v", op, dstErrClass(err))

		return nil
	}

	// A failed read only skips the lease; the next check reports it.
	utxos, err := r.walletUTXOs(ctx)
	if err != nil || len(utxos) == 0 {
		return nil //nolint:nilerr // The op is skipped, not failed.
	}

	ops := make([]wire.OutPoint, 0, len(utxos))
	for op := range utxos {
		ops = append(ops, op)
	}

	sort.Slice(ops, func(i, j int) bool {
		return ops[i].String() < ops[j].String()
	})

	op := ops[arg%len(ops)]

	callErr := r.call("lease", func() {
		_, err = r.w.LeaseOutput(
			ctx, id, op, time.Duration(1+arg)*time.Minute,
		)
	})
	if callErr != nil {
		return callErr
	}

	if err == nil {
		r.leases = append(r.leases, op)
	}

	r.record("lease %v err=%v", op, dstErrClass(err))

	return nil
}

// opRescan requests a targeted rescan or a full resync.
func (r *dstRun) opRescan(arg int) error {
	if r.walletStopped() {
		return nil
	}

	r.chain.mu.Lock()
	tip := r.chain.tip().height
	r.chain.mu.Unlock()

	start := uint32(0)
	if tip > 0 {
		start = uint32(r.rng.IntN(int(tip) + 1))
	}

	ctx := context.Background()

	var err error
	if arg%2 == 0 {
		callErr := r.call("rescan", func() {
			err = r.w.Rescan(
				ctx, start, []AccountSelector{dstAccount()},
			)
		})
		if callErr != nil {
			return callErr
		}

		r.record("rescan from %d err=%v", start, dstErrClass(err))

		return nil
	}

	callErr := r.call("resync", func() {
		err = r.w.Resync(ctx, start)
	})
	if callErr != nil {
		return callErr
	}

	r.record("resync from %d err=%v", start, dstErrClass(err))

	return nil
}

// mine extends the canonical chain by n blocks. The first block includes
// extra followed by every mineable mempool tx.
func (r *dstRun) mine(n int, extra []*wire.MsgTx) {
	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()

	r.chain.beginPublish()

	for i := range n {
		var txns []*wire.MsgTx
		if i == 0 {
			txns = extra
		}

		r.chain.connect(r.chain.buildBlock(r.chain.tip(), txns, true, r))
	}

	if r.enabled(faultDupConnect) && r.rng.IntN(4) == 0 {
		r.chain.redeliver(r)
	}
}

// isCanonical reports whether b is on the canonical chain. Caller holds c.mu.
func (c *simChain) isCanonical(b *simBlock) bool {
	return int(b.height) < len(c.canon) && c.canon[b.height] == b
}

// redeliver publishes a second connected event for a recent canonical block
// or for a stale block, as a source that reports one block twice or reports
// a block after it was reorged out does. Caller holds c.mu.
func (c *simChain) redeliver(r *dstRun) {
	tip := c.tip()

	candidates := make([]*simBlock, 0, 8)
	for _, b := range c.blocks {
		if b.height+6 < tip.height || b == tip {
			continue
		}

		candidates = append(candidates, b)
	}

	if len(candidates) == 0 {
		return
	}

	// Map order is random, so pick from a sorted list.
	slices.SortFunc(candidates, func(a, b *simBlock) int {
		return bytes.Compare(a.hash[:], b.hash[:])
	})

	b := candidates[r.rng.IntN(len(candidates))]
	for _, s := range slices.Clone(c.subs) {
		s.publishConnected(b)
	}

	r.record("redeliver height=%d stale=%v", b.height,
		!c.isCanonical(b))
}

// nextNonce returns a fresh coinbase nonce.
func (r *dstRun) nextNonce() uint32 {
	r.nonce++

	return r.nonce
}

// buildBlock builds a block on parent containing extra and, when
// withMempool is set, every mineable mempool tx. Caller holds c.mu.
//
//nolint:cyclop,gocognit // Block validity rules are checked inline.
func (c *simChain) buildBlock(parent *simBlock, extra []*wire.MsgTx,
	withMempool bool, r *dstRun) *simBlock {

	height := parent.height + 1
	nonce := r.nextNonce()

	coinbase := wire.NewMsgTx(1)
	script := make([]byte, 12)
	binary.LittleEndian.PutUint32(script, uint32(height))
	binary.LittleEndian.PutUint32(script[4:], nonce)
	coinbase.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: wire.MaxPrevOutIndex},
		SignatureScript:  script,
		Sequence:         wire.MaxTxInSequenceNum,
	})

	payout := dstExternalScript
	if r.coinbaseScript != nil {
		payout, r.coinbaseScript = r.coinbaseScript, nil
	}

	coinbase.AddTxOut(wire.NewTxOut(5_000_000_000, payout))

	txns := []*wire.MsgTx{coinbase}
	spent := make(map[wire.OutPoint]struct{})
	created := make(map[chainhash.Hash]struct{})

	// Spends on the branch being extended, which may differ from the
	// canonical chain while a reorg branch is built.
	branchSpends, branchTxns := c.branchState(parent)

	add := func(tx *wire.MsgTx) bool {
		txid := tx.TxHash()
		if _, ok := branchTxns[txid]; ok {
			return false
		}

		if _, ok := created[txid]; ok {
			return false
		}

		for _, in := range tx.TxIn {
			if _, ok := spent[in.PreviousOutPoint]; ok {
				return false
			}

			if _, ok := branchSpends[in.PreviousOutPoint]; ok {
				return false
			}

			isFaucet := in.PreviousOutPoint.Hash[0] == simFaucetTag &&
				in.PreviousOutPoint.Hash[1] == simFaucetTag
			_, onBranch := branchTxns[in.PreviousOutPoint.Hash]
			_, inBlock := created[in.PreviousOutPoint.Hash]

			if !isFaucet && !onBranch && !inBlock {
				return false
			}
		}

		for _, in := range tx.TxIn {
			spent[in.PreviousOutPoint] = struct{}{}
		}

		created[txid] = struct{}{}

		txns = append(txns, tx)

		return true
	}

	for _, tx := range extra {
		add(tx)
	}

	if withMempool {
		// Repeat until no progress so children follow parents.
		// Visit the mempool in txid order rather than arrival order:
		// the wallet's rebroadcast order is map order, so arrival
		// order among independent txns is not a function of the
		// seed.
		pool := slices.Clone(c.mempool)
		slices.SortFunc(pool, func(a, b *wire.MsgTx) int {
			ah, bh := a.TxHash(), b.TxHash()
			return bytes.Compare(ah[:], bh[:])
		})

		// An extra tx whose parent is in the mempool joins once the
		// parent is in, after the mempool txns that were already
		// mineable.
		pool = append(pool, extra...)

		for progress := true; progress; {
			progress = false
			for _, tx := range pool {
				if add(tx) {
					progress = true
				}
			}
		}
	}

	msg := &wire.MsgBlock{
		Header: wire.BlockHeader{
			Version:   4,
			PrevBlock: parent.hash,
			Timestamp: parent.msg.Header.Timestamp.Add(
				10 * time.Minute,
			),
			Bits:  chainParams.PowLimitBits,
			Nonce: nonce,
		},
		Transactions: txns,
	}

	utxs := make([]*btcutil.Tx, len(txns))
	for i, tx := range txns {
		utxs[i] = btcutil.NewTx(tx)
	}

	msg.Header.MerkleRoot = blockchain.CalcMerkleRoot(utxs, false)

	b := &simBlock{hash: msg.Header.BlockHash(), height: height, msg: msg}
	if _, dup := c.blocks[b.hash]; dup {
		panic("dst: duplicate block hash")
	}

	c.blocks[b.hash] = b
	for _, tx := range txns {
		c.recordOutputs(tx)
	}

	return b
}

// branchState returns the spends and txids confirmed on the branch ending at
// tip. Caller holds c.mu.
func (c *simChain) branchState(tip *simBlock) (map[wire.OutPoint]struct{},
	map[chainhash.Hash]struct{}) {

	spends := make(map[wire.OutPoint]struct{})
	txns := make(map[chainhash.Hash]struct{})

	for b := tip; b.height > 0; {
		for i, tx := range b.msg.Transactions {
			txns[tx.TxHash()] = struct{}{}

			if i == 0 {
				continue
			}

			for _, in := range tx.TxIn {
				spends[in.PreviousOutPoint] = struct{}{}
			}
		}

		b = c.blocks[b.msg.Header.PrevBlock]
	}

	return spends, txns
}

// connect appends b to the canonical chain, evicts confirmed and conflicting
// mempool txns, and publishes the block. Caller holds c.mu.
func (c *simChain) connect(b *simBlock) {
	c.canon = append(c.canon, b)
	c.seq++
	c.connectedAt[b.hash] = c.seq
	c.markUnread()
	c.evictConfirmed(b)

	for _, s := range slices.Clone(c.subs) {
		s.publishConnected(b)
	}

	// The rawtx copies are published after the block events settle, so
	// the syncer never selects between two ready channels in one step.
	if c.rawTxForBlocks {
		c.pendingRaw = append(c.pendingRaw, b.msg.Transactions...)
	}
}

// flushRaw publishes queued rawtx copies of block txns. Caller holds c.mu.
func (c *simChain) flushRaw() bool {
	if len(c.pendingRaw) == 0 {
		return false
	}

	for _, tx := range c.pendingRaw {
		for _, s := range c.subs {
			s.publishMempool(tx)
		}
	}

	c.pendingRaw = nil

	return true
}

// evictConfirmed removes b's txns, their conflicts, and the descendants of
// conflicts from the mempool. Caller holds c.mu.
func (c *simChain) evictConfirmed(b *simBlock) {
	c.evict(b.msg.Transactions)
}

// evict removes txns, the mempool txns that conflict with them, and the
// descendants of those conflicts from the mempool. Caller holds c.mu.
//
//nolint:cyclop // Descendant eviction walks the mempool to a fixpoint.
func (c *simChain) evict(txns []*wire.MsgTx) {
	spent := make(map[wire.OutPoint]chainhash.Hash)

	confirmed := make(map[chainhash.Hash]struct{})
	for _, tx := range txns {
		txid := tx.TxHash()

		confirmed[txid] = struct{}{}
		for _, in := range tx.TxIn {
			spent[in.PreviousOutPoint] = txid
		}
	}

	removed := make(map[chainhash.Hash]struct{})
	for changed := true; changed; {
		changed = false

		kept := c.mempool[:0]
		for _, tx := range c.mempool {
			txid := tx.TxHash()

			drop := false
			if _, ok := confirmed[txid]; ok {
				drop = true
			}

			for _, in := range tx.TxIn {
				if _, ok := spent[in.PreviousOutPoint]; ok {
					drop = true
				}

				if _, ok := removed[in.PreviousOutPoint.Hash]; ok {
					drop = true
				}
			}

			if drop {
				if _, ok := confirmed[txid]; !ok {
					removed[txid] = struct{}{}
				}

				changed = true

				continue
			}

			kept = append(kept, tx)
		}

		c.mempool = kept
	}
}

// reorg disconnects the top depth blocks and connects a new branch of
// newLen blocks. Disconnected txns that remain valid return to the mempool
// without a notification, as on Bitcoin Core.
//
//nolint:cyclop,gocognit // Disconnect, connect and mempool repair in one step.
func (c *simChain) reorg(depth, newLen int, mode reorgMode, r *dstRun) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.beginPublish()

	forkHeight := len(c.canon) - 1 - depth
	fork := c.canon[forkHeight]
	old := slices.Clone(c.canon[forkHeight+1:])

	// Build the new branch first so it can include the old branch's
	// still-valid txns, as a miner on the competing branch would.
	var displaced []*wire.MsgTx
	for _, b := range old {
		displaced = append(displaced, b.msg.Transactions[1:]...)
	}

	pool := append(slices.Clone(displaced), c.mempool...)
	saved := c.mempool
	c.mempool = pool

	// Keep half the displaced txns out of the new branch so some return
	// to the mempool.
	if len(displaced) > 0 && r.rng.IntN(2) == 0 {
		c.mempool = slices.Clone(saved)
	}

	// Half the time the new branch double-spends a displaced tx, paying
	// either the wallet or an outside script, as a reorg that reverses a
	// payment does.
	var conflict []*wire.MsgTx
	if victim := c.reorgVictim(displaced, fork); victim != nil &&
		r.rng.IntN(2) == 0 {

		script := dstExternalScript
		if len(r.issued) > 0 && r.rng.IntN(2) == 0 {
			addr := r.issued[r.rng.IntN(len(r.issued))]
			script, _ = txscript.PayToAddrScript(addr)
		}

		winner := depositTx(victim.TxIn[0].PreviousOutPoint, script,
			int64(70_000*(1+r.rng.IntN(9))))
		winner.TxIn[0].Sequence -= 2
		conflict = []*wire.MsgTx{winner}
	}

	branch := make([]*simBlock, 0, newLen)

	parent := fork
	for range newLen {
		var extra []*wire.MsgTx
		if len(branch) == 0 {
			extra = conflict
		}

		b := c.buildBlock(parent, extra, len(branch) == 0, r)
		branch = append(branch, b)
		parent = b
	}

	c.mempool = saved

	// Publish the disconnects tip first, then the new branch.
	oldTip := c.tip().height
	c.canon = c.canon[:forkHeight+1]

	for i := len(old) - 1; i >= 0 && mode == reorgLoud; i-- {
		for _, s := range slices.Clone(c.subs) {
			s.publishDisconnected(old[i])
		}
	}

	for _, b := range branch {
		if mode == reorgSkip && b.height <= oldTip {
			c.canon = append(c.canon, b)
			c.seq++
			c.connectedAt[b.hash] = c.seq
			c.markUnread()
			c.evictConfirmed(b)

			continue
		}

		c.connect(b)
	}

	// Return displaced txns that are neither confirmed on the new branch
	// nor in conflict with it.
	spends, txns := c.branchState(c.tip())
	for _, tx := range displaced {
		txid := tx.TxHash()
		if _, ok := txns[txid]; ok {
			continue
		}

		if c.mempoolIndex(txid) >= 0 {
			continue
		}

		valid := true
		for _, in := range tx.TxIn {
			if _, ok := spends[in.PreviousOutPoint]; ok {
				valid = false
			}

			isFaucet := in.PreviousOutPoint.Hash[0] == simFaucetTag &&
				in.PreviousOutPoint.Hash[1] == simFaucetTag

			_, parentOK := txns[in.PreviousOutPoint.Hash]
			if !isFaucet && !parentOK &&
				c.mempoolIndex(in.PreviousOutPoint.Hash) < 0 {

				valid = false
			}
		}

		if valid {
			c.mempool = append(c.mempool, tx)
		}
	}
}

// reorgMode selects which events a reorg publishes.
type reorgMode int

const (
	// reorgLoud disconnects the old branch tip first, then connects the
	// new branch.
	reorgLoud reorgMode = iota

	// reorgQuiet connects the new branch without disconnects.
	reorgQuiet

	// reorgSkip connects only the new branch blocks above the old tip.
	reorgSkip
)

// String names the mode for the trace.
func (m reorgMode) String() string {
	switch m {
	case reorgQuiet:
		return "quiet"

	case reorgSkip:
		return "skip"

	case reorgLoud:
	}

	return "loud"
}

// reorgVictim picks the first displaced tx whose first input is a faucet
// outpoint or confirmed at or below fork, so a conflicting spend of it is
// valid on the new branch. Caller holds c.mu.
func (c *simChain) reorgVictim(displaced []*wire.MsgTx,
	fork *simBlock) *wire.MsgTx {

	_, below := c.branchState(fork)
	for _, tx := range displaced {
		in := tx.TxIn[0].PreviousOutPoint

		isFaucet := in.Hash[0] == simFaucetTag &&
			in.Hash[1] == simFaucetTag
		if _, ok := below[in.Hash]; ok || isFaucet {
			return tx
		}
	}

	return nil
}

// summarizeSends returns the chain's publish log.
func (c *simChain) summarizeSends() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	// The wallet rebroadcasts its unmined set in map order
	// (wtxmgr.DependencySort), so independent sends arrive in a
	// nondeterministic order. Sorting keeps the trace comparable across
	// runs.
	sends := slices.Clone(c.sends)
	slices.Sort(sends)

	return strings.Join(sends, "\n")
}
