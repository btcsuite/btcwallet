package wallet

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	_ "github.com/jackc/pgx/v5/stdlib" // Registers the pgx driver.
	"github.com/stretchr/testify/require"
)

// leanWalletVectorsPath is the JSON emitted by the Lean wallet model. It is
// produced from formal/lean on branch formal-models with
// `lake env lean --run scripts/EmitWalletVectors.lean`, and its format is
// documented in the module header of Formal/Wallet/Vectors.lean.
const leanWalletVectorsPath = "testdata/lean_wallet_vectors.json"

// leanOracleCasesPath holds the minimal traces TestLeanWalletOracle found,
// in the vector format, as the oracle computed them. They are replayed with
// the vectors, so a finding stays checked without the oracle.
const leanOracleCasesPath = "testdata/lean_wallet_oracle_cases.json"

// leanStoreWatchRule names the Lean watch rule that this tree's LoadWatchSet
// implements. Master watches only the credits of eligible rows, which is the
// model's creditsOnly rule.
const leanStoreWatchRule = "creditsOnly"

// leanRuleSkips gives the reason a trace under a watch rule is not replayed
// against this tree. The other rules need the foreign-input watch arm of PR
// #1632 (branch unmined-input-watch), which master's LoadWatchSet lacks.
var leanRuleSkips = map[string]string{
	"allUnmined": "the allUnmined rule needs the foreign-input watch " +
		"arm of PR #1632 (branch unmined-input-watch); master's " +
		"LoadWatchSet watches credits only",
	"ownedBranch": "the ownedBranch rule needs the foreign-input watch " +
		"arm of PR #1632 (branch unmined-input-watch); master's " +
		"LoadWatchSet watches credits only",
}

// leanWatchUnchecked gives the reason a rule's traces are replayed with the
// watch-set comparison off. The store's writes do not depend on the rule,
// because each step feeds the transactions the model delivered, so such a
// replay still checks rows and coins; only LoadWatchSet computes another
// rule.
var leanWatchUnchecked = map[string]string{}

// The event kinds of the model's alphabet (Formal/Wallet/Run.lean), as the
// vectors and the oracle spell them.
const (
	leanEvMempool      = "mempool"
	leanEvBlock        = "block"
	leanEvDisconnect   = "disconnect"
	leanEvDrop         = "drop"
	leanEvRebroadcast  = "rebroadcast"
	leanEvAuthor       = "author"
	leanEvSendOk       = "sendOk"
	leanEvSendFail     = "sendFail"
	leanEvRemove       = "remove"
	leanEvApplyVerdict = "applyVerdict"
)

// leanMissedDisconnect names both the model's missed-disconnect event and the
// trace built on it.
const leanMissedDisconnect = "missedDisconnect"

// leanHeightBase is the real height of the model's block 0 in a fresh
// harness. Heights are counted from the base block below it, which is
// recorded before every trace so that a disconnect of the model's first block
// has a retained fork to rewind to.
const leanHeightBase = 2

// leanWOutPoint is a model outpoint: a model txid and an output index.
type leanWOutPoint struct {
	Txid uint32 `json:"txid"`
	Idx  uint32 `json:"idx"`
}

// String renders the outpoint as txid:idx for mismatch reports.
func (o leanWOutPoint) String() string {
	return fmt.Sprintf("%d:%d", o.Txid, o.Idx)
}

// leanWOut is a model output: an abstract script number and a value.
type leanWOut struct {
	Script uint32 `json:"script"`
	Value  int64  `json:"value"`
}

// leanWTx is a model transaction.
type leanWTx struct {
	ID   uint32          `json:"id"`
	Ins  []leanWOutPoint `json:"ins"`
	Outs []leanWOut      `json:"outs"`
}

// leanWEvent is one model event. The world's events are mempool, block,
// disconnect, drop and rebroadcast; the wallet's own are author, sendOk,
// sendFail (with why), remove, applyVerdict (with missing) and
// missedDisconnect.
type leanWEvent struct {
	Kind    string    `json:"kind"`
	Tx      *leanWTx  `json:"tx"`
	Txs     []leanWTx `json:"txs"`
	ID      uint32    `json:"id"`
	Why     string    `json:"why"`
	Missing bool      `json:"missing"`
}

// leanWRow is one model store row.
type leanWRow struct {
	ID     uint32  `json:"id"`
	Status string  `json:"status"`
	Block  *uint32 `json:"block"`
}

// String renders the row as id/status/block for mismatch reports.
func (r leanWRow) String() string {
	block := "-"
	if r.Block != nil {
		block = strconv.FormatUint(uint64(*r.Block), 10)
	}

	return fmt.Sprintf("%d/%s/%s", r.ID, r.Status, block)
}

// leanWStep is the model's record of one event: the watch set before it, the
// ids it delivered, and the store and spec views after it.
type leanWStep struct {
	Event         int             `json:"event"`
	Watch         []leanWOutPoint `json:"watch"`
	Delivered     []uint32        `json:"delivered"`
	Rows          []leanWRow      `json:"rows"`
	Utxos         []leanWOutPoint `json:"utxos"`
	Spendable     []leanWOutPoint `json:"spendable"`
	Balance       int64           `json:"balance"`
	SpecUtxos     []leanWOutPoint `json:"specUtxos"`
	SpecSpendable []leanWOutPoint `json:"specSpendable"`
	SpecBalance   int64           `json:"specBalance"`
}

// leanWTrace is one scenario under one watch rule.
type leanWTrace struct {
	Name   string       `json:"name"`
	Rule   string       `json:"rule"`
	Owned  []uint32     `json:"owned"`
	Events []leanWEvent `json:"events"`
	Steps  []leanWStep  `json:"steps"`
}

// leanWLate is one late-notice trace with the SQL and kvdb views after the
// withheld notice arrives.
type leanWLate struct {
	Name      string          `json:"name"`
	Owned     []uint32        `json:"owned"`
	Events    []leanWEvent    `json:"events"`
	Delayed   uint32          `json:"delayed"`
	Utxos     []leanWOutPoint `json:"utxos"`
	UtxosKvdb []leanWOutPoint `json:"utxosKvdb"`
	SpecUtxos []leanWOutPoint `json:"specUtxos"`
}

// leanWVectors is the whole emitted file.
type leanWVectors struct {
	Traces []leanWTrace `json:"traces"`
	Late   []leanWLate  `json:"late"`
}

// loadLeanWalletVectors reads the Lean wallet vectors.
func loadLeanWalletVectors(t *testing.T) leanWVectors {
	t.Helper()

	var v leanWVectors
	for _, path := range []string{leanWalletVectorsPath, leanOracleCasesPath} {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)

		var part leanWVectors
		require.NoError(t, json.Unmarshal(raw, &part))
		require.NotEmpty(t, part.Traces, path)

		v.Traces = append(v.Traces, part.Traces...)
		v.Late = append(v.Late, part.Late...)
	}

	return v
}

// leanWalletBackends are the stores every vector is replayed against.
// PostgreSQL is skipped unless LEAN_PG_DSN is set.
var leanWalletBackends = []string{
	string(DBBackendSQLite), string(DBBackendKVDB), string(DBBackendPostgres),
}

// leanBackendClass groups backends that share one store implementation, so a
// known divergence is recorded once for both SQL stores.
func leanBackendClass(backend string) string {
	if backend == string(DBBackendKVDB) {
		return leanKvdbClass
	}

	return "sql"
}

// leanKvdbClass is the backend class of the kvdb store.
const leanKvdbClass = "kvdb"

// leanDivergence is a known disagreement between a backend class and the
// model, with the reason it is kept instead of fixed.
type leanDivergence struct {
	// Key is backend class, trace, rule, step and field, joined by "|".
	// The step is the event index, or "late" for a late-notice trace.
	Key string

	// Reason classifies the divergence (model bug or code bug) and cites
	// the code on both sides.
	Reason string
}

// leanKnownDivergences lists every mismatch the replay is expected to find.
// A listed divergence that no longer occurs fails the test, so the list
// stays an exact account of where the stores and the model differ.
var leanKnownDivergences = []leanDivergence{
	{"kvdb|paymentParentDies|creditsOnly|5|rows", leanKvdbNoFailed},
	{"kvdb|unrecordedParentDies|creditsOnly|6|rows", leanKvdbNoFailed},
	{"kvdb|parentDropped|creditsOnly|4|rows", leanKvdbNoFailed},
	{"kvdb|parentDroppedSpend|creditsOnly|4|rows", leanKvdbNoFailed},
	{"kvdb|parentDroppedChild|creditsOnly|5|rows", leanKvdbNoFailed},
	{"kvdb|parentDroppedChild|creditsOnly|6|rows", leanKvdbNoFailed},
	{"kvdb|recordedParentGuard|creditsOnly|9|rows", leanKvdbNoFailed},
	{"kvdb|staleVerdict|creditsOnly|5|rows", leanKvdbNoFailed},
	{"kvdb|ownBump|creditsOnly|9|rows", leanKvdbNoReplaced},
	{"kvdb|missedDisconnect|creditsOnly|6|rows", leanKvdbNoReplaced},
	{
		"kvdb|authorConfirmedConflict|creditsOnly|2|rows",
		leanKvdbAuthorConflict,
	},
	{
		"kvdb|authorConfirmedConflict|creditsOnly|2|utxos",
		leanKvdbAuthorConflict,
	},
	{
		"kvdb|authorConfirmedConflict|creditsOnly|2|spendable",
		leanKvdbAuthorConflict,
	},
	{
		"kvdb|authorConfirmedConflict|creditsOnly|2|balance",
		leanKvdbAuthorConflict,
	},
}

// leanKvdbAuthorConflict explains K3, which TestLeanWalletOracle found: kvdb
// records an authored transaction that spends a credit a confirmed row
// already spends. It is a Go-side gap in the kvdb backend, not a model bug.
// The SQL CreateTx refuses it with ErrTxInputConflict
// (wallet/internal/db/txstore_common.go validateCreateTxInputs), and the
// model's author step swallows that refusal (Store.recordUnminedE). kvdb's
// CreateTx (wallet/internal/db/kvdb/txstore.go) skips input-conflict
// discovery by design, so it inserts the transaction, which can never
// confirm, and marks its other inputs spent: the trace's 500-sat coin 1:1
// leaves the UTXO set and the balance drops to 0 until the send fails and
// the wallet removes the transaction.
const leanKvdbAuthorConflict = "kvdb backend gap (K3): CreateTx " +
	"(wallet/internal/db/kvdb/txstore.go) skips input-conflict " +
	"discovery, so it records an authored spend of a credit a " +
	"confirmed row already spends and locks the transaction's other " +
	"inputs. The SQL stores refuse it with ErrTxInputConflict " +
	"(txstore_common.go validateCreateTxInputs), as the model does."

// leanKvdbNoFailed explains the kvdb row divergences after an invalidation.
// It is neither a model bug nor a code bug: the model's rows transcribe the
// SQL store, and kvdb is a different, documented design. Its coins, spendable
// coins and balance agree with the model at every one of these steps.
const leanKvdbNoFailed = "backend design, not a bug: kvdb keeps no Failed " +
	"history. Its InvalidateUnminedTx removes the branch " +
	"(wallet/internal/db/kvdb/txstore.go:1402, removeUnminedTxBranch " +
	"at :1426), while the model keeps the rows as Failed, transcribing " +
	"the SQL store (formal/lean/Formal/Wallet/Store.lean:339, " +
	"Store.invalidate). Coins and balance agree."

// leanKvdbNoReplaced explains the kvdb row divergences after a confirmed
// replacement. It is neither a model bug nor a code bug: kvdb deletes the
// losing branch (wtxmgr/unconfirmed.go:117, removeConflict), while the model
// keeps it as Replaced and Failed rows, transcribing the SQL store's
// handleTxConflicts (wallet/internal/db/txstore_common.go:1247,
// formal/lean/Formal/Wallet/Store.lean Store.handleConflicts). Coins and
// balance agree.
const leanKvdbNoReplaced = "backend design, not a bug: kvdb keeps no " +
	"Replaced history. A confirmed replacement deletes the losing " +
	"branch (wtxmgr/unconfirmed.go:117, removeConflict), while the " +
	"model keeps it as Replaced and Failed rows, transcribing the SQL " +
	"store (wallet/internal/db/txstore_common.go:1247, " +
	"handleTxConflicts). Coins and balance agree."

// leanDivergenceIndex maps each known divergence key to its reason.
func leanDivergenceIndex() map[string]string {
	idx := make(map[string]string, len(leanKnownDivergences))
	for _, d := range leanKnownDivergences {
		idx[d.Key] = d.Reason
	}

	return idx
}

// leanWalletManager opens a fresh Manager for the named backend.
func leanWalletManager(t *testing.T, backend string) *Manager {
	t.Helper()

	switch DBBackend(backend) {
	case DBBackendKVDB:
		return testKVDBManager(t)

	case DBBackendSQLite:
		return testSQLiteManager(t)

	case DBBackendPostgres:
		return leanWalletPostgresManager(t)
	}

	t.Fatalf("unknown backend %s", backend)

	return nil
}

// leanWalletPGCounter makes database names unique within one test process.
var leanWalletPGCounter atomic.Uint64

// leanWalletPostgresManager opens a Manager over a fresh database on the
// server named by LEAN_PG_DSN (a postgres:// URL to an admin database). The
// test is skipped when the variable is unset.
func leanWalletPostgresManager(t *testing.T) *Manager {
	t.Helper()

	dsn := os.Getenv("LEAN_PG_DSN")
	if dsn == "" {
		t.Skip("LEAN_PG_DSN not set")
	}

	admin, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })

	name := fmt.Sprintf(
		"lean_wallet_%d_%d", os.Getpid(), leanWalletPGCounter.Add(1),
	)
	_, err = admin.ExecContext(t.Context(), "CREATE DATABASE "+name)
	require.NoError(t, err)

	// Drop the database once the manager below has stopped, since
	// cleanups run last in, first out. The test context is canceled by
	// then, so the drop detaches from its cancellation.
	dropCtx := context.WithoutCancel(t.Context())
	t.Cleanup(func() {
		_, err := admin.ExecContext(
			dropCtx, "DROP DATABASE "+name+" WITH (FORCE)",
		)
		if err != nil {
			t.Logf("drop database %s: %v", name, err)
		}
	})

	u, err := url.Parse(dsn)
	require.NoError(t, err)

	u.Path = "/" + name

	m, err := NewManager(t.Context(), ManagerConfig{
		Backend:     DBBackendPostgres,
		DataSource:  u.String(),
		ChainParams: chainParams,
		ChainSource: createTestChain(t),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stopManagerForTest(t, m) })

	_, err = m.Start(t.Context())
	require.NoError(t, err)

	return m
}

// leanHarness drives one real store through a model trace. It maps model
// transaction ids to real transactions, model scripts to output scripts (the
// owned script to a wallet address), and model heights to real blocks.
type leanHarness struct {
	t        *testing.T
	backend  string
	w        *Wallet
	store    db.Store
	walletID uint32

	// owned is the set of owned model scripts, and ownedScript the wallet
	// address script every owned output pays.
	owned       map[uint32]bool
	ownedScript []byte
	ownedAddr   address.Address

	// txs maps a model id to its real transaction, and ids maps the real
	// txid back.
	txs   map[uint32]*wire.MsgTx
	ids   map[chainhash.Hash]uint32
	model map[uint32]leanWTx

	// fundOps are the synthetic inputs of the model's input-less funding
	// transactions; they stand for history the model leaves out.
	fundOps map[wire.OutPoint]bool

	// base is the block below the model's block 0, and blocks the
	// world's connected model blocks, indexed by model height.
	base   db.Block
	blocks []db.Block

	// orphans are blocks the world disconnected without telling the store
	// (missedDisconnect), lowest first. The store still holds them as its
	// history up to its synced tip.
	orphans []db.Block

	// gen makes a reconnected height's block hash differ from the
	// disconnected one.
	gen uint32

	// manager owns the wallet, so a property test can stop it when it
	// recycles the wallet.
	manager *Manager

	// nonce separates the transactions of successive cases replayed on one
	// wallet: it is part of every synthetic funding input, and every model
	// transaction descends from those.
	nonce uint32

	// top is the highest real height any case has used.
	top uint32

	// baseline holds the outpoints earlier cases left in the coin and
	// watch views, and baseBalance their balance. The views drop them, so
	// each case is compared on its own transactions.
	baseline    map[wire.OutPoint]bool
	baseBalance int64

	// quiet turns off the per-step phantom log.
	quiet bool
}

// newLeanHarness creates a wallet on the backend, derives the address that
// stands for the owned script, and records the base block.
func newLeanHarness(t *testing.T, backend string,
	owned []uint32) *leanHarness {

	t.Helper()

	m := leanWalletManager(t, backend)
	w, err := m.Create(sqliteCreateParams(t))
	require.NoError(t, err)

	require.Len(t, owned, 1, "the harness maps one owned script")

	info, err := w.NewAddress(
		t.Context(),
		NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, 0), false,
	)
	require.NoError(t, err)

	script, err := txscript.PayToAddrScript(info.Addr)
	require.NoError(t, err)

	h := &leanHarness{
		manager:     m,
		baseline:    make(map[wire.OutPoint]bool),
		t:           t,
		backend:     backend,
		w:           w,
		store:       w.store,
		walletID:    w.id,
		owned:       map[uint32]bool{owned[0]: true},
		ownedScript: script,
		ownedAddr:   info.Addr,
		txs:         make(map[uint32]*wire.MsgTx),
		model:       make(map[uint32]leanWTx),
		ids:         make(map[chainhash.Hash]uint32),
		fundOps:     make(map[wire.OutPoint]bool),
	}

	h.base = h.newBlock(leanHeightBase - 1)
	require.NoError(t, h.store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: h.walletID,
		SyncedTo: &h.base,
	}))
	h.top = h.base.Height

	return h
}

// leanHash derives a deterministic hash from a label.
func leanHash(label string) chainhash.Hash {
	return chainhash.Hash(sha256.Sum256([]byte(label)))
}

// newBlock returns a fresh block at a real height.
func (h *leanHarness) newBlock(height uint32) db.Block {
	h.gen++
	h.top = max(h.top, height)

	return db.Block{
		Hash:   leanHash(fmt.Sprintf("lean-block-%d-%d", height, h.gen)),
		Height: height,
		Timestamp: time.Unix(
			1_700_000_000+int64(height)*600, 0,
		).UTC(),
	}
}

// script maps a model script to an output script: the wallet address for
// the owned script, and a distinct P2WPKH script for every other one.
func (h *leanHarness) script(n uint32) []byte {
	if h.owned[n] {
		return h.ownedScript
	}

	hash := leanHash(fmt.Sprintf("lean-script-%d", n))

	return append([]byte{txscript.OP_0, txscript.OP_DATA_20}, hash[:20]...)
}

// msgTx maps a model transaction to a real one. Inputs refer to the real
// txids of their model parents; a transaction without inputs gets one
// synthetic foreign input so that it is a valid non-coinbase transaction.
// The lock time carries the model id so equal-shaped transactions differ.
func (h *leanHarness) msgTx(tx leanWTx) *wire.MsgTx {
	if got, ok := h.txs[tx.ID]; ok {
		return got
	}

	msg := wire.NewMsgTx(2)
	msg.LockTime = tx.ID

	for _, in := range tx.Ins {
		parent, ok := h.txs[in.Txid]
		require.True(h.t, ok, "tx %d spends unknown %d", tx.ID, in.Txid)

		msg.AddTxIn(wire.NewTxIn(
			wire.NewOutPoint(new(parent.TxHash()), in.Idx), nil, nil,
		))
	}

	if len(tx.Ins) == 0 {
		op := wire.OutPoint{
			Hash: leanHash(fmt.Sprintf(
				"lean-fund-%d-%d", h.nonce, tx.ID,
			)),
		}
		h.fundOps[op] = true
		msg.AddTxIn(wire.NewTxIn(&op, nil, nil))
	}

	for _, out := range tx.Outs {
		msg.AddTxOut(wire.NewTxOut(out.Value, h.script(out.Script)))
	}

	h.txs[tx.ID] = msg
	h.ids[msg.TxHash()] = tx.ID
	h.model[tx.ID] = tx

	return msg
}

// registerTxs maps every transaction the events mention, parents first.
func (h *leanHarness) registerTxs(events []leanWEvent) {
	all := make(map[uint32]leanWTx)
	for _, ev := range events {
		if ev.Tx != nil {
			all[ev.Tx.ID] = *ev.Tx
		}

		for _, tx := range ev.Txs {
			all[tx.ID] = tx
		}
	}

	ids := make([]uint32, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}

	// Model ids are topological: every input refers to a smaller id.
	slices.Sort(ids)

	for _, id := range ids {
		h.msgTx(all[id])
	}
}

// createParams builds the syncer's observation of one transaction: every
// output paying the owned script is a credit candidate, as
// applyStoreTxBatch (wallet_syncer.go) passes them.
func (h *leanHarness) createParams(id uint32,
	block *db.Block) db.CreateTxParams {

	msg := h.txs[id]
	require.NotNil(h.t, msg, "unknown model tx %d", id)

	candidates := make(map[uint32][]address.Address)
	for i, out := range msg.TxOut {
		if string(out.PkScript) == string(h.ownedScript) {
			candidates[uint32(i)] = []address.Address{h.ownedAddr}
		}
	}

	return db.CreateTxParams{
		WalletID:         h.walletID,
		Tx:               msg,
		Received:         time.Unix(1_700_000_000, 0).UTC(),
		Block:            block,
		Status:           db.TxStatusPublished,
		CreditCandidates: candidates,
	}
}

// isRefusal reports whether an unmined insert was refused for a dead or
// conflicting input, which the model represents as an unchanged store.
func isRefusal(err error) bool {
	return errors.Is(err, db.ErrTxInputConflict) ||
		errors.Is(err, db.ErrTxInputInvalidParent)
}

// applyMempool records one delivered mempool transaction, as
// processMempoolTx does with a one-transaction batch. A refusal leaves the
// store unchanged and is not an error.
func (h *leanHarness) applyMempool(id uint32) error {
	err := h.store.ApplyTxBatch(h.t.Context(), db.TxBatchParams{
		WalletID:     h.walletID,
		Transactions: []db.CreateTxParams{h.createParams(id, nil)},
	})
	if isRefusal(err) {
		return nil
	}

	return err
}

// connectBlock records a block's delivered transactions and the new tip in
// one batch, as the syncer commits a block. A failed batch still tries to
// advance the tip alone, so that later heights keep the model's numbering;
// both errors are returned.
func (h *leanHarness) connectBlock(delivered []uint32) error {
	block := h.newBlock(h.base.Height + 1 + uint32(len(h.blocks)))

	txs := make([]db.CreateTxParams, 0, len(delivered))
	for _, id := range delivered {
		txs = append(txs, h.createParams(id, &block))
	}

	err := h.store.ApplyTxBatch(h.t.Context(), db.TxBatchParams{
		WalletID:     h.walletID,
		Transactions: txs,
		SyncedTo:     &block,
	})
	if err != nil {
		tipErr := h.store.ApplyTxBatch(h.t.Context(), db.TxBatchParams{
			WalletID: h.walletID,
			SyncedTo: &block,
		})
		err = errors.Join(err, tipErr)
	}

	h.blocks = append(h.blocks, block)

	return err
}

// disconnectTip disconnects the tip block, as the syncer's applyDisconnect
// does when the source tip is the block below it.
func (h *leanHarness) disconnectTip() error {
	if len(h.blocks) == 0 {
		return nil
	}

	tip := h.blocks[len(h.blocks)-1]
	previous := h.base

	if len(h.blocks) > 1 {
		previous = h.blocks[len(h.blocks)-2]
	}

	h.blocks = h.blocks[:len(h.blocks)-1]

	// Every stored height from the tip up to the store's synced tip is off
	// the source chain, including heights an earlier missed disconnect
	// left behind, so each gets an explicit nil canonical entry.
	canonical := map[uint32]*chainhash.Hash{tip.Height: nil}
	for _, orphan := range h.orphans {
		canonical[orphan.Height] = nil
	}

	h.orphans = nil

	return h.store.DisconnectBlock(
		h.t.Context(), h.walletID, tip, &previous, canonical,
	)
}

// missDisconnect disconnects the world's tip without telling the store: the
// syncer's stale-event guards or a lost notification, as the model's
// missedDisconnect. The store keeps the block as an orphan.
func (h *leanHarness) missDisconnect() {
	if len(h.blocks) == 0 {
		return
	}

	tip := h.blocks[len(h.blocks)-1]
	h.blocks = h.blocks[:len(h.blocks)-1]
	h.orphans = append([]db.Block{tip}, h.orphans...)
}

// leanAuthorRefusals are the CreateTx errors the model's author step
// swallows (Store.recordUnminedE under Store.swallow): the store is left
// unchanged and the wallet does not send.
var leanAuthorRefusals = []error{
	db.ErrTxInputConflict, db.ErrTxInputInvalidParent,
	db.ErrTxAlreadyExists,
}

// author records a wallet-authored transaction before its send, as
// recordTxAndCredits (tx_publisher.go) does: CreateTx with the owned outputs
// as credits and a Published status. A refusal leaves the store unchanged.
func (h *leanHarness) author(id uint32) error {
	params := h.createParams(id, nil)
	params.Credits = make(map[uint32]address.Address)

	for index, addrs := range params.CreditCandidates {
		params.Credits[index] = addrs[0]
	}

	params.CreditCandidates = nil

	err := h.store.CreateTx(h.t.Context(), params)
	for _, refusal := range leanAuthorRefusals {
		if errors.Is(err, refusal) {
			return nil
		}
	}

	return err
}

// remove deletes an unmined row and its unmined descendants with
// DeleteUnminedTx, as the broadcast cleanup (deleteUnminedTx) and the user's
// DeleteUnconfirmedTx do. The model's Store.remove swallows the refusals of
// Store.removeE: a missing or terminal row, or a confirmed one.
func (h *leanHarness) remove(id uint32) error {
	err := h.store.DeleteUnminedTx(h.t.Context(), db.DeleteUnminedTxParams{
		WalletID: h.walletID,
		Txid:     h.txs[id].TxHash(),
	})
	if errors.Is(err, db.ErrTxNotFound) ||
		errors.Is(err, db.ErrDeleteRequiresUnmined) {

		return nil
	}

	return err
}

// invalidate applies the #1631 invalidation write to one row.
func (h *leanHarness) invalidate(id uint32) error {
	return h.store.InvalidateUnminedTx(
		h.t.Context(), db.InvalidateUnminedTxParams{
			WalletID: h.walletID,
			Txid:     h.txs[id].TxHash(),
		},
	)
}

// modelOutPoint maps a real outpoint back to the model. The second result is
// false for a synthetic funding input, which the model does not have.
func (h *leanHarness) modelOutPoint(op wire.OutPoint) (leanWOutPoint, bool) {
	if h.fundOps[op] || h.baseline[op] {
		return leanWOutPoint{}, false
	}

	id, ok := h.ids[op.Hash]
	if !ok {
		// An outpoint the model cannot name is reported with an
		// impossible txid so the comparison shows it.
		return leanWOutPoint{Txid: ^uint32(0), Idx: op.Index}, true
	}

	return leanWOutPoint{Txid: id, Idx: op.Index}, true
}

// rows reads the store's row for every mapped model transaction.
func (h *leanHarness) rows() []leanWRow {
	rows := make([]leanWRow, 0, len(h.txs))
	for id, msg := range h.txs {
		info, err := h.store.GetTx(h.t.Context(), db.GetTxQuery{
			WalletID: h.walletID,
			Txid:     msg.TxHash(),
		})
		if errors.Is(err, db.ErrTxNotFound) {
			continue
		}

		require.NoError(h.t, err)

		row := leanWRow{ID: id, Status: info.Status.String()}
		if info.Block != nil {
			height := info.Block.Height - h.base.Height - 1
			row.Block = &height
		}

		rows = append(rows, row)
	}

	return rows
}

// utxos reads the wallet coins, the spendable coins (those without
// HasConflictingTx), and the balance.
func (h *leanHarness) utxos() ([]leanWOutPoint, []leanWOutPoint, int64) {
	infos, err := h.store.ListUTXOs(h.t.Context(), db.ListUtxosQuery{
		WalletID: h.walletID,
	})
	require.NoError(h.t, err)

	all := make([]leanWOutPoint, 0, len(infos))
	spendable := make([]leanWOutPoint, 0, len(infos))

	for _, info := range infos {
		op, ok := h.modelOutPoint(info.OutPoint)
		if !ok {
			continue
		}

		all = append(all, op)
		if !info.HasConflictingTx {
			spendable = append(spendable, op)
		}
	}

	balance, err := h.store.Balance(h.t.Context(), db.BalanceParams{
		WalletID: h.walletID,
	})
	require.NoError(h.t, err)

	return all, spendable, int64(balance.Total) - h.baseBalance
}

// watch reads the outpoints of LoadWatchSet and checks that the owned script
// is watched, as the model assumes of every rule.
func (h *leanHarness) watch() ([]leanWOutPoint, bool) {
	set, err := h.store.LoadWatchSet(h.t.Context(), h.walletID)
	require.NoError(h.t, err)

	var ops []leanWOutPoint
	for _, out := range set.Outputs {
		if mop, ok := h.modelOutPoint(out.OutPoint); ok {
			ops = append(ops, mop)
		}
	}

	scriptWatched := slices.ContainsFunc(set.AddressScripts,
		func(s []byte) bool { return string(s) == string(h.ownedScript) })

	return ops, scriptWatched
}

// relevant reports whether a transaction pays the owned script or spends a
// watched outpoint: the backend filter of chain/bitcoind_client.go against
// the store's own watch set.
func (h *leanHarness) relevant(tx leanWTx) bool {
	for _, out := range tx.Outs {
		if h.owned[out.Script] {
			return true
		}
	}

	watched, _ := h.watch()
	for _, in := range tx.Ins {
		if slices.Contains(watched, in) {
			return true
		}
	}

	return false
}

// leanSetString renders a set of values in a stable order.
func leanSetString[T fmt.Stringer](xs []T) string {
	strs := make([]string, 0, len(xs))
	for _, x := range xs {
		strs = append(strs, x.String())
	}

	sort.Strings(strs)
	strs = slices.Compact(strs)

	return "[" + strings.Join(strs, " ") + "]"
}

// leanMismatches collects the fields of one step that differ from the model.
type leanMismatches map[string]string

// compare records a field mismatch when the rendered values differ.
func (m leanMismatches) compare(field, want, got string) {
	if want != got {
		m[field] = fmt.Sprintf("model %s, store %s", want, got)
	}
}

// liveStatus reports whether a model status is live (pending or published).
func liveStatus(s string) bool {
	return s == "pending" || s == db.TxStatusPublished.String()
}

// modelRow finds a model row by id.
func modelRow(rows []leanWRow, id uint32) (leanWRow, bool) {
	for _, r := range rows {
		if r.ID == id {
			return r, true
		}
	}

	return leanWRow{}, false
}

// modelInvalidated reports whether the model's rebroadcast verdict turned
// the live row id Failed, which is when it ran Store.invalidate.
func modelInvalidated(before, after []leanWRow, id uint32) bool {
	was, ok := modelRow(before, id)
	now, _ := modelRow(after, id)

	return ok && liveStatus(was.Status) && now.Status == "failed"
}

// verdictApplies is the #1631 kernel (Store.shouldInvalidate) evaluated on
// the model's rows before the event: the row is Published and unmined, the
// backend's verdict is missing inputs, and every recorded parent is
// confirmed. The kernel lives in the publisher, not the store, so the test
// takes it from the model and checks only the store write it leads to.
func verdictApplies(rows []leanWRow, tx leanWTx, missing bool) bool {
	row, ok := modelRow(rows, tx.ID)
	published := row.Status == db.TxStatusPublished.String()

	if !ok || !missing || !published || row.Block != nil {
		return false
	}

	for _, in := range tx.Ins {
		parent, ok := modelRow(rows, in.Txid)
		if ok && parent.Block == nil {
			return false
		}
	}

	return true
}

// runStep applies one event to the store, feeding exactly the transactions
// the model delivered, and returns the fields that disagree with the model's
// record of the step.
func (h *leanHarness) runStep(ev leanWEvent, prev []leanWRow,
	step leanWStep, checkWatch bool) leanMismatches {

	mm := make(leanMismatches)

	// The watch set is the model's before the event.
	watch, scriptWatched := h.watch()
	if checkWatch {
		mm.compare("watch", leanSetString(step.Watch),
			leanSetString(watch))
	}

	if !scriptWatched {
		mm["script"] = "owned script not in LoadWatchSet"
	}

	err := h.applyEvent(ev, prev, step)
	if err != nil {
		mm["apply"] = err.Error()
	}

	rows := h.rows()
	mm.compare("rows", leanSetString(step.Rows), leanSetString(rows))

	utxos, spendable, balance := h.utxos()
	mm.compare("utxos", leanSetString(step.Utxos), leanSetString(utxos))
	mm.compare("spendable", leanSetString(step.Spendable),
		leanSetString(spendable))
	mm.compare("balance", strconv.FormatInt(step.Balance, 10),
		strconv.FormatInt(balance, 10))

	// A coin the store lists that the spec does not have is a phantom.
	// This is the bug class the model is about; log it whether or not
	// the model's store agrees.
	for _, op := range utxos {
		if !h.quiet && !slices.Contains(step.SpecUtxos, op) {
			h.t.Logf("phantom: step %d lists %v, spec %v", step.Event,
				op, leanSetString(step.SpecUtxos))
		}
	}

	return mm
}

// applyEvent applies one event to the store, feeding exactly the
// transactions the model delivered. prev is the model's rows before the
// event and step its record of the event.
func (h *leanHarness) applyEvent(ev leanWEvent, prev []leanWRow,
	step leanWStep) error {

	switch ev.Kind {
	case leanEvMempool, leanEvSendOk:
		// A send the backend accepts reaches the wallet as a mempool
		// notification, delivered or not by the same filter.
		if len(step.Delivered) > 0 {
			require.Equal(h.t, []uint32{ev.Tx.ID}, step.Delivered)

			return h.applyMempool(ev.Tx.ID)
		}

	case leanEvAuthor, leanEvSendFail, leanEvRemove, leanEvApplyVerdict,
		leanMissedDisconnect:

		return h.applyWalletEvent(ev, prev)

	case leanEvBlock:
		return h.connectBlock(step.Delivered)

	case leanEvDisconnect:
		return h.disconnectTip()

	case leanEvDrop:
		// A drop changes only the backend's mempool.

	case leanEvRebroadcast:
		// The #1631 verdict is the model's: the store write runs only
		// when the model turned a live row Failed.
		if modelInvalidated(prev, step.Rows, ev.ID) {
			return h.invalidate(ev.ID)
		}

	default:
		h.t.Fatalf("unknown event kind %q", ev.Kind)
	}

	return nil
}

// applyWalletEvent applies one of the wallet's own events: the publisher's
// record, a failed send, a delete, a verdict applied after it was read, or a
// disconnect the store never sees.
func (h *leanHarness) applyWalletEvent(ev leanWEvent, prev []leanWRow) error {
	switch ev.Kind {
	case leanEvAuthor:
		return h.author(ev.Tx.ID)

	case leanEvSendFail:
		// Only a malformed or script refusal cleans up
		// (shouldRemoveTx); any other refusal retains the row.
		if ev.Why == "invalid" {
			return h.remove(ev.Tx.ID)
		}

		require.Equal(h.t, "retained", ev.Why)

	case leanEvRemove:
		return h.remove(ev.ID)

	case leanEvApplyVerdict:
		if verdictApplies(prev, h.model[ev.ID], ev.Missing) {
			return h.invalidate(ev.ID)
		}

	case leanMissedDisconnect:
		h.missDisconnect()

	default:
		h.t.Fatalf("unknown wallet event kind %q", ev.Kind)
	}

	return nil
}

// checkDivergences fails on every mismatch not in the known list, and on
// every known divergence for this trace that did not occur.
func checkDivergences(t *testing.T, prefix string, found map[string]string) {
	t.Helper()

	known := leanDivergenceIndex()
	for key, detail := range found {
		reason, ok := known[key]
		if ok {
			t.Logf("known divergence %s: %s (%s)", key, detail, reason)
			continue
		}

		t.Errorf("divergence %s: %s", key, detail)
	}

	for key := range known {
		if !strings.HasPrefix(key, prefix) {
			continue
		}

		if _, ok := found[key]; !ok {
			t.Errorf("known divergence %s no longer occurs", key)
		}
	}
}

// TestLeanWalletConformance replays every trace of the Lean wallet model
// against the real stores. For each step it feeds exactly the transactions
// the model delivered, then compares the store's rows, coins, spendable
// coins, balance and watch set with the model's store. The model's store is
// a transcription of the SQL queries, so a mismatch is either a transcription
// error in the model or a store that does not compute what its queries mean;
// each known one is listed in leanKnownDivergences with its classification.
func TestLeanWalletConformance(t *testing.T) {
	t.Parallel()

	vectors := loadLeanWalletVectors(t)

	for _, backend := range leanWalletBackends {
		for _, trace := range vectors.Traces {
			name := fmt.Sprintf("%s %s %s", backend, trace.Name,
				trace.Rule)

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				checkWatch := trace.Rule == leanStoreWatchRule
				if !checkWatch {
					if reason, ok := leanRuleSkips[trace.Rule]; ok {
						t.Skip(reason)
					}

					reason, ok := leanWatchUnchecked[trace.Rule]
					require.True(t, ok, "no reason for rule %s",
						trace.Rule)
					t.Logf("watch set not compared: %s", reason)
				}

				runLeanTrace(t, backend, trace, checkWatch)
			})
		}
	}
}

// runLeanTrace replays one trace on one backend.
func runLeanTrace(t *testing.T, backend string, trace leanWTrace,
	checkWatch bool) {

	t.Helper()

	require.Len(t, trace.Steps, len(trace.Events))

	h := newLeanHarness(t, backend, trace.Owned)
	h.registerTxs(trace.Events)

	prefix := strings.Join(
		[]string{leanBackendClass(backend), trace.Name, trace.Rule}, "|",
	) + "|"

	found := make(map[string]string)

	var prev []leanWRow
	for i, ev := range trace.Events {
		step := trace.Steps[i]
		require.Equal(t, i, step.Event)

		for field, detail := range h.runStep(ev, prev, step, checkWatch) {
			found[fmt.Sprintf("%s%d|%s", prefix, i, field)] = detail
		}

		prev = step.Rows
	}

	checkDivergences(t, prefix, found)
}

// TestLeanWalletLateNotice replays the model's late-notice traces: the trace
// runs with one mempool notice withheld, then the notice arrives on its own.
// The SQL stores are compared with the model's SQL view and kvdb with its
// kvdb view. Delivery follows each store's own LoadWatchSet; for these three
// traces that delivers the same transactions as the model's ownedBranch
// delivery, because every delivered transaction pays the wallet or spends a
// wallet credit.
func TestLeanWalletLateNotice(t *testing.T) {
	t.Parallel()

	vectors := loadLeanWalletVectors(t)
	require.Len(t, vectors.Late, 3)

	for _, backend := range leanWalletBackends {
		for _, late := range vectors.Late {
			t.Run(backend+" "+late.Name, func(t *testing.T) {
				t.Parallel()

				runLeanLate(t, backend, late)
			})
		}
	}
}

// applyWithheld applies one event of a late-notice trace, delivering what the
// store's own watch set makes relevant except the withheld transaction.
func (h *leanHarness) applyWithheld(ev leanWEvent, withheld uint32) {
	switch ev.Kind {
	case leanEvMempool:
		if ev.Tx.ID == withheld || !h.relevant(*ev.Tx) {
			return
		}

		require.NoError(h.t, h.applyMempool(ev.Tx.ID))

	case leanEvBlock:
		var delivered []uint32
		for _, tx := range ev.Txs {
			if tx.ID != withheld && h.relevant(tx) {
				delivered = append(delivered, tx.ID)
			}
		}

		require.NoError(h.t, h.connectBlock(delivered))

	default:
		h.t.Fatalf("unexpected late-trace event %q", ev.Kind)
	}
}

// runLeanLate replays one late-notice trace on one backend.
func runLeanLate(t *testing.T, backend string, late leanWLate) {
	t.Helper()

	h := newLeanHarness(t, backend, late.Owned)
	h.registerTxs(late.Events)

	for _, ev := range late.Events {
		h.applyWithheld(ev, late.Delayed)
	}

	// The withheld notice arrives after the block.
	require.NoError(t, h.applyMempool(late.Delayed))

	want := late.Utxos
	if leanBackendClass(backend) == leanKvdbClass {
		want = late.UtxosKvdb
	}

	utxos, _, _ := h.utxos()

	prefix := strings.Join(
		[]string{leanBackendClass(backend), late.Name, "late"}, "|",
	) + "|"

	found := make(map[string]string)
	mm := make(leanMismatches)
	mm.compare("utxos", leanSetString(want), leanSetString(utxos))

	for field, detail := range mm {
		found[prefix+field] = detail
	}

	for _, op := range utxos {
		if !slices.Contains(late.SpecUtxos, op) {
			t.Logf("phantom after late notice: %v, spec %v", op,
				leanSetString(late.SpecUtxos))
		}
	}

	checkDivergences(t, prefix, found)
}

// tryBlock applies delivered transactions confirmed in a fresh block at the
// next model height and returns the store's error. With tip it is the
// syncer's batch, which also moves the synced tip; without it, it is the
// bare write the model's Store.recordMinedE describes. The harness's chain
// does not advance.
func (h *leanHarness) tryBlock(delivered []uint32, tip bool) error {
	block := h.newBlock(h.base.Height + 1 + uint32(len(h.blocks)))

	txs := make([]db.CreateTxParams, 0, len(delivered))
	for _, id := range delivered {
		txs = append(txs, h.createParams(id, &block))
	}

	params := db.TxBatchParams{WalletID: h.walletID, Transactions: txs}
	if tip {
		params.SyncedTo = &block
	}

	return h.store.ApplyTxBatch(h.t.Context(), params)
}

// leanBlockErrCase is one claim of the model's Except-valued block path
// (Sys.blockErr over Store.recordMinedE) after a missed disconnect, with the
// sentinel Go returns when it differs and the reason.
type leanBlockErrCase struct {
	name string

	// skip is how many model heights to pass over first without a store
	// write, standing for an empty block the store could not take.
	skip int

	// delivered are the model ids confirmed in the probed block, and tip
	// whether the batch also moves the synced tip as the syncer's does.
	delivered []uint32
	tip       bool

	// modelErr is the model's error and goErr the store's sentinel.
	modelErr error
	goErr    error

	// reason explains a goErr that differs from modelErr.
	reason string

	// kvdb, when set, is kvdb's own outcome where it differs from the
	// SQL stores'.
	kvdb *leanBlockErrOutcome
}

// leanBlockErrOutcome is one backend's sentinel (nil for success) and the
// reason it differs from the model.
type leanBlockErrOutcome struct {
	err    error
	reason string
}

// leanKvdbForeignConflict explains kvdb accepting a second confirmed spend
// of a foreign input.
const leanKvdbForeignConflict = "kvdb code divergence, reachable only " +
	"after a missed disconnect: wtxmgr tracks spends of wallet credits " +
	"only, so its confirmed insert (wtxmgr/tx.go:502, insertMinedTx, " +
	"via wallet/internal/db/kvdb/txstore.go:490) cannot see that the " +
	"stale confirmed tx1 already spends the foreign input A. It records " +
	"tx3 confirmed beside tx1, where SQL returns ErrTxInputConflict " +
	"(wallet/internal/db/txstore_common.go:1313, the model's " +
	"Store.validate). The store then holds two confirmed spends of A."

// leanBlockIdentity explains the block-path cases where Go stops at the
// block before reaching the transaction write the model describes.
const leanBlockIdentity = "model abstraction, not a code bug: the model " +
	"has one block per height (Store.recordMinedE, \"Heights stand for " +
	"block identities\"), so a new block at the orphan's height is the " +
	"same block to it. Go compares hashes and refuses the block itself " +
	"with ErrBlockMismatch before any transaction write. The block path " +
	"stalls either way, as the model's comment on missedTip (5') says."

// leanBlockErrCases are the claims of missed_disconnect_stalls_block_path
// (Scenarios.lean): after missedTip, tx3 confirmed at height 1 is
// inputConflict, and after a further empty block, tx1 confirmed at height
// 2 is alreadyExists. The vectors carry no errors, so these expectations
// are copied from that theorem. The bare writes probe a fresh height, where
// block identity cannot interfere.
var leanBlockErrCases = []leanBlockErrCase{{
	name: "tx3 at the orphan height", delivered: []uint32{3},
	tip: true, modelErr: db.ErrTxInputConflict,
	goErr: db.ErrBlockMismatch, reason: leanBlockIdentity,
}, {
	name: "tx3 bare write at a fresh height", skip: 1,
	delivered: []uint32{3}, modelErr: db.ErrTxInputConflict,
	goErr: db.ErrTxInputConflict,
	kvdb:  &leanBlockErrOutcome{reason: leanKvdbForeignConflict},
}, {
	name: "empty block at the orphan height", tip: true,
	modelErr: nil, goErr: db.ErrBlockMismatch, reason: leanBlockIdentity,
}, {
	name: "tx1 again one block later", skip: 1, delivered: []uint32{2},
	tip: true, modelErr: db.ErrTxAlreadyExists,
	goErr: db.ErrTxAlreadyExists,
}, {
	name: "tx1 bare write one block later", skip: 1,
	delivered: []uint32{2}, modelErr: db.ErrTxAlreadyExists,
	goErr: db.ErrTxAlreadyExists,
}}

// TestLeanWalletBlockErrors checks the model's Except-valued block writes
// after a missed disconnect: the store keeps a row confirmed in a block the
// chain lost, and a later block that touches it fails, which the syncer
// retries forever. Each case replays the missedTip prefix of the
// missedDisconnect vector, probes one block, and checks the sentinel and
// that the failed batch changed nothing.
func TestLeanWalletBlockErrors(t *testing.T) {
	t.Parallel()

	var trace leanWTrace
	for _, tr := range loadLeanWalletVectors(t).Traces {
		if tr.Name == leanMissedDisconnect && tr.Rule == leanStoreWatchRule {
			trace = tr
		}
	}

	require.Equal(t, leanMissedDisconnect, trace.Events[3].Kind)

	for _, backend := range leanWalletBackends {
		for _, tc := range leanBlockErrCases {
			t.Run(backend+" "+tc.name, func(t *testing.T) {
				t.Parallel()

				runLeanBlockErr(t, backend, trace, tc)
			})
		}
	}
}

// runLeanBlockErr replays missedTip on one backend and probes one block.
func runLeanBlockErr(t *testing.T, backend string, trace leanWTrace,
	tc leanBlockErrCase) {

	t.Helper()

	h := newLeanHarness(t, backend, trace.Owned)
	h.registerTxs(trace.Events)

	var prev []leanWRow
	for i := range 4 {
		mm := h.runStep(trace.Events[i], prev, trace.Steps[i], true)
		require.Empty(t, mm, "missedTip step %d", i)

		prev = trace.Steps[i].Rows
	}

	for range tc.skip {
		h.blocks = append(h.blocks,
			h.newBlock(h.base.Height+1+uint32(len(h.blocks))))
	}

	want := leanBlockErrOutcome{err: tc.goErr, reason: tc.reason}
	if tc.kvdb != nil && leanBackendClass(backend) == leanKvdbClass {
		want = *tc.kvdb
	}

	err := h.tryBlock(tc.delivered, tc.tip)
	if want.err == nil {
		require.NoError(t, err)
	} else {
		require.ErrorIs(t, err, want.err)
	}

	if !errors.Is(want.err, tc.modelErr) {
		require.NotEmpty(t, want.reason, "a divergence needs a reason")
		t.Logf("known divergence: model %v, store %v (%s)", tc.modelErr,
			err, want.reason)
	}

	// A failed batch is atomic: the rows are still missedTip's.
	if err != nil {
		rows := h.rows()
		require.Equal(t, leanSetString(prev), leanSetString(rows))
	}
}
