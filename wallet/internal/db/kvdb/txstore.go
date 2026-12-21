package kvdb

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

// A compile-time assertion to ensure Store implements the transaction store.
var _ db.TxStore = (*Store)(nil)

// errLegacyHeightOverflow reports that one db height cannot fit into the
// signed legacy wtxmgr height domain.
var errLegacyHeightOverflow = errors.New("legacy height overflows int32")

// kvdbTxStatusBucketKey is a kvdb-owned side bucket under the legacy wtxmgr
// namespace that records transaction statuses wtxmgr cannot represent.
var kvdbTxStatusBucketKey = []byte("db-tx-status")

// legacyTxStatusValueLen is the byte width of one encoded db.TxStatus value.
const legacyTxStatusValueLen = 1

// errLegacyTxStatusUnexpectedSize reports a corrupt status side-bucket value.
var errLegacyTxStatusUnexpectedSize = errors.New(
	"legacy tx status bucket value has unexpected byte width",
)

// CreateTx records an unmined transaction through the legacy wtxmgr path.
//
// Unlike the SQL backends, kvdb does NOT route through the shared
// db.CreateTxWithOps orchestration, and this divergence is deliberate. That
// shared flow owns the full CreateTx contract: confirmed-transaction inserts,
// input-conflict discovery, invalidation/replacement of the displaced unmined
// branch, and wallet-owned spent-input marking. The legacy wtxmgr data model
// underneath kvdb is unmined-only and has no representation for that
// confirmed-history, replacement, or spend-edge bookkeeping, so an adapter for
// the shared ops would collapse most stages to notImplemented and add
// boilerplate without sharing meaningful logic.
//
// kvdb therefore implements only the unmined-insertion path directly and
// returns an explicit unsupported error for confirmed inserts (Block != nil)
// below. It still reuses the shared, backend-independent request preparation
// (db.NewCreateTxRequest) so parameter validation stays uniform across
// backends; only the post-validation write sequencing is bespoke.
func (s *Store) CreateTx(ctx context.Context,
	params db.CreateTxParams) error {

	req, err := db.NewCreateTxRequest(params)
	if err != nil {
		return fmt.Errorf("create tx request: %w", err)
	}

	if req.Params.Block != nil {
		return notImplemented(ctx, "CreateTx confirmed")
	}

	if len(req.Params.Credits) > 0 && s.addrStore == nil {
		return fmt.Errorf("kvdb.Store.CreateTx: %w", errMissingAddrStore)
	}

	txRec, err := wtxmgr.NewTxRecordFromMsgTx(req.Params.Tx, req.Received)
	if err != nil {
		return fmt.Errorf("build tx record: %w", err)
	}

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		err := s.createTxWithTx(tx, txRec, req.Params)
		if err != nil {
			return err
		}

		// createTxWithTx checked that the namespace exists.
		return s.removeUnanchoredForeignTxns(
			tx.ReadWriteBucket(wtxmgrNamespaceKey),
		)
	})
	if err != nil {
		return fmt.Errorf("kvdb.Store.CreateTx: %w", err)
	}

	return nil
}

// createTxWithTx records a transaction within one legacy walletdb update.
func (s *Store) createTxWithTx(tx walletdb.ReadWriteTx,
	txRec *wtxmgr.TxRecord, params db.CreateTxParams) error {

	// The waddrmgr namespace is only consulted when recording credits, so
	// only require it then. This mirrors the credit-gated addrStore guard
	// in CreateTx and lets a credit-less (sweep) tx be recorded without the
	// address-manager bucket.
	var addrmgrNs walletdb.ReadWriteBucket
	if len(params.Credits) > 0 {
		addrmgrNs = tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		if addrmgrNs == nil {
			return errMissingAddrmgrNamespace
		}
	}

	txmgrNs := tx.ReadWriteBucket(wtxmgrNamespaceKey)
	if txmgrNs == nil {
		return errMissingTxmgrNamespace
	}

	exists, err := s.txStore.InsertTxCheckIfExists(
		txmgrNs, txRec, nil,
	)
	if err != nil {
		return fmt.Errorf("insert transaction: %w", err)
	}

	if exists {
		return db.ErrTxAlreadyExists
	}

	// The unmined insert above leaves the parents' spend state alone, and
	// an error here rolls the whole update back, so the check can follow
	// it.
	err = s.checkConfirmedSpendConflict(txmgrNs, txRec)
	if err != nil {
		return err
	}

	err = putLegacyTxStatus(txmgrNs, txRec.Hash, params.Status)
	if err != nil {
		return fmt.Errorf("put tx status: %w", err)
	}

	if len(params.Label) != 0 {
		err := s.txStore.PutTxLabel(
			txmgrNs, txRec.Hash, params.Label,
		)
		if err != nil {
			return fmt.Errorf("put transaction label: %w", err)
		}
	}

	return s.addCreateTxCredits(
		addrmgrNs, txmgrNs, txRec, params.Credits,
	)
}

// addCreateTxCredits records wallet-owned outputs for a legacy transaction.
func (s *Store) addCreateTxCredits(addrmgrNs,
	txmgrNs walletdb.ReadWriteBucket, txRec *wtxmgr.TxRecord,
	credits map[uint32]address.Address) error {

	if len(credits) == 0 {
		return nil
	}

	// CreateTx guarantees a non-nil addrStore whenever there are credits,
	// so it is safe to read chain params here.
	chainParams := s.addrStore.ChainParams()

	// Record each credit individually. The per-credit body lives in
	// addCreateTxCredit so this loop stays a thin driver and neither
	// function exceeds the cyclomatic-complexity budget.
	for index, addr := range credits {
		err := s.addCreateTxCredit(
			addrmgrNs, txmgrNs, txRec, index, addr, chainParams,
		)
		if err != nil {
			return err
		}
	}

	return nil
}

// addCreateTxCredit records a single wallet-owned output for a legacy
// transaction, resolving ownership either from the caller-supplied address or,
// when none is given, from the output's own script.
func (s *Store) addCreateTxCredit(addrmgrNs,
	txmgrNs walletdb.ReadWriteBucket, txRec *wtxmgr.TxRecord, index uint32,
	addr address.Address, chainParams *chaincfg.Params) error {

	// A nil credit address means the caller has no resolved owner for this
	// output, so the Store contract (CreateTxParams.Credits) keys ownership
	// on the output's own script. SQL implements this fallback, so kvdb
	// must match it rather than panic: record the credit straight from the
	// output index without an address-manager lookup or used-marking, and
	// skip membership validation, which has no caller address to check.
	// Reaching validateCreditAddr with a nil addr would otherwise panic on
	// addr.EncodeAddress().
	if addr == nil {
		if int(index) >= len(txRec.MsgTx.TxOut) {
			return fmt.Errorf("credit output %d: %w: index out of "+
				"range", index, db.ErrInvalidParam)
		}

		// change is false: with no resolved internal/external address
		// there is no derivation branch to consult, and the legacy
		// wtxmgr credit only needs the output index.
		err := s.txStore.AddCredit(txmgrNs, txRec, nil, index, false)
		if err != nil {
			return fmt.Errorf("add credit output %d: %w", index, err)
		}

		return nil
	}

	// Validate the caller-supplied credit against the actual output script
	// before trusting it. Otherwise a caller could credit output N with any
	// wallet address even when TxOut[N] pays elsewhere, corrupting UTXO
	// ownership.
	err := validateCreditAddr(txRec.MsgTx, index, addr, chainParams)
	if err != nil {
		return err
	}

	managedAddr, err := s.addrStore.Address(addrmgrNs, addr)
	if waddrmgr.IsError(err, waddrmgr.ErrAddressNotFound) {
		return fmt.Errorf("credit output %d: %w", index,
			db.ErrAddressNotFound)
	}

	if err != nil {
		return fmt.Errorf("lookup credit address %d: %w", index, err)
	}

	err = s.txStore.AddCredit(
		txmgrNs, txRec, nil, index, managedAddr.Internal(),
	)
	if err != nil {
		return fmt.Errorf("add credit output %d: %w", index, err)
	}

	err = s.addrStore.MarkUsed(addrmgrNs, addr)
	if err != nil {
		return fmt.Errorf("mark credit address used %d: %w", index, err)
	}

	return nil
}

// validateCreditAddr verifies that the caller-supplied credit address is one of
// the addresses encoded in the output script it claims to credit. Membership
// (not equality) is required so bare-multisig scripts, where the wallet owns
// one of several pubkeys, still validate.
func validateCreditAddr(msgTx wire.MsgTx, index uint32, addr address.Address,
	chainParams *chaincfg.Params) error {

	if int(index) >= len(msgTx.TxOut) {
		return fmt.Errorf("credit output %d: %w: index out of range",
			index, db.ErrInvalidParam)
	}

	_, addrs, _, err := txscript.ExtractPkScriptAddrs(
		msgTx.TxOut[index].PkScript, chainParams,
	)
	if err != nil {
		return fmt.Errorf("credit output %d: extract script addrs: %w",
			index, err)
	}

	want := addr.EncodeAddress()
	for _, scriptAddr := range addrs {
		if scriptAddr.EncodeAddress() == want {
			return nil
		}
	}

	return fmt.Errorf("credit output %d: %w: address %s not paid by "+
		"output script", index, db.ErrInvalidParam, want)
}

// UpdateTx re-implements the legacy kvdb label update path through the
// transitional Store interface.
//
// This preserves the existing kvdb behavior: only label-only updates are
// supported here, and label validation remains owned by wtxmgr.PutTxLabel.
//
// NOTE: The legacy kvdb backend only supports a single wallet instance, so the
// WalletID field is ignored.
func (s *Store) UpdateTx(_ context.Context, params db.UpdateTxParams) error {
	label, err := validateUpdateTxParams(params)
	if err != nil {
		return err
	}

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return fmt.Errorf(
				"wtxmgr namespace: %w", walletdb.ErrBucketNotFound,
			)
		}

		details, err := s.txStore.TxDetails(ns, &params.Txid)
		if err != nil {
			return fmt.Errorf("lookup transaction details: %w", err)
		}

		if details == nil {
			return db.ErrTxNotFound
		}

		// The empty label is how a caller removes one, and this store
		// records the absence of a label as a missing entry rather than
		// as a stored empty value, so clearing is a delete.
		if len(*label) == 0 {
			err = s.txStore.DeleteTxLabel(ns, params.Txid)
			if err != nil {
				return fmt.Errorf(
					"delete transaction label: %w", err,
				)
			}

			return nil
		}

		err = s.txStore.PutTxLabel(ns, params.Txid, *label)
		if err != nil {
			return fmt.Errorf("put transaction label: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("kvdb.Store.UpdateTx: %w", err)
	}

	return nil
}

// ApplyTxBatch atomically records transactions and an optional sync-tip update
// through the legacy walletdb managers.
func (s *Store) ApplyTxBatch(_ context.Context,
	params db.TxBatchParams) error {

	// A batch with no transactions and no sync-tip update has nothing to
	// persist. Return before the addrStore guard and walletdb.Update so an
	// empty batch neither requires an address manager nor opens a write
	// transaction.
	if len(params.Transactions) == 0 && params.SyncedTo == nil {
		return nil
	}

	err := db.ValidateBatchTransactionsWalletID(
		params.WalletID, params.Transactions,
	)
	if err != nil {
		return fmt.Errorf("validate batch wallet ids: %w", err)
	}

	// Reject a nil-Tx member before the parents-first sort below
	// dereferences each transaction; the per-tx NewCreateTxRequest check in
	// the apply loop runs only after the sort.
	err = db.ValidateBatchTransactionsTx(params.Transactions)
	if err != nil {
		return fmt.Errorf("validate batch transactions: %w", err)
	}

	// Record any in-batch parent before its children. The confirmed path
	// records a debit only against an already-inserted parent credit, so a
	// confirmed child applied before its in-batch parent would find no credit
	// to spend and silently leave the parent output unspent. Sorting parents
	// first makes the batch order-independent; an already parents-first or
	// dependency-free batch is returned unchanged.
	params.Transactions = db.SortTxBatchParentsFirst(params.Transactions)

	if batchNeedsAddrStore(params) && s.addrStore == nil {
		return fmt.Errorf("kvdb.Store.ApplyTxBatch: %w",
			errMissingAddrStore)
	}

	var syncTipRestore batchSyncTipRestore

	// Hold the Store write lock through the commit-failure restore below. This
	// keeps the cache restore ordered before a following Store write can commit
	// the same tip and create an ABA match.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		return s.applyLegacyBatchUpdate(tx, params, &syncTipRestore)
	})
	if err != nil {
		if syncTipRestore.snapshotTaken {
			s.addrStore.RestoreSyncedToIfCurrent(
				syncTipRestore.previous,
				syncTipRestore.attempted,
			)
		}

		return fmt.Errorf("kvdb.Store.ApplyTxBatch: %w", err)
	}

	return nil
}

// batchNeedsAddrStore reports whether a transaction batch needs the address
// manager namespace or live address store.
func batchNeedsAddrStore(params db.TxBatchParams) bool {
	if params.SyncedTo != nil {
		return true
	}

	for _, tx := range params.Transactions {
		if len(tx.Credits) > 0 || len(tx.CreditCandidates) > 0 {
			return true
		}
	}

	return false
}

// batchSyncTipRestore tracks the live sync tip to restore when a batch update
// fails after the address manager has changed its in-memory synced-to block.
type batchSyncTipRestore struct {
	previous  waddrmgr.BlockStamp
	attempted waddrmgr.BlockStamp

	snapshotTaken bool
}

// applyLegacyBatchUpdate performs the namespace lookups and write operations of
// a transaction batch within a legacy walletdb write transaction, recording any
// transactions and applying the optional sync-tip update.
func (s *Store) applyLegacyBatchUpdate(tx walletdb.ReadWriteTx,
	params db.TxBatchParams, syncTipRestore *batchSyncTipRestore) error {

	if params.SyncedTo != nil && s.txStore != nil {
		txmgrNs := tx.ReadBucket(wtxmgrNamespaceKey)
		if txmgrNs == nil {
			return errMissingTxmgrNamespace
		}

		err := s.checkSyncedBlockHistory(
			txmgrNs, []db.Block{*params.SyncedTo},
		)
		if err != nil {
			return err
		}
	}

	var addrmgrNs walletdb.ReadWriteBucket
	if batchNeedsAddrStore(params) {
		addrmgrNs = tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		if addrmgrNs == nil {
			return errMissingAddrmgrNamespace
		}
	}

	if len(params.Transactions) > 0 {
		txmgrNs := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if txmgrNs == nil {
			return errMissingTxmgrNamespace
		}

		err := s.applyLegacyTxBatch(
			addrmgrNs, txmgrNs, params.Transactions,
		)
		if err != nil {
			return err
		}
	}

	return s.applyLegacyBatchSyncTip(
		addrmgrNs, params, syncTipRestore,
	)
}

// applyLegacyBatchSyncTip applies the optional sync-tip update for a legacy
// transaction batch.
func (s *Store) applyLegacyBatchSyncTip(ns walletdb.ReadWriteBucket,
	params db.TxBatchParams, syncTipRestore *batchSyncTipRestore) error {

	if params.SyncedTo == nil {
		return nil
	}

	block, err := db.BlockStampFromBlock(params.SyncedTo)
	if err != nil {
		return err
	}

	syncTipRestore.previous = s.addrStore.SyncedTo()
	syncTipRestore.attempted = block
	syncTipRestore.snapshotTaken = true

	err = s.addrStore.SetSyncedTo(ns, &block)
	if err != nil {
		return fmt.Errorf("set synced tip: %w", err)
	}

	return nil
}

// applyLegacyTxBatch records one batch of relevant transaction notifications.
func (s *Store) applyLegacyTxBatch(addrmgrNs walletdb.ReadWriteBucket,
	txmgrNs walletdb.ReadWriteBucket, transactions []db.CreateTxParams) error {

	for i := range transactions {
		params, err := s.resolveLegacyCreditCandidates(
			addrmgrNs, transactions[i],
		)
		if err != nil {
			return fmt.Errorf("resolve credit candidates %d: %w", i, err)
		}

		req, err := db.NewCreateTxRequest(params)
		if err != nil {
			return fmt.Errorf("validate tx %d: %w", i, err)
		}

		err = s.applyLegacyTxNotification(addrmgrNs, txmgrNs, req)
		if err != nil {
			return fmt.Errorf("apply tx %d: %w", i, err)
		}
	}

	if len(transactions) == 0 {
		return nil
	}

	return s.removeUnanchoredForeignTxns(txmgrNs)
}

// resolveLegacyCreditCandidates promotes wallet-owned notification credit
// candidates into Credits while the surrounding walletdb write transaction is
// open.
func (s *Store) resolveLegacyCreditCandidates(
	addrmgrNs walletdb.ReadWriteBucket,
	params db.CreateTxParams) (db.CreateTxParams, error) {

	if len(params.CreditCandidates) == 0 {
		return params, nil
	}

	credits := make(
		map[uint32]address.Address,
		len(params.Credits)+len(params.CreditCandidates),
	)
	for index, addr := range params.Credits {
		credits[index] = addr
	}

	for index, candidates := range params.CreditCandidates {
		if _, ok := credits[index]; ok {
			continue
		}

		if uint64(index) >= uint64(len(params.Tx.TxOut)) {
			return params, fmt.Errorf("%w: credit candidate index %d: %w",
				db.ErrInvalidParam, index, db.ErrIndexOutOfRange)
		}

		ownedAddr, err := s.ownedLegacyCreditCandidate(
			addrmgrNs, params, index, candidates,
		)
		if err != nil {
			return params, fmt.Errorf("lookup candidate %d: %w", index, err)
		}

		if ownedAddr != nil {
			credits[index] = ownedAddr
			continue
		}

		owned, err := s.legacyCreditScriptOwned(
			addrmgrNs, params.Tx.TxOut[index].PkScript,
		)
		if err != nil {
			return params, fmt.Errorf("lookup output script %d: %w", index,
				err)
		}

		if owned {
			credits[index] = nil
		}
	}

	params.Credits = credits
	params.CreditCandidates = nil

	return params, nil
}

// ownedLegacyCreditCandidate returns the first candidate address owned by the
// legacy address manager.
func (s *Store) ownedLegacyCreditCandidate(
	addrmgrNs walletdb.ReadBucket, params db.CreateTxParams, index uint32,
	candidates []address.Address) (address.Address, error) {

	chainParams := s.addrStore.ChainParams()
	for _, candidate := range candidates {
		if candidate == nil {
			return nil, fmt.Errorf("%w: nil credit candidate",
				db.ErrInvalidParam)
		}

		err := validateCreditAddr(
			*params.Tx, index, candidate, chainParams,
		)
		if err != nil {
			return nil, err
		}

		_, err = s.addrStore.Address(addrmgrNs, candidate)
		if waddrmgr.IsError(err, waddrmgr.ErrAddressNotFound) {
			continue
		}

		if err != nil {
			return nil, fmt.Errorf("lookup candidate address: %w", err)
		}

		return candidate, nil
	}

	return nil, nil //nolint:nilnil // A nil address means no candidate matched.
}

// legacyCreditScriptOwned reports whether script resolves to a wallet address.
func (s *Store) legacyCreditScriptOwned(addrmgrNs walletdb.ReadBucket,
	script []byte) (bool, error) {

	addr := addressFromScript(script, s.addrStore.ChainParams())
	if addr == nil {
		return false, nil
	}

	_, err := s.addrStore.Address(addrmgrNs, addr)
	if waddrmgr.IsError(err, waddrmgr.ErrAddressNotFound) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("lookup script address: %w", err)
	}

	return true, nil
}

// applyLegacyTxNotification records one relevant transaction notification using
// legacy wtxmgr semantics.
func (s *Store) applyLegacyTxNotification(addrmgrNs walletdb.ReadWriteBucket,
	txmgrNs walletdb.ReadWriteBucket, req db.CreateTxRequest) error {

	txRec, err := wtxmgr.NewTxRecordFromMsgTx(
		req.Params.Tx, req.Received,
	)
	if err != nil {
		return fmt.Errorf("build tx record: %w", err)
	}

	if req.Params.Block == nil {
		return s.applyUnconfirmedLegacyTx(addrmgrNs, txmgrNs, txRec, req)
	}

	block, err := kvdbTxBlockMeta(req.Params.Block)
	if err != nil {
		return err
	}

	err = s.applyConfirmedDuplicate(
		addrmgrNs, txmgrNs, txRec.Hash, block, req,
	)
	if err != nil {
		return err
	}

	label, err := s.confirmedBatchLabel(txmgrNs, txRec.Hash, req)
	if err != nil {
		return err
	}

	credits, err := s.legacyCreditEntries(addrmgrNs, req)
	if err != nil {
		return err
	}

	err = s.txStore.InsertConfirmedTx(txmgrNs, txRec, block, credits)
	if err != nil {
		return fmt.Errorf("insert confirmed tx: %w", err)
	}

	err = putLegacyTxStatus(txmgrNs, txRec.Hash, req.Params.Status)
	if err != nil {
		return fmt.Errorf("put tx status: %w", err)
	}

	return s.putLegacyTxLabel(txmgrNs, txRec, label)
}

// confirmedBatchLabel returns the label to keep after storing a confirmed batch
// notification.
func (s *Store) confirmedBatchLabel(txmgrNs walletdb.ReadBucket,
	txHash chainhash.Hash, req db.CreateTxRequest) (string, error) {

	existing, err := s.txStore.TxDetails(txmgrNs, &txHash)
	if err != nil {
		return "", fmt.Errorf("lookup existing tx label: %w", err)
	}

	if existing == nil || existing.Block.Height >= 0 {
		return req.Params.Label, nil
	}

	return existing.Label, nil
}

// applyConfirmedDuplicate validates existing confirmed history before native
// insertion replays its credits. Absent and unconfirmed rows also proceed.
func (s *Store) applyConfirmedDuplicate(
	addrmgrNs walletdb.ReadBucket, txmgrNs walletdb.ReadBucket,
	txHash chainhash.Hash, block *wtxmgr.BlockMeta,
	req db.CreateTxRequest) error {

	existing, err := s.txStore.TxDetails(txmgrNs, &txHash)
	if err != nil {
		return fmt.Errorf("lookup existing tx: %w", err)
	}

	if existing == nil || existing.Block.Height < 0 {
		return nil
	}

	matches, err := s.legacyConfirmedDuplicateMatches(
		addrmgrNs, txmgrNs, existing, txHash, block, req,
	)
	if err != nil {
		return err
	}

	if matches {
		// Recovery can discover more credits for the same mined record.
		// Let InsertConfirmedTx preserve old credits and add the new ones.
		return nil
	}

	return fmt.Errorf("tx %s: %w", txHash, db.ErrTxAlreadyExists)
}

// legacyConfirmedDuplicateMatches validates a confirmed replay's block and
// known metadata before native insertion adds any newly discovered credits.
func (s *Store) legacyConfirmedDuplicateMatches(
	addrmgrNs walletdb.ReadBucket, txmgrNs walletdb.ReadBucket,
	existing *wtxmgr.TxDetails, txHash chainhash.Hash,
	block *wtxmgr.BlockMeta, req db.CreateTxRequest) (bool, error) {

	if existing.Block.Height != block.Height ||
		existing.Block.Hash != block.Hash ||
		!existing.Block.Time.Equal(block.Time) {

		return false, nil
	}

	status, err := readLegacyTxStatus(txmgrNs, txHash)
	if err != nil {
		return false, fmt.Errorf("read duplicate tx status: %w", err)
	}

	return s.legacyDuplicateMatches(addrmgrNs, existing, status, req)
}

// applyUnconfirmedLegacyTx records an unmined transaction through the legacy
// wtxmgr path. A duplicate unmined notification for a transaction the store
// already has confirmed is a no-op: InsertUnconfirmedTx no-ops the record write
// for an existing transaction, but the status write would otherwise mark the
// confirmed transaction pending.
func (s *Store) applyUnconfirmedLegacyTx(
	addrmgrNs walletdb.ReadWriteBucket, txmgrNs walletdb.ReadWriteBucket,
	txRec *wtxmgr.TxRecord, req db.CreateTxRequest) error {

	existing, err := s.txStore.TxDetails(txmgrNs, &txRec.Hash)
	if err != nil {
		return fmt.Errorf("lookup existing tx: %w", err)
	}

	if existing != nil {
		return s.applyUnconfirmedDuplicate(
			addrmgrNs, txmgrNs, existing, txRec.Hash, req,
		)
	}

	err = s.checkConfirmedSpendConflict(txmgrNs, txRec)
	if err != nil {
		return err
	}

	credits, err := s.legacyCreditEntries(addrmgrNs, req)
	if err != nil {
		return err
	}

	err = s.txStore.InsertUnconfirmedTx(txmgrNs, txRec, credits)
	if err != nil {
		return fmt.Errorf("insert unconfirmed tx: %w", err)
	}

	err = putLegacyTxStatus(txmgrNs, txRec.Hash, req.Params.Status)
	if err != nil {
		return fmt.Errorf("put tx status: %w", err)
	}

	return s.putLegacyTxLabel(txmgrNs, txRec, req.Params.Label)
}

// checkConfirmedSpendConflict returns db.ErrTxInputConflict when txRec spends
// a wallet output that a confirmed transaction has already spent, matching the
// SQL stores' CreateTx contract.
//
// Block events and mempool transactions reach the syncer on separate channels,
// so a mempool notification for the losing side of a double spend can arrive
// after the block that confirmed the winner. wtxmgr removes the loser as a
// double spend when the winner confirms, and its unmined insert only rejects
// a known hash, so without this check the late notification would record the
// loser again and its wallet outputs would look spendable even though they can
// never confirm.
//
// wtxmgr only tracks spends of wallet-owned outputs, so an input that spends
// an external outpoint cannot be checked here. That leaves two late
// notifications this check cannot catch: the loser of a fee-bumped incoming
// payment, whose contested inputs belong to the sender, and a child of a
// loser that the confirming block already removed, whose parent is no longer
// known. Both need the notifications delivered in chain order. A confirmed
// wallet credit that is missing from the unspent bucket has been spent by a
// confirmed transaction; an unmined spender leaves it in place.
func (s *Store) checkConfirmedSpendConflict(txmgrNs walletdb.ReadBucket,
	txRec *wtxmgr.TxRecord) error {

	for _, txIn := range txRec.MsgTx.TxIn {
		prevOut := txIn.PreviousOutPoint

		parent, err := s.txStore.TxDetails(txmgrNs, &prevOut.Hash)
		if err != nil {
			return fmt.Errorf("lookup parent tx %v: %w", prevOut.Hash,
				err)
		}

		if parent == nil || parent.Block.Height < 0 ||
			!hasCreditAtIndex(parent.Credits, prevOut.Index) {

			continue
		}

		_, err = s.txStore.GetUtxo(txmgrNs, prevOut)
		switch {
		case errors.Is(err, wtxmgr.ErrUtxoNotFound):
			return fmt.Errorf("tx %v input %v: %w", txRec.Hash,
				prevOut, db.ErrTxInputConflict)

		case err != nil:
			return fmt.Errorf("lookup utxo %v: %w", prevOut, err)
		}
	}

	return nil
}

// hasCreditAtIndex reports whether credits contains the output at index.
func hasCreditAtIndex(credits []wtxmgr.CreditRecord, index uint32) bool {
	return slices.ContainsFunc(credits, func(c wtxmgr.CreditRecord) bool {
		return c.Index == index
	})
}

// applyUnconfirmedDuplicate handles an unmined batch notification for a
// transaction hash already present in the legacy store.
func (s *Store) applyUnconfirmedDuplicate(
	addrmgrNs walletdb.ReadBucket, txmgrNs walletdb.ReadWriteBucket,
	existing *wtxmgr.TxDetails, txHash chainhash.Hash,
	req db.CreateTxRequest) error {

	if existing.Block.Height >= 0 {
		return nil
	}

	// Both promotion and repeated unconfirmed observations must preserve
	// ownership. Check it once before selecting either replay path.
	if len(existing.Credits) != len(req.Params.Credits) {
		return fmt.Errorf("tx %s: %w", txHash, db.ErrTxAlreadyExists)
	}

	status, err := readLegacyTxStatus(txmgrNs, txHash)
	if err != nil {
		return fmt.Errorf("read duplicate tx status: %w", err)
	}

	promoted, err := s.promoteUnconfirmedDuplicate(
		addrmgrNs, txmgrNs, existing, txHash, status, req,
	)
	if err != nil {
		return err
	}

	if promoted {
		return nil
	}

	matches, err := s.legacyDuplicateMatches(
		addrmgrNs, existing, status, req,
	)
	if err != nil {
		return err
	}

	if matches {
		return nil
	}

	return fmt.Errorf("tx %s: %w", txHash, db.ErrTxAlreadyExists)
}

// promoteUnconfirmedDuplicate marks a matching pending duplicate as published
// while preserving its existing label.
func (s *Store) promoteUnconfirmedDuplicate(
	addrmgrNs walletdb.ReadBucket, txmgrNs walletdb.ReadWriteBucket,
	existing *wtxmgr.TxDetails, txHash chainhash.Hash, status db.TxStatus,
	req db.CreateTxRequest) (bool, error) {

	if req.Params.Status != db.TxStatusPublished ||
		status != db.TxStatusPending {

		return false, nil
	}

	creditsMatch, err := s.legacyCreditsMatch(
		addrmgrNs, existing.Credits, req,
	)
	if err != nil {
		return false, err
	}

	if !creditsMatch {
		return false, nil
	}

	err = putLegacyTxStatus(txmgrNs, txHash, db.TxStatusPublished)
	if err != nil {
		return false, fmt.Errorf("promote duplicate tx status: %w", err)
	}

	return true, nil
}

// legacyDuplicateMatches validates status, label and known-credit metadata.
// Unconfirmed admission requires an exact set, while confirmed replay may add
// or omit credits before native insertion.
func (s *Store) legacyDuplicateMatches(
	addrmgrNs walletdb.ReadBucket, existing *wtxmgr.TxDetails,
	status db.TxStatus, req db.CreateTxRequest) (bool, error) {

	if status != req.Params.Status {
		return false, nil
	}

	// Chain observations omit user labels. Only an explicit contradictory
	// label changes metadata; an omitted label retains the stored value.
	if req.Params.Label != "" && existing.Label != req.Params.Label {
		return false, nil
	}

	return s.legacyCreditsMatch(addrmgrNs, existing.Credits, req)
}

// legacyCreditsMatch validates supplied metadata for previously known credits.
// Confirmed observations may omit known credits or discover additional ones;
// unconfirmed admission already requires an exact credit count.
func (s *Store) legacyCreditsMatch(addrmgrNs walletdb.ReadBucket,
	existing []wtxmgr.CreditRecord, req db.CreateTxRequest) (bool, error) {

	for _, credit := range existing {
		addr, ok := req.Params.Credits[credit.Index]
		if !ok {
			// A confirmed observation need not repeat all prior credits.
			// Native insertion retains them while validating new entries.
			if req.Params.Block != nil {
				continue
			}

			return false, nil
		}

		expectedChange := false
		if addr != nil {
			chainParams := s.addrStore.ChainParams()

			err := validateCreditAddr(
				*req.Params.Tx, credit.Index, addr, chainParams,
			)
			if err != nil {
				return false, err
			}

			managedAddr, err := s.addrStore.Address(addrmgrNs, addr)
			if waddrmgr.IsError(err, waddrmgr.ErrAddressNotFound) {
				return false, nil
			}

			if err != nil {
				return false, fmt.Errorf("lookup credit address %d: %w",
					credit.Index, err)
			}

			expectedChange = managedAddr.Internal()
		}

		if credit.Change != expectedChange {
			return false, nil
		}
	}

	return true, nil
}

// putLegacyTxStatus writes or clears the kvdb status side-bucket entry for one
// legacy transaction.
func putLegacyTxStatus(txmgrNs walletdb.ReadWriteBucket,
	txid chainhash.Hash, status db.TxStatus) error {

	if status == db.TxStatusPublished {
		return deleteLegacyTxStatus(txmgrNs, txid)
	}

	if status != db.TxStatusPending {
		return fmt.Errorf("legacy tx status %s: %w", status,
			db.ErrInvalidStatus)
	}

	statusBucket, err := txmgrNs.CreateBucketIfNotExists(
		kvdbTxStatusBucketKey,
	)
	if err != nil {
		return fmt.Errorf("create tx status bucket: %w", err)
	}

	return statusBucket.Put(txid[:], []byte{byte(status)})
}

// deleteLegacyTxStatus clears the kvdb status side-bucket entry for one legacy
// transaction.
func deleteLegacyTxStatus(txmgrNs walletdb.ReadWriteBucket,
	txid chainhash.Hash) error {

	statusBucket := txmgrNs.NestedReadWriteBucket(kvdbTxStatusBucketKey)
	if statusBucket == nil {
		return nil
	}

	return statusBucket.Delete(txid[:])
}

// readLegacyTxStatus reads the kvdb status side-bucket entry for one legacy
// transaction. Missing entries mean wtxmgr's native published status.
func readLegacyTxStatus(txmgrNs walletdb.ReadBucket,
	txid chainhash.Hash) (db.TxStatus, error) {

	statusBucket := txmgrNs.NestedReadBucket(kvdbTxStatusBucketKey)
	if statusBucket == nil {
		return db.TxStatusPublished, nil
	}

	raw := statusBucket.Get(txid[:])
	if raw == nil {
		return db.TxStatusPublished, nil
	}

	if len(raw) != legacyTxStatusValueLen {
		return db.TxStatus(0), fmt.Errorf(
			"%w: txid=%s: expected %d bytes, got %d",
			errLegacyTxStatusUnexpectedSize, txid,
			legacyTxStatusValueLen, len(raw),
		)
	}

	status, err := db.ParseTxStatus(int64(raw[0]))
	if err != nil {
		return db.TxStatus(0), err
	}

	return status, nil
}

// putLegacyTxLabel records one non-empty transaction label through wtxmgr.
func (s *Store) putLegacyTxLabel(txmgrNs walletdb.ReadWriteBucket,
	txRec *wtxmgr.TxRecord, label string) error {

	if len(label) == 0 {
		return nil
	}

	err := s.txStore.PutTxLabel(txmgrNs, txRec.Hash, label)
	if err != nil {
		return fmt.Errorf("put transaction label: %w", err)
	}

	return nil
}

// legacyCreditEntries converts db-native credit addresses into legacy credit
// entries and marks resolved addresses as used.
//
// Each non-nil credit is validated against the output script it claims to
// credit using the same membership check the CreateTx path applies in
// addCreateTxCredit, so the batch path cannot record a UTXO owned by an
// address the output does not pay. A nil credit means the caller has no
// resolved owner, so ownership is keyed on the output's own script: the entry
// is recorded from the output index alone, with no address-manager lookup or
// used-marking, matching CreateTx and the SQL backends.
func (s *Store) legacyCreditEntries(addrmgrNs walletdb.ReadWriteBucket,
	req db.CreateTxRequest) ([]wtxmgr.CreditEntry, error) {

	if len(req.Params.Credits) == 0 {
		return nil, nil
	}

	chainParams := s.addrStore.ChainParams()

	credits := make([]wtxmgr.CreditEntry, 0, len(req.Params.Credits))
	for index, addr := range req.Params.Credits {
		// A nil credit address has no owner to resolve, so key the
		// credit on the output's own script: record it from the index
		// with change cleared, skipping the address-manager lookup and
		// the membership check that has no caller address to validate.
		if addr == nil {
			if int(index) >= len(req.Params.Tx.TxOut) {
				return nil, fmt.Errorf("credit output %d: %w: "+
					"index out of range", index,
					db.ErrInvalidParam)
			}

			credits = append(credits, wtxmgr.CreditEntry{
				Index:  index,
				Change: false,
			})

			continue
		}

		// Validate the caller-supplied credit against the actual output
		// script before trusting it, rejecting a mismatch with the same
		// error CreateTx uses.
		err := validateCreditAddr(
			*req.Params.Tx, index, addr, chainParams,
		)
		if err != nil {
			return nil, err
		}

		managedAddr, err := s.addrStore.Address(addrmgrNs, addr)
		if waddrmgr.IsError(err, waddrmgr.ErrAddressNotFound) {
			return nil, fmt.Errorf("credit output %d: %w", index,
				db.ErrAddressNotFound)
		}

		if err != nil {
			return nil, fmt.Errorf("lookup credit address %d: %w",
				index, err)
		}

		credits = append(credits, wtxmgr.CreditEntry{
			Index:  index,
			Change: managedAddr.Internal(),
		})

		err = s.addrStore.MarkUsed(addrmgrNs, addr)
		if err != nil {
			return nil, fmt.Errorf("mark credit address used %d: %w",
				index, err)
		}
	}

	return credits, nil
}

// kvdbTxBlockMeta converts store block metadata into legacy transaction block
// metadata.
func kvdbTxBlockMeta(block *db.Block) (*wtxmgr.BlockMeta, error) {
	height, err := db.Uint32ToInt32(block.Height)
	if err != nil {
		return nil, fmt.Errorf("convert block height: %w", err)
	}

	return &wtxmgr.BlockMeta{
		Block: wtxmgr.Block{
			Hash:   block.Hash,
			Height: height,
		},
		Time: block.Timestamp,
	}, nil
}

// fetchTxDetailsWithStatus loads the wtxmgr details and legacy status for a
// transaction within a single read transaction.
func (s *Store) fetchTxDetailsWithStatus(txid *chainhash.Hash) (
	*wtxmgr.TxDetails, db.TxStatus, error) {

	var (
		details *wtxmgr.TxDetails
		status  db.TxStatus
	)

	err := walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return fmt.Errorf(
				"wtxmgr namespace: %w", walletdb.ErrBucketNotFound,
			)
		}

		txDetails, err := s.txStore.TxDetails(ns, txid)
		if err != nil {
			return fmt.Errorf("lookup transaction details: %w", err)
		}

		if txDetails == nil {
			return db.ErrTxNotFound
		}

		txStatus, err := readLegacyTxStatus(ns, txDetails.Hash)
		if err != nil {
			return fmt.Errorf("read tx status: %w", err)
		}

		details = txDetails
		status = txStatus

		return nil
	})

	return details, status, err
}

// GetTx retrieves one wallet-scoped transaction snapshot through the legacy
// wtxmgr query path.
func (s *Store) GetTx(_ context.Context, query db.GetTxQuery) (
	*db.TxInfo, error) {

	details, status, err := s.fetchTxDetailsWithStatus(&query.Txid)
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.GetTx: %w", err)
	}

	return kvdbTxInfo(details, status), nil
}

// ListTxns lists wallet-scoped transaction summaries through the legacy wtxmgr
// range query path.
func (s *Store) ListTxns(_ context.Context, query db.ListTxnsQuery) (
	[]db.TxInfo, error) {

	var infos []db.TxInfo

	err := walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return fmt.Errorf(
				"wtxmgr namespace: %w", walletdb.ErrBucketNotFound,
			)
		}

		if query.UnminedOnly {
			var err error

			infos, err = s.listTxnsRange(ns, -1, -1, nil)

			return err
		}

		begin, end, err := kvdbConfirmedTxnsRange(query)
		if err != nil {
			return err
		}

		infos, err = s.listTxnsRange(ns, begin, end, nil)

		return err
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.ListTxns: %w", err)
	}

	if len(infos) == 0 {
		return []db.TxInfo{}, nil
	}

	return infos, nil
}

// listTxnsRange appends one legacy wtxmgr range scan to the result set.
func (s *Store) listTxnsRange(ns walletdb.ReadBucket, begin, end int32,
	infos []db.TxInfo) ([]db.TxInfo, error) {

	err := s.txStore.RangeTransactions(
		ns, begin, end,
		func(txDetails []wtxmgr.TxDetails) (bool, error) {
			for i := range txDetails {
				status, err := readLegacyTxStatus(
					ns, txDetails[i].Hash,
				)
				if err != nil {
					return false, fmt.Errorf("read tx status: %w", err)
				}

				infos = append(
					infos, *kvdbTxInfo(&txDetails[i], status),
				)
			}

			return false, nil
		},
	)
	if err != nil {
		return nil, fmt.Errorf("range txns %d to %d: %w", begin, end, err)
	}

	return infos, nil
}

// GetTxDetail retrieves one detailed wallet-scoped transaction view through the
// legacy wtxmgr query path.
func (s *Store) GetTxDetail(_ context.Context, query db.GetTxDetailQuery) (
	*db.TxDetailInfo, error) {

	details, status, err := s.fetchTxDetailsWithStatus(&query.Txid)
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.GetTxDetail: %w", err)
	}

	return kvdbTxDetailInfo(details, status), nil
}

// ListTxDetails lists detailed wallet-scoped transaction views through the
// legacy wtxmgr range path. wtxmgr still decodes every record in the range, so
// a label filter only saves the status read and owner resolution of the rows
// it drops.
func (s *Store) ListTxDetails(_ context.Context, query db.ListTxDetailsQuery) (
	[]db.TxDetailInfo, error) {

	var (
		details []db.TxDetailInfo

		// outputAccounts maps each owned output listed so far to its
		// account name, so a later input spending it skips the parent
		// read and the owner lookup.
		outputAccounts = make(map[wire.OutPoint]string)
	)

	err := s.db.View(func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return fmt.Errorf(
				"wtxmgr namespace: %w", walletdb.ErrBucketNotFound,
			)
		}

		// Resolve owning accounts only when addrStore is configured so
		// tx-store-only unit fixtures stay usable without waddrmgr.
		var addrmgrNs walletdb.ReadBucket
		if s.addrStore != nil {
			ns := tx.ReadBucket(waddrmgr.NamespaceKey)
			if ns == nil {
				return errMissingAddrmgrNamespace
			}

			// Every edge's owner lookup reopens the same scope and
			// index buckets, so open each of them once per view.
			addrmgrNs = newMemoReadBucket(ns)
		}

		return s.txStore.RangeTransactions(
			ns, query.StartHeight, query.EndHeight,
			func(txDetails []wtxmgr.TxDetails) (bool, error) {
				for i := range txDetails {
					// Skip label mismatches before the status
					// read and owner lookups they would cost.
					if !labelMatches(txDetails[i].Label, query.Label) {
						continue
					}

					status, err := readLegacyTxStatus(
						ns, txDetails[i].Hash,
					)
					if err != nil {
						return false, fmt.Errorf(
							"read tx status: %w", err,
						)
					}

					detail := kvdbTxDetailInfo(&txDetails[i], status)

					err = s.populateEdgeAccounts(
						ns, addrmgrNs, &txDetails[i], detail,
						outputAccounts,
					)
					if err != nil {
						return false, err
					}

					details = append(details, *detail)
				}

				return false, nil
			},
		)
	}, func() {
		// A retried range starts again at its first transaction, with
		// no remembered output accounts.
		details = details[:0]

		clear(outputAccounts)
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.ListTxDetails: %w", err)
	}

	if len(details) == 0 {
		return []db.TxDetailInfo{}, nil
	}

	return details, nil
}

// labelMatches reports whether a transaction label passes the ListTxDetails
// label filter want. An empty want matches every label.
func labelMatches(label, want string) bool {
	return want == "" || label == want
}

// memoReadBucket wraps a read-only walletdb bucket and opens each nested
// bucket at most once. Owner resolution through the address manager opens the
// scope root, the scope bucket and its address index again for every address
// and every scope, and each open is a B+tree seek. Within one read transaction
// those buckets do not change, so a listing that resolves many addresses wraps
// the address manager namespace in this type for the length of its view. It
// must not outlive that view, and it is not safe for concurrent use.
type memoReadBucket struct {
	walletdb.ReadBucket

	// nested maps a nested bucket key to its memoized bucket, or to nil
	// when the bucket does not exist.
	nested map[string]walletdb.ReadBucket
}

// newMemoReadBucket wraps bucket so its nested buckets are opened once.
func newMemoReadBucket(bucket walletdb.ReadBucket) *memoReadBucket {
	return &memoReadBucket{
		ReadBucket: bucket,
		nested:     make(map[string]walletdb.ReadBucket),
	}
}

// NestedReadBucket returns the nested bucket for key, opening and wrapping it
// on first use. A missing bucket is remembered and returned as a nil
// interface, as the wrapped bucket would return it.
func (b *memoReadBucket) NestedReadBucket(key []byte) walletdb.ReadBucket {
	nested, ok := b.nested[string(key)]
	if ok {
		return nested
	}

	if inner := b.ReadBucket.NestedReadBucket(key); inner != nil {
		nested = newMemoReadBucket(inner)
	}

	b.nested[string(key)] = nested

	return nested
}

// populateEdgeAccounts populates AccountName on owned outputs and spent inputs
// of a listed KVDB tx detail when addrmgrNs is present. outputAccounts holds
// the account names of the owned outputs listed earlier in the same read view:
// this call adds its own outputs, and an input that spends one of them reuses
// its name instead of reading the parent tx and resolving its script again.
func (s *Store) populateEdgeAccounts(txmgrNs, addrmgrNs walletdb.ReadBucket,
	raw *wtxmgr.TxDetails, detail *db.TxDetailInfo,
	outputAccounts map[wire.OutPoint]string) error {

	if addrmgrNs == nil {
		return nil
	}

	// Credits store only output indexes, so resolve each owned output's
	// owning account from the transaction's indexed PkScript in this view.
	for i, out := range detail.OwnedOutputs {
		name, err := s.resolveScriptAccount(
			addrmgrNs, raw.MsgTx.TxOut[out.Index].PkScript,
		)
		if err != nil {
			return err
		}

		detail.OwnedOutputs[i].AccountName = name

		op := wire.OutPoint{Hash: raw.Hash, Index: out.Index}
		outputAccounts[op] = name
	}

	// Debits carry only outpoints, so read each parent tx inside this same
	// read view to inherit the owning account from the spent output script.
	for i, in := range detail.OwnedInputs {
		prevOut := raw.MsgTx.TxIn[in.Index].PreviousOutPoint

		// The parent output's script resolves to the same account in
		// this view, so a parent listed earlier needs no second lookup.
		name, ok := outputAccounts[prevOut]
		if ok {
			detail.OwnedInputs[i].AccountName = name

			continue
		}

		prev, err := s.txStore.TxDetails(txmgrNs, &prevOut.Hash)
		if err != nil {
			return err
		}

		// Skip missing parents or out-of-range indexes rather than
		// failing the listing; AccountName stays empty for that edge.
		if prev == nil || int(prevOut.Index) >= len(prev.MsgTx.TxOut) {
			continue
		}

		name, err = s.resolveScriptAccount(
			addrmgrNs, prev.MsgTx.TxOut[prevOut.Index].PkScript,
		)
		if err != nil {
			return err
		}

		detail.OwnedInputs[i].AccountName = name
	}

	return nil
}

// resolveScriptAccount maps a scriptPubKey to its owning KVDB account name,
// sharing resolveAccountForScript with UTXO enrichment and returning "" when
// unowned.
func (s *Store) resolveScriptAccount(addrmgrNs walletdb.ReadBucket,
	pkScript []byte) (string, error) {

	owner, err := s.resolveAccountForScript(
		addrmgrNs, pkScript, s.addrStore.ChainParams(),
	)
	if errors.Is(err, errUnownedScript) {
		return "", nil
	}

	if err != nil {
		return "", err
	}

	return owner.acctStore.AccountName(addrmgrNs, owner.acctNum)
}

// DeleteTx is not yet implemented for kvdb.
func (s *Store) DeleteTx(ctx context.Context, _ db.DeleteTxParams) error {
	return notImplemented(ctx, "DeleteTx")
}

// InvalidateUnminedTx invalidates an unmined tx through the legacy wtxmgr path.
func (s *Store) InvalidateUnminedTx(_ context.Context,
	params db.InvalidateUnminedTxParams) error {

	err := s.removeUnminedTxBranch(params.Txid, db.ErrInvalidateTx)
	if err != nil {
		return fmt.Errorf("kvdb.Store.InvalidateUnminedTx: %w", err)
	}

	return nil
}

// DeleteUnminedTx removes an unmined tx branch through the legacy wtxmgr path.
func (s *Store) DeleteUnminedTx(_ context.Context,
	params db.DeleteUnminedTxParams) error {

	err := s.removeUnminedTxBranch(params.Txid, db.ErrDeleteRequiresUnmined)
	if err != nil {
		return fmt.Errorf("kvdb.Store.DeleteUnminedTx: %w", err)
	}

	return nil
}

// removeUnminedTxBranch removes one unmined tx and every tx depending on it.
// The legacy store keeps no invalid history, so invalidation and deletion
// differ only in the sentinel a rejected caller sees.
func (s *Store) removeUnminedTxBranch(txid chainhash.Hash,
	rejected error) error {

	return walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return errMissingTxmgrNamespace
		}

		details, err := s.txStore.TxDetails(ns, &txid)
		if err != nil {
			return fmt.Errorf("lookup transaction details: %w", err)
		}

		if details == nil {
			return db.ErrTxNotFound
		}

		if details.Block.Height >= 0 {
			return fmt.Errorf("tx %s is confirmed: %w", txid, rejected)
		}

		err = s.txStore.RemoveUnminedTx(ns, &details.TxRecord)
		if err != nil {
			return err
		}

		err = deleteLegacyTxStatus(ns, txid)
		if err != nil {
			return err
		}

		return s.removeUnanchoredForeignTxns(ns)
	})
}

// RewindWallet atomically rewinds the single kvdb wallet to the requested
// manual-rescan sync tip and detaches its confirmed transactions above it,
// like the SQL backends: ordinary transactions become unmined, while coinbases
// stay confirmed in their original blocks and their spends stay recorded.
func (s *Store) RewindWallet(_ context.Context,
	params db.RewindWalletParams) error {

	block, err := db.BlockStampFromBlock(&params.Block)
	if err != nil {
		return fmt.Errorf("kvdb.Store.RewindWallet: block: %w", err)
	}

	rollbackHeight, err := db.Int64ToInt32(int64(params.Block.Height) + 1)
	if err != nil {
		return fmt.Errorf("kvdb.Store.RewindWallet: rollback height: %w",
			err)
	}

	var preRewindTip waddrmgr.BlockStamp

	// Hold the Store write lock through the commit-failure restore below. This
	// keeps the cache restore ordered before a following Store write can commit
	// the same tip and create an ABA match.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		addrmgrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		if addrmgrNs == nil {
			return errMissingAddrmgrNamespace
		}

		txmgrNs := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if txmgrNs == nil {
			return errMissingTxmgrNamespace
		}

		preRewindTip = s.addrStore.SyncedTo()

		// Reject a rewind target that replaces a block the tx store
		// still records. The rescan starts above the target and would
		// never meet that stale block, so its history would stay
		// confirmed.
		err := s.checkSyncedBlockHistory(
			txmgrNs, []db.Block{params.Block},
		)
		if err != nil {
			return err
		}

		err = s.rewindSyncedTo(tx, addrmgrNs, &block, rollbackHeight)
		if err != nil {
			return err
		}

		return s.detachRewoundTxns(txmgrNs, rollbackHeight)
	})
	if err != nil {
		s.addrStore.RestoreSyncedToIfCurrent(preRewindTip, block)

		return fmt.Errorf("kvdb.Store.RewindWallet: %w", err)
	}

	return nil
}

// rewindSyncedTo moves the synced tip back to block inside a manual rewind,
// keeping the birthday block and its verified state as they were.
func (s *Store) rewindSyncedTo(tx walletdb.ReadWriteTx,
	addrmgrNs walletdb.ReadWriteBucket, block *waddrmgr.BlockStamp,
	rollbackHeight int32) error {

	// Birthday checkpoints can have no stored predecessor. Reuse the
	// sparse rollback snapshot and clear the marker only within this
	// update, restoring its original block and verified state below.
	target := &rollbackTarget{}

	err := s.computeRollbackBirthdayBlockTarget(
		addrmgrNs, rollbackHeight, target,
	)
	if err != nil {
		return err
	}

	err = s.deleteRollbackBirthdayBlock(tx, target)
	if err != nil {
		return err
	}

	err = s.addrStore.SetSyncedTo(addrmgrNs, block)
	if err != nil {
		return fmt.Errorf("set synced to: %w", err)
	}

	return s.restoreCurrentBirthdayBlock(tx, target)
}

// detachRewoundTxns moves the confirmed transactions at and above height to
// the unmined set, keeping coinbases confirmed. A manual rewind disconnects no
// block, so it replays history like a disconnect whose blocks all stay
// canonical except for their ordinary transactions: the legacy rollback
// detaches those, and the replay restores the coinbases and their spends.
func (s *Store) detachRewoundTxns(ns walletdb.ReadWriteBucket,
	height int32) error {

	var coinbases, detached []wtxmgr.TxDetails

	err := s.txStore.RangeTransactions(
		ns, height, math.MaxInt32,
		func(details []wtxmgr.TxDetails) (bool, error) {
			// RangeTransactions reuses its slice, so copy each entry.
			for _, detail := range details {
				if blockchain.IsCoinBaseTx(&detail.MsgTx) {
					coinbases = append(coinbases, detail)
				} else {
					detached = append(detached, detail)
				}
			}

			return false, nil
		},
	)
	if err != nil {
		return fmt.Errorf("list rewound txns: %w", err)
	}

	if len(detached) == 0 {
		return nil
	}

	// The rollback removes every block from the first detached one up, so
	// each record there must be replayed as kept or detached; coinbases
	// below it are untouched and need no replay. Unlike
	// PartitionBlockHistory, this splits a block: its coinbase is kept and
	// its other transactions are detached.
	start := detached[0].Block.Height
	kept := slices.DeleteFunc(coinbases, func(detail wtxmgr.TxDetails) bool {
		return detail.Block.Height < start
	})

	// Modern notifications come from committed batches, so the returned
	// spentness snapshots are not needed.
	_, err = s.txStore.RollbackBlockHistory(ns, kept, detached)
	if err != nil {
		return fmt.Errorf("detach rewound txns: %w", err)
	}

	return s.removeUnanchoredForeignTxns(ns)
}

// rollbackTarget is the effective tx and sync-state target for one rollback
// request.
type rollbackTarget struct {
	// rewindSyncTip reports whether the wallet sync tip should be rewound.
	rewindSyncTip bool

	// currentTip is the live sync tip before the rewind starts.
	currentTip waddrmgr.BlockStamp

	// rewoundTip is the live sync tip after a successful SetSyncedTo inside the
	// walletdb update.
	rewoundTip waddrmgr.BlockStamp

	// currentBirthdayBlock is the birthday block before the rewind starts.
	currentBirthdayBlock waddrmgr.BlockStamp

	// currentBirthdayBlockVerified is the prior birthday block's verified
	// flag.
	currentBirthdayBlockVerified bool

	// currentBirthdayBlockSet reports whether a birthday block existed before
	// the rewind starts.
	currentBirthdayBlockSet bool

	// syncTipMutated reports whether SetSyncedTo succeeded inside the
	// walletdb update. If the enclosing commit fails after that point, the
	// live address-manager cache must be restored to currentTip when it still
	// matches rewoundTip.
	syncTipMutated bool

	// rewindBirthdayBlock reports whether the birthday block should be rewound.
	rewindBirthdayBlock bool

	// birthdayBlockMutated reports whether the birthday-block bucket was
	// updated inside the walletdb update.
	birthdayBlockMutated bool

	// forkBlock is the retained block below the rollback boundary. A nil
	// block with rewindSyncTip set means the sync tip should reset to the
	// start block.
	forkBlock *waddrmgr.BlockStamp
}

// computeRollbackTarget derives the effective rollback target from the caller's
// rollback boundary and the proven retained fork block below it.
func (s *Store) computeRollbackTarget(tx walletdb.ReadWriteTx, height int32,
	fork *waddrmgr.BlockStamp) (*rollbackTarget, error) {

	target := &rollbackTarget{}

	// Without an address manager there is no wallet sync state to rewind in
	// this store, so the rollback is tx-only.
	if s.addrStore == nil {
		return target, nil
	}

	target.currentTip = s.addrStore.SyncedTo()

	addrmgrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
	if addrmgrNs == nil {
		return nil, errMissingAddrmgrNamespace
	}

	err := s.computeRollbackBirthdayBlockTarget(
		addrmgrNs, height, target,
	)
	if err != nil {
		return nil, err
	}

	// A rollback to height zero removes all tx blocks and resets the wallet
	// sync tip to the stored start block. Any birthday block also points at
	// a block being disconnected, so delete it with the rest of the state.
	if height == 0 {
		target.rewindSyncTip = true

		return target, nil
	}

	target.rewindSyncTip = target.currentTip.Height >= height
	if target.rewindSyncTip || target.rewindBirthdayBlock {
		target.forkBlock = fork
	}

	return target, nil
}

// computeRollbackBirthdayBlockTarget records the prior birthday block and marks
// whether it should be rewound below the rollback boundary.
func (s *Store) computeRollbackBirthdayBlockTarget(ns walletdb.ReadBucket,
	height int32, target *rollbackTarget) error {

	birthdayBlock, verified, err := s.addrStore.BirthdayBlock(ns)
	switch {
	case err == nil:
		target.currentBirthdayBlock = birthdayBlock
		target.currentBirthdayBlockVerified = verified
		target.currentBirthdayBlockSet = true
		target.rewindBirthdayBlock = birthdayBlock.Height >= height

		return nil

	case waddrmgr.IsError(err, waddrmgr.ErrBirthdayBlockNotSet):
		return nil

	default:
		return fmt.Errorf("snapshot birthday block: %w", err)
	}
}

// rewindRollbackState applies all live wallet metadata changes for a rollback.
func (s *Store) rewindRollbackState(tx walletdb.ReadWriteTx,
	txmgrNs walletdb.ReadBucket, target *rollbackTarget) error {

	err := s.populateRollbackForkTimestamp(txmgrNs, target)
	if err != nil {
		return err
	}

	if target.rewindSyncTip && target.currentBirthdayBlockSet {
		err = s.deleteRollbackBirthdayBlock(tx, target)
		if err != nil {
			return err
		}
	}

	if target.rewindSyncTip {
		err = s.rewindSyncTip(tx, target)
		if err != nil {
			return err
		}

		return s.rewindBirthdayBlockAfterSyncTip(tx, target)
	}

	err = s.rewindBirthdayBlock(tx, target)
	if err != nil {
		return err
	}

	return s.rewindSyncTip(tx, target)
}

// rewindBirthdayBlockAfterSyncTip restores the birthday-block bucket after a
// sync-tip rewind. Any existing birthday block was cleared before SetSyncedTo
// so sparse predecessor validation cannot reject the sync-tip update.
func (s *Store) rewindBirthdayBlockAfterSyncTip(tx walletdb.ReadWriteTx,
	target *rollbackTarget) error {

	if !target.rewindBirthdayBlock {
		return s.restoreCurrentBirthdayBlock(tx, target)
	}

	if target.forkBlock == nil {
		return nil
	}

	return s.setRollbackBirthdayBlock(tx, target)
}

// restoreCurrentBirthdayBlock writes the pre-rollback birthday block back after
// temporarily clearing it for SetSyncedTo predecessor validation.
func (s *Store) restoreCurrentBirthdayBlock(tx walletdb.ReadWriteTx,
	target *rollbackTarget) error {

	if !target.currentBirthdayBlockSet {
		return nil
	}

	addrmgrNs, err := rollbackAddrmgrNamespace(tx)
	if err != nil {
		return err
	}

	err = s.addrStore.SetBirthdayBlock(
		addrmgrNs, target.currentBirthdayBlock,
		target.currentBirthdayBlockVerified,
	)
	if err != nil {
		return fmt.Errorf("restore birthday block after sync rewind: %w", err)
	}

	target.birthdayBlockMutated = true

	return nil
}

// populateRollbackForkTimestamp fills the retained fork block's timestamp when
// rollback needs that block for a sync-tip or birthday-block rewrite.
func (s *Store) populateRollbackForkTimestamp(txmgrNs walletdb.ReadBucket,
	target *rollbackTarget) error {

	if target.forkBlock == nil || !target.forkBlock.Timestamp.IsZero() {
		return nil
	}

	if !target.rewindSyncTip && !target.rewindBirthdayBlock {
		return nil
	}

	forkBlock := *target.forkBlock

	forkTimestamp, err := s.forkBlockTimestamp(
		txmgrNs, forkBlock.Height, forkBlock.Hash,
	)
	if err != nil {
		return err
	}

	forkBlock.Timestamp = forkTimestamp
	target.forkBlock = &forkBlock

	return nil
}

// rollbackAddrmgrNamespace returns the address-manager bucket for a rollback
// write.
func rollbackAddrmgrNamespace(tx walletdb.ReadWriteTx) (
	walletdb.ReadWriteBucket, error) {

	addrmgrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
	if addrmgrNs == nil {
		return nil, errMissingAddrmgrNamespace
	}

	return addrmgrNs, nil
}

// rewindBirthdayBlock applies the birthday-block half of a computed rollback
// target. If no retained block survives below the rollback boundary, the
// birthday block is cleared to match SQL's NULL clamp.
func (s *Store) rewindBirthdayBlock(tx walletdb.ReadWriteTx,
	target *rollbackTarget) error {

	if !target.rewindBirthdayBlock {
		return nil
	}

	if target.forkBlock == nil {
		return s.deleteRollbackBirthdayBlock(tx, target)
	}

	return s.setRollbackBirthdayBlock(tx, target)
}

// deleteRollbackBirthdayBlock clears the birthday block during rollback and
// records that the bucket was mutated for the error-restore path.
func (s *Store) deleteRollbackBirthdayBlock(tx walletdb.ReadWriteTx,
	target *rollbackTarget) error {

	addrmgrNs, err := rollbackAddrmgrNamespace(tx)
	if err != nil {
		return err
	}

	err = waddrmgr.DeleteBirthdayBlock(addrmgrNs)
	if err != nil {
		return fmt.Errorf("delete birthday block: %w", err)
	}

	target.birthdayBlockMutated = true

	return nil
}

// setRollbackBirthdayBlock rewrites the birthday block to the retained fork
// block and records that the bucket was mutated for the error-restore path.
func (s *Store) setRollbackBirthdayBlock(tx walletdb.ReadWriteTx,
	target *rollbackTarget) error {

	if target.forkBlock == nil {
		return nil
	}

	addrmgrNs, err := rollbackAddrmgrNamespace(tx)
	if err != nil {
		return err
	}

	err = s.addrStore.SetBirthdayBlock(
		addrmgrNs, *target.forkBlock,
		target.currentBirthdayBlockVerified,
	)
	if err != nil {
		return fmt.Errorf("set birthday block: %w", err)
	}

	target.birthdayBlockMutated = true

	return nil
}

// resetSyncTipToStart resets the wallet sync tip back to the stored start
// block for a rollback to height zero. SetSyncedTo(nil) rewinds both the live
// addrStore cache and the persisted walletdb state to the unsynced start
// point, matching the SQL backends that clamp the synced height to NULL.
func (s *Store) resetSyncTipToStart(tx walletdb.ReadWriteTx,
	target *rollbackTarget) error {

	addrmgrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
	if addrmgrNs == nil {
		return errMissingAddrmgrNamespace
	}

	err := s.addrStore.SetSyncedTo(addrmgrNs, nil)
	if err != nil {
		return fmt.Errorf("reset synced to: %w", err)
	}

	target.rewoundTip = s.addrStore.SyncedTo()
	target.syncTipMutated = true

	return nil
}

// rewindSyncTip applies the sync-tip half of a computed rollback target.
func (s *Store) rewindSyncTip(tx walletdb.ReadWriteTx,
	target *rollbackTarget) error {

	if !target.rewindSyncTip {
		return nil
	}

	if target.forkBlock == nil {
		return s.resetSyncTipToStart(tx, target)
	}

	addrmgrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
	if addrmgrNs == nil {
		return errMissingAddrmgrNamespace
	}

	err := s.addrStore.SetSyncedTo(addrmgrNs, target.forkBlock)
	if err != nil {
		return fmt.Errorf("set synced to: %w", err)
	}

	target.rewoundTip = *target.forkBlock
	target.syncTipMutated = true

	return nil
}

// restoreRollbackState restores live address-manager rollback state when the
// walletdb update fails after mutating SetSyncedTo's in-memory cache.
func (s *Store) restoreRollbackState(target *rollbackTarget) {
	if s.addrStore == nil || target == nil {
		return
	}

	if !target.syncTipMutated {
		return
	}

	s.addrStore.RestoreSyncedToIfCurrent(
		target.currentTip, target.rewoundTip,
	)
}

// scanHorizonRollback records one horizon extension's pre-batch state so its
// in-memory side effects can be undone if the surrounding batch is rolled back.
type scanHorizonRollback struct {
	// scope is the key scope whose scoped manager performed the extension.
	scope db.KeyScope

	// account is the account whose branch was extended.
	account uint32

	// branch is the extended branch number.
	branch uint32

	// fromIndex is the branch's next index before the extension, i.e. the
	// first child the extension may have derived.
	fromIndex uint32

	// toIndex is the branch's next index after the extension, i.e. one past
	// the last child the extension may have derived.
	toIndex uint32
}

// ApplyScanBatch atomically applies recovery scan writes through the legacy
// walletdb managers.
func (s *Store) ApplyScanBatch(_ context.Context,
	params db.ScanBatchParams) error {

	if s.addrStore == nil {
		return fmt.Errorf("kvdb.Store.ApplyScanBatch: %w",
			errMissingAddrStore)
	}

	err := db.ValidateBatchTransactionsWalletID(
		params.WalletID, params.Transactions,
	)
	if err != nil {
		return fmt.Errorf("kvdb.Store.ApplyScanBatch: %w", err)
	}

	// Reject a nil-Tx member before the parents-first sort below
	// dereferences each transaction; the per-tx NewCreateTxRequest check in
	// the apply loop runs only after the sort.
	err = db.ValidateBatchTransactionsTx(params.Transactions)
	if err != nil {
		return fmt.Errorf("kvdb.Store.ApplyScanBatch: %w", err)
	}

	// Record any in-batch parent before its children. The confirmed path
	// records a debit only against an already-inserted parent credit, so a
	// confirmed child applied before its in-batch parent would find no credit
	// to spend and silently leave the parent output unspent. Sorting parents
	// first makes the batch order-independent; an already parents-first or
	// dependency-free batch is returned unchanged.
	params.Transactions = db.SortTxBatchParentsFirst(params.Transactions)

	// The horizon extensions and synced-block updates below mutate the live
	// address manager's in-memory state synchronously, before this batch
	// commits, yet walletdb only rolls back the backing bucket writes on
	// failure. Accumulate the exact in-memory advances so a rolled-back batch
	// can undo them without clobbering unrelated live state.
	var (
		horizonRollbacks []scanHorizonRollback
		syncTipRestore   batchSyncTipRestore
	)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		addrmgrNs := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		if addrmgrNs == nil {
			return errMissingAddrmgrNamespace
		}

		txmgrNs := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if txmgrNs == nil {
			return errMissingTxmgrNamespace
		}

		// Reject a stale block before writing anything: a transaction
		// mined in its replacement would conflict with the stale block
		// record.
		err := s.checkSyncedBlockHistory(txmgrNs, params.SyncedBlocks)
		if err != nil {
			return err
		}

		// Horizons are extended first because the transaction batch
		// below resolves every scan-discovered credit against the
		// address manager, so a freshly derived address must already be
		// written to the addrmgr bucket before its crediting transaction
		// is recorded.
		err = s.applyLegacyScanHorizons(
			addrmgrNs, params.Horizons, &horizonRollbacks,
		)
		if err != nil {
			return err
		}

		err = s.applyLegacyTxBatch(
			addrmgrNs, txmgrNs, params.Transactions,
		)
		if err != nil {
			return err
		}

		return s.applyLegacySyncedBlocks(
			addrmgrNs, params.SyncedBlocks, &syncTipRestore,
		)
	})
	if err != nil {
		// walletdb has rolled the addrmgr bucket back, but the in-memory
		// side effects of the horizon extensions and synced-block
		// updates survive. Undo them so the live manager matches the
		// persisted (rolled-back) state on the next access.
		s.rollbackScanBatchCaches(horizonRollbacks, syncTipRestore)

		return fmt.Errorf("kvdb.Store.ApplyScanBatch: %w", err)
	}

	return nil
}

// rollbackScanBatchCaches reverts the in-memory address-manager state advanced
// by a failed ApplyScanBatch. The batch wrote the addrmgr bucket, which
// walletdb has since rolled back, but the live manager retains the matching
// in-memory mutations: extended horizons bumped the cached next indices,
// inserted scan-derived addresses into the recent-address cache, and queued
// pending unlock-derivation entries, while connected synced blocks advanced the
// in-memory synced tip. This restores the manager to its pre-batch state so no
// unpersisted advance stays observable.
func (s *Store) rollbackScanBatchCaches(rollbacks []scanHorizonRollback,
	syncTipRestore batchSyncTipRestore) {

	for _, rollback := range rollbacks {
		scopedMgr, err := s.addrStore.FetchScopedKeyManager(
			waddrmgr.KeyScope(rollback.scope),
		)
		if err != nil {
			// The scope resolved while applying the batch, so a
			// lookup miss here is unexpected; skip it as there is no
			// cache to revert for an unknown scope.
			continue
		}

		// Evict the derived addresses before invalidating the account
		// cache: eviction re-derives the rolled-back children from the
		// cached account info to compute their cache keys, so it must run
		// while that account info is still present. Eviction removes the
		// children from the recent-address cache and the pending
		// unlock-derivation queue; invalidating the account cache then
		// reloads the persisted next indices on the next access.
		scopedMgr.EvictDerivedAddresses(
			rollback.account, rollback.branch, rollback.fromIndex,
			rollback.toIndex,
		)
		scopedMgr.InvalidateAccountCache(rollback.account)
	}

	// Restore the in-memory synced tip to the pre-batch value if this batch
	// advanced it and the live tip still matches that uncommitted advance.
	// The bucket write was rolled back, so leaving the in-memory tip advanced
	// would let the next scan decision start from a tip that was never
	// persisted.
	if syncTipRestore.snapshotTaken {
		s.addrStore.RestoreSyncedToIfCurrent(
			syncTipRestore.previous, syncTipRestore.attempted,
		)
	}
}

// classifyLegacyHorizonBranch validates a scan horizon's branch and reports
// whether it is the internal branch. Any value other than the canonical
// external/internal pair is rejected before the manager is touched: the legacy
// ExtendAddresses treats every non-internal value as external, which would
// silently coerce a malformed branch and diverge from the SQL backend's
// ExtendScanHorizon.
func classifyLegacyHorizonBranch(branch uint32) (bool, error) {
	internal := branch == waddrmgr.InternalBranch
	if branch != waddrmgr.ExternalBranch && !internal {
		return false, fmt.Errorf("%w: horizon branch %d is neither "+
			"external nor internal", db.ErrInvalidParam, branch)
	}

	return internal, nil
}

// resolveLegacyHorizonAccount resolves the waddrmgr account number a scan
// horizon targets. When AccountID is present, KVDB returns that scoped
// native slot directly so concurrent renames cannot redirect an in-flight scan.
// Otherwise it falls back to AccountName for older callers without AccountID,
// and finally to the numeric Account.
func resolveLegacyHorizonAccount(ns walletdb.ReadWriteBucket,
	scopedMgr waddrmgr.AccountStore, horizon db.ScanHorizon) (uint32, error) {

	if horizon.AccountID != nil {
		return *horizon.AccountID, nil
	}

	if horizon.AccountName == "" {
		return horizon.Account, nil
	}

	account, err := scopedMgr.LookupAccount(ns, horizon.AccountName)
	if err != nil {
		// A lookup miss means the named account no longer exists (e.g. a
		// rename raced this scan). Failing here is mandatory: silently
		// falling back to horizon.Account would extend the default
		// account (0) with another account's addresses.
		return 0, fmt.Errorf("lookup account %q: %w",
			horizon.AccountName, err)
	}

	return account, nil
}

// applyLegacyScanHorizons extends legacy address branches for scan hits. For
// every branch it extends it appends a rollback range to rollbacks so the
// caller can undo the extension's in-memory side effects if the surrounding
// batch fails; rollbacks accumulates across all horizons, including the one
// that triggered a mid-batch failure.
func (s *Store) applyLegacyScanHorizons(ns walletdb.ReadWriteBucket,
	horizons []db.ScanHorizon, rollbacks *[]scanHorizonRollback) error {

	for _, horizon := range horizons {
		err := s.applyLegacyScanHorizon(ns, horizon, rollbacks)
		if err != nil {
			return err
		}
	}

	return nil
}

// applyLegacyScanHorizon extends one legacy address branch and records the
// rollback range needed to undo its live cache side effects if the batch fails.
func (s *Store) applyLegacyScanHorizon(ns walletdb.ReadWriteBucket,
	horizon db.ScanHorizon, rollbacks *[]scanHorizonRollback) error {

	internal, err := classifyLegacyHorizonBranch(horizon.Branch)
	if err != nil {
		return err
	}

	scopedMgr, err := s.addrStore.FetchScopedKeyManager(
		waddrmgr.KeyScope(horizon.Scope),
	)
	if err != nil {
		return fmt.Errorf("fetch scoped manager: %w", err)
	}

	account, err := resolveLegacyHorizonAccount(ns, scopedMgr, horizon)
	if err != nil {
		return err
	}

	// Capture the branch's next index before extending so a rollback knows
	// the first child this extension may have derived. Read it now, while the
	// cache still mirrors the persisted state, since ExtendAddresses advances
	// it in place.
	props, err := scopedMgr.AccountProperties(ns, account)
	if err != nil {
		return fmt.Errorf("account properties: %w", err)
	}

	fromIndex := props.ExternalKeyCount
	if internal {
		fromIndex = props.InternalKeyCount
	}

	err = scopedMgr.ExtendAddresses(
		ns, account, horizon.Index, horizon.Branch,
	)
	if err != nil {
		return fmt.Errorf("extend addresses: %w", err)
	}

	// ExtendAddresses derives at least through horizon.Index, but it skips
	// HD-invalid children, so the branch's next index can land past
	// horizon.Index+1. Re-read the post-extension next index so the rollback
	// range covers every child this extension may have cached, not just the
	// requested one.
	props, err = scopedMgr.AccountProperties(ns, account)
	if err != nil {
		// ExtendAddresses mutates live caches before this read. If the read
		// fails, the rollback list has no entry for this extension, so evict a
		// conservative range immediately. The extension can skip HD-invalid
		// children and cache valid children past horizon.Index.
		if horizon.Index >= fromIndex {
			scopedMgr.EvictDerivedAddresses(
				account, horizon.Branch, fromIndex,
				waddrmgr.MaxAddressesPerAccount+1,
			)
		}

		scopedMgr.InvalidateAccountCache(account)

		return fmt.Errorf("account properties: %w", err)
	}

	toIndex := props.ExternalKeyCount
	if internal {
		toIndex = props.InternalKeyCount
	}

	*rollbacks = append(*rollbacks, scanHorizonRollback{
		scope:     horizon.Scope,
		account:   account,
		branch:    horizon.Branch,
		fromIndex: fromIndex,
		toIndex:   toIndex,
	})

	return nil
}

// checkSyncedBlockHistory reports db.ErrBlockMismatch when a synced block
// replaces a block the tx store still records at that height. Such a block is
// stale: a reorg replaced it, but its history was never disconnected, as when
// a Resync rewinds past a reorg the Wallet has not processed yet. The SQL
// Stores compare their block rows the same way, so the syncer disconnects the
// stale block before it commits the replacement. Without recorded history
// nothing can be stale, so a Store without a tx store skips the check. The
// caller passes the tx store's namespace bucket.
func (s *Store) checkSyncedBlockHistory(ns walletdb.ReadBucket,
	blocks []db.Block) error {

	if s.txStore == nil || len(blocks) == 0 {
		return nil
	}

	for i := range blocks {
		// The tx store records no block above the int32 height domain,
		// so such a block cannot be stale. The synced-block write
		// rejects its height later in the batch.
		height, err := db.Uint32ToInt32(blocks[i].Height)
		if err != nil {
			continue
		}

		stored, err := s.txStore.BlockHash(ns, height)
		if err != nil {
			return fmt.Errorf("synced block %d stored hash: %w", i, err)
		}

		if stored != nil && *stored != blocks[i].Hash {
			return fmt.Errorf("synced block %d: block %d header hash: %w",
				i, blocks[i].Height, db.ErrBlockMismatch)
		}
	}

	return nil
}

// applyLegacySyncedBlocks connects a sequence of legacy synced blocks and
// records the last successful live sync-tip advance for rollback.
func (s *Store) applyLegacySyncedBlocks(ns walletdb.ReadWriteBucket,
	blocks []db.Block, syncTipRestore *batchSyncTipRestore) error {

	previous := s.addrStore.SyncedTo()

	for i := range blocks {
		block, err := db.BlockStampFromBlock(&blocks[i])
		if err != nil {
			return err
		}

		err = s.addrStore.SetSyncedTo(ns, &block)
		if err != nil {
			return fmt.Errorf("set synced block %d: %w", i, err)
		}

		syncTipRestore.previous = previous
		syncTipRestore.attempted = block
		syncTipRestore.snapshotTaken = true
	}

	return nil
}

// forkBlockTimestamp returns the legacy tx-store timestamp for the surviving
// fork block when that block contains wallet transactions. The address manager
// keeps historical block hashes but not historical timestamps for empty wallet
// blocks, so an empty timestamp is used when no retained metadata exists rather
// than carrying a disconnected tip timestamp forward.
func (s *Store) forkBlockTimestamp(txmgrNs walletdb.ReadBucket,
	forkHeight int32, forkHash chainhash.Hash) (time.Time, error) {

	forkTimestamp := time.Unix(0, 0).UTC()

	err := s.txStore.RangeTransactions(
		txmgrNs, forkHeight, forkHeight,
		func(txDetails []wtxmgr.TxDetails) (bool, error) {
			for i := range txDetails {
				block := txDetails[i].Block
				if block.Height == forkHeight && block.Hash == forkHash {
					forkTimestamp = block.Time

					return true, nil
				}
			}

			return false, nil
		},
	)
	if err != nil {
		return time.Time{}, fmt.Errorf("fork block timestamp: %w", err)
	}

	return forkTimestamp, nil
}

// validateUpdateTxParams checks whether one UpdateTx request matches the legacy
// kvdb label-only behavior preserved by this adapter.
func validateUpdateTxParams(params db.UpdateTxParams) (*string, error) {
	if params.Label == nil && params.State == nil {
		return nil, fmt.Errorf("kvdb.Store.UpdateTx: %w: UpdateTx requires at "+
			"least one field", db.ErrInvalidParam)
	}

	if params.State != nil {
		return nil, fmt.Errorf("kvdb.Store.UpdateTx: state patch: %w",
			errNotImplemented)
	}

	if params.Label == nil {
		return nil, fmt.Errorf("kvdb.Store.UpdateTx: label patch required: %w",
			db.ErrInvalidParam)
	}

	return params.Label, nil
}

// kvdbTxInfo maps legacy wtxmgr detail data into the lightweight db-native
// transaction summary model.
func kvdbTxInfo(details *wtxmgr.TxDetails, status db.TxStatus) *db.TxInfo {
	var block *db.Block
	if details.Block.Height >= 0 {
		block = &db.Block{
			Hash:      details.Block.Hash,
			Height:    nonNegativeInt32ToUint32(details.Block.Height),
			Timestamp: details.Block.Time,
		}
	}

	return &db.TxInfo{
		Hash:         details.Hash,
		SerializedTx: append([]byte(nil), details.SerializedTx...),
		Received:     details.Received.UTC(),
		Block:        block,

		Status: status,
		Label:  details.Label,
	}
}

// kvdbTxDetailInfo maps legacy wtxmgr detail data into the db-native
// transaction detail model used by wallet tx-reader code.
func kvdbTxDetailInfo(details *wtxmgr.TxDetails,
	status db.TxStatus) *db.TxDetailInfo {

	var block *db.Block
	if details.Block.Height >= 0 {
		block = &db.Block{
			Hash:      details.Block.Hash,
			Height:    nonNegativeInt32ToUint32(details.Block.Height),
			Timestamp: details.Block.Time,
		}
	}

	ownedInputs := make([]db.TxOwnedInput, 0, len(details.Debits))
	for _, debit := range details.Debits {
		ownedInputs = append(ownedInputs, db.TxOwnedInput{
			Index:  debit.Index,
			Amount: debit.Amount,
		})
	}

	ownedOutputs := make([]db.TxOwnedOutput, 0, len(details.Credits))
	for _, credit := range details.Credits {
		ownedOutputs = append(ownedOutputs, db.TxOwnedOutput{
			Index:  credit.Index,
			Amount: credit.Amount,
		})
	}

	msgTx := details.MsgTx

	return &db.TxDetailInfo{
		Hash:         details.Hash,
		MsgTx:        &msgTx,
		SerializedTx: append([]byte(nil), details.SerializedTx...),
		Received:     details.Received.UTC(),
		Block:        block,

		Status:       status,
		Label:        details.Label,
		OwnedInputs:  ownedInputs,
		OwnedOutputs: ownedOutputs,
	}
}

// kvdbConfirmedTxnsRange converts the confirmed query heights into the legacy
// wtxmgr range arguments used by the kvdb adapter.
func kvdbConfirmedTxnsRange(query db.ListTxnsQuery) (int32, int32, error) {
	startHeight, err := uint32ToLegacyHeight(query.StartHeight)
	if err != nil {
		return 0, 0, fmt.Errorf("convert start height: %w", err)
	}

	endHeight, err := uint32ToLegacyHeight(query.EndHeight)
	if err != nil {
		return 0, 0, fmt.Errorf("convert end height: %w", err)
	}

	return startHeight, endHeight, nil
}

// uint32ToLegacyHeight converts a db height into the signed height domain used
// by the legacy wtxmgr range API.
func uint32ToLegacyHeight(height uint32) (int32, error) {
	if height > math.MaxInt32 {
		return 0, fmt.Errorf("%w: %d", errLegacyHeightOverflow, height)
	}

	return int32(height), nil
}

// nonNegativeInt32ToUint32 converts a non-negative int32 to uint32.
func nonNegativeInt32ToUint32(value int32) uint32 {
	if value < 0 {
		return 0
	}

	return uint32(value)
}

// DisconnectBlock reconciles matching history in one write and restores live
// manager caches on failure, independently of the manager's progress.
// previous is the complete retained canonical stamp; nil resets a matching
// manager to its start block. The caller resolves immutable canonical entries
// before the write: present nil means above the source tip, while an absent
// affected height is unknown and aborts before mutation. Stale mined identities
// are preserved independently of an exact manager-only rewind.
func (s *Store) DisconnectBlock(_ context.Context, _ uint32, block db.Block,
	previous *db.Block, canonical map[uint32]*chainhash.Hash) error {

	height, err := db.Uint32ToInt32(block.Height)
	if err != nil {
		return fmt.Errorf("disconnect height: %w", err)
	}

	fork, err := db.OptionalBlockStampFromBlock(previous)
	if err != nil {
		return fmt.Errorf("disconnect fork: %w", err)
	}

	var target *rollbackTarget

	// Serialize commit-failure restoration with all other Store tip writes.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		target, err = s.disconnectStoredHistory(
			tx, block, height, fork, canonical,
		)

		return err
	})
	if err != nil {
		s.restoreRollbackState(target)

		return fmt.Errorf("kvdb.Store.DisconnectBlock: %w", err)
	}

	return nil
}

// disconnectStoredHistory keeps reconciliation and any exact manager rewind in
// the same update, returning the existing cache snapshot to the outer owner.
func (s *Store) disconnectStoredHistory(tx walletdb.ReadWriteTx, block db.Block,
	height int32, fork waddrmgr.BlockStamp,
	canonical map[uint32]*chainhash.Hash) (*rollbackTarget, error) {

	ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
	if ns == nil {
		return nil, errMissingTxmgrNamespace
	}

	reconcile, rewind, err := s.disconnectedBlockMatches(tx, block, height)
	if err != nil {
		return nil, err
	}

	// The resolved fork is at or below both manager progress and the
	// disconnect. With no retained fork, classify history from genesis.
	start := max(0, fork.Height+1)

	if reconcile {
		err := s.disconnectBlockHistory(ns, start, canonical)
		if err != nil {
			return nil, err
		}
	}

	if !rewind {
		// An empty target records that no live cache was changed.
		return &rollbackTarget{}, nil
	}

	// Pass the proven fork block directly so birthday, sync-tip, and cache
	// restoration decisions use the verified canonical predecessor.
	var forkBlock *waddrmgr.BlockStamp
	if fork.Height >= 0 {
		forkBlock = &fork
	}

	target, err := s.computeRollbackTarget(tx, start, forkBlock)
	if err != nil {
		return nil, err
	}

	return target, s.rewindRollbackState(tx, ns, target)
}

// disconnectBlockHistory applies the inherited replay algorithm only after all
// affected mined heights are classified using the immutable source snapshot.
func (s *Store) disconnectBlockHistory(ns walletdb.ReadWriteBucket,
	height int32, canonical map[uint32]*chainhash.Hash) error {

	kept, removed, err := s.txStore.PartitionBlockHistory(
		ns, height, func(b wtxmgr.Block) (bool, error) {
			h, err := db.Int64ToUint32(int64(b.Height))
			if err != nil {
				return false, err
			}

			hash, known := canonical[h]
			if !known {
				return false, fmt.Errorf("%w: unknown canonical "+
					"block at %d", db.ErrInvalidParam, h)
			}

			return hash != nil && *hash == b.Hash, nil
		},
	)
	if err != nil {
		return err
	}

	// Modern notifications come from committed batches, so only legacy
	// callers need the returned spentness snapshots.
	_, err = s.txStore.RollbackBlockHistory(ns, kept, removed)
	if err != nil {
		return err
	}

	return s.removeUnanchoredForeignTxns(ns)
}

// disconnectedBlockMatches separates history applicability from manager-only
// rewinds so a stale disconnect cannot remove an already stored replacement.
func (s *Store) disconnectedBlockMatches(tx walletdb.ReadTx, block db.Block,
	height int32) (bool, bool, error) {

	stored, err := s.txStore.BlockHash(
		tx.ReadBucket(wtxmgrNamespaceKey), height,
	)
	if err != nil {
		return false, false, err
	}

	managerMatches := false
	if s.addrStore != nil && height <= s.addrStore.SyncedTo().Height {
		hash, err := s.addrStore.BlockHash(
			tx.ReadBucket(waddrmgr.NamespaceKey), height,
		)
		switch {
		case err == nil:
			managerMatches = *hash == block.Hash

		case !waddrmgr.IsError(err, waddrmgr.ErrBlockNotFound):
			return false, false, err
		}
	}

	// A known empty manager block permits descendant reconciliation, while
	// competing mined history permits only the independent manager rewind.
	if stored != nil {
		return *stored == block.Hash, managerMatches, nil
	}

	return managerMatches, managerMatches, nil
}
