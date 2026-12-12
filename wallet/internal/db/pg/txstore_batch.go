package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// ApplyTxBatch atomically records transactions and an optional sync-tip update.
func (s *Store) ApplyTxBatch(ctx context.Context,
	params db.TxBatchParams) error {

	// Reject a batch that mixes wallets before opening the write transaction:
	// the sync tip is updated for params.WalletID, so a transaction owned by a
	// different wallet must not ride along in the same atomic batch.
	err := db.ValidateBatchTransactionsWalletID(
		params.WalletID, params.Transactions,
	)
	if err != nil {
		return err
	}

	// Reject a nil-Tx member before SortTxBatchParentsFirst dereferences each
	// transaction below; the per-tx NewCreateTxRequest check in
	// applyBatchTransaction runs only after the sort.
	err = db.ValidateBatchTransactionsTx(params.Transactions)
	if err != nil {
		return err
	}

	write := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		// Lock before tip changes and graph reads. This keeps batch writes
		// in the same order as single-transaction writes.
		err := lockTxGraph(ctx, qtx, int64(params.WalletID))
		if err != nil {
			return db.CacheUpdate{}, err
		}

		// The cache assumes this transaction never deletes or rewrites
		// block and address rows, so rollback must not run inside it.
		cache := db.NewBatchWriteCache()

		err = applyBatchSyncTip(ctx, qtx, cache, params)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		// Make in-batch parents available to each child's input validation,
		// regardless of caller order. An already parents-first or
		// dependency-free batch is returned unchanged.
		txs := db.SortTxBatchParentsFirst(params.Transactions)

		for i := range txs {
			err = applyBatchTransaction(ctx, qtx, cache, txs[i])
			if err != nil {
				return db.CacheUpdate{}, fmt.Errorf("create tx %d: %w", i, err)
			}
		}

		// The existing tip write supplies all cache changes for a
		// batch without transactions.
		if len(txs) != 0 {
			return s.settleTxGraph(ctx, qtx, params.WalletID)
		}

		if params.SyncedTo != nil {
			return db.CacheUpdate{Tip: sql.NullInt64{
				Int64: int64(params.SyncedTo.Height),
				Valid: true,
			}}, nil
		}

		return db.CacheUpdate{}, nil
	}

	return s.execUtxoWrite(ctx, &params.WalletID, write)
}

// applyBatchTransaction records one transaction from a runtime batch.
func applyBatchTransaction(ctx context.Context, qtx *sqlc.Queries,
	cache *db.BatchWriteCache, params db.CreateTxParams) error {

	params, err := resolveCreditCandidates(ctx, qtx, cache, params)
	if err != nil {
		return fmt.Errorf("resolve credit candidates: %w", err)
	}

	req, err := db.NewCreateTxRequest(params)
	if err != nil {
		return fmt.Errorf("validate tx: %w", err)
	}

	ops := &createTxOps{
		invalidateUnminedTxOps: invalidateUnminedTxOps{
			qtx: qtx,
		},
		cache: cache,
	}

	// A confirmed tx may reference a block the batch never advanced the
	// sync tip to: SyncedTo is nil for standalone relevant-tx
	// notifications. Ensure that confirming block row exists before
	// ApplyBatchTxWithOps validates it during PrepareBlock, otherwise the
	// confirmed insert fails with ErrBlockNotFound. This only inserts the
	// block row; the batch's sync-tip step (applyBatchSyncTip or
	// db.ApplySyncedBlocks) alone advances the wallet sync tip.
	if params.Block != nil {
		err = db.EnsureBatchBlock(
			ctx, updateWalletOps{q: qtx}, cache, params.WalletID,
			params.Block,
		)
		if err != nil {
			return fmt.Errorf("ensure tx block: %w", err)
		}
	}

	err = db.ApplyBatchTxWithOps(ctx, req, ops)

	return promoteBatchDuplicate(ctx, qtx, req, ops, err)
}

// resolveCreditCandidates resolves notification credit candidates inside the
// batch write transaction and promotes owned outputs into Credits.
func resolveCreditCandidates(ctx context.Context, qtx *sqlc.Queries,
	cache *db.BatchWriteCache,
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

		outputScript := params.Tx.TxOut[index].PkScript

		owned, err := creditScriptOwned(
			ctx, qtx, cache, params.WalletID, outputScript,
		)
		if err != nil {
			return params, fmt.Errorf("lookup output script %d: %w", index,
				err)
		}

		if owned {
			credits[index] = nil
			continue
		}

		ownedAddr, err := ownedCreditCandidate(
			ctx, qtx, cache, params.WalletID, outputScript, candidates,
		)
		if err != nil {
			return params, fmt.Errorf("lookup candidate %d: %w", index, err)
		}

		if ownedAddr != nil {
			credits[index] = ownedAddr
		}
	}

	params.Credits = credits
	params.CreditCandidates = nil

	return params, nil
}

// ownedCreditCandidate returns the first candidate address owned by the wallet.
func ownedCreditCandidate(ctx context.Context, qtx *sqlc.Queries,
	cache *db.BatchWriteCache, walletID uint32, outputScript []byte,
	candidates []address.Address) (address.Address, error) {

	for _, candidate := range candidates {
		if candidate == nil {
			return nil, fmt.Errorf("%w: nil credit candidate",
				db.ErrInvalidParam)
		}

		err := db.ValidateCreditAddrMembership(candidate, outputScript)
		if err != nil {
			return nil, err
		}

		candidateScript, err := txscript.PayToAddrScript(candidate)
		if err != nil {
			return nil, fmt.Errorf("candidate script: %w", err)
		}

		owned, err := creditScriptOwned(
			ctx, qtx, cache, walletID, candidateScript,
		)
		if err != nil {
			return nil, err
		}

		if owned {
			return candidate, nil
		}
	}

	return nil, nil //nolint:nilnil // A nil address means no candidate matched.
}

// creditScriptOwned reports whether script is eligible for automatic credits.
// Raw imports remain eligible; key-only accounts retain ownership without
// admitting outputs merely because another output made the tx relevant.
func creditScriptOwned(ctx context.Context, qtx *sqlc.Queries,
	cache *db.BatchWriteCache, walletID uint32, script []byte) (bool, error) {

	row, err := qtx.GetAddressByScriptPubKey(
		ctx, sqlc.GetAddressByScriptPubKeyParams{
			ScriptPubKey: script,
			WalletID:     int64(walletID),
		},
	)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	// insertCredit resolves the same owner when it stores the credit.
	cache.RecordAddressID(script, row.ID)

	return !row.NoChainSync.Bool, nil
}

// promoteBatchDuplicate promotes a pending unmined duplicate to published when
// the shared create flow rejected that non-idempotent state transition.
func promoteBatchDuplicate(ctx context.Context, qtx *sqlc.Queries,
	req db.CreateTxRequest, ops db.CreateTxOps, createErr error) error {

	txID, ok, err := promotableBatchDuplicate(ctx, qtx, req, createErr)
	if err != nil {
		return err
	}

	if !ok {
		return createErr
	}

	rows, err := qtx.UpdateTransactionStatusByIDs(
		ctx, sqlc.UpdateTransactionStatusByIDsParams{
			WalletID: int64(req.Params.WalletID),
			Status:   int16(db.TxStatusPublished),
			TxIds:    []int64{txID},
		},
	)
	if err != nil {
		return fmt.Errorf("promote duplicate tx status: %w", err)
	}

	if rows == 0 {
		return fmt.Errorf("promote duplicate tx %s: %w", req.TxHash,
			db.ErrTxNotFound)
	}

	// An empty incoming label keeps the stored label during shared replay;
	// promotion must not erase it even when the echo supplies another label.
	req.Params.Label = ""

	return db.ApplyBatchTxWithOps(ctx, req, ops)
}

// promotableBatchDuplicate returns the existing tx id when createErr is a
// pending-unmined duplicate that this batch may promote to published state.
func promotableBatchDuplicate(ctx context.Context, qtx *sqlc.Queries,
	req db.CreateTxRequest, createErr error) (int64, bool, error) {

	if createErr == nil || !errors.Is(createErr, db.ErrTxAlreadyExists) {
		return 0, false, nil
	}

	row, err := qtx.GetTransactionByHash(
		ctx, sqlc.GetTransactionByHashParams{
			WalletID: int64(req.Params.WalletID),
			TxHash:   req.TxHash[:],
		},
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}

		return 0, false, fmt.Errorf("get duplicate tx: %w", err)
	}

	status, err := db.ParseTxStatus(int64(row.TxStatus))
	if err != nil {
		return 0, false, fmt.Errorf("parse duplicate tx status: %w", err)
	}

	var block *db.Block
	if row.BlockHeight.Valid {
		block, err = buildBlock(
			row.BlockHeight, row.BlockHash, row.BlockTimestamp,
		)
		if err != nil {
			return 0, false, fmt.Errorf("build duplicate tx block: %w",
				err)
		}
	}

	if !db.CanPromoteUnminedCreateTxDuplicate(
		req, status, row.IsCoinbase, block,
	) {

		return 0, false, nil
	}

	return row.ID, true, nil
}

// applyBatchSyncTip applies the optional sync-tip update within a batch.
func applyBatchSyncTip(ctx context.Context, qtx *sqlc.Queries,
	cache *db.BatchWriteCache, params db.TxBatchParams) error {

	if params.SyncedTo == nil {
		return nil
	}

	ops := updateWalletOps{q: qtx}

	err := db.EnsureBatchBlock(
		ctx, ops, cache, params.WalletID, params.SyncedTo,
	)
	if err != nil {
		return fmt.Errorf("ensure synced block: %w", err)
	}

	err = ops.UpdateWalletSyncState(ctx, db.UpdateWalletParams{
		WalletID: params.WalletID,
		SyncedTo: params.SyncedTo,
	})
	if err != nil {
		return fmt.Errorf("update wallet sync state: %w", err)
	}

	return nil
}
