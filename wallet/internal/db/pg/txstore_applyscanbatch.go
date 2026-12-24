package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// scanBatchAnalyzeFirst is the number of transactions a scan batch applies
// before its first planner statistics refresh. Later refreshes run each time
// the applied count doubles, so a batch refreshes O(log n) times while the
// statistics never lag the batch's own rows by more than half. Batches of at
// most this many transactions never refresh, so small catch-up and live
// commits run no ANALYZE. Each refresh holds a SHARE UPDATE EXCLUSIVE lock on
// the analyzed tables until the batch commits, so concurrent large batches of
// other Wallets in the same database wait for it.
const scanBatchAnalyzeFirst = 500

// ApplyScanBatch atomically records recovery scan writes for one wallet.
//
// In a single write transaction it extends every reported address horizon
// (deriving and persisting the recovered addresses), records the relevant
// transactions, and connects the discovered synced blocks, mirroring the kvdb
// backend's scan-batch semantics.
func (s *Store) ApplyScanBatch(ctx context.Context,
	params db.ScanBatchParams) error {

	// Reject a batch that mixes wallets before opening the write transaction:
	// the horizons and synced blocks are applied to params.WalletID, so a
	// transaction owned by a different wallet must not ride along in the same
	// atomic batch. Validating up front also avoids wasting horizon derivation
	// and synced-block work on a batch that cannot commit.
	err := db.ValidateBatchTransactionsWalletID(
		params.WalletID, params.Transactions,
	)
	if err != nil {
		return err
	}

	// Reject a nil-Tx member before the parents-first sort below dereferences
	// each transaction; the per-tx NewCreateTxRequest check in
	// applyBatchTransaction runs only after the sort.
	err = db.ValidateBatchTransactionsTx(params.Transactions)
	if err != nil {
		return err
	}

	write := func(qtx *sqlc.Queries,
		counters *db.AccountCounters) (db.CacheUpdate, error) {

		// Take the graph lock before scan or tip locks. Recovery and live
		// writes must take these locks in the same order.
		err := lockTxGraph(ctx, qtx, int64(params.WalletID))
		if err != nil {
			return db.CacheUpdate{}, err
		}

		// Blocks and owners verified here are reused by every
		// transaction in the batch. The cache assumes this transaction
		// never deletes or rewrites block and address rows, so rollback
		// must not run inside it.
		cache := db.NewBatchWriteCache()

		err = readGraphPresence(ctx, qtx, cache, params.WalletID)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		err = s.extendScanHorizons(ctx, qtx, params, counters)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		// Connect the discovered synced blocks first so their rows exist
		// before any relevant transaction confirmed in those blocks is
		// created. CreateTxWithOps needs the confirming block row during
		// PrepareBlock, so creating transactions first would fail with
		// ErrBlockNotFound.
		err = db.ApplySyncedBlocks(
			ctx, syncedBlocksOps{updateWalletOps{q: qtx}}, cache,
			params.WalletID, params.SyncedBlocks,
		)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		// Make in-batch parents available to each child's input validation,
		// regardless of the scanner's discovery order. Outside parents keep
		// their existing recorded or unknown-parent interpretation.
		txs := db.SortTxBatchParentsFirst(params.Transactions)

		err = applyScanBatchTransactions(ctx, qtx, cache, txs)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		// The existing tip write supplies all cache changes for a
		// batch without transactions.
		if len(txs) != 0 {
			return s.settleTxGraph(ctx, qtx, params.WalletID)
		}

		if len(params.SyncedBlocks) != 0 {
			tip := params.SyncedBlocks[len(params.SyncedBlocks)-1]

			return db.CacheUpdate{Tip: sql.NullInt64{
				Int64: int64(tip.Height),
				Valid: true,
			}}, nil
		}

		return db.CacheUpdate{}, nil
	}

	// Horizon extension advances account counters; publish them with the
	// batch's UTXO changes.
	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		var counters db.AccountCounters

		update, err := write(qtx, &counters)
		update.Counters = counters

		return update, err
	}

	return s.execUtxoWrite(ctx, &params.WalletID, prepare)
}

// applyScanBatchTransactions records a scan batch's transactions in the given
// parents-first order, refreshing planner statistics as the batch grows.
func applyScanBatchTransactions(ctx context.Context, qtx *sqlc.Queries,
	cache *db.BatchWriteCache, txs []db.CreateTxParams) error {

	nextAnalyze := scanBatchAnalyzeFirst
	for i := range txs {
		// Autovacuum cannot sample this transaction's uncommitted rows, so
		// a large catch-up would keep planning against the statistics
		// taken before it began. Refresh them as the graph grows so cached
		// prepared plans are replanned.
		if i == nextAnalyze {
			err := qtx.AnalyzeTxGraph(ctx)
			if err != nil {
				return fmt.Errorf("analyze tx graph: %w", err)
			}

			nextAnalyze *= 2
		}

		err := applyBatchTransaction(ctx, qtx, cache, txs[i])
		if err != nil {
			return fmt.Errorf("create tx %d: %w", i, err)
		}
	}

	return nil
}

// extendScanHorizons derives and persists the addresses every reported
// horizon of the batch requires.
func (s *Store) extendScanHorizons(ctx context.Context, qtx *sqlc.Queries,
	params db.ScanBatchParams, counters *db.AccountCounters) error {

	ops := scanHorizonOps{
		qtx: qtx, walletID: params.WalletID, counters: counters,
	}
	for i := range params.Horizons {
		err := db.ExtendScanHorizon(
			ctx, ops, s.deriveAddress, params.Horizons[i],
		)
		if err != nil {
			return fmt.Errorf("horizon %d: %w", i, err)
		}
	}

	return nil
}

// readGraphPresence records in cache which parts of the wallet's transaction
// graph held rows when the batch began, letting later transactions skip
// lookups that cannot match.
func readGraphPresence(ctx context.Context, qtx *sqlc.Queries,
	cache *db.BatchWriteCache, walletID uint32) error {

	row, err := qtx.GetWalletTxGraphPresence(ctx, int64(walletID))
	if err != nil {
		return fmt.Errorf("read tx graph presence: %w", err)
	}

	cache.SetGraphPresence(row.HasTransactions, row.HasUnmined, row.HasLeases)

	return nil
}

// syncedBlocksOps adapts the PostgreSQL sqlc queries to the shared bulk
// synced-block ensure.
type syncedBlocksOps struct {
	updateWalletOps
}

// A compile-time assertion that syncedBlocksOps satisfies the shared
// interface.
var _ db.SyncedBlocksOps = (*syncedBlocksOps)(nil)

// InsertBlocks inserts every block in one statement, skipping conflicts.
func (o syncedBlocksOps) InsertBlocks(ctx context.Context, walletID uint32,
	blocks []db.Block) error {

	return insertBlocks(ctx, o.q, walletID, blocks)
}

// ListBlocksInRange returns the stored blocks in the inclusive height range.
func (o syncedBlocksOps) ListBlocksInRange(ctx context.Context,
	walletID uint32, startHeight, endHeight uint32) ([]db.Block, error) {

	return listBlocksInRange(ctx, o.q, walletID, startHeight, endHeight)
}

// scanHorizonOps adapts the PostgreSQL sqlc queries to the shared horizon
// extension workflow.
type scanHorizonOps struct {
	qtx      *sqlc.Queries
	walletID uint32

	// counters collects the branch counters the batch advances.
	counters *db.AccountCounters
}

// A compile-time assertion that scanHorizonOps satisfies the shared interface.
var _ db.ScanHorizonOps = (*scanHorizonOps)(nil)

// horizonAccountRow is the subset of an account lookup row that both the
// by-name and by-number horizon resolution paths produce, letting them share a
// single HorizonAccount builder.
type horizonAccountRow struct {
	id               int64
	accountNumber    sql.NullInt64
	publicKey        []byte
	internalTypeID   int16
	externalTypeID   int16
	externalKeyCount int64
	internalKeyCount int64
}

// GetHorizonAccount loads the account state needed to extend a horizon. The
// stable AccountID is mandatory because account names are mutable and imported
// xpub accounts do not have BIP44 account numbers.
func (o scanHorizonOps) GetHorizonAccount(ctx context.Context,
	horizon db.ScanHorizon) (*db.HorizonAccount, error) {

	if horizon.AccountID == nil {
		return nil, fmt.Errorf("%w: scan horizon account id is required",
			db.ErrInvalidParam)
	}

	return o.horizonAccountByID(ctx, *horizon.AccountID, horizon.Scope)
}

// buildHorizonAccount preserves the row's known BIP44 account number,
// including an imported number. NULL denotes a numberless import and becomes
// nil. Number presence does not mean the wallet derived the key; the callback
// derives imported children from the account public key.
func buildHorizonAccount(row horizonAccountRow) (*db.HorizonAccount, error) {
	schema, err := db.DerivedAddressAccountSchema(
		row.internalTypeID, row.externalTypeID,
	)
	if err != nil {
		return nil, fmt.Errorf("account addr schema: %w", err)
	}

	// Preserve known numbers for either account-key source. Only a NULL
	// number remains nil, preventing a numberless import from claiming a path.
	var accountNumber *uint32
	if row.accountNumber.Valid {
		num, err := db.Int64ToUint32(row.accountNumber.Int64)
		if err != nil {
			return nil, fmt.Errorf("account number: %w", err)
		}

		accountNumber = &num
	}

	nextExternal, err := db.Int64ToUint32(row.externalKeyCount)
	if err != nil {
		return nil, fmt.Errorf("external next index: %w", err)
	}

	nextInternal, err := db.Int64ToUint32(row.internalKeyCount)
	if err != nil {
		return nil, fmt.Errorf("internal next index: %w", err)
	}

	return &db.HorizonAccount{
		AccountID:         row.id,
		AccountNumber:     accountNumber,
		AccountPubKey:     row.publicKey,
		AddrSchema:        schema,
		NextExternalIndex: nextExternal,
		NextInternalIndex: nextInternal,
	}, nil
}

// errAddressBranchOutOfRange is returned when a derived address branch index
// does not fit the SMALLINT address_branch column.
var errAddressBranchOutOfRange = errors.New(
	"address branch out of int16 range",
)

// InsertDerivedAddress persists one derived address row at a fixed index.
func (o scanHorizonOps) InsertDerivedAddress(ctx context.Context,
	accountID int64, addrType db.AddressType, branch uint32, index uint32,
	scriptPubKey []byte, pubKey []byte) error {

	if branch > math.MaxInt16 {
		return fmt.Errorf("%w: %d", errAddressBranchOutOfRange, branch)
	}

	row, err := o.qtx.CreateDerivedAddress(
		ctx, buildDerivedAddressParams(
			int64(o.walletID), accountID, addrType, scriptPubKey, pubKey,
		),
	)
	if err != nil {
		return fmt.Errorf("create derived address: %w", err)
	}

	err = o.qtx.CreateDerivedAddressPath(
		ctx, sqlc.CreateDerivedAddressPathParams{
			AddressID:     row.ID,
			AccountID:     accountID,
			AddressBranch: int16(branch),
			AddressIndex:  int64(index),
		},
	)
	if err != nil {
		return fmt.Errorf("create derived address path: %w", err)
	}

	return nil
}

// AdvanceNextIndex moves the branch's next-index counter up to nextIndex.
func (o scanHorizonOps) AdvanceNextIndex(ctx context.Context, accountID int64,
	branch uint32, nextIndex uint32) error {

	if branch == 1 {
		err := o.qtx.AdvanceNextInternalIndex(
			ctx, sqlc.AdvanceNextInternalIndexParams{
				NextIndex: int64(nextIndex),
				ID:        accountID,
			},
		)
		if err != nil {
			return fmt.Errorf("advance internal index: %w", err)
		}

		return o.counters.Record(accountID, true, int64(nextIndex))
	}

	err := o.qtx.AdvanceNextExternalIndex(
		ctx, sqlc.AdvanceNextExternalIndexParams{
			NextIndex: int64(nextIndex),
			ID:        accountID,
		},
	)
	if err != nil {
		return fmt.Errorf("advance external index: %w", err)
	}

	return o.counters.Record(accountID, false, int64(nextIndex))
}

// horizonAccountByID resolves the horizon's owning account by stable account
// row ID and verifies that the account belongs to the horizon's key scope.
func (o scanHorizonOps) horizonAccountByID(ctx context.Context,
	accountID uint32, scope db.KeyScope) (*db.HorizonAccount, error) {

	row, err := o.qtx.GetAccountPropsByWalletAndId(
		ctx, sqlc.GetAccountPropsByWalletAndIdParams{
			WalletID: int64(o.walletID),
			ID:       int64(accountID),
		},
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, db.ErrAccountNotFound
	}

	if err != nil {
		return nil, fmt.Errorf("get account by id %d: %w", accountID, err)
	}

	scopeMatches := row.Purpose == int64(scope.Purpose) &&
		row.CoinType == int64(scope.Coin)
	if !scopeMatches {
		return nil, db.ErrAccountNotFound
	}

	return buildHorizonAccount(horizonAccountRow{
		id:               int64(accountID),
		accountNumber:    row.AccountNumber,
		publicKey:        row.PublicKey,
		internalTypeID:   row.InternalTypeID,
		externalTypeID:   row.ExternalTypeID,
		externalKeyCount: row.ExternalKeyCount,
		internalKeyCount: row.InternalKeyCount,
	})
}
