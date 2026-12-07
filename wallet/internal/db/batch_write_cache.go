package db

import (
	"context"
	"fmt"
)

// BatchWriteCache remembers rows that one batch write transaction has already
// verified, so later transactions in the same batch skip repeating those
// reads. A recorded row cannot change before the transaction commits: batch
// writes insert blocks and addresses but never delete or rewrite them.
//
// A nil cache verifies and records nothing, so single-transaction writes can
// share the batch code paths and always consult the database.
type BatchWriteCache struct {
	// blocks maps each block height this transaction has ensured to the
	// block whose hash and timestamp the stored row matched.
	blocks map[uint32]Block

	// addressIDs maps a script_pub_key to the address row that owns it.
	addressIDs map[string]int64
}

// NewBatchWriteCache returns an empty cache for one batch write transaction.
func NewBatchWriteCache() *BatchWriteCache {
	return &BatchWriteCache{
		blocks:     make(map[uint32]Block),
		addressIDs: make(map[string]int64),
	}
}

// BlockVerified reports whether block matches a row this transaction already
// ensured, comparing the hash and Unix-second timestamp that the stored-row
// check compares.
func (c *BatchWriteCache) BlockVerified(block *Block) bool {
	if c == nil {
		return false
	}

	stored, ok := c.blocks[block.Height]

	return ok && stored.Hash == block.Hash &&
		stored.Timestamp.Unix() == block.Timestamp.Unix()
}

// recordBlock remembers a block row that this transaction has ensured.
func (c *BatchWriteCache) recordBlock(block *Block) {
	if c != nil {
		c.blocks[block.Height] = *block
	}
}

// AddressID returns the address row this transaction already resolved as the
// owner of script.
func (c *BatchWriteCache) AddressID(script []byte) (int64, bool) {
	if c == nil {
		return 0, false
	}

	id, ok := c.addressIDs[string(script)]

	return id, ok
}

// RecordAddressID remembers that the address row id owns script.
func (c *BatchWriteCache) RecordAddressID(script []byte, id int64) {
	if c != nil {
		c.addressIDs[string(script)] = id
	}
}

// EnsureBatchBlock ensures block's row exists and matches, skipping the
// database when this transaction already verified the same block.
func EnsureBatchBlock(ctx context.Context, ops UpdateWalletOps,
	cache *BatchWriteCache, walletID uint32, block *Block) error {

	if cache.BlockVerified(block) {
		return nil
	}

	err := ops.EnsureBlock(ctx, walletID, block)
	if err != nil {
		return err
	}

	cache.recordBlock(block)

	return nil
}

// SyncedBlocksOps abstracts the backend queries ApplySyncedBlocks uses to
// ensure many block rows at once.
type SyncedBlocksOps interface {
	UpdateWalletOps

	// InsertBlocks inserts a row for each block, skipping any block that
	// conflicts with an existing row and leaving that row untouched.
	// Implementations return ErrWalletNotFound when the wallet is missing.
	InsertBlocks(ctx context.Context, walletID uint32, blocks []Block) error

	// ListBlocksInRange returns the wallet's stored block rows with heights
	// from startHeight through endHeight inclusive.
	ListBlocksInRange(ctx context.Context, walletID uint32, startHeight,
		endHeight uint32) ([]Block, error)
}

// ApplySyncedBlocks ensures every synced block's row and advances the
// Wallet's sync tip to the final block. The batch commits atomically, so the
// intermediate tips are never observable and the tip is written once. An empty
// list leaves the sync tip untouched.
//
// The rows are ensured in bulk: one insert that skips existing rows, then one
// range read that checks every block against its stored row, which reports
// the same ErrBlockNotFound and ErrBlockMismatch outcomes as ensuring each
// block on its own.
func ApplySyncedBlocks(ctx context.Context, ops SyncedBlocksOps,
	cache *BatchWriteCache, walletID uint32, blocks []Block) error {

	if len(blocks) == 0 {
		return nil
	}

	err := ensureSyncedBlocks(ctx, ops, cache, walletID, blocks)
	if err != nil {
		return err
	}

	err = ops.UpdateWalletSyncState(ctx, UpdateWalletParams{
		WalletID: walletID,
		SyncedTo: &blocks[len(blocks)-1],
	})
	if err != nil {
		return fmt.Errorf("update wallet sync state: %w", err)
	}

	return nil
}

// ensureSyncedBlocks inserts the blocks, skipping rows that already exist,
// then checks each block against the stored row at its height and records
// the matches in cache.
func ensureSyncedBlocks(ctx context.Context, ops SyncedBlocksOps,
	cache *BatchWriteCache, walletID uint32, blocks []Block) error {

	startHeight, endHeight := blocks[0].Height, blocks[0].Height
	for i := range blocks {
		startHeight = min(startHeight, blocks[i].Height)
		endHeight = max(endHeight, blocks[i].Height)
	}

	err := ops.InsertBlocks(ctx, walletID, blocks)
	if err != nil {
		return fmt.Errorf("ensure synced blocks: %w", err)
	}

	rows, err := ops.ListBlocksInRange(ctx, walletID, startHeight, endHeight)
	if err != nil {
		return fmt.Errorf("ensure synced blocks: list blocks: %w", err)
	}

	stored := make(map[uint32]Block, len(rows))
	for _, row := range rows {
		stored[row.Height] = row
	}

	// Check in the caller's order, so the first failing block is the one
	// a block-by-block ensure would have reported.
	for i := range blocks {
		row, ok := stored[blocks[i].Height]
		if !ok {
			return fmt.Errorf("ensure synced block %d: block %d: %w", i,
				blocks[i].Height, ErrBlockNotFound)
		}

		err := CheckStoredBlock(
			&blocks[i], row.Hash[:], row.Timestamp.Unix(),
		)
		if err != nil {
			return fmt.Errorf("ensure synced block %d: %w", i, err)
		}

		cache.recordBlock(&blocks[i])
	}

	return nil
}
