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

// ApplySyncedBlocks ensures every synced block's row and advances the
// Wallet's sync tip to the final block. The batch commits atomically, so the
// intermediate tips are never observable and the tip is written once. An empty
// list leaves the sync tip untouched.
func ApplySyncedBlocks(ctx context.Context, ops UpdateWalletOps,
	cache *BatchWriteCache, walletID uint32, blocks []Block) error {

	if len(blocks) == 0 {
		return nil
	}

	for i := range blocks {
		err := EnsureBatchBlock(ctx, ops, cache, walletID, &blocks[i])
		if err != nil {
			return fmt.Errorf("ensure synced block %d: %w", i, err)
		}
	}

	err := ops.UpdateWalletSyncState(ctx, UpdateWalletParams{
		WalletID: walletID,
		SyncedTo: &blocks[len(blocks)-1],
	})
	if err != nil {
		return fmt.Errorf("update wallet sync state: %w", err)
	}

	return nil
}
