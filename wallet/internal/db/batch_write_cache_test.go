package db

import (
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/stretchr/testify/require"
)

// errBatchBlock is the backend failure the batch block tests inject.
var errBatchBlock = errors.New("batch block failure")

// testBatchBlock returns a block whose fields are all derived from height.
func testBatchBlock(height uint32) Block {
	return Block{
		Hash:      chainhash.Hash{byte(height), byte(height >> 8)},
		Height:    height,
		Timestamp: time.Unix(int64(1_700_000_000+height), 0),
	}
}

// TestApplySyncedBlocksWritesTipOnce verifies that a scan batch checks each
// synced block once and writes only its final sync tip, the saving that keeps
// a 1,000-block catch-up from issuing 1,000 tip updates.
func TestApplySyncedBlocksWritesTipOnce(t *testing.T) {
	t.Parallel()

	// Arrange: Three synced blocks, each expected to be ensured once, and
	// one tip update to the last of them.
	ctx := t.Context()
	blocks := []Block{testBatchBlock(1), testBatchBlock(2), testBatchBlock(3)}

	ops := &mockUpdateWalletOps{}
	for i := range blocks {
		ops.On("EnsureBlock", ctx, uint32(7), &blocks[i]).Return(nil).Once()
	}

	ops.On("UpdateWalletSyncState", ctx, UpdateWalletParams{
		WalletID: 7,
		SyncedTo: &blocks[2],
	}).Return(nil).Once()

	// Act: Apply the synced blocks with a fresh batch cache.
	err := ApplySyncedBlocks(ctx, ops, NewBatchWriteCache(), 7, blocks)

	// Assert: Every block was ensured and the tip written exactly once.
	require.NoError(t, err)
	ops.AssertExpectations(t)
}

// TestApplySyncedBlocksNoBlocksLeavesTip verifies that a batch without synced
// blocks, such as a targeted rescan, never touches the Wallet's sync tip.
func TestApplySyncedBlocksNoBlocksLeavesTip(t *testing.T) {
	t.Parallel()

	// Arrange: A mock that fails the test on any call.
	ops := &mockUpdateWalletOps{}

	// Act: Apply an empty synced block list.
	err := ApplySyncedBlocks(t.Context(), ops, NewBatchWriteCache(), 7, nil)

	// Assert: Nothing was written.
	require.NoError(t, err)
	ops.AssertExpectations(t)
}

// TestApplySyncedBlocksEnsureErrorKeepsTip verifies that a block check failure
// stops the batch before the sync tip moves, and that the failed block is not
// treated as verified afterwards.
func TestApplySyncedBlocksEnsureErrorKeepsTip(t *testing.T) {
	t.Parallel()

	// Arrange: The second block fails its row check.
	ctx := t.Context()
	blocks := []Block{testBatchBlock(1), testBatchBlock(2), testBatchBlock(3)}
	cache := NewBatchWriteCache()
	ops := &mockUpdateWalletOps{}
	ops.On("EnsureBlock", ctx, uint32(7), &blocks[0]).Return(nil).Once()
	ops.On("EnsureBlock", ctx, uint32(7), &blocks[1]).
		Return(errBatchBlock).Once()

	// Act: Apply the synced blocks.
	err := ApplySyncedBlocks(ctx, ops, cache, 7, blocks)

	// Assert: The failure is reported with its block position, the later
	// block and the tip were never written, and only the first block is
	// cached.
	require.ErrorIs(t, err, errBatchBlock)
	require.ErrorContains(t, err, "ensure synced block 1")
	ops.AssertExpectations(t)
	require.True(t, cache.BlockVerified(&blocks[0]))
	require.False(t, cache.BlockVerified(&blocks[1]))
}

// TestEnsureBatchBlockSkipsVerifiedBlock verifies that a transaction confirmed
// in a block the batch already synced reuses that check instead of reading
// the block row again.
func TestEnsureBatchBlockSkipsVerifiedBlock(t *testing.T) {
	t.Parallel()

	// Arrange: Sync one block through the cache.
	ctx := t.Context()
	block := testBatchBlock(5)
	cache := NewBatchWriteCache()
	ops := &mockUpdateWalletOps{}
	ops.On("EnsureBlock", ctx, uint32(7), &block).Return(nil).Once()
	ops.On("UpdateWalletSyncState", ctx, UpdateWalletParams{
		WalletID: 7,
		SyncedTo: &block,
	}).Return(nil).Once()
	require.NoError(t, ApplySyncedBlocks(ctx, ops, cache, 7, []Block{block}))

	// Act: Ensure the same block again, as a confirmed transaction would.
	err := EnsureBatchBlock(ctx, ops, cache, 7, &block)

	// Assert: No further block check reached the backend.
	require.NoError(t, err)
	ops.AssertExpectations(t)
}

// TestEnsureBatchBlockRechecksChangedBlock verifies that a block differing
// from the verified row at its height, in hash or timestamp, still reaches
// the backend so it can report the mismatch.
func TestEnsureBatchBlockRechecksChangedBlock(t *testing.T) {
	t.Parallel()

	// Arrange: Verify one block, then build two variants at its height.
	ctx := t.Context()
	block := testBatchBlock(5)
	otherHash := block
	otherHash.Hash = chainhash.Hash{0xff}
	otherTime := block
	otherTime.Timestamp = block.Timestamp.Add(time.Second)
	cache := NewBatchWriteCache()
	ops := &mockUpdateWalletOps{}
	ops.On("EnsureBlock", ctx, uint32(7), &block).Return(nil).Once()
	ops.On("EnsureBlock", ctx, uint32(7), &otherHash).
		Return(ErrBlockMismatch).Once()
	ops.On("EnsureBlock", ctx, uint32(7), &otherTime).
		Return(ErrBlockMismatch).Once()
	require.NoError(t, EnsureBatchBlock(ctx, ops, cache, 7, &block))

	// Act: Ensure both variants.
	errHash := EnsureBatchBlock(ctx, ops, cache, 7, &otherHash)
	errTime := EnsureBatchBlock(ctx, ops, cache, 7, &otherTime)

	// Assert: Both reached the backend and kept its mismatch error.
	require.ErrorIs(t, errHash, ErrBlockMismatch)
	require.ErrorIs(t, errTime, ErrBlockMismatch)
	ops.AssertExpectations(t)
}

// TestEnsureBatchBlockNilCacheAlwaysChecks verifies that callers without a
// batch cache, such as a standalone CreateTx, always consult the database.
func TestEnsureBatchBlockNilCacheAlwaysChecks(t *testing.T) {
	t.Parallel()

	// Arrange: Expect one backend check per call.
	ctx := t.Context()
	block := testBatchBlock(5)
	ops := &mockUpdateWalletOps{}
	ops.On("EnsureBlock", ctx, uint32(7), &block).Return(nil).Twice()

	// Act: Ensure the same block twice without a cache.
	errFirst := EnsureBatchBlock(ctx, ops, nil, 7, &block)
	errSecond := EnsureBatchBlock(ctx, ops, nil, 7, &block)

	// Assert: Both calls reached the backend.
	require.NoError(t, errFirst)
	require.NoError(t, errSecond)
	ops.AssertExpectations(t)
}

// TestBatchWriteCacheAddressIDs verifies that a resolved address owner is
// returned for its script only, and that a nil cache records nothing.
func TestBatchWriteCacheAddressIDs(t *testing.T) {
	t.Parallel()

	// Arrange: Record one owner in a cache and one in a nil cache.
	cache := NewBatchWriteCache()
	cache.RecordAddressID([]byte{0x00, 0x14, 0x01}, 42)

	var nilCache *BatchWriteCache
	nilCache.RecordAddressID([]byte{0x00, 0x14, 0x01}, 42)

	// Act: Look up the recorded script, another script, and the nil cache.
	id, found := cache.AddressID([]byte{0x00, 0x14, 0x01})
	_, otherFound := cache.AddressID([]byte{0x00, 0x14, 0x02})
	_, nilFound := nilCache.AddressID([]byte{0x00, 0x14, 0x01})

	// Assert: Only the recorded script resolves.
	require.True(t, found)
	require.Equal(t, int64(42), id)
	require.False(t, otherFound)
	require.False(t, nilFound)
}
