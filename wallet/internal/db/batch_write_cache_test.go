package db

import (
	"context"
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

// mockSyncedBlocksOps is a mock implementation of SyncedBlocksOps.
type mockSyncedBlocksOps struct {
	mockUpdateWalletOps
}

// Ensure mockSyncedBlocksOps implements SyncedBlocksOps at compile time.
var _ SyncedBlocksOps = (*mockSyncedBlocksOps)(nil)

// InsertBlocks implements SyncedBlocksOps.
func (m *mockSyncedBlocksOps) InsertBlocks(ctx context.Context,
	walletID uint32, blocks []Block) error {

	args := m.Called(ctx, walletID, blocks)
	return args.Error(0)
}

// ListBlocksInRange implements SyncedBlocksOps.
func (m *mockSyncedBlocksOps) ListBlocksInRange(ctx context.Context,
	walletID uint32, startHeight, endHeight uint32) ([]Block, error) {

	args := m.Called(ctx, walletID, startHeight, endHeight)
	blocks, _ := args.Get(0).([]Block)

	return blocks, args.Error(1)
}

// TestApplySyncedBlocksWritesTipOnce verifies that a scan batch ensures its
// synced blocks with one insert and one range read, and writes only its final
// sync tip, the saving that keeps a 1,000-block catch-up from issuing 1,000
// block checks and tip updates.
func TestApplySyncedBlocksWritesTipOnce(t *testing.T) {
	t.Parallel()

	// Arrange: Three synced blocks, inserted and read back together, and
	// one tip update to the last of them.
	ctx := t.Context()
	blocks := []Block{testBatchBlock(1), testBatchBlock(2), testBatchBlock(3)}
	cache := NewBatchWriteCache()

	ops := &mockSyncedBlocksOps{}
	ops.On("InsertBlocks", ctx, uint32(7), blocks).Return(nil).Once()
	ops.On("ListBlocksInRange", ctx, uint32(7), uint32(1), uint32(3)).
		Return(blocks, nil).Once()
	ops.On("UpdateWalletSyncState", ctx, UpdateWalletParams{
		WalletID: 7,
		SyncedTo: &blocks[2],
	}).Return(nil).Once()

	// Act: Apply the synced blocks with a fresh batch cache.
	err := ApplySyncedBlocks(ctx, ops, cache, 7, blocks)

	// Assert: The blocks were ensured together, recorded as verified,
	// and the tip written exactly once.
	require.NoError(t, err)
	ops.AssertExpectations(t)

	for i := range blocks {
		require.True(t, cache.BlockVerified(&blocks[i]))
	}
}

// TestApplySyncedBlocksNoBlocksLeavesTip verifies that a batch without synced
// blocks, such as a targeted rescan, never touches the Wallet's sync tip.
func TestApplySyncedBlocksNoBlocksLeavesTip(t *testing.T) {
	t.Parallel()

	// Arrange: A mock that fails the test on any call.
	ops := &mockSyncedBlocksOps{}

	// Act: Apply an empty synced block list.
	err := ApplySyncedBlocks(t.Context(), ops, NewBatchWriteCache(), 7, nil)

	// Assert: Nothing was written.
	require.NoError(t, err)
	ops.AssertExpectations(t)
}

// TestApplySyncedBlocksErrorKeepsTip verifies that a failed block check stops
// the batch before the sync tip moves, reports the first failing block's
// position, and leaves that block unverified.
func TestApplySyncedBlocksErrorKeepsTip(t *testing.T) {
	t.Parallel()

	blocks := []Block{testBatchBlock(1), testBatchBlock(2), testBatchBlock(3)}

	otherHash := blocks[1]
	otherHash.Hash = chainhash.Hash{0xff}
	otherTime := blocks[1]
	otherTime.Timestamp = blocks[1].Timestamp.Add(time.Second)

	tests := []struct {
		name    string
		stored  []Block
		listErr error
		wantErr error
		wantMsg string
	}{{
		name:    "hash mismatch",
		stored:  []Block{blocks[0], otherHash, blocks[2]},
		wantErr: ErrBlockMismatch,
		wantMsg: "ensure synced block 1: block 2 header hash",
	}, {
		name:    "timestamp mismatch",
		stored:  []Block{blocks[0], otherTime, blocks[2]},
		wantErr: ErrBlockMismatch,
		wantMsg: "ensure synced block 1: block 2 timestamp",
	}, {
		// The insert skipped a block whose hash is stored at another
		// height, so no row exists at its own height.
		name:    "missing row",
		stored:  []Block{blocks[0], blocks[2]},
		wantErr: ErrBlockNotFound,
		wantMsg: "ensure synced block 1: block 2",
	}, {
		name:    "list error",
		listErr: errBatchBlock,
		wantErr: errBatchBlock,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: The insert succeeds and the range read reports
			// the case's stored rows or failure. No tip update is
			// expected.
			ctx := t.Context()
			cache := NewBatchWriteCache()
			ops := &mockSyncedBlocksOps{}
			ops.On("InsertBlocks", ctx, uint32(7), blocks).
				Return(nil).Once()
			ops.On("ListBlocksInRange", ctx, uint32(7), uint32(1),
				uint32(3)).Return(tc.stored, tc.listErr).Once()

			// Act: Apply the synced blocks.
			err := ApplySyncedBlocks(ctx, ops, cache, 7, blocks)

			// Assert: The failure is reported, the tip was never
			// written and the failing block is not cached.
			require.ErrorIs(t, err, tc.wantErr)
			require.ErrorContains(t, err, tc.wantMsg)
			ops.AssertExpectations(t)
			require.False(t, cache.BlockVerified(&blocks[1]))
		})
	}
}

// TestApplySyncedBlocksInsertErrorKeepsTip verifies that a failed bulk insert
// stops the batch before any range read or sync tip update, leaving every
// block unverified.
func TestApplySyncedBlocksInsertErrorKeepsTip(t *testing.T) {
	t.Parallel()

	// Arrange: The insert fails; no other backend call is expected.
	ctx := t.Context()
	blocks := []Block{testBatchBlock(1), testBatchBlock(2)}
	cache := NewBatchWriteCache()
	ops := &mockSyncedBlocksOps{}
	ops.On("InsertBlocks", ctx, uint32(7), blocks).
		Return(errBatchBlock).Once()

	// Act: Apply the synced blocks.
	err := ApplySyncedBlocks(ctx, ops, cache, 7, blocks)

	// Assert: The insert failure is reported and nothing was cached.
	require.ErrorIs(t, err, errBatchBlock)
	ops.AssertExpectations(t)
	require.False(t, cache.BlockVerified(&blocks[0]))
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
	ops := &mockSyncedBlocksOps{}
	ops.On("InsertBlocks", ctx, uint32(7), []Block{block}).Return(nil).Once()
	ops.On("ListBlocksInRange", ctx, uint32(7), uint32(5), uint32(5)).
		Return([]Block{block}, nil).Once()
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

// TestBatchWriteCacheGraphPresence verifies that empty graph parts reported at
// batch start are trusted only until the batch inserts into them, and that a
// nil cache or a non-empty part never skips a lookup.
func TestBatchWriteCacheGraphPresence(t *testing.T) {
	t.Parallel()

	hash := chainhash.Hash{1}
	other := chainhash.Hash{2}
	block := testBatchBlock(5)

	// Arrange: One cache for a wallet that began empty, one for a wallet
	// with every part present, and a nil cache.
	empty := NewBatchWriteCache()
	empty.SetGraphPresence(false, false, false)

	full := NewBatchWriteCache()
	full.SetGraphPresence(true, true, true)

	var nilCache *BatchWriteCache
	nilCache.SetGraphPresence(false, false, false)
	nilCache.RecordInsertedTx(hash, TxStatusPending, nil)

	// Assert: Only the empty cache skips lookups at first.
	require.True(t, empty.TxAbsent(hash))
	require.True(t, empty.NoUnminedTxns())
	require.True(t, empty.NoLeases())

	for _, c := range []*BatchWriteCache{full, nilCache} {
		require.False(t, c.TxAbsent(hash))
		require.False(t, c.NoUnminedTxns())
		require.False(t, c.NoLeases())
	}

	// Act: Insert a confirmed transaction into the empty wallet.
	empty.RecordInsertedTx(hash, TxStatusPublished, &block)

	// Assert: Its own hash now needs a lookup; others and the unmined
	// set stay empty.
	require.False(t, empty.TxAbsent(hash))
	require.True(t, empty.TxAbsent(other))
	require.True(t, empty.NoUnminedTxns())

	// Act: Insert an unmined transaction.
	empty.RecordInsertedTx(other, TxStatusPending, nil)

	// Assert: Unmined conflicts must be looked up from now on, while the
	// lease set is unaffected.
	require.False(t, empty.NoUnminedTxns())
	require.True(t, empty.NoLeases())
}
