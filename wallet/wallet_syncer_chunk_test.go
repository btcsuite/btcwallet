package wallet

import (
	"runtime"
	"testing"
	"weak"

	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	walletmock "github.com/btcsuite/btcwallet/wallet/internal/bwtest/mock"
	"github.com/stretchr/testify/require"
)

// heldBlockChain is a chain source that builds each block afresh on every
// GetBlocks call and tracks it through a weak pointer, so it can tell how many
// of the blocks it handed out the scan still references. Every other method
// goes to the embedded mock. GetBlocks is called sequentially by at most one
// producer goroutine that is joined via stop() before post-scan assertions
// inspect maxHeld, requested, or stillHeld().
type heldBlockChain struct {
	*bwmock.Chain

	// headers maps each block hash to the header of the block built for
	// it.
	headers map[chainhash.Hash]*wire.BlockHeader

	// handedOut holds a weak pointer to every block returned so far.
	handedOut []weak.Pointer[wire.MsgBlock]

	// maxHeld is the most blocks the scan held at once: those it still
	// referenced when a GetBlocks call began, plus the ones requested.
	maxHeld int

	// requested lists every requested hash in request order.
	requested []chainhash.Hash
}

// newHeldBlockChain returns a heldBlockChain serving one block per header.
func newHeldBlockChain(hashes []chainhash.Hash,
	headers []*wire.BlockHeader) *heldBlockChain {

	c := &heldBlockChain{
		Chain:   &bwmock.Chain{},
		headers: make(map[chainhash.Hash]*wire.BlockHeader, len(hashes)),
	}
	for i, hash := range hashes {
		c.headers[hash] = headers[i]
	}

	return c
}

// GetBlocks counts the blocks the scan still references, after a collection
// so released blocks are gone, then builds and returns the requested blocks.
func (c *heldBlockChain) GetBlocks(
	hashes []chainhash.Hash) ([]*wire.MsgBlock, error) {

	runtime.GC()

	held := len(hashes)
	for _, ptr := range c.handedOut {
		if ptr.Value() != nil {
			held++
		}
	}

	c.maxHeld = max(c.maxHeld, held)

	blocks := make([]*wire.MsgBlock, 0, len(hashes))
	for i, hash := range hashes {
		block := wire.NewMsgBlock(c.headers[hash])

		// A transaction paying an unwatched script gives the block
		// content the scan reads without finding anything relevant.
		err := block.AddTransaction(
			subscriptionTx([]byte{0x51}, uint32(i)),
		)
		if err != nil {
			return nil, err
		}

		blocks = append(blocks, block)
		c.handedOut = append(c.handedOut, weak.Make(block))
	}

	c.requested = append(c.requested, hashes...)

	return blocks, nil
}

// stillHeld reports how many handed-out blocks are still referenced after a
// collection.
func (c *heldBlockChain) stillHeld() int {
	runtime.GC()

	var held int
	for _, ptr := range c.handedOut {
		if ptr.Value() != nil {
			held++
		}
	}

	return held
}

// TestScanBatchWithFullBlocksBoundsHeldBlocks verifies that full-block
// catch-up scanning fetches blocks in chunks and holds at most two chunks in
// memory at once (the chunk being scanned plus the one being prefetched).
func TestScanBatchWithFullBlocksBoundsHeldBlocks(t *testing.T) {
	t.Parallel()

	// Arrange: Serve several chunks plus a partial chunk so the full-block
	// scan must download and release multiple chunks sequentially.
	count := 4*blockChunkLen + 3
	hashes, headers := linkedDisconnectHeaders(
		*chainParams.GenesisHash, count, 1,
	)
	source := newHeldBlockChain(hashes, headers)
	t.Cleanup(func() {
		source.AssertExpectations(t)
	})

	s := newTestSyncer(
		Config{Chain: source}, nil, nil, nil, &walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(1, &chainParams, nil)

	// Act: Scan the full batch through the chunked full-block path.
	results, err := s.scanBatchWithFullBlocks(
		t.Context(), scanState, 1, hashes,
	)

	// Assert: Every block was fetched once in height order, peak live
	// blocks never exceeded 2*blockChunkLen, and no block remains held
	// after the scan returns.
	require.NoError(t, err)
	require.Len(t, results, count)
	require.Equal(t, hashes, source.requested)

	for i, result := range results {
		require.Equal(t, hashes[i], result.meta.Hash)
		require.Equal(t, int32(1+i), result.meta.Height)
	}

	require.LessOrEqual(t, source.maxHeld, 2*blockChunkLen)
	require.Zero(t, source.stillHeld())
}

// TestScanBatchWithCFiltersBoundsHeldBlocks verifies that compact-filter
// catch-up scanning fetches matched blocks in chunks and holds at most one
// chunk in memory at once without prefetching.
func TestScanBatchWithCFiltersBoundsHeldBlocks(t *testing.T) {
	t.Parallel()

	// Arrange: Serve several chunks plus a partial chunk with nil filters
	// so every block matches and must be fetched sequentially in chunks.
	count := 4*blockChunkLen + 3
	hashes, headers := linkedDisconnectHeaders(
		*chainParams.GenesisHash, count, 1,
	)
	source := newHeldBlockChain(hashes, headers)
	t.Cleanup(func() {
		source.AssertExpectations(t)
	})

	source.On("GetCFilters", hashes, wire.GCSFilterRegular).
		Return(make([]*gcs.Filter, count), nil).Once()
	source.On("GetBlockHeaders", hashes).Return(headers, nil).Once()

	s := newTestSyncer(
		Config{Chain: source}, nil, nil, nil, &walletmock.Store{}, 0,
	)
	scanState := NewRecoveryState(1, &chainParams, nil)

	// Act: Scan the batch through the compact-filter path.
	results, err := s.scanBatchWithCFilters(
		t.Context(), scanState, 1, hashes,
	)

	// Assert: Every block was fetched once in height order, peak live
	// blocks never exceeded blockChunkLen, and no block remains held after
	// the scan returns.
	require.NoError(t, err)
	require.Len(t, results, count)
	require.Equal(t, hashes, source.requested)

	for i, result := range results {
		require.Equal(t, hashes[i], result.meta.Hash)
		require.Equal(t, int32(1+i), result.meta.Height)
	}

	require.LessOrEqual(t, source.maxHeld, blockChunkLen)
	require.Zero(t, source.stillHeld())
}
